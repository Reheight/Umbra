//! # umbra-store
//!
//! Local SQLite database where every value is sealed with XChaCha20-Poly1305
//! under a random 256-bit **data key**. The data key is wrapped by a key
//! derived from the user's passphrase with Argon2id, so changing the
//! passphrase only rewraps one key. AAD binds each ciphertext to its table
//! and row key, so blobs can't be swapped between rows.
//!
//! Plaintext on disk is limited to: row keys (random IDs), per-conversation
//! Lamport clocks and timestamps (for ordering and paging), and relay cursors.

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use umbra_crypto::{aead::SymKey, kdf};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("corrupt or tampered record")]
    Corrupt,
    #[error("encoding: {0}")]
    Encoding(String),
    #[error("crypto: {0}")]
    Crypto(#[from] umbra_crypto::CryptoError),
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub struct Store {
    conn: Mutex<Connection>,
    key: SymKey,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS ops (
    conv BLOB NOT NULL, hash BLOB NOT NULL, v BLOB NOT NULL,
    PRIMARY KEY (conv, hash)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (
    conv BLOB NOT NULL, id BLOB NOT NULL, channel BLOB NOT NULL,
    lamport INTEGER NOT NULL, ts INTEGER NOT NULL, v BLOB NOT NULL,
    PRIMARY KEY (conv, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messages_by_channel ON messages (conv, channel, lamport, ts, id);
CREATE TABLE IF NOT EXISTS cursors (relay TEXT NOT NULL, mailbox BLOB NOT NULL, seq INTEGER NOT NULL,
    PRIMARY KEY (relay, mailbox)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen (id BLOB PRIMARY KEY, ts INTEGER NOT NULL) WITHOUT ROWID;
"#;

/// A stored message row (the decrypted value is opaque to the store).
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: [u8; 16],
    pub lamport: u64,
    pub ts: u64,
    pub value: Vec<u8>,
}

impl Store {
    /// Open or create the database at `path`. On creation, a new data key
    /// is generated and wrapped under `passphrase`.
    pub fn open(path: &Path, passphrase: &str, params: kdf::PassphraseParams) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn, passphrase, params)
    }

    pub fn open_in_memory(passphrase: &str) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, passphrase, kdf::PassphraseParams::TEST)
    }

    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    fn init(conn: Connection, passphrase: &str, params: kdf::PassphraseParams) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        let salt: Option<Vec<u8>> =
            conn.query_row("SELECT v FROM meta WHERE k='salt'", [], |r| r.get(0)).optional()?;
        let key = match salt {
            Some(salt) => {
                let salt: [u8; 16] = salt.try_into().map_err(|_| StoreError::Corrupt)?;
                let kek = SymKey::from_bytes(*kdf::passphrase_key(passphrase, &salt, params)?);
                let wrapped: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k='dek'", [], |r| r.get(0))?;
                let dek = kek.open(b"umbra-dek", &wrapped).map_err(|_| StoreError::WrongPassphrase)?;
                SymKey::from_bytes(dek.try_into().map_err(|_| StoreError::Corrupt)?)
            }
            None => {
                let salt: [u8; 16] = umbra_crypto::random_bytes();
                let kek = SymKey::from_bytes(*kdf::passphrase_key(passphrase, &salt, params)?);
                let dek = SymKey::random();
                conn.execute("INSERT INTO meta (k, v) VALUES ('salt', ?1)", params![salt.to_vec()])?;
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('dek', ?1)",
                    params![kek.seal(b"umbra-dek", dek.as_bytes())],
                )?;
                dek
            }
        };
        Ok(Self { conn: Mutex::new(conn), key })
    }

    /// Re-wrap the data key under a new passphrase.
    pub fn change_passphrase(&self, new: &str, params: kdf::PassphraseParams) -> Result<()> {
        let salt: [u8; 16] = umbra_crypto::random_bytes();
        let kek = SymKey::from_bytes(*kdf::passphrase_key(new, &salt, params)?);
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        tx.execute("UPDATE meta SET v=?1 WHERE k='salt'", params![salt.to_vec()])?;
        tx.execute("UPDATE meta SET v=?1 WHERE k='dek'", params![kek.seal(b"umbra-dek", self.key.as_bytes())])?;
        tx.commit()?;
        Ok(())
    }

    fn seal(&self, table: &str, rowkey: &[u8], v: &[u8]) -> Vec<u8> {
        self.key.seal(&aad(table, rowkey), v)
    }

    fn open_val(&self, table: &str, rowkey: &[u8], v: &[u8]) -> Result<Vec<u8>> {
        self.key.open(&aad(table, rowkey), v).map_err(|_| StoreError::Corrupt)
    }

    // ---- kv -------------------------------------------------------------

    pub fn put_raw(&self, k: &str, v: &[u8]) -> Result<()> {
        let sealed = self.seal("kv", k.as_bytes(), v);
        self.conn.lock().execute(
            "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            params![k, sealed],
        )?;
        Ok(())
    }

    pub fn get_raw(&self, k: &str) -> Result<Option<Vec<u8>>> {
        let v: Option<Vec<u8>> =
            self.conn.lock().query_row("SELECT v FROM kv WHERE k=?1", params![k], |r| r.get(0)).optional()?;
        v.map(|v| self.open_val("kv", k.as_bytes(), &v)).transpose()
    }

    pub fn put<T: Serialize>(&self, k: &str, v: &T) -> Result<()> {
        self.put_raw(k, &postcard::to_stdvec(v).map_err(|e| StoreError::Encoding(e.to_string()))?)
    }

    pub fn get<T: DeserializeOwned>(&self, k: &str) -> Result<Option<T>> {
        self.get_raw(k)?
            .map(|b| postcard::from_bytes(&b).map_err(|e| StoreError::Encoding(e.to_string())))
            .transpose()
    }

    pub fn delete(&self, k: &str) -> Result<()> {
        self.conn.lock().execute("DELETE FROM kv WHERE k=?1", params![k])?;
        Ok(())
    }

    pub fn keys_with_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let c = self.conn.lock();
        let mut st = c.prepare("SELECT k FROM kv WHERE k >= ?1 AND k < ?2 ORDER BY k")?;
        let end = format!("{prefix}\u{10FFFF}");
        let rows = st.query_map(params![prefix, end], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ---- ledger ops -----------------------------------------------------

    pub fn put_op(&self, conv: &[u8; 32], hash: &[u8; 32], bytes: &[u8]) -> Result<()> {
        let rk = [conv.as_slice(), hash.as_slice()].concat();
        self.conn.lock().execute(
            "INSERT OR IGNORE INTO ops (conv, hash, v) VALUES (?1, ?2, ?3)",
            params![conv.to_vec(), hash.to_vec(), self.seal("ops", &rk, bytes)],
        )?;
        Ok(())
    }

    pub fn ops(&self, conv: &[u8; 32]) -> Result<Vec<Vec<u8>>> {
        let c = self.conn.lock();
        let mut st = c.prepare("SELECT hash, v FROM ops WHERE conv=?1")?;
        let rows = st.query_map(params![conv.to_vec()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (h, v) = row?;
            let rk = [conv.as_slice(), h.as_slice()].concat();
            out.push(self.open_val("ops", &rk, &v)?);
        }
        Ok(out)
    }

    // ---- messages ---------------------------------------------------------

    pub fn put_message(
        &self,
        conv: &[u8; 32],
        channel: &[u8; 16],
        id: &[u8; 16],
        lamport: u64,
        ts: u64,
        value: &[u8],
    ) -> Result<()> {
        let rk = [conv.as_slice(), id.as_slice()].concat();
        self.conn.lock().execute(
            "INSERT INTO messages (conv, id, channel, lamport, ts, v) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(conv, id) DO UPDATE SET v=excluded.v",
            params![conv.to_vec(), id.to_vec(), channel.to_vec(), lamport as i64, ts as i64, self.seal("msg", &rk, value)],
        )?;
        Ok(())
    }

    pub fn get_message(&self, conv: &[u8; 32], id: &[u8; 16]) -> Result<Option<MessageRow>> {
        let row: Option<(i64, i64, Vec<u8>)> = self
            .conn
            .lock()
            .query_row(
                "SELECT lamport, ts, v FROM messages WHERE conv=?1 AND id=?2",
                params![conv.to_vec(), id.to_vec()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(l, t, v)| {
            let rk = [conv.as_slice(), id.as_slice()].concat();
            Ok(MessageRow { id: *id, lamport: l as u64, ts: t as u64, value: self.open_val("msg", &rk, &v)? })
        })
        .transpose()
    }

    /// Page backwards through a channel: the newest `limit` messages strictly
    /// before `before` (lamport, ts, id), returned oldest-first.
    pub fn messages(
        &self,
        conv: &[u8; 32],
        channel: &[u8; 16],
        before: Option<(u64, u64, [u8; 16])>,
        limit: usize,
    ) -> Result<Vec<MessageRow>> {
        let c = self.conn.lock();
        let (bl, bt, bi) = before.map(|(l, t, i)| (l as i64, t as i64, i.to_vec())).unwrap_or((i64::MAX, i64::MAX, vec![0xff; 16]));
        let mut st = c.prepare_cached(
            "SELECT id, lamport, ts, v FROM messages
             WHERE conv=?1 AND channel=?2 AND (lamport, ts, id) < (?3, ?4, ?5)
             ORDER BY lamport DESC, ts DESC, id DESC LIMIT ?6",
        )?;
        let rows = st.query_map(params![conv.to_vec(), channel.to_vec(), bl, bt, bi, limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, l, t, v) = row?;
            let id: [u8; 16] = id.try_into().map_err(|_| StoreError::Corrupt)?;
            let rk = [conv.as_slice(), id.as_slice()].concat();
            out.push(MessageRow { id, lamport: l as u64, ts: t as u64, value: self.open_val("msg", &rk, &v)? });
        }
        out.reverse();
        Ok(out)
    }

    pub fn max_lamport(&self, conv: &[u8; 32]) -> Result<u64> {
        let v: Option<i64> =
            self.conn.lock().query_row("SELECT MAX(lamport) FROM messages WHERE conv=?1", params![conv.to_vec()], |r| r.get(0))?;
        Ok(v.unwrap_or(0) as u64)
    }

    /// Decrypt-and-scan search (message text is never indexed in plaintext).
    pub fn scan_messages(&self, conv: &[u8; 32], mut f: impl FnMut(MessageRow) -> bool) -> Result<()> {
        let c = self.conn.lock();
        let mut st = c.prepare("SELECT id, lamport, ts, v FROM messages WHERE conv=?1 ORDER BY lamport DESC, ts DESC")?;
        let mut rows = st.query(params![conv.to_vec()])?;
        while let Some(r) = rows.next()? {
            let id: [u8; 16] = r.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| StoreError::Corrupt)?;
            let rk = [conv.as_slice(), id.as_slice()].concat();
            let row = MessageRow {
                id,
                lamport: r.get::<_, i64>(1)? as u64,
                ts: r.get::<_, i64>(2)? as u64,
                value: self.open_val("msg", &rk, &r.get::<_, Vec<u8>>(3)?)?,
            };
            if !f(row) {
                break;
            }
        }
        Ok(())
    }

    pub fn delete_conversation(&self, conv: &[u8; 32]) -> Result<()> {
        let c = self.conn.lock();
        c.execute("DELETE FROM messages WHERE conv=?1", params![conv.to_vec()])?;
        c.execute("DELETE FROM ops WHERE conv=?1", params![conv.to_vec()])?;
        Ok(())
    }

    // ---- relay cursors / dedupe -------------------------------------------

    pub fn cursor(&self, relay: &str, mailbox: &[u8; 32]) -> Result<u64> {
        let v: Option<i64> = self
            .conn
            .lock()
            .query_row("SELECT seq FROM cursors WHERE relay=?1 AND mailbox=?2", params![relay, mailbox.to_vec()], |r| r.get(0))
            .optional()?;
        Ok(v.unwrap_or(0) as u64)
    }

    pub fn set_cursor(&self, relay: &str, mailbox: &[u8; 32], seq: u64) -> Result<()> {
        self.conn.lock().execute(
            "INSERT INTO cursors (relay, mailbox, seq) VALUES (?1, ?2, ?3)
             ON CONFLICT(relay, mailbox) DO UPDATE SET seq=MAX(seq, excluded.seq)",
            params![relay, mailbox.to_vec(), seq as i64],
        )?;
        Ok(())
    }

    pub fn is_seen(&self, id: &[u8; 32]) -> Result<bool> {
        let n: i64 = self.conn.lock().query_row("SELECT COUNT(*) FROM seen WHERE id=?1", params![id.to_vec()], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// Returns true the first time an envelope ID is seen.
    pub fn mark_seen(&self, id: &[u8; 32], now_ms: u64) -> Result<bool> {
        let n = self
            .conn
            .lock()
            .execute("INSERT OR IGNORE INTO seen (id, ts) VALUES (?1, ?2)", params![id.to_vec(), now_ms as i64])?;
        Ok(n == 1)
    }

    pub fn prune_seen(&self, older_than_ms: u64) -> Result<usize> {
        Ok(self.conn.lock().execute("DELETE FROM seen WHERE ts < ?1", params![older_than_ms as i64])?)
    }
}

fn aad(table: &str, rowkey: &[u8]) -> Vec<u8> {
    let mut a = b"umbra-store/".to_vec();
    a.extend_from_slice(table.as_bytes());
    a.push(0);
    a.extend_from_slice(rowkey);
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use umbra_crypto::kdf::PassphraseParams;

    #[test]
    fn wrong_passphrase_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        {
            let s = Store::open(&p, "correct horse", PassphraseParams::TEST).unwrap();
            s.put("greeting", &"hello".to_string()).unwrap();
        }
        assert!(matches!(Store::open(&p, "wrong", PassphraseParams::TEST), Err(StoreError::WrongPassphrase)));
        let s = Store::open(&p, "correct horse", PassphraseParams::TEST).unwrap();
        assert_eq!(s.get::<String>("greeting").unwrap().unwrap(), "hello");
        s.change_passphrase("new pass", PassphraseParams::TEST).unwrap();
        drop(s);
        let s = Store::open(&p, "new pass", PassphraseParams::TEST).unwrap();
        assert_eq!(s.get::<String>("greeting").unwrap().unwrap(), "hello");
        // plaintext never hits the disk
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"hello"));
    }

    #[test]
    fn message_paging() {
        let s = Store::open_in_memory("x").unwrap();
        let conv = [1; 32];
        let ch = [2; 16];
        for i in 0..50u64 {
            let mut id = [0; 16];
            id[0] = i as u8;
            s.put_message(&conv, &ch, &id, i, 1000 + i, format!("m{i}").as_bytes()).unwrap();
        }
        let page = s.messages(&conv, &ch, None, 10).unwrap();
        assert_eq!(page.len(), 10);
        assert_eq!(page.first().unwrap().lamport, 40);
        assert_eq!(page.last().unwrap().lamport, 49);
        let f = page.first().unwrap();
        let older = s.messages(&conv, &ch, Some((f.lamport, f.ts, f.id)), 10).unwrap();
        assert_eq!(older.last().unwrap().lamport, 39);
        assert_eq!(s.max_lamport(&conv).unwrap(), 49);
    }

    #[test]
    fn tamper_detected() {
        let s = Store::open_in_memory("x").unwrap();
        s.put_raw("a", b"1").unwrap();
        s.put_raw("b", b"2").unwrap();
        // swap ciphertexts between rows: the AAD binding must catch it
        {
            let c = s.conn.lock();
            let va: Vec<u8> = c.query_row("SELECT v FROM kv WHERE k='a'", [], |r| r.get(0)).unwrap();
            c.execute("UPDATE kv SET v=?1 WHERE k='b'", params![va]).unwrap();
        }
        assert!(matches!(s.get_raw("b"), Err(StoreError::Corrupt)));
    }

    #[test]
    fn seen_and_cursors() {
        let s = Store::open_in_memory("x").unwrap();
        assert!(s.mark_seen(&[1; 32], 5).unwrap());
        assert!(!s.mark_seen(&[1; 32], 6).unwrap());
        s.set_cursor("r", &[0; 32], 10).unwrap();
        s.set_cursor("r", &[0; 32], 5).unwrap();
        assert_eq!(s.cursor("r", &[0; 32]).unwrap(), 10);
    }
}
