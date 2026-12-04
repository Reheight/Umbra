//! # umbra-store
//!
//! Local SQLite database where every value is sealed with XChaCha20-Poly1305
//! under a random 256-bit **data key**. The data key is wrapped once per
//! **key slot** (LUKS-style): a passphrase slot (Argon2id), and optionally a
//! device slot (OS credential store), a Windows Hello slot and hardware-key
//! slots. Adding or changing a method only rewraps that one key. AAD binds each ciphertext to its table
//! and row key, so blobs can't be swapped between rows.
//!
//! Plaintext on disk is limited to: row keys (random IDs), per-conversation
//! Lamport clocks and timestamps (for ordering and paging), and relay cursors.

use std::path::Path;

use parking_lot::Mutex;

#[cfg(target_arch = "wasm32")]
pub mod web;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use umbra_crypto::{aead::SymKey, kdf};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("wrong passphrase or key")]
    WrongKey,
    #[error("too many failed attempts; try again in {0} s")]
    Throttled(u64),
    #[error("this profile also needs its hardware key")]
    NeedsHardwareKey(i64),
    #[error("{0}")]
    Policy(String),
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

/// Bumped whenever [`Store::migrate`] has new work to do on an existing file.
const SCHEMA_VERSION: u64 = 2;

const SCHEMA: &str = r#"
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS key_slots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, created INTEGER NOT NULL,
    params BLOB NOT NULL, wrapped BLOB NOT NULL
);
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
CREATE INDEX IF NOT EXISTS messages_by_ts ON messages (conv, ts);
CREATE TABLE IF NOT EXISTS mls (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files (
    k TEXT NOT NULL, conv BLOB NOT NULL, size INTEGER NOT NULL, used INTEGER NOT NULL,
    PRIMARY KEY (k, conv)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS files_by_used ON files (used);
"#;

/// Authenticated summary of one conversation's rows: how many there are and
/// the XOR of their authentication tags. It is kept in a sealed row and
/// updated in the same transaction as every insert and delete, so rows that
/// are removed or swapped behind the application's back no longer add up.
/// (Replacing the whole file with an older copy is not detectable this way.)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Root {
    msgs: u64,
    msg_x: [u8; 16],
    ops: u64,
    op_x: [u8; 16],
}

/// The authentication tag of a sealed value (its last 16 bytes).
fn tag_of(sealed: &[u8]) -> [u8; 16] {
    let mut t = [0u8; 16];
    if sealed.len() >= 16 {
        t.copy_from_slice(&sealed[sealed.len() - 16..]);
    }
    t
}

fn xor_into(acc: &mut [u8; 16], t: &[u8; 16]) {
    for (a, b) in acc.iter_mut().zip(t) {
        *a ^= b;
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Disk use of one conversation's rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConvUsage {
    pub conv: [u8; 32],
    pub messages: u64,
    pub message_bytes: u64,
    pub ops: u64,
    pub op_bytes: u64,
    pub file_bytes: u64,
}

/// Disk use of the whole store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Size of the database file's pages, including free ones.
    pub total_bytes: u64,
    /// Pages freed by deletes and not yet returned to the filesystem.
    pub free_bytes: u64,
    pub mls_bytes: u64,
    pub file_bytes: u64,
    /// Sealed size of each `kv` row, for the caller to attribute by key.
    pub kv: Vec<(String, u64)>,
    pub convs: Vec<ConvUsage>,
}

/// The decrypted contents of a store, for backup and restore.
#[derive(Default, Serialize, Deserialize)]
pub struct Dump {
    pub kv: Vec<(String, Vec<u8>)>,
    pub ops: Vec<([u8; 32], [u8; 32], Vec<u8>)>,
    pub messages: Vec<DumpMessage>,
    pub cursors: Vec<(String, [u8; 32], u64)>,
}

#[derive(Serialize, Deserialize)]
pub struct DumpMessage {
    pub conv: [u8; 32],
    pub id: [u8; 16],
    pub channel: [u8; 16],
    pub lamport: u64,
    pub ts: u64,
    pub value: Vec<u8>,
}

impl Drop for Dump {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (_, v) in &mut self.kv {
            v.zeroize();
        }
        for m in &mut self.messages {
            m.value.zeroize();
        }
    }
}

/// A stored message row (the decrypted value is opaque to the store).
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: [u8; 16],
    pub lamport: u64,
    pub ts: u64,
    pub value: Vec<u8>,
}

/// How a key slot derives the key that wraps the data key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotParams {
    /// Argon2id over the passphrase. With `second_factor`, the wrapping key
    /// also mixes in the secret of that hardware-key slot, so the passphrase
    /// alone no longer opens the store.
    Passphrase { salt: [u8; 16], m_cost_kib: u32, t_cost: u32, p_cost: u32, second_factor: Option<i64> },
    /// Random secret kept in the OS credential store under `account`.
    Device { account: String },
    /// Secret derived from a Windows Hello signature over `challenge`.
    Hello { key_name: String, challenge: [u8; 32] },
    /// Secret from a FIDO2 authenticator's hmac-secret extension.
    Fido2 { credential_id: Vec<u8>, salt: [u8; 32], rp_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SlotKind {
    Passphrase,
    Device,
    Hello,
    Fido2,
}

impl SlotParams {
    pub fn kind(&self) -> SlotKind {
        match self {
            Self::Passphrase { .. } => SlotKind::Passphrase,
            Self::Device { .. } => SlotKind::Device,
            Self::Hello { .. } => SlotKind::Hello,
            Self::Fido2 { .. } => SlotKind::Fido2,
        }
    }
}

/// A way to unlock the store. Every slot wraps the same data key.
#[derive(Debug, Clone)]
pub struct SlotInfo {
    pub id: i64,
    pub label: String,
    pub created: u64,
    pub params: SlotParams,
    /// False for a hardware key that only works together with the passphrase.
    pub standalone: bool,
}

/// Credentials for [`Store::open_with`].
pub enum Unlock<'a> {
    /// `second` is the hardware-key secret when the passphrase slot requires one.
    Passphrase { passphrase: &'a str, second: Option<&'a [u8; 32]> },
    /// A secret released by the OS credential store, Windows Hello or a hardware key.
    Secret { slot: i64, secret: &'a [u8; 32] },
}

const MAX_BACKOFF_SECS: u64 = 300;
const FREE_ATTEMPTS: u64 = 3;

fn now_secs() -> u64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn secret_kek(secret: &[u8; 32]) -> SymKey {
    SymKey::from_bytes(*kdf::derive::<32>(secret, b"umbra-slot", b"kek"))
}

fn passphrase_kek(passphrase: &str, p: &SlotParams, second: Option<&[u8; 32]>) -> Result<SymKey> {
    let SlotParams::Passphrase { salt, m_cost_kib, t_cost, p_cost, second_factor } = p else {
        return Err(StoreError::Corrupt);
    };
    let params = kdf::PassphraseParams { m_cost_kib: *m_cost_kib, t_cost: *t_cost, p_cost: *p_cost };
    let stretched = kdf::passphrase_key(passphrase, salt, params)?;
    match (second_factor, second) {
        (None, _) => Ok(SymKey::from_bytes(*stretched)),
        (Some(_), Some(s)) => {
            let ikm = zeroize::Zeroizing::new([stretched.as_slice(), s.as_slice()].concat());
            Ok(SymKey::from_bytes(*kdf::derive::<32>(&ikm, b"umbra-slot", b"2fa")))
        }
        (Some(id), None) => Err(StoreError::NeedsHardwareKey(*id)),
    }
}

fn new_passphrase_params(params: kdf::PassphraseParams, second_factor: Option<i64>) -> SlotParams {
    SlotParams::Passphrase {
        salt: umbra_crypto::random_bytes(),
        m_cost_kib: params.m_cost_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        second_factor,
    }
}

fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    postcard::to_stdvec(v).map_err(|e| StoreError::Encoding(e.to_string()))
}

fn load_slots(conn: &Connection) -> Result<Vec<(SlotInfo, Vec<u8>)>> {
    let mut st = conn.prepare("SELECT id, label, created, params, wrapped FROM key_slots ORDER BY id")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, label, created, params, wrapped) = row?;
        let params: SlotParams = postcard::from_bytes(&params).map_err(|_| StoreError::Corrupt)?;
        out.push((SlotInfo { id, label, created: created as u64, params, standalone: !wrapped.is_empty() }, wrapped));
    }
    Ok(out)
}

fn insert_slot(conn: &Connection, label: &str, params: &SlotParams, wrapped: &[u8]) -> Result<i64> {
    conn.execute(
        "INSERT INTO key_slots (label, created, params, wrapped) VALUES (?1, ?2, ?3, ?4)",
        params![label, now_secs() as i64, enc(params)?, wrapped],
    )?;
    Ok(conn.last_insert_rowid())
}

fn delete_passphrase_slots(conn: &Connection) -> Result<()> {
    for (s, _) in load_slots(conn)? {
        if s.params.kind() == SlotKind::Passphrase {
            conn.execute("DELETE FROM key_slots WHERE id=?1", params![s.id])?;
        }
    }
    Ok(())
}

fn meta_u64(conn: &Connection, k: &str) -> Result<u64> {
    let v: Option<Vec<u8>> = conn.query_row("SELECT v FROM meta WHERE k=?1", params![k], |r| r.get(0)).optional()?;
    Ok(v.and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_le_bytes).unwrap_or(0))
}

fn set_meta_u64(conn: &Connection, k: &str, v: u64) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        params![k, v.to_le_bytes().to_vec()],
    )?;
    Ok(())
}

/// Move a v1 database (single passphrase key in `meta`) into slot form.
/// v1 never stored its Argon2 parameters, so the caller supplies them.
fn migrate_v1(conn: &Connection, params: kdf::PassphraseParams) -> Result<()> {
    let salt: Option<Vec<u8>> = conn.query_row("SELECT v FROM meta WHERE k='salt'", [], |r| r.get(0)).optional()?;
    let Some(salt) = salt else { return Ok(()) };
    let salt: [u8; 16] = salt.try_into().map_err(|_| StoreError::Corrupt)?;
    let wrapped: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k='dek'", [], |r| r.get(0))?;
    let p = SlotParams::Passphrase {
        salt,
        m_cost_kib: params.m_cost_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        second_factor: None,
    };
    let tx = conn.unchecked_transaction()?;
    insert_slot(&tx, "Passphrase", &p, &wrapped)?;
    tx.execute("DELETE FROM meta WHERE k IN ('salt', 'dek')", [])?;
    tx.commit()?;
    Ok(())
}

impl Store {
    /// Open the database at `path` with a passphrase, creating it (with a
    /// fresh data key in a passphrase slot) if it does not exist yet.
    pub fn open(path: &Path, passphrase: &str, params: kdf::PassphraseParams) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn, Unlock::Passphrase { passphrase, second: None }, params, true)
    }

    /// Open an existing database with any enrolled unlock method.
    pub fn open_with(path: &Path, unlock: Unlock<'_>, params: kdf::PassphraseParams) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn, unlock, params, false)
    }

    pub fn open_in_memory(passphrase: &str) -> Result<Self> {
        Self::init(
            Connection::open_in_memory()?,
            Unlock::Passphrase { passphrase, second: None },
            kdf::PassphraseParams::TEST,
            true,
        )
    }

    /// Whether a database is stored at `path`.
    pub fn exists(path: &Path) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        return path.exists();
        #[cfg(target_arch = "wasm32")]
        web::exists(path)
    }

    /// Make the folder a database at `path` will be stored in. (The web
    /// edition's storage has no folders.)
    pub fn prepare_dir(dir: &Path) -> std::io::Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        return std::fs::create_dir_all(dir);
        #[cfg(target_arch = "wasm32")]
        {
            let _ = dir;
            Ok(())
        }
    }

    /// Remove the database at `path` with its journal files, such as half a
    /// profile left by a failed restore. The store must not be open.
    pub fn destroy(path: &Path) {
        #[cfg(not(target_arch = "wasm32"))]
        for ext in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
        }
        #[cfg(target_arch = "wasm32")]
        web::delete(path);
    }

    /// The unlock methods enrolled in the database at `path`, readable while
    /// locked. `params` is only used to migrate a v1 database.
    pub fn slots_at(path: &Path, params: kdf::PassphraseParams) -> Result<Vec<SlotInfo>> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        migrate_v1(&conn, params)?;
        Ok(load_slots(&conn)?.into_iter().map(|(s, _)| s).collect())
    }

    /// Seconds until another unlock attempt is allowed (0 = now).
    pub fn retry_after(path: &Path) -> Result<u64> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(meta_u64(&conn, "not_before")?.saturating_sub(now_secs()))
    }

    fn init(conn: Connection, unlock: Unlock<'_>, params: kdf::PassphraseParams, create: bool) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        migrate_v1(&conn, params)?;
        let slots = load_slots(&conn)?;
        if slots.is_empty() {
            let Unlock::Passphrase { passphrase, .. } = unlock else { return Err(StoreError::WrongKey) };
            if !create {
                return Err(StoreError::Corrupt);
            }
            // A store that was ever created has a `schema` row in `meta` (and
            // usually data). With its key slots gone it must not be "created"
            // again under whatever passphrase is typed.
            let used: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM meta) OR EXISTS(SELECT 1 FROM kv) OR EXISTS(SELECT 1 FROM messages)
                     OR EXISTS(SELECT 1 FROM ops) OR EXISTS(SELECT 1 FROM mls) OR EXISTS(SELECT 1 FROM files)",
                [],
                |r| r.get(0),
            )?;
            if used {
                return Err(StoreError::Corrupt);
            }
            let p = new_passphrase_params(params, None);
            let dek = SymKey::random();
            let wrapped = passphrase_kek(passphrase, &p, None)?.seal(b"umbra-dek", dek.as_bytes());
            insert_slot(&conn, "Passphrase", &p, &wrapped)?;
            set_meta_u64(&conn, "schema", SCHEMA_VERSION)?;
            return Ok(Self { conn: Mutex::new(conn), key: dek });
        }

        let wait = meta_u64(&conn, "not_before")?.saturating_sub(now_secs());
        if wait > 0 {
            return Err(StoreError::Throttled(wait));
        }

        let mut needs_key = None;
        let mut found: Option<Vec<u8>> = None;
        match unlock {
            Unlock::Passphrase { passphrase, second } => {
                for (s, wrapped) in slots.iter().filter(|(s, _)| s.params.kind() == SlotKind::Passphrase) {
                    let kek = match passphrase_kek(passphrase, &s.params, second) {
                        Ok(k) => k,
                        Err(StoreError::NeedsHardwareKey(id)) => {
                            needs_key = Some(id);
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    let Ok(dek) = kek.open(b"umbra-dek", wrapped) else { continue };
                    if let SlotParams::Passphrase { m_cost_kib, t_cost, second_factor, .. } = &s.params
                        && (*m_cost_kib < params.m_cost_kib || *t_cost < params.t_cost)
                    {
                        // Defaults were raised since this slot was written: rewrap.
                        let p = new_passphrase_params(params, *second_factor);
                        let w = passphrase_kek(passphrase, &p, second)?.seal(b"umbra-dek", &dek);
                        conn.execute(
                            "UPDATE key_slots SET params=?1, wrapped=?2 WHERE id=?3",
                            params![enc(&p)?, w, s.id],
                        )?;
                    }
                    found = Some(dek);
                    break;
                }
            }
            Unlock::Secret { slot, secret } => {
                if let Some((_, wrapped)) = slots.iter().find(|(s, w)| s.id == slot && !w.is_empty()) {
                    found = secret_kek(secret).open(b"umbra-dek", wrapped).ok();
                }
            }
        }

        let Some(dek) = found else {
            if let Some(id) = needs_key {
                // Nothing was tested yet, so this does not count as a failed attempt.
                return Err(StoreError::NeedsHardwareKey(id));
            }
            let fails = meta_u64(&conn, "fails")? + 1;
            set_meta_u64(&conn, "fails", fails)?;
            if fails > FREE_ATTEMPTS {
                let backoff = (1u64 << (fails - FREE_ATTEMPTS).min(16)).min(MAX_BACKOFF_SECS);
                set_meta_u64(&conn, "not_before", now_secs() + backoff)?;
            }
            return Err(StoreError::WrongKey);
        };
        if meta_u64(&conn, "fails")? != 0 {
            set_meta_u64(&conn, "fails", 0)?;
            set_meta_u64(&conn, "not_before", 0)?;
        }
        let key = SymKey::from_bytes(dek.try_into().map_err(|_| StoreError::Corrupt)?);
        let store = Self { conn: Mutex::new(conn), key };
        store.migrate()?;
        Ok(store)
    }

    /// Bring a file written by an older version up to date. Runs once the
    /// store is unlocked, because part of it needs the data key.
    fn migrate(&self) -> Result<()> {
        let c = self.conn.lock();
        // A file created before auto-vacuum was requested only switches mode
        // when it is rebuilt once.
        let mode: i64 = c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        if mode != 2 {
            c.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
        }
        if meta_u64(&c, "schema")? >= SCHEMA_VERSION {
            return Ok(());
        }
        let tx = c.unchecked_transaction()?;
        // Summaries for the rows that are already there.
        let convs: Vec<Vec<u8>> = {
            let mut st = tx.prepare("SELECT conv FROM messages UNION SELECT conv FROM ops")?;
            let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for conv in convs {
            let conv: [u8; 32] = conv.try_into().map_err(|_| StoreError::Corrupt)?;
            let root = Self::scan_root(&tx, &conv)?;
            self.write_root(&tx, &conv, &root)?;
        }
        // Files cached before the cache was tracked: owner unknown, never
        // used, so they are the first to go when space is needed.
        tx.execute(
            "INSERT OR IGNORE INTO files (k, conv, size, used)
             SELECT k, zeroblob(32), LENGTH(v), 0 FROM kv WHERE k >= 'file/' AND k < 'file0'",
            [],
        )?;
        set_meta_u64(&tx, "schema", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(())
    }

    // ---- row summaries ----------------------------------------------------

    fn root_key(conv: &[u8; 32]) -> String {
        format!("root/{}", hex(conv))
    }

    fn read_root(&self, c: &Connection, conv: &[u8; 32]) -> Result<Root> {
        let k = Self::root_key(conv);
        let v: Option<Vec<u8>> = c.query_row("SELECT v FROM kv WHERE k=?1", params![k], |r| r.get(0)).optional()?;
        match v {
            Some(v) => postcard::from_bytes(&self.open_val("kv", k.as_bytes(), &v)?).map_err(|e| StoreError::Encoding(e.to_string())),
            None => Ok(Root::default()),
        }
    }

    fn write_root(&self, c: &Connection, conv: &[u8; 32], root: &Root) -> Result<()> {
        let k = Self::root_key(conv);
        if *root == Root::default() {
            c.execute("DELETE FROM kv WHERE k=?1", params![k])?;
            return Ok(());
        }
        let v = postcard::to_stdvec(root).map_err(|e| StoreError::Encoding(e.to_string()))?;
        c.execute(
            "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            params![k, self.seal("kv", k.as_bytes(), &v)],
        )?;
        Ok(())
    }

    /// The summary computed from the rows as they are on disk.
    fn scan_root(c: &Connection, conv: &[u8; 32]) -> Result<Root> {
        let mut root = Root::default();
        for (table, count, x) in [("messages", &mut root.msgs, &mut root.msg_x), ("ops", &mut root.ops, &mut root.op_x)] {
            let mut st = c.prepare(&format!("SELECT substr(v, -16) FROM {table} WHERE conv=?1"))?;
            let mut rows = st.query(params![conv.to_vec()])?;
            while let Some(r) = rows.next()? {
                xor_into(x, &tag_of(&r.get::<_, Vec<u8>>(0)?));
                *count += 1;
            }
        }
        Ok(root)
    }

    /// Whether this conversation's rows still match their sealed summary.
    /// False means rows were removed, added or replaced outside this code.
    pub fn verify_rows(&self, conv: &[u8; 32]) -> Result<bool> {
        let c = self.conn.lock();
        Ok(self.read_root(&c, conv)? == Self::scan_root(&c, conv)?)
    }

    // ---- unlock methods ---------------------------------------------------

    pub fn slots(&self) -> Result<Vec<SlotInfo>> {
        Ok(load_slots(&self.conn.lock())?.into_iter().map(|(s, _)| s).collect())
    }

    /// The hardware-key slot that must accompany the passphrase, if any.
    pub fn required_key(&self) -> Result<Option<i64>> {
        Ok(self.slots()?.iter().find_map(|s| match &s.params {
            SlotParams::Passphrase { second_factor, .. } => *second_factor,
            _ => None,
        }))
    }

    /// Does `passphrase` (plus the hardware-key secret when one is required)
    /// open the passphrase slot? Used before re-wrapping under it.
    pub fn verify_passphrase(&self, passphrase: &str, second: Option<&[u8; 32]>) -> Result<bool> {
        for (s, wrapped) in load_slots(&self.conn.lock())? {
            if s.params.kind() != SlotKind::Passphrase {
                continue;
            }
            if passphrase_kek(passphrase, &s.params, second)?.open(b"umbra-dek", &wrapped).is_ok() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Fail with [`StoreError::WrongKey`] unless `passphrase` (plus the
    /// hardware-key secret when one is required) opens the passphrase slot.
    /// Every change to the unlock methods goes through this first, so an
    /// unlocked session alone cannot re-wrap the data key.
    fn check_current(&self, passphrase: &str, second: Option<&[u8; 32]>) -> Result<()> {
        if self.verify_passphrase(passphrase, second)? { Ok(()) } else { Err(StoreError::WrongKey) }
    }

    /// Enroll another unlock method whose provider released `secret`.
    /// `passphrase` is the current passphrase.
    pub fn add_slot(&self, passphrase: &str, label: &str, params: SlotParams, secret: &[u8; 32]) -> Result<i64> {
        if params.kind() == SlotKind::Passphrase {
            return Err(StoreError::Policy("use change_passphrase for the passphrase".into()));
        }
        if self.required_key()?.is_some() {
            return Err(StoreError::Policy(
                "a hardware key is required for every unlock, so other methods are disabled".into(),
            ));
        }
        self.check_current(passphrase, None)?;
        let wrapped = secret_kek(secret).seal(b"umbra-dek", self.key.as_bytes());
        insert_slot(&self.conn.lock(), label, &params, &wrapped)
    }

    pub fn remove_slot(&self, id: i64) -> Result<()> {
        let slots = self.slots()?;
        let Some(s) = slots.iter().find(|s| s.id == id) else { return Ok(()) };
        if s.params.kind() == SlotKind::Passphrase {
            return Err(StoreError::Policy("the passphrase cannot be removed".into()));
        }
        if self.required_key()? == Some(id) {
            return Err(StoreError::Policy("this key is required for every unlock; switch the policy first".into()));
        }
        self.conn.lock().execute("DELETE FROM key_slots WHERE id=?1", params![id])?;
        Ok(())
    }

    /// Re-wrap the data key under a new passphrase. `current` must open the
    /// passphrase slot.
    pub fn change_passphrase(&self, current: &str, new: &str, params: kdf::PassphraseParams) -> Result<()> {
        self.change_passphrase_with(current, new, params, None)
    }

    /// As [`Self::change_passphrase`]; `second` must be the hardware-key
    /// secret when a key is required. Both are checked against the current
    /// passphrase slot before anything is re-wrapped.
    pub fn change_passphrase_with(
        &self,
        current: &str,
        new: &str,
        params: kdf::PassphraseParams,
        second: Option<&[u8; 32]>,
    ) -> Result<()> {
        self.check_current(current, second)?;
        let p = new_passphrase_params(params, self.required_key()?);
        let wrapped = passphrase_kek(new, &p, second)?.seal(b"umbra-dek", self.key.as_bytes());
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        delete_passphrase_slots(&tx)?;
        insert_slot(&tx, "Passphrase", &p, &wrapped)?;
        tx.commit()?;
        Ok(())
    }

    /// Require hardware key `slot` together with the passphrase for every
    /// unlock. Removes every other method, and the key alone stops working.
    /// `passphrase` must be the current passphrase (it is checked with
    /// `secret`, which only matters if a key is already required).
    pub fn require_key(
        &self,
        passphrase: &str,
        params: kdf::PassphraseParams,
        slot: i64,
        secret: &[u8; 32],
    ) -> Result<()> {
        self.check_current(passphrase, Some(secret))?;
        let c = self.conn.lock();
        let slots = load_slots(&c)?;
        let Some((_, wrapped)) = slots.iter().find(|(s, _)| s.id == slot && s.params.kind() == SlotKind::Fido2) else {
            return Err(StoreError::Policy("not a hardware key".into()));
        };
        // Prove the secret really belongs to this slot before depending on it.
        if wrapped.is_empty() || secret_kek(secret).open(b"umbra-dek", wrapped).is_err() {
            return Err(StoreError::WrongKey);
        }
        let p = new_passphrase_params(params, Some(slot));
        let w = passphrase_kek(passphrase, &p, Some(secret))?.seal(b"umbra-dek", self.key.as_bytes());
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM key_slots WHERE id<>?1", params![slot])?;
        tx.execute("UPDATE key_slots SET wrapped=x'' WHERE id=?1", params![slot])?;
        insert_slot(&tx, "Passphrase", &p, &w)?;
        tx.commit()?;
        Ok(())
    }

    /// Back to "any method unlocks". `passphrase` and `secret` must be the
    /// current passphrase and the required key's secret, and the key stays
    /// enrolled as a standalone method (remove it with [`Self::remove_slot`]).
    /// Without `secret` the current credentials cannot be proven, so nothing
    /// changes.
    pub fn relax_key(&self, passphrase: &str, params: kdf::PassphraseParams, secret: Option<&[u8; 32]>) -> Result<()> {
        let Some(slot) = self.required_key()? else { return Ok(()) };
        let Some(secret) = secret else { return Err(StoreError::NeedsHardwareKey(slot)) };
        self.check_current(passphrase, Some(secret))?;
        let p = new_passphrase_params(params, None);
        let w = passphrase_kek(passphrase, &p, None)?.seal(b"umbra-dek", self.key.as_bytes());
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        delete_passphrase_slots(&tx)?;
        tx.execute(
            "UPDATE key_slots SET wrapped=?1 WHERE id=?2",
            params![secret_kek(secret).seal(b"umbra-dek", self.key.as_bytes()), slot],
        )?;
        insert_slot(&tx, "Passphrase", &p, &w)?;
        tx.commit()?;
        Ok(())
    }

    fn seal(&self, table: &str, rowkey: &[u8], v: &[u8]) -> Vec<u8> {
        self.key.seal(&aad(table, rowkey), v)
    }

    fn open_val(&self, table: &str, rowkey: &[u8], v: &[u8]) -> Result<Vec<u8>> {
        self.key.open(&aad(table, rowkey), v).map_err(|_| StoreError::Corrupt)
    }

    /// Accept the rows as they now are, after a mismatch has been reported.
    pub fn accept_rows(&self, conv: &[u8; 32]) -> Result<()> {
        let c = self.conn.lock();
        let root = Self::scan_root(&c, conv)?;
        self.write_root(&c, conv, &root)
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
        let sealed = self.seal("ops", &rk, bytes);
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO ops (conv, hash, v) VALUES (?1, ?2, ?3)",
            params![conv.to_vec(), hash.to_vec(), sealed],
        )?;
        if added == 1 {
            let mut root = self.read_root(&tx, conv)?;
            root.ops += 1;
            xor_into(&mut root.op_x, &tag_of(&sealed));
            self.write_root(&tx, conv, &root)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Drop ledger ops that a checkpoint has made unnecessary.
    pub fn delete_ops(&self, conv: &[u8; 32], hashes: &[[u8; 32]]) -> Result<()> {
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        let mut root = self.read_root(&tx, conv)?;
        for h in hashes {
            let old: Option<Vec<u8>> = tx
                .query_row("SELECT substr(v, -16) FROM ops WHERE conv=?1 AND hash=?2", params![conv.to_vec(), h.to_vec()], |r| r.get(0))
                .optional()?;
            if let Some(old) = old {
                tx.execute("DELETE FROM ops WHERE conv=?1 AND hash=?2", params![conv.to_vec(), h.to_vec()])?;
                root.ops -= 1;
                xor_into(&mut root.op_x, &tag_of(&old));
            }
        }
        self.write_root(&tx, conv, &root)?;
        tx.commit()?;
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
        let sealed = self.seal("msg", &rk, value);
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        let old: Option<Vec<u8>> = tx
            .query_row("SELECT substr(v, -16) FROM messages WHERE conv=?1 AND id=?2", params![conv.to_vec(), id.to_vec()], |r| r.get(0))
            .optional()?;
        tx.execute(
            "INSERT INTO messages (conv, id, channel, lamport, ts, v) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(conv, id) DO UPDATE SET v=excluded.v",
            params![conv.to_vec(), id.to_vec(), channel.to_vec(), lamport as i64, ts as i64, sealed],
        )?;
        let mut root = self.read_root(&tx, conv)?;
        match old {
            Some(old) => xor_into(&mut root.msg_x, &tag_of(&old)),
            None => root.msgs += 1,
        }
        xor_into(&mut root.msg_x, &tag_of(&sealed));
        self.write_root(&tx, conv, &root)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete messages by ID (retention, or a moderator's removal).
    pub fn delete_messages(&self, conv: &[u8; 32], ids: &[[u8; 16]]) -> Result<()> {
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        let mut root = self.read_root(&tx, conv)?;
        for id in ids {
            let old: Option<Vec<u8>> = tx
                .query_row("SELECT substr(v, -16) FROM messages WHERE conv=?1 AND id=?2", params![conv.to_vec(), id.to_vec()], |r| r.get(0))
                .optional()?;
            if let Some(old) = old {
                tx.execute("DELETE FROM messages WHERE conv=?1 AND id=?2", params![conv.to_vec(), id.to_vec()])?;
                root.msgs -= 1;
                xor_into(&mut root.msg_x, &tag_of(&old));
            }
        }
        self.write_root(&tx, conv, &root)?;
        tx.commit()?;
        Ok(())
    }

    /// Up to `limit` messages of a conversation (optionally one channel)
    /// dated before `before_ts`, oldest first.
    pub fn messages_before(
        &self,
        conv: &[u8; 32],
        channel: Option<&[u8; 16]>,
        before_ts: u64,
        limit: usize,
    ) -> Result<Vec<MessageRow>> {
        let c = self.conn.lock();
        let mut st = c.prepare_cached(
            "SELECT id, lamport, ts, v FROM messages
             WHERE conv=?1 AND ts < ?2 AND (?3 IS NULL OR channel=?3) ORDER BY ts LIMIT ?4",
        )?;
        let rows = st.query_map(params![conv.to_vec(), before_ts as i64, channel.map(|c| c.to_vec()), limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, l, t, v) = row?;
            let id: [u8; 16] = id.try_into().map_err(|_| StoreError::Corrupt)?;
            let rk = [conv.as_slice(), id.as_slice()].concat();
            out.push(MessageRow { id, lamport: l as u64, ts: t as u64, value: self.open_val("msg", &rk, &v)? });
        }
        Ok(out)
    }

    /// How many messages of a conversation are dated after `after_ts`, and
    /// their stored size.
    pub fn bytes_since(&self, conv: &[u8; 32], after_ts: u64) -> Result<(u64, u64)> {
        let c = self.conn.lock();
        let (n, b): (i64, i64) = c.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(v)), 0) FROM messages WHERE conv=?1 AND ts > ?2",
            params![conv.to_vec(), after_ts.min(i64::MAX as u64) as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((n as u64, b as u64))
    }

    /// The newest `limit` messages of a channel dated after `after_ts` and
    /// before `before_ts`, newest first.
    pub fn messages_between(
        &self,
        conv: &[u8; 32],
        channel: &[u8; 16],
        after_ts: u64,
        before_ts: u64,
        limit: usize,
    ) -> Result<Vec<MessageRow>> {
        let c = self.conn.lock();
        let mut st = c.prepare_cached(
            "SELECT id, lamport, ts, v FROM messages
             WHERE conv=?1 AND channel=?2 AND ts > ?3 AND ts < ?4 ORDER BY ts DESC LIMIT ?5",
        )?;
        let cap = |t: u64| t.min(i64::MAX as u64) as i64;
        let rows = st.query_map(params![conv.to_vec(), channel.to_vec(), cap(after_ts), cap(before_ts), limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, l, t, v) = row?;
            let id: [u8; 16] = id.try_into().map_err(|_| StoreError::Corrupt)?;
            let rk = [conv.as_slice(), id.as_slice()].concat();
            out.push(MessageRow { id, lamport: l as u64, ts: t as u64, value: self.open_val("msg", &rk, &v)? });
        }
        Ok(out)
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
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM messages WHERE conv=?1", params![conv.to_vec()])?;
        tx.execute("DELETE FROM ops WHERE conv=?1", params![conv.to_vec()])?;
        tx.execute("DELETE FROM kv WHERE k=?1", params![Self::root_key(conv)])?;
        tx.commit()?;
        drop(c);
        self.file_forget_conv(conv)?;
        Ok(())
    }

    // ---- MLS state --------------------------------------------------------
    //
    // One sealed row per MLS storage key, so a message only rewrites the few
    // keys it changed instead of the state of every group.

    pub fn mls_load(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let c = self.conn.lock();
        let mut st = c.prepare("SELECT k, v FROM mls")?;
        let mut rows = st.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let k: Vec<u8> = r.get(0)?;
            let v = self.open_val("mls", &k, &r.get::<_, Vec<u8>>(1)?)?;
            out.push((k, v));
        }
        Ok(out)
    }

    /// Replace all MLS rows with the contents of the single `mls` value that
    /// older versions (and backups) keep, and drop that value.
    pub fn mls_import(&self, rows: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM mls", [])?;
        {
            let mut put = tx.prepare_cached("INSERT INTO mls (k, v) VALUES (?1, ?2)")?;
            for (k, v) in rows {
                put.execute(params![k, self.seal("mls", k, v)])?;
            }
        }
        tx.execute("DELETE FROM kv WHERE k='mls'", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Write and delete MLS rows as one atomic step.
    pub fn mls_apply(&self, puts: &[(Vec<u8>, Vec<u8>)], dels: &[Vec<u8>]) -> Result<()> {
        if puts.is_empty() && dels.is_empty() {
            return Ok(());
        }
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        {
            let mut put = tx.prepare_cached("INSERT INTO mls (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v")?;
            for (k, v) in puts {
                put.execute(params![k, self.seal("mls", k, v)])?;
            }
            let mut del = tx.prepare_cached("DELETE FROM mls WHERE k=?1")?;
            for k in dels {
                del.execute(params![k])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // ---- cached files -----------------------------------------------------
    //
    // File contents live in `kv` under `file/<hash>`. The `files` table says
    // which conversations use each one and when it was last opened, so the
    // cache can be capped and cleaned up.

    fn file_key(hash: &[u8; 32]) -> String {
        format!("file/{}", hex(hash))
    }

    pub fn file_put(&self, hash: &[u8; 32], conv: &[u8; 32], data: &[u8], now_ms: u64) -> Result<()> {
        let k = Self::file_key(hash);
        let sealed = self.seal("kv", k.as_bytes(), data);
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        tx.execute("INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v", params![k, sealed])?;
        tx.execute(
            "INSERT INTO files (k, conv, size, used) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(k, conv) DO UPDATE SET used=excluded.used",
            params![k, conv.to_vec(), sealed.len() as i64, now_ms as i64],
        )?;
        // The placeholder row from before files were tracked is now redundant.
        tx.execute("DELETE FROM files WHERE k=?1 AND conv=zeroblob(32) AND ?2 <> zeroblob(32)", params![k, conv.to_vec()])?;
        tx.commit()?;
        Ok(())
    }

    /// Read a cached file and note that this conversation used it.
    pub fn file_get(&self, hash: &[u8; 32], conv: &[u8; 32], now_ms: u64) -> Result<Option<Vec<u8>>> {
        let k = Self::file_key(hash);
        let Some(data) = self.get_raw(&k)? else { return Ok(None) };
        self.conn.lock().execute(
            "INSERT INTO files (k, conv, size, used) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(k, conv) DO UPDATE SET used=excluded.used",
            params![k, conv.to_vec(), data.len() as i64, now_ms as i64],
        )?;
        Ok(Some(data))
    }

    /// This conversation no longer needs the file; it is deleted once no
    /// conversation does.
    pub fn file_forget(&self, hash: &[u8; 32], conv: &[u8; 32]) -> Result<()> {
        let k = Self::file_key(hash);
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM files WHERE k=?1 AND conv=?2", params![k, conv.to_vec()])?;
        tx.execute("DELETE FROM kv WHERE k=?1 AND NOT EXISTS (SELECT 1 FROM files WHERE files.k=?1)", params![k])?;
        tx.commit()?;
        Ok(())
    }

    pub fn file_forget_conv(&self, conv: &[u8; 32]) -> Result<()> {
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        tx.execute("DELETE FROM files WHERE conv=?1", params![conv.to_vec()])?;
        tx.execute(
            "DELETE FROM kv WHERE k >= 'file/' AND k < 'file0' AND NOT EXISTS (SELECT 1 FROM files WHERE files.k=kv.k)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Total sealed size of cached files.
    pub fn file_bytes(&self) -> Result<u64> {
        let n: Option<i64> =
            self.conn.lock().query_row("SELECT SUM(LENGTH(v)) FROM kv WHERE k >= 'file/' AND k < 'file0'", [], |r| r.get(0))?;
        Ok(n.unwrap_or(0) as u64)
    }

    /// Delete least recently used files until the cache is within
    /// `max_bytes`. Returns the bytes freed.
    pub fn file_evict(&self, max_bytes: u64) -> Result<u64> {
        let mut total = self.file_bytes()?;
        if total <= max_bytes {
            return Ok(0);
        }
        let c = self.conn.lock();
        let tx = c.unchecked_transaction()?;
        let victims: Vec<(String, i64)> = {
            let mut st = tx.prepare("SELECT k, MAX(size), MAX(used) AS u FROM files GROUP BY k ORDER BY u")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut freed = 0u64;
        for (k, size) in victims {
            if total <= max_bytes {
                break;
            }
            tx.execute("DELETE FROM files WHERE k=?1", params![k])?;
            tx.execute("DELETE FROM kv WHERE k=?1", params![k])?;
            total = total.saturating_sub(size as u64);
            freed += size as u64;
        }
        tx.commit()?;
        Ok(freed)
    }

    // ---- space ------------------------------------------------------------

    /// Hand up to `pages` free pages back to the filesystem. Cheap to call
    /// often; it does nothing when there is nothing to return.
    pub fn reclaim(&self, pages: u32) -> Result<()> {
        let c = self.conn.lock();
        let mut st = c.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
        let mut rows = st.query([])?;
        while rows.next()?.is_some() {}
        Ok(())
    }

    pub fn usage(&self) -> Result<Usage> {
        let c = self.conn.lock();
        let pragma = |name: &str| -> Result<u64> { Ok(c.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0))? as u64) };
        let page = pragma("page_size")?;
        let mut u = Usage {
            total_bytes: pragma("page_count")? * page,
            free_bytes: pragma("freelist_count")? * page,
            mls_bytes: c.query_row("SELECT COALESCE(SUM(LENGTH(k) + LENGTH(v)), 0) FROM mls", [], |r| r.get::<_, i64>(0))? as u64,
            ..Default::default()
        };
        let mut convs: std::collections::BTreeMap<[u8; 32], ConvUsage> = Default::default();
        for (table, is_msg) in [("messages", true), ("ops", false)] {
            let mut st = c.prepare(&format!("SELECT conv, COUNT(*), SUM(LENGTH(v)) FROM {table} GROUP BY conv"))?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let conv: [u8; 32] = r.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let e = convs.entry(conv).or_insert_with(|| ConvUsage { conv, ..Default::default() });
                let (n, b) = (r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64);
                if is_msg {
                    (e.messages, e.message_bytes) = (n, b);
                } else {
                    (e.ops, e.op_bytes) = (n, b);
                }
            }
        }
        {
            let mut st = c.prepare("SELECT conv, SUM(size) FROM files GROUP BY conv")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let conv: [u8; 32] = r.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| StoreError::Corrupt)?;
                convs.entry(conv).or_insert_with(|| ConvUsage { conv, ..Default::default() }).file_bytes = r.get::<_, i64>(1)? as u64;
            }
        }
        u.convs = convs.into_values().collect();
        {
            let mut st = c.prepare("SELECT k, LENGTH(v) FROM kv")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let (k, n): (String, i64) = (r.get(0)?, r.get(1)?);
                if k.starts_with("file/") {
                    u.file_bytes += n as u64;
                } else {
                    u.kv.push((k, n as u64));
                }
            }
        }
        Ok(u)
    }

    // ---- backup ---------------------------------------------------------------

    /// Every row, decrypted, for an encrypted backup. `skip_kv` drops keys with
    /// that prefix (such as cached files); `history` includes messages.
    pub fn dump(&self, skip_kv: &[&str], history: bool) -> Result<Dump> {
        let c = self.conn.lock();
        let mut d = Dump::default();
        {
            let mut st = c.prepare("SELECT k, v FROM kv ORDER BY k")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let k: String = r.get(0)?;
                // Row summaries are rebuilt as the rows are restored.
                if k.starts_with("root/") || skip_kv.iter().any(|p| k.starts_with(p)) {
                    continue;
                }
                let v = self.open_val("kv", k.as_bytes(), &r.get::<_, Vec<u8>>(1)?)?;
                d.kv.push((k, v));
            }
        }
        // MLS state travels in a backup as the single `mls` value it has
        // always been, so the file format does not change.
        {
            let mut st = c.prepare("SELECT k, v FROM mls ORDER BY k")?;
            let mut rows = st.query([])?;
            let mut all: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            while let Some(r) = rows.next()? {
                let k: Vec<u8> = r.get(0)?;
                let v = self.open_val("mls", &k, &r.get::<_, Vec<u8>>(1)?)?;
                all.push((k, v));
            }
            if !all.is_empty() && !skip_kv.iter().any(|p| "mls".starts_with(p)) {
                d.kv.retain(|(k, _)| k != "mls");
                d.kv.push(("mls".into(), postcard::to_stdvec(&all).map_err(|e| StoreError::Encoding(e.to_string()))?));
            }
        }
        {
            let mut st = c.prepare("SELECT conv, hash, v FROM ops")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let conv: [u8; 32] = r.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let hash: [u8; 32] = r.get::<_, Vec<u8>>(1)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let rk = [conv.as_slice(), hash.as_slice()].concat();
                d.ops.push((conv, hash, self.open_val("ops", &rk, &r.get::<_, Vec<u8>>(2)?)?));
            }
        }
        if history {
            let mut st = c.prepare("SELECT conv, id, channel, lamport, ts, v FROM messages")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let conv: [u8; 32] = r.get::<_, Vec<u8>>(0)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let id: [u8; 16] = r.get::<_, Vec<u8>>(1)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let channel: [u8; 16] = r.get::<_, Vec<u8>>(2)?.try_into().map_err(|_| StoreError::Corrupt)?;
                let rk = [conv.as_slice(), id.as_slice()].concat();
                d.messages.push(DumpMessage {
                    conv,
                    id,
                    channel,
                    lamport: r.get::<_, i64>(3)? as u64,
                    ts: r.get::<_, i64>(4)? as u64,
                    value: self.open_val("msg", &rk, &r.get::<_, Vec<u8>>(5)?)?,
                });
            }
        }
        {
            let mut st = c.prepare("SELECT relay, mailbox, seq FROM cursors")?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let mailbox: [u8; 32] = r.get::<_, Vec<u8>>(1)?.try_into().map_err(|_| StoreError::Corrupt)?;
                d.cursors.push((r.get(0)?, mailbox, r.get::<_, i64>(2)? as u64));
            }
        }
        Ok(d)
    }

    /// Write a [`Dump`] into this (normally fresh) store, sealing every row
    /// under this store's own data key.
    pub fn restore(&self, d: &Dump) -> Result<()> {
        for (k, v) in &d.kv {
            self.put_raw(k, v)?;
        }
        for (conv, hash, v) in &d.ops {
            self.put_op(conv, hash, v)?;
        }
        for m in &d.messages {
            self.put_message(&m.conv, &m.channel, &m.id, m.lamport, m.ts, &m.value)?;
        }
        for (relay, mailbox, seq) in &d.cursors {
            self.set_cursor(relay, mailbox, *seq)?;
        }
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

    /// Forget cursors for mailboxes we no longer watch.
    pub fn prune_cursors(&self, keep: impl Fn(&[u8; 32]) -> bool) -> Result<usize> {
        let c = self.conn.lock();
        let all: Vec<Vec<u8>> = {
            let mut st = c.prepare("SELECT DISTINCT mailbox FROM cursors")?;
            let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let tx = c.unchecked_transaction()?;
        let mut n = 0;
        for m in all {
            let known = <[u8; 32]>::try_from(m.as_slice()).is_ok_and(|a| keep(&a));
            if !known {
                n += tx.execute("DELETE FROM cursors WHERE mailbox=?1", params![m])?;
            }
        }
        tx.commit()?;
        Ok(n)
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
    fn dump_and_restore_into_a_new_store() {
        let a = Store::open_in_memory("one").unwrap();
        a.put_raw("root", b"secret").unwrap();
        a.put_raw("file/abc", b"cached").unwrap();
        a.put_op(&[1; 32], &[2; 32], b"op").unwrap();
        a.put_message(&[1; 32], &[3; 16], &[4; 16], 7, 9, b"hello").unwrap();
        a.set_cursor("http://r", &[5; 32], 11).unwrap();

        let b = Store::open_in_memory("two").unwrap();
        b.restore(&a.dump(&["file/"], true).unwrap()).unwrap();
        assert_eq!(b.get_raw("root").unwrap().unwrap(), b"secret");
        assert!(b.get_raw("file/abc").unwrap().is_none());
        assert_eq!(b.ops(&[1; 32]).unwrap(), vec![b"op".to_vec()]);
        assert_eq!(b.get_message(&[1; 32], &[4; 16]).unwrap().unwrap().value, b"hello");
        assert_eq!(b.cursor("http://r", &[5; 32]).unwrap(), 11);

        let c = Store::open_in_memory("three").unwrap();
        c.restore(&a.dump(&[], false).unwrap()).unwrap();
        assert!(c.get_message(&[1; 32], &[4; 16]).unwrap().is_none());
        assert!(c.get_raw("file/abc").unwrap().is_some());
    }

    #[test]
    fn wrong_passphrase_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        {
            let s = Store::open(&p, "correct horse", PassphraseParams::TEST).unwrap();
            s.put("greeting", &"hello".to_string()).unwrap();
        }
        assert!(matches!(Store::open(&p, "wrong", PassphraseParams::TEST), Err(StoreError::WrongKey)));
        let s = Store::open(&p, "correct horse", PassphraseParams::TEST).unwrap();
        assert_eq!(s.get::<String>("greeting").unwrap().unwrap(), "hello");
        s.change_passphrase("correct horse", "new pass", PassphraseParams::TEST).unwrap();
        drop(s);
        let s = Store::open(&p, "new pass", PassphraseParams::TEST).unwrap();
        assert_eq!(s.get::<String>("greeting").unwrap().unwrap(), "hello");
        // plaintext never hits the disk
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"hello"));
    }

    #[test]
    fn slots_unlock_and_policy() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        let t = PassphraseParams::TEST;
        let dev = [7u8; 32];
        let fido = [9u8; 32];
        let (dev_id, fido_id);
        {
            let s = Store::open(&p, "pass-one", t).unwrap();
            s.put("x", &1u32).unwrap();
            dev_id = s.add_slot("pass-one", "This device", SlotParams::Device { account: "a".into() }, &dev).unwrap();
            fido_id = s
                .add_slot("pass-one", "Key", SlotParams::Fido2 { credential_id: vec![1], salt: [2; 32], rp_id: "umbra".into() }, &fido)
                .unwrap();
            assert!(s.remove_slot(1).is_err(), "passphrase slot must stay");
        }
        assert_eq!(Store::slots_at(&p, t).unwrap().len(), 3);
        // every slot opens the same data
        for (slot, secret) in [(dev_id, &dev), (fido_id, &fido)] {
            let s = Store::open_with(&p, Unlock::Secret { slot, secret }, t).unwrap();
            assert_eq!(s.get::<u32>("x").unwrap(), Some(1));
        }
        assert!(matches!(Store::open_with(&p, Unlock::Secret { slot: dev_id, secret: &fido }, t), Err(StoreError::WrongKey)));

        // require the hardware key: other methods vanish, neither factor works alone
        let s = Store::open(&p, "pass-one", t).unwrap();
        assert!(matches!(s.require_key("pass-one", t, fido_id, &dev), Err(StoreError::WrongKey)));
        s.require_key("pass-one", t, fido_id, &fido).unwrap();
        assert!(s.add_slot("pass-one", "d", SlotParams::Device { account: "b".into() }, &dev).is_err());
        drop(s);
        assert!(matches!(Store::open(&p, "pass-one", t), Err(StoreError::NeedsHardwareKey(id)) if id == fido_id));
        assert!(matches!(Store::open_with(&p, Unlock::Secret { slot: fido_id, secret: &fido }, t), Err(StoreError::WrongKey)));
        assert!(matches!(Store::open_with(&p, Unlock::Secret { slot: dev_id, secret: &dev }, t), Err(StoreError::WrongKey)));
        let both = Unlock::Passphrase { passphrase: "pass-one", second: Some(&fido) };
        let s = Store::open_with(&p, both, t).unwrap();
        assert_eq!(s.get::<u32>("x").unwrap(), Some(1));
        s.change_passphrase_with("pass-one", "pass-two", t, Some(&fido)).unwrap();
        s.relax_key("pass-two", t, Some(&fido)).unwrap();
        drop(s);
        assert!(Store::open(&p, "pass-two", t).is_ok());
        assert!(Store::open_with(&p, Unlock::Secret { slot: fido_id, secret: &fido }, t).is_ok());
    }

    #[test]
    fn v1_database_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        let t = PassphraseParams::TEST;
        let dek = SymKey::random();
        {
            // Lay the file out the way v1 did: salt + wrapped key in `meta`.
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            let salt: [u8; 16] = umbra_crypto::random_bytes();
            let kek = SymKey::from_bytes(*kdf::passphrase_key("old", &salt, t).unwrap());
            conn.execute("INSERT INTO meta (k, v) VALUES ('salt', ?1)", params![salt.to_vec()]).unwrap();
            conn.execute("INSERT INTO meta (k, v) VALUES ('dek', ?1)", params![kek.seal(b"umbra-dek", dek.as_bytes())])
                .unwrap();
            let sealed = dek.seal(&aad("kv", b"k"), &postcard::to_stdvec(&5u32).unwrap());
            conn.execute("INSERT INTO kv (k, v) VALUES ('k', ?1)", params![sealed]).unwrap();
        }
        let s = Store::open(&p, "old", t).unwrap();
        assert_eq!(s.get::<u32>("k").unwrap(), Some(5));
        assert_eq!(s.slots().unwrap().len(), 1);
    }

    #[test]
    fn failed_attempts_are_throttled_and_weak_params_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        let t = PassphraseParams::TEST;
        drop(Store::open(&p, "right", t).unwrap());
        // stronger defaults: the slot is rewrapped on the next good unlock
        let strong = PassphraseParams { m_cost_kib: 2048, t_cost: 2, p_cost: 1 };
        let s = Store::open(&p, "right", strong).unwrap();
        assert!(matches!(&s.slots().unwrap()[0].params, SlotParams::Passphrase { m_cost_kib: 2048, t_cost: 2, .. }));
        drop(s);
        for _ in 0..FREE_ATTEMPTS {
            assert!(matches!(Store::open(&p, "wrong", t), Err(StoreError::WrongKey)));
        }
        assert_eq!(Store::retry_after(&p).unwrap(), 0);
        assert!(matches!(Store::open(&p, "wrong", t), Err(StoreError::WrongKey)));
        assert!(Store::retry_after(&p).unwrap() > 0);
        assert!(matches!(Store::open(&p, "right", t), Err(StoreError::Throttled(_))));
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
    #[test]
    fn removed_or_swapped_rows_are_noticed() {
        let s = Store::open_in_memory("pw").unwrap();
        let conv = [7u8; 32];
        for i in 0..5u8 {
            s.put_message(&conv, &[1; 16], &[i; 16], i as u64, 100 + i as u64, b"hello").unwrap();
            s.put_op(&conv, &[i; 32], b"op").unwrap();
        }
        // Rewriting a message and deleting through the store keep it consistent.
        s.put_message(&conv, &[1; 16], &[2; 16], 2, 102, b"edited").unwrap();
        s.delete_messages(&conv, &[[4; 16]]).unwrap();
        s.delete_ops(&conv, &[[0; 32]]).unwrap();
        assert!(s.verify_rows(&conv).unwrap());

        // A row deleted behind the store's back is noticed...
        s.conn.lock().execute("DELETE FROM messages WHERE id=?1", params![vec![1u8; 16]]).unwrap();
        assert!(!s.verify_rows(&conv).unwrap());
        // ...and so is an op.
        let other = [8u8; 32];
        s.put_op(&other, &[1; 32], b"a").unwrap();
        s.put_op(&other, &[2; 32], b"b").unwrap();
        assert!(s.verify_rows(&other).unwrap());
        s.conn.lock().execute("DELETE FROM ops WHERE hash=?1", params![vec![2u8; 32]]).unwrap();
        assert!(!s.verify_rows(&other).unwrap());

        // Leaving a conversation leaves nothing behind.
        s.delete_conversation(&conv).unwrap();
        assert!(s.verify_rows(&conv).unwrap());
        assert!(s.keys_with_prefix("root/07").unwrap().is_empty());
    }

    #[test]
    fn older_file_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        let conv = [3u8; 32];
        {
            let s = Store::open(&path, "pw", kdf::PassphraseParams::TEST).unwrap();
            s.put_message(&conv, &[1; 16], &[1; 16], 1, 1, b"m").unwrap();
            s.put_op(&conv, &[1; 32], b"o").unwrap();
            s.put_raw("file/abcd", b"cached").unwrap();
            // Make it look like a file from before this version.
            let c = s.conn.lock();
            c.execute("DELETE FROM kv WHERE k LIKE 'root/%'", []).unwrap();
            c.execute("DELETE FROM meta WHERE k='schema'", []).unwrap();
        }
        let s = Store::open(&path, "pw", kdf::PassphraseParams::TEST).unwrap();
        assert!(s.verify_rows(&conv).unwrap());
        assert_eq!(meta_u64(&s.conn.lock(), "schema").unwrap(), SCHEMA_VERSION);
        // The untracked cached file is now tracked and can be evicted.
        assert!(s.file_bytes().unwrap() > 0);
        assert!(s.file_evict(0).unwrap() > 0);
        assert_eq!(s.file_bytes().unwrap(), 0);
        let mode: i64 = s.conn.lock().query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, 2);
    }

    #[test]
    fn file_cache_is_capped_and_shared() {
        let s = Store::open_in_memory("pw").unwrap();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        s.file_put(&[1; 32], &a, &[0u8; 1000], 10).unwrap();
        s.file_put(&[2; 32], &a, &[0u8; 1000], 20).unwrap();
        s.file_put(&[3; 32], &a, &[0u8; 1000], 30).unwrap();
        // Reading a file makes it recent again.
        assert!(s.file_get(&[1; 32], &b, 40).unwrap().is_some());
        let before = s.file_bytes().unwrap();
        let freed = s.file_evict(before - 1).unwrap();
        assert!(freed > 0);
        assert!(s.file_get(&[2; 32], &a, 50).unwrap().is_none(), "the least recently used file goes first");
        assert!(s.file_get(&[1; 32], &a, 50).unwrap().is_some());

        // A file used by two conversations survives one of them leaving.
        s.file_forget_conv(&a).unwrap();
        assert!(s.file_get(&[3; 32], &b, 60).unwrap().is_none());
        assert!(s.file_get(&[1; 32], &b, 60).unwrap().is_some());
        s.file_forget(&[1; 32], &b).unwrap();
        assert_eq!(s.file_bytes().unwrap(), 0);
    }

    #[test]
    fn mls_rows_and_backup_format() {
        let s = Store::open_in_memory("pw").unwrap();
        s.mls_apply(&[(b"k1".to_vec(), b"v1".to_vec()), (b"k2".to_vec(), b"v2".to_vec())], &[]).unwrap();
        s.mls_apply(&[(b"k1".to_vec(), b"v1b".to_vec())], &[b"k2".to_vec()]).unwrap();
        assert_eq!(s.mls_load().unwrap(), vec![(b"k1".to_vec(), b"v1b".to_vec())]);
        // A backup still carries MLS state as the one `mls` value.
        let d = s.dump(&[], true).unwrap();
        let blob = &d.kv.iter().find(|(k, _)| k == "mls").unwrap().1;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(blob).unwrap();
        assert_eq!(rows, vec![(b"k1".to_vec(), b"v1b".to_vec())]);
    }

    #[test]
    fn deleting_shrinks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        let s = Store::open(&path, "pw", kdf::PassphraseParams::TEST).unwrap();
        let conv = [5u8; 32];
        for i in 0..400u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_le_bytes());
            s.put_message(&conv, &[1; 16], &id, i as u64, i as u64, &[9u8; 4000]).unwrap();
        }
        let full = s.usage().unwrap();
        assert_eq!(full.convs[0].messages, 400);
        let old = s.messages_before(&conv, None, 300, 1000).unwrap();
        assert_eq!(old.len(), 300);
        s.delete_messages(&conv, &old.iter().map(|m| m.id).collect::<Vec<_>>()).unwrap();
        s.reclaim(100_000).unwrap();
        let after = s.usage().unwrap();
        assert_eq!(after.convs[0].messages, 100);
        assert!(after.total_bytes < full.total_bytes / 2, "{} -> {}", full.total_bytes, after.total_bytes);
        assert!(s.verify_rows(&conv).unwrap());
    }

    #[test]
    fn cursors_for_forgotten_mailboxes_are_pruned() {
        let s = Store::open_in_memory("pw").unwrap();
        s.set_cursor("r", &[1; 32], 5).unwrap();
        s.set_cursor("r", &[2; 32], 6).unwrap();
        assert_eq!(s.prune_cursors(|m| *m == [1; 32]).unwrap(), 1);
        assert_eq!(s.cursor("r", &[1; 32]).unwrap(), 5);
        assert_eq!(s.cursor("r", &[2; 32]).unwrap(), 0);
    }

}
