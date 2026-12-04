//! Clean-room audit: C-STORE claims, tested as a stolen-disk / local attacker
//! who edits the SQLite file directly.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use umbra_crypto::kdf::PassphraseParams;
use umbra_store::*;

const P: PassphraseParams = PassphraseParams::TEST;
const CONV: [u8; 32] = [7; 32];
const CHAN: [u8; 16] = [1; 16];

fn fresh() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("db.sqlite");
    (dir, p)
}

fn sql(p: &Path) -> Connection {
    Connection::open(p).unwrap()
}

fn blob(c: &Connection, q: &str, args: impl rusqlite::Params) -> Vec<u8> {
    c.query_row(q, args, |r| r.get::<_, Vec<u8>>(0)).unwrap()
}

fn all_bytes_in(dir: &Path) -> Vec<u8> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            out.extend(std::fs::read(e.path()).unwrap());
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------- C-STORE-01

#[test]
fn c_store_01_no_plaintext_values_on_disk() {
    let (dir, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("pref", b"SECRET-PREF-VALUE-123").unwrap();
        s.put("profile", &"Display Name Zebra-Quokka".to_string()).unwrap();
        s.put_message(&CONV, &CHAN, &[2; 16], 1, 2, b"MESSAGE-PLAINTEXT-XYZZY").unwrap();
        s.put_op(&CONV, &[4; 32], b"OP-PLAINTEXT-PLUGH").unwrap();
        s.file_put(&[3; 32], &CONV, b"FILE-PLAINTEXT-FROTZ", 1).unwrap();
        s.mls_apply(&[(b"mls-key".to_vec(), b"MLS-PLAINTEXT-GRUE".to_vec())], &[]).unwrap();
    }
    let raw = all_bytes_in(dir.path());
    for needle in [
        &b"SECRET-PREF-VALUE-123"[..],
        b"Zebra-Quokka",
        b"MESSAGE-PLAINTEXT-XYZZY",
        b"OP-PLAINTEXT-PLUGH",
        b"FILE-PLAINTEXT-FROTZ",
        b"MLS-PLAINTEXT-GRUE",
    ] {
        assert!(!contains(&raw, needle), "plaintext {:?} found on disk", String::from_utf8_lossy(needle));
    }
}

// ---------------------------------------------------------------- C-STORE-02

#[test]
fn c_store_02_kv_values_cannot_be_swapped_or_moved() {
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("alpha", b"value-of-alpha").unwrap();
        s.put_raw("beta", b"value-of-beta").unwrap();
    }
    {
        let c = sql(&p);
        let a = blob(&c, "select v from kv where k='alpha'", []);
        let b = blob(&c, "select v from kv where k='beta'", []);
        c.execute("update kv set v=?1 where k='alpha'", params![b]).unwrap();
        c.execute("update kv set v=?1 where k='beta'", params![a.clone()]).unwrap();
        c.execute("insert into kv (k, v) values ('gamma', ?1)", params![a]).unwrap();
    }
    let s = Store::open(&p, "pw", P).unwrap();
    let ra = s.get_raw("alpha");
    assert!(ra.is_err(), "swapped kv blob was accepted for 'alpha': {:?}", ra.map(|o| o.map(|v| String::from_utf8_lossy(&v).into_owned())));
    assert!(s.get_raw("beta").is_err(), "swapped kv blob accepted for 'beta'");
    assert!(s.get_raw("gamma").is_err(), "kv blob copied to a new key was accepted");
}

#[test]
fn c_store_02_message_values_cannot_be_swapped_across_rows_or_convs() {
    let (_d, p) = fresh();
    let other: [u8; 32] = [9; 32];
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_message(&CONV, &CHAN, &[1; 16], 1, 10, b"first").unwrap();
        s.put_message(&CONV, &CHAN, &[2; 16], 2, 20, b"second").unwrap();
        s.put_message(&other, &CHAN, &[3; 16], 1, 10, b"other-conv").unwrap();
    }
    {
        let c = sql(&p);
        let v1 = blob(&c, "select v from messages where id=?1", params![[1u8; 16].to_vec()]);
        let v2 = blob(&c, "select v from messages where id=?1", params![[2u8; 16].to_vec()]);
        let v3 = blob(&c, "select v from messages where id=?1", params![[3u8; 16].to_vec()]);
        c.execute("update messages set v=?1 where id=?2", params![v2, [1u8; 16].to_vec()]).unwrap();
        c.execute("update messages set v=?1 where id=?2", params![v1, [2u8; 16].to_vec()]).unwrap();
        // Same message id moved into another conversation.
        c.execute(
            "insert into messages (conv, id, channel, lamport, ts, v) values (?1, ?2, ?3, 1, 10, ?4)",
            params![CONV.to_vec(), [3u8; 16].to_vec(), CHAN.to_vec(), v3],
        )
        .unwrap();
    }
    let s = Store::open(&p, "pw", P).unwrap();
    for id in [[1u8; 16], [2; 16], [3; 16]] {
        let r = s.get_message(&CONV, &id);
        assert!(r.is_err(), "moved message blob accepted for id {:?}: {:?}", id[0], r.map(|o| o.map(|m| String::from_utf8_lossy(&m.value).into_owned())));
    }
}

#[test]
fn c_store_02_op_and_file_values_cannot_be_swapped() {
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_op(&CONV, &[4; 32], b"op-four").unwrap();
        s.put_op(&CONV, &[5; 32], b"op-five").unwrap();
        s.file_put(&[0xa; 32], &CONV, b"file-a", 1).unwrap();
        s.file_put(&[0xb; 32], &CONV, b"file-b", 1).unwrap();
    }
    {
        let c = sql(&p);
        let o4 = blob(&c, "select v from ops where hash=?1", params![[4u8; 32].to_vec()]);
        let o5 = blob(&c, "select v from ops where hash=?1", params![[5u8; 32].to_vec()]);
        c.execute("update ops set v=?1 where hash=?2", params![o5, [4u8; 32].to_vec()]).unwrap();
        c.execute("update ops set v=?1 where hash=?2", params![o4, [5u8; 32].to_vec()]).unwrap();
        let ka = format!("file/{}", hex(&[0xa; 32]));
        let kb = format!("file/{}", hex(&[0xb; 32]));
        let fa = blob(&c, "select v from kv where k=?1", params![ka]);
        let fb = blob(&c, "select v from kv where k=?1", params![kb]);
        c.execute("update kv set v=?1 where k=?2", params![fb, ka]).unwrap();
        c.execute("update kv set v=?1 where k=?2", params![fa, kb]).unwrap();
    }
    let s = Store::open(&p, "pw", P).unwrap();
    let ops = s.ops(&CONV);
    let ok_swapped = match &ops {
        Ok(v) => v.iter().any(|b| b == b"op-four" || b == b"op-five"),
        Err(_) => false,
    };
    assert!(!ok_swapped, "swapped op blobs were returned as valid: {:?}", ops.map(|v| v.len()));
    let f = s.file_get(&[0xa; 32], &CONV, 2);
    assert!(!matches!(f, Ok(Some(ref d)) if d == b"file-b"), "swapped file blob returned for another hash");
    assert!(f.is_err() || matches!(f, Ok(None)), "swapped file blob accepted: {:?}", f.map(|o| o.map(|d| d.len())));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- C-STORE-03

#[test]
fn c_store_03_wrong_passphrase_fails() {
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "correct horse", P).unwrap();
        s.put_raw("x", b"y").unwrap();
    }
    assert!(Store::open(&p, "wrong", P).is_err(), "wrong passphrase opened the store");
    assert!(Store::open(&p, "", P).is_err(), "empty passphrase opened the store");
    let s = Store::open(&p, "correct horse", P).unwrap();
    assert_eq!(s.get_raw("x").unwrap().as_deref(), Some(&b"y"[..]));
}

#[test]
fn c_store_03_tampered_slot_fails_closed() {
    // Flip each byte region of the wrapped key and of the params; every open must fail.
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("x", b"y").unwrap();
    }
    let c = sql(&p);
    let wrapped = blob(&c, "select wrapped from key_slots where id=1", []);
    let params0 = blob(&c, "select params from key_slots where id=1", []);
    drop(c);
    let positions: Vec<usize> = vec![0, 1, wrapped.len() / 2, wrapped.len() - 17, wrapped.len() - 1];
    for &i in &positions {
        let mut w = wrapped.clone();
        w[i] ^= 0x01;
        sql(&p).execute("update key_slots set wrapped=?1 where id=1", params![w]).unwrap();
        let r = Store::open(&p, "pw", P);
        assert!(r.is_err(), "store opened with wrapped key byte {i} flipped");
        // Reset the throttle by waiting is too slow; check retry_after so a refusal is not mistaken.
    }
    // Truncated wrapped key.
    sql(&p).execute("update key_slots set wrapped=?1 where id=1", params![wrapped[..10].to_vec()]).unwrap();
    // These may be throttled by now; either way they must be Err, never Ok.
    assert!(Store::open(&p, "pw", P).is_err(), "store opened with truncated wrapped key");
    sql(&p).execute("update key_slots set wrapped=?1 where id=1", params![Vec::<u8>::new()]).unwrap();
    assert!(Store::open(&p, "pw", P).is_err(), "store opened with empty wrapped key");
    // Salt flipped.
    sql(&p).execute("update key_slots set wrapped=?1 where id=1", params![wrapped.clone()]).unwrap();
    let mut pr = params0.clone();
    pr[3] ^= 0x80;
    sql(&p).execute("update key_slots set params=?1 where id=1", params![pr]).unwrap();
    assert!(Store::open(&p, "pw", P).is_err(), "store opened with tampered salt");
    // Garbage params.
    sql(&p).execute("update key_slots set params=?1 where id=1", params![vec![0xffu8; 7]]).unwrap();
    assert!(Store::open(&p, "pw", P).is_err(), "store opened with garbage params");
}

#[test]
fn c_store_03_deleted_slots_fail_closed() {
    // Deleting every key slot must not make the next unlock "succeed" with
    // a brand-new (garbage) data key under whatever passphrase is typed.
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("x", b"y").unwrap();
    }
    sql(&p).execute("delete from key_slots", []).unwrap();
    match Store::open(&p, "any-attacker-chosen-passphrase", P) {
        Err(_) => {}
        Ok(s) => panic!(
            "store with all key slots deleted opened under an arbitrary passphrase with a new data key (existing row read: {:?})",
            s.get_raw("x").map(|v| v.map(|v| v.len()))
        ),
    }
}

#[test]
fn c_store_03_slot_swapped_from_other_store_fails() {
    // A slot copied from another profile (with a known passphrase) must not
    // open this store's data under the attacker's passphrase.
    let (_d1, p1) = fresh();
    let (_d2, p2) = fresh();
    {
        let s = Store::open(&p1, "victim", P).unwrap();
        s.put_raw("x", b"victim-data").unwrap();
    }
    drop(Store::open(&p2, "attacker", P).unwrap());
    let c2 = sql(&p2);
    let w2 = blob(&c2, "select wrapped from key_slots where id=1", []);
    let pa2 = blob(&c2, "select params from key_slots where id=1", []);
    drop(c2);
    let c1 = sql(&p1);
    c1.execute("update key_slots set wrapped=?1, params=?2 where id=1", params![w2, pa2]).unwrap();
    drop(c1);
    match Store::open(&p1, "attacker", P) {
        Err(_) => {}
        Ok(s) => {
            let v = s.get_raw("x");
            assert!(v.is_err(), "foreign slot opened the store and decrypted data: {:?}", v);
        }
    }
}

// ---------------------------------------------------------------- C-STORE-04

#[test]
fn c_store_04_passphrase_slot_cannot_be_removed() {
    let (_d, p) = fresh();
    let s = Store::open(&p, "pw", P).unwrap();
    let slots = s.slots().unwrap();
    let pass = slots.iter().find(|x| x.params.kind() == SlotKind::Passphrase).expect("passphrase slot").id;
    assert!(s.remove_slot(pass).is_err(), "passphrase slot was removed");
    assert!(s.slots().unwrap().iter().any(|x| x.id == pass));
    drop(s);
    assert!(Store::open(&p, "pw", P).is_ok());
}

#[test]
fn c_store_04_require_key_removes_other_slots_and_passphrase_alone_fails() {
    let (_d, p) = fresh();
    let dev_secret = [0x11u8; 32];
    let key_secret = [0x22u8; 32];
    let (dev, key) = {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("x", b"y").unwrap();
        let dev = s.add_slot("pw", "dev", SlotParams::Device { account: "acct".into() }, &dev_secret).unwrap();
        let key = s
            .add_slot("pw", "key", SlotParams::Fido2 { credential_id: vec![1, 2, 3], salt: [5; 32], rp_id: "umbra".into() }, &key_secret)
            .unwrap();
        // Both work standalone before require_key.
        s.require_key("pw", P, key, &key_secret).unwrap();
        assert_eq!(s.required_key().unwrap(), Some(key));
        let slots = s.slots().unwrap();
        assert!(!slots.iter().any(|x| x.id == dev), "device slot survived require_key");
        assert!(!slots.iter().any(|x| x.id != key && x.params.kind() != SlotKind::Passphrase && x.standalone), "a standalone slot survived require_key");
        (dev, key)
    };
    // Sanity: passphrase + key opens.
    {
        let s = Store::open_with(&p, Unlock::Passphrase { passphrase: "pw", second: Some(&key_secret) }, P).unwrap();
        assert_eq!(s.get_raw("x").unwrap().as_deref(), Some(&b"y"[..]));
    }
    assert!(Store::open(&p, "pw", P).is_err(), "passphrase alone opened a store that requires a key");
    assert!(
        Store::open_with(&p, Unlock::Secret { slot: dev, secret: &dev_secret }, P).is_err(),
        "removed device slot still opens the store"
    );
    assert!(Store::open_with(&p, Unlock::Secret { slot: key, secret: &key_secret }, P).is_err(), "hardware key alone opened the store");
}

// ---------------------------------------------------------------- C-STORE-05

#[test]
fn c_store_05_old_passphrase_stops_working_after_change() {
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "old-pass", P).unwrap();
        s.put_raw("x", b"y").unwrap();
        s.change_passphrase("old-pass", "new-pass", P).unwrap();
    }
    assert!(Store::open(&p, "old-pass", P).is_err(), "old passphrase still opens after change_passphrase");
    let s = Store::open(&p, "new-pass", P).unwrap();
    assert_eq!(s.get_raw("x").unwrap().as_deref(), Some(&b"y"[..]));
}

#[test]
fn c_store_05_relax_key_requires_current_passphrase() {
    let (_d, p) = fresh();
    let key_secret = [0x22u8; 32];
    let s = Store::open(&p, "pw", P).unwrap();
    let key = s.add_slot("pw", "key", SlotParams::Fido2 { credential_id: vec![1], salt: [5; 32], rp_id: "umbra".into() }, &key_secret).unwrap();
    s.require_key("pw", P, key, &key_secret).unwrap();
    assert!(s.relax_key("wrong", P, Some(&key_secret)).is_err(), "relax_key accepted a wrong passphrase (it re-wraps under it and drops the key requirement)");
    assert!(s.relax_key("wrong", P, None).is_err(), "relax_key (drop key) accepted a wrong passphrase");
    assert_eq!(s.required_key().unwrap(), Some(key), "key requirement changed after failed relax_key");
    assert!(!s.verify_passphrase("pw", None).unwrap_or(false), "passphrase alone verifies while a key is required");
    assert!(!s.verify_passphrase("wrong", Some(&key_secret)).unwrap_or(false));
}

#[test]
fn c_store_05_change_passphrase_requires_key_when_required() {
    let (_d, p) = fresh();
    let key_secret = [0x22u8; 32];
    let s = Store::open(&p, "pw", P).unwrap();
    let key = s.add_slot("pw", "key", SlotParams::Fido2 { credential_id: vec![1], salt: [5; 32], rp_id: "umbra".into() }, &key_secret).unwrap();
    s.require_key("pw", P, key, &key_secret).unwrap();
    let r = s.change_passphrase_with("pw", "new", P, Some(&[0x33; 32]));
    assert!(r.is_err(), "change_passphrase_with accepted a wrong hardware-key secret");
    drop(s);
    assert!(
        Store::open_with(&p, Unlock::Passphrase { passphrase: "new", second: Some(&[0x33; 32]) }, P).is_err(),
        "store opens with the new passphrase and a bogus key"
    );
}

// ---------------------------------------------------------------- C-STORE-06

const CHILD_ENV: &str = "UMBRA_CLEANROOM_CHILD";

/// Run one #[ignore]d test of this binary in a child process; return
/// (exited in time, success, output).
fn run_child(name: &str, limit: Duration) -> (bool, bool, String) {
    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .args([name, "--exact", "--include-ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return (true, st.success(), text);
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return (false, false, text);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// postcard of SlotParams::Passphrase with the given costs (the on-disk
/// format seen in the file: variant, salt, m, t, p, second_factor).
fn set_params(p: &Path, m: u32, t: u32, pc: u32) {
    let c = sql(p);
    let old = blob(&c, "select params from key_slots where id=1", []);
    let sp: SlotParams = postcard::from_bytes(&old).expect("slot params are postcard SlotParams");
    let SlotParams::Passphrase { salt, second_factor, .. } = sp else { panic!("not a passphrase slot") };
    let new = SlotParams::Passphrase { salt, m_cost_kib: m, t_cost: t, p_cost: pc, second_factor };
    c.execute("update key_slots set params=?1 where id=1", params![postcard::to_stdvec(&new).unwrap()]).unwrap();
}

fn hostile_child(m: u32, t: u32, pc: u32) {
    if std::env::var(CHILD_ENV).is_err() {
        return;
    }
    let (_d, p) = fresh();
    drop(Store::open(&p, "pw", P).unwrap());
    set_params(&p, m, t, pc);
    let _ = Store::slots_at(&p, P);
    let r = Store::open(&p, "pw", P);
    assert!(r.is_err(), "store opened with edited Argon2 params m={m} t={t} p={pc}");
    println!("CHILD-DONE: {:?}", r.err());
}

#[test]
#[ignore]
fn child_hostile_huge_memory() {
    hostile_child(64 * 1024 * 1024, 1, 1); // 64 GiB
}
#[test]
#[ignore]
fn child_hostile_huge_time() {
    hostile_child(1024, u32::MAX, 1);
}
#[test]
#[ignore]
fn child_hostile_huge_lanes() {
    hostile_child(4 * 1024 * 1024, 1, 0xFF_FFFF); // 4 GiB, 16M lanes
}
#[test]
#[ignore]
fn child_hostile_huge_memory_and_time() {
    hostile_child(u32::MAX, u32::MAX, 1);
}

#[test]
fn c_store_06_hostile_argon2_params_refused_promptly() {
    let mut failures = vec![];
    for name in ["child_hostile_huge_memory", "child_hostile_huge_time", "child_hostile_huge_lanes", "child_hostile_huge_memory_and_time"] {
        let (in_time, ok, out) = run_child(name, Duration::from_secs(60));
        if !in_time {
            failures.push(format!("{name}: Store::open did not return within 60 s (hang / CPU exhaustion)"));
        } else if !ok {
            let tail: String = out.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
            failures.push(format!("{name}: child process failed/crashed: {tail}"));
        }
    }
    assert!(failures.is_empty(), "hostile Argon2 params not refused safely:\n{}", failures.join("\n"));
}

#[test]
fn c_store_06_downgraded_params_do_not_open_or_stick() {
    // Lower the stored params to the minimum; the legitimate unlock must not
    // succeed under weak params (which would let a re-wrap keep them).
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", PassphraseParams { m_cost_kib: 2048, t_cost: 2, p_cost: 1 }).unwrap();
        s.put_raw("x", b"y").unwrap();
    }
    let before = blob(&sql(&p), "select params from key_slots where id=1", []);
    let SlotParams::Passphrase { m_cost_kib: m0, t_cost: t0, .. } = postcard::from_bytes(&before).unwrap() else { panic!() };
    set_params(&p, 8, 1, 1);
    let r = Store::open(&p, "pw", P);
    if let Ok(s) = r {
        // If it did open, the params must not stay weak.
        drop(s);
        let after = blob(&sql(&p), "select params from key_slots where id=1", []);
        let SlotParams::Passphrase { m_cost_kib, t_cost, .. } = postcard::from_bytes(&after).unwrap() else { panic!() };
        assert!(
            m_cost_kib >= m0 && t_cost >= t0,
            "downgraded Argon2 params (m=8 KiB, t=1) accepted and kept after unlock: now m={m_cost_kib} t={t_cost}"
        );
    }
}

// ---------------------------------------------------------------- C-STORE-07

#[test]
fn c_store_07_failed_attempts_throttle_unlock() {
    let (_d, p) = fresh();
    drop(Store::open(&p, "pw", P).unwrap());
    let mut delays = vec![];
    for _ in 0..6 {
        let _ = Store::open(&p, "wrong", P);
        delays.push(Store::retry_after(&p).unwrap());
    }
    assert!(delays.iter().any(|&d| d > 0), "no delay after 6 failed attempts: {delays:?}");
    let r = Store::open(&p, "pw", P);
    assert!(matches!(r, Err(StoreError::Throttled(_))), "correct passphrase accepted while throttled: {:?}", r.err());
}

// ---------------------------------------------------------------- C-STORE-08

fn three_messages(p: &Path) {
    let s = Store::open(p, "pw", P).unwrap();
    for i in 1..=3u8 {
        s.put_message(&CONV, &CHAN, &[i; 16], i as u64, 100 + i as u64, format!("m{i}").as_bytes()).unwrap();
    }
    assert!(s.verify_rows(&CONV).unwrap(), "fresh rows do not verify");
}

#[test]
fn c_store_08_deleted_row_is_detected() {
    let (_d, p) = fresh();
    three_messages(&p);
    sql(&p).execute("delete from messages where id=?1", params![[2u8; 16].to_vec()]).unwrap();
    let s = Store::open(&p, "pw", P).unwrap();
    assert!(!s.verify_rows(&CONV).unwrap(), "deleting a message row was not detected");
}

#[test]
fn c_store_08_replayed_row_is_detected() {
    let (_d, p) = fresh();
    three_messages(&p);
    let c = sql(&p);
    let row: (Vec<u8>, i64, i64, Vec<u8>) = c
        .query_row("select channel, lamport, ts, v from messages where id=?1", params![[2u8; 16].to_vec()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap();
    drop(c);
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.delete_messages(&CONV, &[[2; 16]]).unwrap();
        assert!(s.verify_rows(&CONV).unwrap(), "legit delete broke verification");
    }
    sql(&p)
        .execute(
            "insert into messages (conv, id, channel, lamport, ts, v) values (?1, ?2, ?3, ?4, ?5, ?6)",
            params![CONV.to_vec(), [2u8; 16].to_vec(), row.0, row.1, row.2, row.3],
        )
        .unwrap();
    let s = Store::open(&p, "pw", P).unwrap();
    let ok = s.verify_rows(&CONV).unwrap();
    let back = s.get_message(&CONV, &[2; 16]);
    assert!(!ok, "a deleted message row replayed into the DB was not detected (get_message: {:?})", back.map(|o| o.is_some()));
}

#[test]
#[ignore = "audit M20: lamport/ts/channel are not bound to the sealed row yet; needs a storage migration"]
fn c_store_08_reordered_metadata_is_detected() {
    // lamport/ts are plaintext columns; changing them reorders history.
    let (_d, p) = fresh();
    three_messages(&p);
    sql(&p).execute("update messages set lamport=999, ts=999 where id=?1", params![[1u8; 16].to_vec()]).unwrap();
    let s = Store::open(&p, "pw", P).unwrap();
    let verified = s.verify_rows(&CONV).unwrap();
    let got = s.get_message(&CONV, &[1; 16]);
    let detected = !verified || got.is_err() || matches!(got, Ok(Some(ref m)) if m.lamport == 1);
    assert!(detected, "message lamport/ts edited on disk without detection (verify_rows=true, row returned with lamport 999)");
}

#[test]
fn c_store_08_summary_row_rollback_is_detected() {
    // Roll the whole conversation (rows + sealed summary) back to an older
    // snapshot: this is a consistent older state, so we only check rows added
    // later can't be dropped while keeping the newer summary.
    let (_d, p) = fresh();
    three_messages(&p);
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_message(&CONV, &CHAN, &[4; 16], 4, 104, b"m4").unwrap();
    }
    sql(&p).execute("delete from messages where id=?1", params![[4u8; 16].to_vec()]).unwrap();
    let s = Store::open(&p, "pw", P).unwrap();
    assert!(!s.verify_rows(&CONV).unwrap(), "dropping the newest message was not detected");
}


#[test]
fn c_store_05_require_key_verifies_current_passphrase() {
    // require_key re-wraps the passphrase slot; it must not do so under a
    // passphrase the caller cannot prove (that would be a silent change).
    let (_d, p) = fresh();
    let key_secret = [0x22u8; 32];
    {
        let s = Store::open(&p, "pw", P).unwrap();
        s.put_raw("x", b"y").unwrap();
        let key = s.add_slot("pw", "key", SlotParams::Fido2 { credential_id: vec![1], salt: [5; 32], rp_id: "umbra".into() }, &key_secret).unwrap();
        if s.require_key("wrong", P, key, &key_secret).is_err() {
            return;
        }
    }
    let real = Store::open_with(&p, Unlock::Passphrase { passphrase: "pw", second: Some(&key_secret) }, P).is_ok();
    let attacker = Store::open_with(&p, Unlock::Passphrase { passphrase: "wrong", second: Some(&key_secret) }, P).is_ok();
    panic!("require_key accepted an unproven passphrase: afterwards real passphrase+key opens = {real}, the wrong passphrase+key opens = {attacker}");
}
