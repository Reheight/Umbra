//! Regression tests for findings of the security review (A-xx).

use umbra_crypto::kdf::PassphraseParams;
use umbra_store::*;

const P: PassphraseParams = PassphraseParams::TEST;

fn fresh() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("db.sqlite");
    (dir, p)
}

/// A-06 (store part): changing the passphrase needs the current one.
#[test]
fn a06_change_passphrase_needs_the_current_passphrase() {
    let (_d, p) = fresh();
    {
        let s = Store::open(&p, "pw", P).unwrap();
        assert!(matches!(s.change_passphrase("wrong", "attacker", P), Err(StoreError::WrongKey)));
        assert!(s.change_passphrase_with("wrong", "attacker", P, None).is_err());
    }
    assert!(Store::open(&p, "attacker", P).is_err(), "passphrase changed without the current one");
    assert!(Store::open(&p, "pw", P).is_ok());
}

/// A-06 (store part): enrolling another unlock method needs the current
/// passphrase, so an unlocked session alone cannot plant a standalone slot.
#[test]
fn a06_add_slot_needs_the_current_passphrase() {
    let (_d, p) = fresh();
    let secret = [0x44u8; 32];
    {
        let s = Store::open(&p, "pw", P).unwrap();
        assert!(s.add_slot("wrong", "dev", SlotParams::Device { account: "a".into() }, &secret).is_err());
        assert_eq!(s.slots().unwrap().len(), 1, "a slot was enrolled without the passphrase");
        let id = s.add_slot("pw", "dev", SlotParams::Device { account: "a".into() }, &secret).unwrap();
        drop(s);
        assert!(Store::open_with(&p, Unlock::Secret { slot: id, secret: &secret }, P).is_ok());
    }
}
