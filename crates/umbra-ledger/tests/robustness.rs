//! Ledger ops arrive from other members: arbitrary bytes must never panic
//! the decoder, and decoded-but-forged ops must never enter a ledger.

use proptest::prelude::*;
use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::{Founding, GovModel, Ledger, OpKind, SignedOp};

fn founded() -> (Ledger, HybridSigningKey, SignedOp) {
    let key = HybridSigningKey::from_seed(&[1; 32]);
    let (ledger, genesis) = Ledger::found(
        &key,
        [42; 32],
        Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "f".into(), relays: vec![], is_dm: false },
        1_700_000_000_000,
    );
    (ledger, key, genesis)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn op_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        if let Ok(op) = SignedOp::decode(&bytes) {
            // Whatever decodes must still be safe to hash, verify and offer.
            let _ = op.hash();
            let _ = op.verify();
            let (mut ledger, _, _) = founded();
            let _ = ledger.insert(op);
        }
    }

    #[test]
    fn a_corrupted_op_is_never_accepted(flip in any::<usize>(), bit in 0u8..8) {
        let (mut ledger, key, _) = founded();
        let (op, _) = ledger.author(&key, OpKind::SetProfile { display_name: "new name".into() }, 1_700_000_000_001);
        let mut bytes = op.encode();
        let i = flip % bytes.len();
        bytes[i] ^= 1 << bit;
        let (mut fresh, _, _) = founded();
        let before = fresh.len();
        if let Ok(bad) = SignedOp::decode(&bytes) {
            let _ = fresh.insert(bad);
        }
        prop_assert_eq!(fresh.len(), before, "a modified op was added to the ledger");
    }
}
