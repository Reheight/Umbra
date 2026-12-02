#![no_main]
use libfuzzer_sys::fuzz_target;
use umbra_ledger::{Ledger, SignedOp};

// Governance ops come from other members and must never panic the ledger.
fuzz_target!(|data: &[u8]| {
    if let Ok(op) = SignedOp::decode(data) {
        let _ = op.verify();
        let mut ledger = Ledger::new(op.op.community, op.hash());
        let _ = ledger.insert(op);
    }
});
