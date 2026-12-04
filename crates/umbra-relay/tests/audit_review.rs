//! Reproductions for audit findings that have no clean-room test.

use umbra_proto::relay_api::FetchRequest;
use umbra_relay::{Relay, RelayConfig};

/// What one fetch answer may carry (the relay's `FETCH_BUDGET`).
const FETCH_BUDGET: usize = 16 * 1024 * 1024;

/// A-03: fetch capped the number of blobs (2000) but not their bytes, so
/// one request for blobs of ~2 MiB built gigabytes while holding the
/// database. One answer now stays within a byte budget and says there is
/// more; asking again from the cursor gets the rest.
#[test]
fn a03_fetch_answer_has_a_byte_budget() {
    let r = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    let mb = [1u8; 32];
    let blob = 2 * 1024 * 1024;
    for i in 0..20u8 {
        r.store(mb, vec![i; blob]).unwrap();
    }
    let first = r.fetch(&FetchRequest { wants: vec![(mb, 0)], limit: 2000 }).unwrap();
    let bytes: usize = first.blobs.iter().map(|b| b.blob.len()).sum();
    assert!(bytes <= FETCH_BUDGET, "one fetch answer carried {} MiB", bytes >> 20);
    assert!(!first.blobs.is_empty() && first.more, "a cut-short answer says there is more");
    // The rest comes in later answers, in order, nothing lost.
    let mut seen = first.blobs.len();
    let mut cursor = first.blobs.last().unwrap().seq;
    loop {
        let next = r.fetch(&FetchRequest { wants: vec![(mb, cursor)], limit: 2000 }).unwrap();
        seen += next.blobs.len();
        if let Some(b) = next.blobs.last() {
            cursor = b.seq;
        }
        if !next.more {
            break;
        }
    }
    assert_eq!(seen, 20);
    // A blob larger than the whole budget still comes out, one per answer.
    let big = Relay::new(RelayConfig { pow_bits: 0, ..Default::default() }).unwrap();
    big.store(mb, vec![7; FETCH_BUDGET + 1]).unwrap();
    big.store(mb, vec![8; 10]).unwrap();
    let a = big.fetch(&FetchRequest { wants: vec![(mb, 0)], limit: 10 }).unwrap();
    assert_eq!(a.blobs.len(), 1);
    assert!(a.more);
}
