//! Everything that parses bytes from the network must reject garbage with an
//! error, never a panic. These run on stable as part of the normal test
//! suite; `fuzz/` has coverage-guided versions of the same targets.

use proptest::prelude::*;
use umbra_proto::{AppMessage, Envelope, Invite, RoutingSecret, Wire, padding};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn envelope_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Envelope::decode(&bytes);
    }

    #[test]
    fn opening_a_forged_envelope_fails_cleanly(
        blob in proptest::collection::vec(any::<u8>(), 0..2048),
        period in any::<u64>(),
    ) {
        let rs = RoutingSecret([7; 32]);
        let env = Envelope { mailbox: rs.mailbox(period), blob };
        prop_assert!(rs.open(period, &env).is_err());
    }

    #[test]
    fn a_tampered_envelope_never_opens(flip in any::<usize>(), period in 0u64..100_000) {
        let rs = RoutingSecret([9; 32]);
        let mut env = rs.seal(period, &Wire::Chunk(b"payload".to_vec()));
        let i = flip % env.blob.len();
        env.blob[i] ^= 1;
        prop_assert!(rs.open(period, &env).is_err());
    }

    #[test]
    fn app_message_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = AppMessage::decode(&bytes);
    }

    #[test]
    fn unpad_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = padding::unpad(&bytes);
    }

    #[test]
    fn pad_roundtrips(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let padded = padding::pad(&bytes);
        prop_assert_eq!(padding::unpad(&padded).unwrap(), &bytes[..]);
    }

    #[test]
    fn invite_decode_never_panics(s in "\\PC{0,300}") {
        let _ = Invite::decode(&s);
        let _ = Invite::decode(&format!("umbra://join/{s}"));
    }
}
