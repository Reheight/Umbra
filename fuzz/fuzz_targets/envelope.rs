#![no_main]
use libfuzzer_sys::fuzz_target;
use umbra_proto::{Envelope, RoutingSecret};

// A relay or peer can hand us any bytes as an envelope.
fuzz_target!(|data: &[u8]| {
    let _ = Envelope::decode(data);
    let rs = RoutingSecret([7; 32]);
    let env = Envelope { mailbox: rs.mailbox(1), blob: data.to_vec() };
    assert!(rs.open(1, &env).is_err(), "unauthenticated bytes opened as an envelope");
});
