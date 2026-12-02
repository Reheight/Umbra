#![no_main]
use libfuzzer_sys::fuzz_target;
use umbra_proto::{AppMessage, padding};

// Group members can send any plaintext inside a valid MLS message.
fuzz_target!(|data: &[u8]| {
    let _ = AppMessage::decode(data);
    let _ = padding::unpad(data);
});
