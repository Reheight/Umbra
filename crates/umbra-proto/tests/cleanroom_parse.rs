//! Clean-room audit: C-PARSE claims (and the proto side of C-RELAY-11 /
//! C-PARSE-01). Fuzz fallback: proptest over arbitrary bytes into every
//! public decoder, asserting no panic and bounded allocation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use serde::de::DeserializeOwned;
use umbra_crypto::sig::HybridSigningKey;
use umbra_ledger::{Founding, GovModel, Ledger, SignedOp};
use umbra_proto::padding::{BUCKETS, pad, unpad};
use umbra_proto::relay_api::*;
use umbra_proto::*;

// ------------------------------------------------- allocation tracking

struct Track;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static MAX: Cell<usize> = const { Cell::new(0) };
}

fn note(n: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            let _ = MAX.try_with(|m| {
                if n > m.get() {
                    m.set(n)
                }
            });
        }
    });
}

unsafe impl GlobalAlloc for Track {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        note(new);
        unsafe { System.realloc(p, l, new) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static GLOBAL: Track = Track;

/// Run `f`, returning its result and the largest single allocation it made.
fn measured<R>(f: impl FnOnce() -> R) -> (R, usize) {
    MAX.with(|m| m.set(0));
    ON.with(|o| o.set(true));
    let r = f();
    ON.with(|o| o.set(false));
    (r, MAX.with(|m| m.get()))
}

/// Inputs here are at most a few KiB; anything allocating more than this
/// in one go is driven by a declared length, not by the input.
const ALLOC_LIMIT: usize = 16 * 1024 * 1024;

fn bounded<T>(what: &str, input_len: usize, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let (r, max) = measured(f);
    assert!(max <= ALLOC_LIMIT.max(input_len * 64), "{what}: {max} byte allocation from a {input_len}-byte input");
    assert!(start.elapsed() < Duration::from_secs(5), "{what}: took {:?}", start.elapsed());
    r
}

fn pc<T: DeserializeOwned>(b: &[u8]) -> bool {
    postcard::from_bytes::<T>(b).is_ok()
}

/// Every postcard decoder reachable from the wire, by name.
fn all_decoders(b: &[u8]) {
    let n = b.len();
    bounded("Envelope::decode", n, || Envelope::decode(b).is_ok());
    bounded("AppMessage::decode", n, || AppMessage::decode(b).is_ok());
    bounded("SignedOp::decode", n, || SignedOp::decode(b).is_ok());
    bounded("Wire", n, || pc::<Wire>(b));
    bounded("JoinRequest", n, || pc::<JoinRequest>(b));
    bounded("JoinAccept", n, || pc::<JoinAccept>(b));
    bounded("JoinAcceptV4", n, || pc::<JoinAcceptV4>(b));
    bounded("JoinBundle", n, || pc::<JoinBundle>(b));
    bounded("HistoryData", n, || pc::<HistoryData>(b));
    bounded("EmojiBlob", n, || pc::<EmojiBlob>(b));
    bounded("AppBody", n, || pc::<AppBody>(b));
    bounded("DirectBody", n, || pc::<DirectBody>(b));
    bounded("DmInvitePayload", n, || pc::<DmInvitePayload>(b));
    bounded("Invite(postcard)", n, || pc::<Invite>(b));
    bounded("InviteHint", n, || pc::<InviteHint>(b));
    bounded("Snapshot", n, || pc::<umbra_ledger::Snapshot>(b));
    bounded("FetchRequest", n, || pc::<FetchRequest>(b));
    bounded("FetchResponse", n, || pc::<FetchResponse>(b));
    bounded("StoredBlob", n, || pc::<StoredBlob>(b));
    bounded("PostResponse", n, || pc::<PostResponse>(b));
    bounded("WsClientMsg", n, || pc::<WsClientMsg>(b));
    bounded("WsServerMsg", n, || pc::<WsServerMsg>(b));
    bounded("NodeAnnounce", n, || pc::<NodeAnnounce>(b));
    bounded("NodeEntry", n, || pc::<NodeEntry>(b));
    bounded("RelayInfo(postcard)", n, || pc::<RelayInfo>(b));
    bounded("unpad", n, || unpad(b).is_ok());
}

// ------------------------------------------------- valid samples

fn sample_op() -> SignedOp {
    let k = HybridSigningKey::from_seed(&[1; 32]);
    let (_, g) = Ledger::found(
        &k,
        [42; 32],
        Founding { name: "T".into(), model: GovModel::FounderLed, founder_name: "o".into(), relays: vec!["https://r".into()], is_dm: false },
        1_700_000_000_000,
    );
    g
}

fn sample_app() -> AppMessage {
    AppMessage {
        id: [3; 16],
        lamport: 5,
        ts: 6,
        body: AppBody::Chat { channel: [1; 16], text: "hello world".into(), reply_to: Some([2; 16]), attachments: vec![] },
    }
}

fn sample_invite() -> Invite {
    Invite { community: [1; 32], genesis: [2; 32], invite_id: [3; 16], secret: [4; 32], relays: vec!["https://r1".into()], name_hint: "Cafe".into() }
}

fn samples() -> Vec<Vec<u8>> {
    let r = RoutingSecret::derive(b"ikm", "label");
    let op = sample_op();
    vec![
        sample_app().encode(),
        AppMessage { id: [1; 16], lamport: 1, ts: 1, body: AppBody::Ledger(vec![op.clone(), op.clone()]) }.encode(),
        op.encode(),
        r.seal(7, &Wire::MlsApp(vec![9; 40])).encode(),
        postcard::to_stdvec(&Wire::JoinRequest(JoinRequest { key_package: vec![1; 30], display_name: "x".into(), invite_id: [1; 16], reply_secret: [2; 32] })).unwrap(),
        postcard::to_stdvec(&Wire::JoinLeave(Box::new(op.clone()))).unwrap(),
        postcard::to_stdvec(&JoinBundle { snapshot: None, ops: vec![op.clone()], tree: vec![1, 2, 3] }).unwrap(),
        postcard::to_stdvec(&HistoryData { items: vec![], bindings: vec![], more: true }).unwrap(),
        postcard::to_stdvec(&EmojiBlob { name: "smile".into(), image: vec![0x89, b'P', b'N', b'G'], animated: false }).unwrap(),
        postcard::to_stdvec(&FetchRequest { wants: vec![([1; 32], 5)], limit: 10 }).unwrap(),
        postcard::to_stdvec(&FetchResponse { blobs: vec![StoredBlob { mailbox: [1; 32], seq: 1, blob: vec![1, 2] }], more: false }).unwrap(),
        postcard::to_stdvec(&WsClientMsg::Subscribe(vec![[1; 32], [2; 32]])).unwrap(),
        postcard::to_stdvec(&sample_invite()).unwrap(),
    ]
}

/// postcard varint of `v`.
fn varint(mut v: u64) -> Vec<u8> {
    let mut out = vec![];
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

// ------------------------------------------------- C-PARSE-01

#[test]
fn c_parse_01_routing_open_rejects_wrong_period_secret_and_tamper() {
    let r = RoutingSecret::derive(b"ikm", "community");
    let other = RoutingSecret::derive(b"ikm2", "community");
    let env = r.seal(100, &Wire::MlsApp(vec![7; 100]));
    assert!(r.open(100, &env).is_ok());
    assert!(r.open(99, &env).is_err(), "opened under period-1");
    assert!(r.open(101, &env).is_err(), "opened under period+1");
    assert!(other.open(100, &env).is_err(), "opened under another routing secret");
    for i in 0..env.blob.len() {
        let mut e = env.clone();
        e.blob[i] ^= 0x01;
        let res = std::panic::catch_unwind(|| r.open(100, &e).is_ok());
        assert!(matches!(res, Ok(false)), "tampered blob byte {i}: {res:?}");
    }
    for n in 0..64.min(env.blob.len()) {
        let e = Envelope { mailbox: env.mailbox, blob: env.blob[..n].to_vec() };
        assert!(r.open(100, &e).is_err(), "truncated blob {n} accepted");
    }
    // Mailboxes rotate and don't repeat across periods.
    assert_ne!(r.mailbox(100), r.mailbox(101));
    assert_ne!(r.mailbox(100), other.mailbox(100));
    // Encode -> decode round trip.
    assert_eq!(Envelope::decode(&env.encode()).unwrap(), env);
}

#[test]
fn c_parse_01_envelope_moved_to_another_mailbox() {
    // A relay re-posting the same blob under another mailbox: the receiver
    // opens by period, so check the blob isn't silently accepted for a
    // different conversation's routing secret.
    let a = RoutingSecret::derive(b"a", "x");
    let b = RoutingSecret::derive(b"b", "x");
    let env = a.seal(5, &Wire::MlsApp(vec![1, 2, 3]));
    let moved = Envelope { mailbox: b.mailbox(5), blob: env.blob.clone() };
    assert!(b.open(5, &moved).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]

    #[test]
    fn c_parse_01_fuzz_envelope_decode_and_open(bytes in proptest::collection::vec(any::<u8>(), 0..2048), period in any::<u64>()) {
        let n = bytes.len();
        if let Ok(env) = bounded("Envelope::decode", n, || Envelope::decode(&bytes)) {
            let r = RoutingSecret([5; 32]);
            prop_assert!(bounded("RoutingSecret::open", n, || r.open(period, &env)).is_err());
        }
        let env = Envelope { mailbox: [0; 32], blob: bytes.clone() };
        let r = RoutingSecret([6; 32]);
        prop_assert!(bounded("RoutingSecret::open(raw)", n, || r.open(period, &env)).is_err());
    }

    // ------------------------------------------------- C-PARSE-02

    #[test]
    fn c_parse_02_fuzz_all_postcard_decoders(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        all_decoders(&bytes);
    }

    #[test]
    fn c_parse_02_fuzz_mutated_valid_encodings(which in any::<usize>(), muts in proptest::collection::vec((any::<usize>(), any::<u8>(), 0u8..4), 1..8)) {
        let s = samples();
        let mut b = s[which % s.len()].clone();
        for (pos, byte, mode) in muts {
            if b.is_empty() { b.push(byte); continue; }
            let i = pos % b.len();
            match mode {
                0 => b[i] = byte,
                1 => b.insert(i, byte),
                2 => { b.remove(i); }
                _ => { let v = varint(u64::MAX >> (byte % 64)); b.splice(i..i, v); }
            }
        }
        all_decoders(&b);
    }

    #[test]
    fn c_parse_02_fuzz_app_message_decode(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let n = bytes.len();
        bounded("AppMessage::decode", n, || { let _ = AppMessage::decode(&bytes); });
    }

    #[test]
    fn c_parse_02_fuzz_signed_op_decode(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let n = bytes.len();
        if let Ok(op) = bounded("SignedOp::decode", n, || SignedOp::decode(&bytes)) {
            // A random op must not verify.
            prop_assert!(op.verify().is_err());
        }
    }

    // ------------------------------------------------- C-PARSE-03

    #[test]
    fn c_parse_03_fuzz_invite_decode_any_string(s in ".{0,600}") {
        let n = s.len();
        bounded("Invite::decode", n, || { let _ = Invite::decode(&s); });
        bounded("Invite::decode_with_hint", n, || { let _ = Invite::decode_with_hint(&s); });
        let link = format!("umbra://join/{s}");
        bounded("Invite::decode(link)", n, || { let _ = Invite::decode(&link); });
        bounded("Invite::decode_with_hint(link)", n, || { let _ = Invite::decode_with_hint(&link); });
    }

    #[test]
    fn c_parse_03_fuzz_invite_decode_base64_payloads(bytes in proptest::collection::vec(any::<u8>(), 0..1024), hint in any::<bool>()) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
        let s = if hint { format!("umbra://join/{b64}.{b64}") } else { format!("umbra://join/{b64}") };
        let n = s.len();
        bounded("Invite::decode(b64)", n, || { let _ = Invite::decode(&s); let _ = Invite::decode(&b64); });
        bounded("Invite::decode_with_hint(b64)", n, || { let _ = Invite::decode_with_hint(&s); let _ = Invite::decode_with_hint(&b64); });
    }

    // ------------------------------------------------- C-PARSE-04

    #[test]
    fn c_parse_04_fuzz_unpad(bytes in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let n = bytes.len();
        if let Ok(d) = bounded("unpad", n, || unpad(&bytes).map(|d| d.len())) {
            prop_assert!(d + 4 <= n);
        }
    }

    #[test]
    fn c_parse_04_pad_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..20_000)) {
        let p = pad(&data);
        prop_assert!(BUCKETS.contains(&p.len()) || p.len().is_multiple_of(BUCKETS[BUCKETS.len() - 1]), "pad({}) = {} not a bucket", data.len(), p.len());
        prop_assert_eq!(unpad(&p).unwrap(), &data[..]);
    }
}

// ------------------------------------------------- C-PARSE-02 targeted

#[test]
fn c_parse_02_huge_declared_lengths_rejected_cheaply() {
    // Splice a 2^60 (and u64::MAX) length prefix at every position of every
    // valid sample, plus at the front of every decoder's input.
    let huge = [varint(1 << 60), varint(u64::MAX), varint(u32::MAX as u64), varint(1 << 40)];
    let mut tried = 0;
    for s in samples() {
        for i in 0..=s.len() {
            for h in &huge {
                let mut b = s.clone();
                b.splice(i..i, h.iter().copied());
                all_decoders(&b);
                // Overwrite instead of insert.
                let mut c = s.clone();
                for (k, x) in h.iter().enumerate() {
                    if i + k < c.len() {
                        c[i + k] = *x;
                    }
                }
                all_decoders(&c);
                tried += 2;
            }
        }
    }
    for h in &huge {
        for prefix in 0u8..32 {
            let mut b = vec![prefix];
            b.extend(h);
            b.extend([0u8; 16]);
            all_decoders(&b);
            tried += 1;
        }
    }
    assert!(tried > 1000);
}

#[test]
fn c_parse_02_ledger_payload_bomb_bounded() {
    // An AppBody::Ledger claiming 2^60 ops.
    let mut b = vec![];
    b.extend([1u8; 16]); // id
    b.extend(varint(1)); // lamport
    b.extend(varint(1)); // ts
    // Find the AppBody::Ledger variant index by encoding one.
    let enc = AppMessage { id: [1; 16], lamport: 1, ts: 1, body: AppBody::Ledger(vec![]) }.encode();
    let variant = enc[18];
    b.push(variant);
    b.extend(varint(1 << 60));
    b.extend(sample_op().encode());
    let r = bounded("AppMessage(Ledger bomb)", b.len(), || AppMessage::decode(&b).is_ok());
    assert!(!r, "Ledger body claiming 2^60 ops decoded");
}

// ------------------------------------------------- C-PARSE-03 targeted

#[test]
fn c_parse_03_invite_hostile_strings() {
    let valid = sample_invite().encode();
    let hinted = sample_invite().encode_with_hint(Some(&InviteHint { members: 3, retention_days: 0, attachments: true, upgraded: true }));
    assert!(Invite::decode(&valid).is_ok());
    assert!(Invite::decode_with_hint(&hinted).is_ok());
    let big = "A".repeat(10 * 1024 * 1024);
    let mut cases: Vec<String> = vec![
        String::new(),
        "umbra://join/".into(),
        "umbra://join".into(),
        "umbra://".into(),
        "umbra://join/////".into(),
        "umbra://join/!!!!".into(),
        "umbra://join/\u{0}\u{0}".into(),
        "umbra://join/🦀🦀🦀".into(),
        "umbra://join/ÄÖÜ".into(),
        "UMBRA://JOIN/AAAA".into(),
        format!("umbra://join/{big}"),
        big.clone(),
        format!("{valid}{valid}"),
        format!("{valid}."),
        format!("{valid}.."),
        format!("{valid}.{big}"),
        format!("{hinted}.extra"),
        valid.replace("umbra://join/", "umbra://join/ "),
        "\u{202e}umbra://join/AAAA".into(),
    ];
    for cut in 0..valid.len() {
        cases.push(valid[..cut].to_string());
    }
    for c in cases {
        let n = c.len();
        let r = std::panic::catch_unwind(|| {
            bounded("Invite::decode(hostile)", n, || {
                let _ = Invite::decode(&c);
                let _ = Invite::decode_with_hint(&c);
            })
        });
        assert!(r.is_ok(), "invite decoder panicked on {:?}", c.chars().take(60).collect::<String>());
    }
}

#[test]
fn c_parse_03_invite_wrong_version_or_trailing_garbage() {
    use base64::Engine as _;
    let raw = postcard::to_stdvec(&sample_invite()).unwrap();
    let eng = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for extra in [vec![0u8], vec![0xff; 100]] {
        let s = format!("umbra://join/{}", eng.encode([raw.clone(), extra].concat()));
        let _ = Invite::decode(&s);
        let _ = Invite::decode_with_hint(&s);
    }
}

// ------------------------------------------------- C-PARSE-04 targeted

#[test]
fn c_parse_04_unpad_edge_cases() {
    let mut cases: Vec<Vec<u8>> = vec![vec![], vec![0], vec![0; 3], vec![0; 4], vec![0; 256], vec![0xff; 256], vec![0xff; 4]];
    for len in [5u32, 252, 253, 256, 1000, u32::MAX, u32::MAX - 3, 0x8000_0000] {
        let mut b = len.to_le_bytes().to_vec();
        b.extend([0u8; 252]);
        cases.push(b);
    }
    for c in cases {
        let r = std::panic::catch_unwind(|| unpad(&c).map(|d| d.len()));
        match r {
            Err(_) => panic!("unpad panicked on {} bytes starting {:?}", c.len(), &c[..c.len().min(4)]),
            Ok(Ok(d)) => assert!(d + 4 <= c.len(), "unpad returned {d} bytes from {}", c.len()),
            Ok(Err(_)) => {}
        }
    }
    // Declared length larger than the buffer must be Err.
    let mut b = 300u32.to_le_bytes().to_vec();
    b.extend([0u8; 252]);
    assert!(unpad(&b).is_err(), "length field > buffer accepted");
}

#[test]
fn c_parse_04_pad_sizes_only_from_buckets() {
    let top = *BUCKETS.last().unwrap();
    let mut ns: Vec<usize> = (0..5000).collect();
    for &b in BUCKETS {
        for d in 0..9 {
            ns.push(b.saturating_sub(d));
            ns.push(b + d);
        }
    }
    ns.extend((0..(1 << 20)).step_by(4093));
    ns.extend([top * 2 - 4, top * 2 - 3, top * 2 + 1, top * 3]);
    for n in ns {
        let data = vec![0xa5u8; n];
        let p = pad(&data);
        assert!(p.len() >= n + 4, "pad({n}) = {} too short for the length header", p.len());
        let in_bucket = BUCKETS.contains(&p.len()) || (p.len() > top && p.len().is_multiple_of(top));
        assert!(in_bucket, "pad({n}) produced {} bytes, not a documented bucket", p.len());
        // Smallest bucket that fits.
        let expect = BUCKETS.iter().copied().find(|&b| b >= n + 4).unwrap_or_else(|| (n + 4).div_ceil(top) * top);
        assert_eq!(p.len(), expect, "pad({n}) not the smallest fitting bucket");
        assert_eq!(unpad(&p).unwrap(), &data[..]);
    }
}

// ------------------------------------------------- relay types / C-RELAY-11 (proto side)

#[test]
fn c_relay_11_envelope_has_no_constant_community_fields() {
    // Two messages of the same community in different periods share no
    // mailbox and no constant blob prefix beyond what padding implies.
    let r = RoutingSecret::derive(b"community-ikm", "routing");
    let a = r.seal(10, &Wire::MlsApp(vec![1; 50])).encode();
    let b = r.seal(11, &Wire::MlsApp(vec![1; 50])).encode();
    let c = r.seal(10, &Wire::MlsApp(vec![1; 50])).encode();
    assert_eq!(a.len(), b.len());
    // Positions equal in all three encodings, outside the postcard length prefix.
    let same: Vec<usize> = (34..a.len()).filter(|&i| a[i] == b[i] && a[i] == c[i]).collect();
    assert!(same.len() < 16, "{} identical byte positions across envelopes: {:?}", same.len(), &same[..same.len().min(20)]);
    let mailbox_a = &a[..32];
    let mailbox_c = &c[..32];
    assert_eq!(mailbox_a, mailbox_c, "same period should share a mailbox");
    assert_ne!(&a[..32], &b[..32]);
}

#[test]
fn allocation_tracker_sanity() {
    // The bounded-allocation checks above are only meaningful if the tracker sees allocations.
    let (v, max) = measured(|| vec![0u8; 20 * 1024 * 1024]);
    assert_eq!(v.len(), 20 * 1024 * 1024);
    assert!(max >= 20 * 1024 * 1024, "tracker saw only {max} bytes");
}
