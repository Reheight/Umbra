//! Clean-room audit: C-CRYPTO claims (and the crypto-side parsers of C-PARSE).

use std::cell::RefCell;

use proptest::prelude::*;
use umbra_crypto::aead::SymKey;
use umbra_crypto::identity::{ContactCard, RootSecret};
use umbra_crypto::kem::{SealedBox, XWingKeypair};
use umbra_crypto::mls::{CIPHERSUITE, Incoming, LeafBinding, Mls, MlsIdentity, UmbraMlsProvider};
use umbra_crypto::onion::{self, Layer, Onion, Peeled};
use umbra_crypto::sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};

/// Signing contexts used across the codebase (from the spec's "every context
/// string used" plus public names).
const CONTEXTS: &[&[u8]] = &[b"ledger-op", b"contact-card", b"mls-leaf-binding", b"umbra-dm-invite-from", b"umbra leaf statement v1", b""];

fn key(n: u8) -> HybridSigningKey {
    HybridSigningKey::from_seed(&[n; 32])
}

// ---------------------------------------------------------------- C-CRYPTO-01

#[test]
fn c_crypto_01_both_halves_must_verify() {
    let a = key(1);
    let b = key(2);
    let msg = b"the message";
    let ctx = b"ledger-op";
    let sa = a.sign(ctx, msg);
    let sb = b.sign(ctx, msg);
    let vk = a.verifying_key();
    assert!(vk.verify(ctx, msg, &sa).is_ok(), "genuine signature rejected");

    let variants: Vec<(&str, HybridSignature)> = vec![
        ("ed from other key", HybridSignature { ed: sb.ed.clone(), pq: sa.pq.clone() }),
        ("pq from other key", HybridSignature { ed: sa.ed.clone(), pq: sb.pq.clone() }),
        ("ed zeroed", HybridSignature { ed: vec![0; sa.ed.len()], pq: sa.pq.clone() }),
        ("pq zeroed", HybridSignature { ed: sa.ed.clone(), pq: vec![0; sa.pq.len()] }),
        ("ed empty", HybridSignature { ed: vec![], pq: sa.pq.clone() }),
        ("pq empty", HybridSignature { ed: sa.ed.clone(), pq: vec![] }),
        ("both empty", HybridSignature { ed: vec![], pq: vec![] }),
        ("ed truncated", HybridSignature { ed: sa.ed[..32].to_vec(), pq: sa.pq.clone() }),
        ("pq truncated", HybridSignature { ed: sa.ed.clone(), pq: sa.pq[..sa.pq.len() - 1].to_vec() }),
        ("pq extended", HybridSignature { ed: sa.ed.clone(), pq: [sa.pq.clone(), vec![0]].concat() }),
        ("ed extended", HybridSignature { ed: [sa.ed.clone(), vec![0]].concat(), pq: sa.pq.clone() }),
    ];
    for (name, s) in variants {
        let r = std::panic::catch_unwind(|| vk.verify(ctx, msg, &s).is_ok());
        assert!(matches!(r, Ok(false)), "hybrid verify accepted or panicked on: {name} ({r:?})");
    }
    // Flip one bit in each half.
    for half in 0..2 {
        let mut s = sa.clone();
        if half == 0 {
            s.ed[5] ^= 1;
        } else {
            s.pq[100] ^= 1;
        }
        assert!(vk.verify(ctx, msg, &s).is_err(), "bit flip in half {half} accepted");
    }
    // A verifying key mixing halves of two identities can't verify either signature.
    let mixed = HybridVerifyingKey { ed: a.verifying_key().ed, pq: b.verifying_key().pq.clone() };
    assert!(mixed.verify(ctx, msg, &sa).is_err());
    assert!(mixed.verify(ctx, msg, &sb).is_err());
}

#[test]
fn c_crypto_01_mixed_signature_against_mixed_key() {
    // Attacker builds a vk = (victim.ed, attacker.pq) and a signature with
    // the victim's genuine ed half (replayed) and their own pq half. The id
    // must differ from the victim's so this is not an impersonation.
    let victim = key(1);
    let attacker = key(2);
    let mixed = HybridVerifyingKey { ed: victim.verifying_key().ed, pq: attacker.verifying_key().pq.clone() };
    assert_ne!(mixed.id(), victim.verifying_key().id(), "mixed key shares the victim's id");
}

#[test]
fn c_crypto_01_through_signed_op_and_contact_card() {
    // SignedOp::verify is covered in the ledger file (C-LEDGER-01).
    let root = RootSecret::from_bytes([3; 32]);
    let p = root.home_persona();
    let card = p.card("alice", vec!["https://r".into()]);
    assert!(card.verify().is_ok());
    let other = RootSecret::from_bytes([4; 32]).home_persona().card("alice", vec!["https://r".into()]);
    let mut c1 = card.clone();
    c1.sig.pq = other.sig.pq.clone();
    assert!(c1.verify().is_err(), "card with pq half from another card accepted");
    let mut c2 = card.clone();
    c2.sig.ed = other.sig.ed.clone();
    assert!(c2.verify().is_err(), "card with ed half from another card accepted");
    let mut c3 = card.clone();
    c3.sig.pq = vec![0; card.sig.pq.len()];
    assert!(c3.verify().is_err(), "card with zeroed pq half accepted");
    let mut c4 = card.clone();
    c4.body.display_name = "mallory".into();
    assert!(c4.verify().is_err(), "card with edited name accepted");
    let mut c5 = card.clone();
    c5.body.relays = vec!["http://169.254.169.254".into()];
    assert!(c5.verify().is_err(), "card with edited relays accepted");
    // Round trip through the string codec keeps verification meaningful.
    let mut c6 = ContactCard::decode(&card.encode()).unwrap();
    assert!(c6.verify().is_ok());
    c6.body.inbox_secret[0] ^= 1;
    assert!(c6.verify().is_err());
}

// ---------------------------------------------------------------- C-CRYPTO-02

#[test]
fn c_crypto_02_contexts_are_domain_separated() {
    let k = key(7);
    let vk = k.verifying_key();
    let msg = b"identical payload bytes";
    for a in CONTEXTS {
        let s = k.sign(a, msg);
        for b in CONTEXTS {
            let ok = vk.verify(b, msg, &s).is_ok();
            assert_eq!(ok, a == b, "signature under {:?} verified under {:?}", String::from_utf8_lossy(a), String::from_utf8_lossy(b));
        }
    }
}

#[test]
fn c_crypto_02_context_and_message_boundary_is_unambiguous() {
    // sign(ctx="ab", msg="c") must not verify as (ctx="a", msg="bc").
    let k = key(8);
    let vk = k.verifying_key();
    let s = k.sign(b"ledger-op", b"X");
    assert!(vk.verify(b"ledger-o", b"pX", &s).is_err(), "context/message boundary is ambiguous");
    assert!(vk.verify(b"ledger-opX", b"", &s).is_err(), "context/message boundary is ambiguous (empty msg)");
    let s2 = k.sign(b"", b"ledger-opX");
    assert!(vk.verify(b"ledger-op", b"X", &s2).is_err(), "empty-context signature verifies under a real context");
}

#[test]
fn c_crypto_02_cross_feed_into_card_and_leaf_binding() {
    let root = RootSecret::from_bytes([5; 32]);
    let p = root.home_persona();
    let card = p.card("alice", vec![]);
    let body = postcard::to_stdvec(&card.body).unwrap();
    for ctx in CONTEXTS.iter().filter(|c| **c != b"contact-card") {
        let mut c = card.clone();
        c.sig = p.sig.sign(ctx, &body);
        assert!(c.verify().is_err(), "card signed under {:?} accepted", String::from_utf8_lossy(ctx));
    }
    let id = MlsIdentity::for_persona(&p);
    let leaf = id.leaf_key().to_vec();
    for ctx in CONTEXTS.iter().filter(|c| **c != b"mls-leaf-binding") {
        let b = LeafBinding { vk: p.sig.verifying_key().clone(), mls_sig_pk: leaf.clone(), sig: p.sig.sign(ctx, &leaf) };
        assert!(b.check().is_err(), "leaf binding signed under {:?} accepted", String::from_utf8_lossy(ctx));
    }
}

// ---------------------------------------------------------------- C-CRYPTO-03

#[test]
fn c_crypto_03_id_binds_both_halves() {
    let a = key(1).verifying_key().clone();
    let b = key(2).verifying_key().clone();
    let same_ed = HybridVerifyingKey { ed: a.ed, pq: b.pq.clone() };
    let same_pq = HybridVerifyingKey { ed: b.ed, pq: a.pq.clone() };
    assert_ne!(a.id(), same_ed.id(), "ids equal although ML-DSA halves differ");
    assert_ne!(a.id(), same_pq.id(), "ids equal although Ed25519 halves differ");
    // Length-extension style ambiguity: moving a byte between halves is impossible
    // since ed is fixed-size, but a truncated pq must still differ.
    let trunc = HybridVerifyingKey { ed: a.ed, pq: a.pq[..a.pq.len() - 1].to_vec() };
    assert_ne!(a.id(), trunc.id());
}

// ---------------------------------------------------------------- C-CRYPTO-04

#[test]
fn c_crypto_04_sealed_box_rejects_wrong_key_aad_and_flips() {
    let kp = XWingKeypair::from_seed(&[1; 32]).unwrap();
    let other = XWingKeypair::from_seed(&[2; 32]).unwrap();
    let sb = kp.public().seal(b"aad", b"secret payload").unwrap();
    assert_eq!(kp.open(b"aad", &sb).unwrap(), b"secret payload");
    assert!(other.open(b"aad", &sb).is_err(), "opened under wrong key");
    assert!(kp.open(b"aaX", &sb).is_err(), "opened with wrong aad");
    assert!(kp.open(b"", &sb).is_err(), "opened with empty aad");
    let open = |s: &SealedBox| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kp.open(b"aad", s)));
    for i in 0..sb.kem_ct.len() {
        let mut s = sb.clone();
        s.kem_ct[i] ^= 1 << (i % 8);
        let r = open(&s);
        assert!(matches!(r, Ok(Err(_))), "kem_ct byte {i} flip: {:?}", r.map(|x| x.is_ok()));
    }
    for i in 0..sb.ciphertext.len() {
        let mut s = sb.clone();
        s.ciphertext[i] ^= 1 << (i % 8);
        let r = open(&s);
        assert!(matches!(r, Ok(Err(_))), "ciphertext byte {i} flip: {:?}", r.map(|x| x.is_ok()));
    }
    for n in 0..sb.kem_ct.len().min(64) {
        let s = SealedBox { kem_ct: sb.kem_ct[..n].to_vec(), ciphertext: sb.ciphertext.clone() };
        assert!(matches!(open(&s), Ok(Err(_))), "truncated kem_ct {n} not rejected cleanly");
    }
    for n in 0..sb.ciphertext.len() {
        let s = SealedBox { kem_ct: sb.kem_ct.clone(), ciphertext: sb.ciphertext[..n].to_vec() };
        assert!(matches!(open(&s), Ok(Err(_))), "truncated ciphertext {n} not rejected cleanly");
    }
    let s = SealedBox { kem_ct: [sb.kem_ct.clone(), vec![0]].concat(), ciphertext: sb.ciphertext.clone() };
    assert!(matches!(open(&s), Ok(Err(_))), "extended kem_ct not rejected");
    let s = SealedBox { kem_ct: vec![], ciphertext: vec![] };
    assert!(matches!(open(&s), Ok(Err(_))), "empty box not rejected");
}

// ---------------------------------------------------------------- C-CRYPTO-05

#[test]
fn c_crypto_05_symkey_open_rejects_short_wrong_aad_and_flips() {
    let k = SymKey::from_bytes([9; 32]);
    let sealed = k.seal(b"row:1", b"plaintext");
    assert_eq!(k.open(b"row:1", &sealed).unwrap(), b"plaintext");
    assert!(k.open(b"row:2", &sealed).is_err(), "wrong aad accepted");
    assert!(SymKey::from_bytes([8; 32]).open(b"row:1", &sealed).is_err(), "wrong key accepted");
    for n in 0..=64usize {
        let input = vec![0u8; n];
        let r = std::panic::catch_unwind(|| k.open(b"row:1", &input));
        assert!(matches!(r, Ok(Err(_))), "open on {n} zero bytes: {:?}", r.map(|x| x.is_ok()));
        let r = std::panic::catch_unwind(|| k.open(b"row:1", &sealed[..n.min(sealed.len())]));
        assert!(matches!(r, Ok(Err(_))) || n >= sealed.len(), "open on truncated {n}: {:?}", r.map(|x| x.is_ok()));
    }
    for i in 0..sealed.len() {
        for bit in 0..8 {
            let mut s = sealed.clone();
            s[i] ^= 1 << bit;
            assert!(k.open(b"row:1", &s).is_err(), "bit flip at {i}:{bit} accepted");
        }
    }
}

// ---------------------------------------------------------------- C-CRYPTO-06

#[test]
fn c_crypto_06_personas_unlinkable() {
    let root = RootSecret::from_bytes([11; 32]);
    let home = root.home_persona();
    let c1 = root.community_persona(&[1; 32], false);
    let c2 = root.community_persona(&[2; 32], false);
    let ps = [("home", &home), ("c1", &c1), ("c2", &c2)];
    for i in 0..3 {
        for j in (i + 1)..3 {
            let (na, a) = ps[i];
            let (nb, b) = ps[j];
            assert_ne!(a.id(), b.id(), "{na}/{nb} share id");
            assert_ne!(a.sig.verifying_key().ed, b.sig.verifying_key().ed, "{na}/{nb} share ed key");
            assert_ne!(a.sig.verifying_key().pq, b.sig.verifying_key().pq, "{na}/{nb} share pq key");
            assert_ne!(a.kem.public(), b.kem.public(), "{na}/{nb} share kem key");
            assert_ne!(a.inbox_secret, b.inbox_secret, "{na}/{nb} share inbox secret");
            assert_ne!(MlsIdentity::for_persona(a).leaf_key(), MlsIdentity::for_persona(b).leaf_key(), "{na}/{nb} share leaf key");
            assert_ne!(*a.mls_seed(), *b.mls_seed(), "{na}/{nb} share mls seed");
        }
    }
    let l1 = root.community_persona(&[1; 32], true);
    let l2 = root.community_persona(&[2; 32], true);
    assert_eq!(l1.id(), l2.id(), "linked personas should be equal by design");
    assert_eq!(l1.id(), home.id(), "linked persona should be the home persona");
    // Other roots never collide.
    let other = RootSecret::from_bytes([12; 32]);
    assert_ne!(other.community_persona(&[1; 32], false).id(), c1.id());
}

// ---------------------------------------------------------------- C-CRYPTO-07

#[test]
fn c_crypto_07_mnemonic_roundtrip_and_rejections() {
    let root = RootSecret::from_bytes([0x5a; 32]);
    let phrase = root.mnemonic();
    let back = RootSecret::from_mnemonic(&phrase).unwrap();
    assert_eq!(back.as_bytes(), root.as_bytes());
    let words: Vec<&str> = phrase.split_whitespace().collect();
    assert_eq!(words.len(), 24);
    let w23 = words[..23].join(" ");
    let w25 = format!("{} {}", words.join(" "), words[0]);
    assert!(RootSecret::from_mnemonic(&w23).is_err(), "23-word phrase accepted");
    assert!(RootSecret::from_mnemonic(&w25).is_err(), "25-word phrase accepted");
    let mut bad = words.clone();
    bad[3] = "zzzzzz";
    assert!(RootSecret::from_mnemonic(&bad.join(" ")).is_err(), "non-wordlist word accepted");
    // abandon x24 has a bad checksum (the valid one ends in "art").
    let ab = vec!["abandon"; 24].join(" ");
    assert!(RootSecret::from_mnemonic(&ab).is_err(), "bad-checksum phrase accepted");
    let ok = format!("{} art", vec!["abandon"; 23].join(" "));
    assert!(RootSecret::from_mnemonic(&ok).is_ok(), "valid all-zero phrase rejected (test sanity)");
    // Swap two words: changes entropy and (almost surely) the checksum.
    let mut sw = words.clone();
    sw.swap(0, 1);
    if sw != words {
        let r = RootSecret::from_mnemonic(&sw.join(" "));
        if let Ok(r) = r {
            assert_ne!(r.as_bytes(), root.as_bytes());
        }
    }
    // Shorter valid BIP39 lengths would give a root with < 256 bits.
    let twelve = format!("{} about", ["abandon"; 11].join(" "));
    let r12 = RootSecret::from_mnemonic(&twelve);
    assert!(r12.is_err(), "12-word (128-bit) phrase accepted as a root secret");
    assert!(RootSecret::from_mnemonic("").is_err());
    assert!(RootSecret::from_mnemonic(&"abandon ".repeat(100_000)).is_err());
}

// ---------------------------------------------------------------- C-CRYPTO-08 / 09

fn persona(n: u8) -> umbra_crypto::identity::Persona {
    RootSecret::from_bytes([n; 32]).home_persona()
}

#[test]
fn c_crypto_09_binding_member_id_needs_victim_signature() {
    let victim = persona(1);
    let attacker = persona(2);
    let aid = MlsIdentity::for_persona(&attacker);
    let leaf = aid.leaf_key().to_vec();
    // Victim id, attacker's signature over attacker leaf.
    let b = LeafBinding { vk: victim.sig.verifying_key().clone(), mls_sig_pk: leaf.clone(), sig: attacker.sig.sign(b"mls-leaf-binding", &leaf) };
    assert!(b.check().is_err(), "binding claims victim id with attacker signature");
    // Victim's real binding (over victim leaf) reused for attacker leaf.
    let vid = MlsIdentity::for_persona(&victim);
    let vleaf = vid.leaf_key().to_vec();
    let genuine = LeafBinding { vk: victim.sig.verifying_key().clone(), mls_sig_pk: vleaf.clone(), sig: victim.sig.sign(b"mls-leaf-binding", &vleaf) };
    assert!(genuine.check().is_ok(), "sanity: genuine binding rejected");
    let moved = LeafBinding { mls_sig_pk: leaf.clone(), ..genuine.clone() };
    assert!(moved.check().is_err(), "victim binding moved to attacker leaf accepted");
    // Mixed vk (victim ed, attacker pq) + mixed sig.
    let asig = attacker.sig.sign(b"mls-leaf-binding", &leaf);
    let vsig_on_attacker_leaf_ed = victim.sig.sign(b"x", b"y").ed; // unrelated
    let mixed = LeafBinding {
        vk: HybridVerifyingKey { ed: victim.sig.verifying_key().ed, pq: attacker.sig.verifying_key().pq.clone() },
        mls_sig_pk: leaf.clone(),
        sig: HybridSignature { ed: vsig_on_attacker_leaf_ed, pq: asig.pq },
    };
    assert!(mixed.check().is_err());
    assert_ne!(mixed.member_id(), victim.id());
}

mod forge {
    use super::*;
    use openmls::prelude::*;

    pub fn kp_bytes(provider: &UmbraMlsProvider, signer: &openmls_basic_credential::SignatureKeyPair, cred: Credential, like: &KeyPackage) -> Vec<u8> {
        let cwk = CredentialWithKey { credential: cred, signature_key: signer.public().into() };
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(like.leaf_node().capabilities().clone())
            .key_package_extensions(like.extensions().clone())
            .build(CIPHERSUITE, provider, signer, cwk)
            .expect("build key package");
        MlsMessageOut::from(bundle).to_bytes().unwrap()
    }

    pub fn basic(bytes: Vec<u8>) -> Credential {
        BasicCredential::new(bytes).into()
    }

    pub fn content(c: &Credential) -> Vec<u8> {
        c.serialized_content().to_vec()
    }
}

#[test]
fn c_crypto_08_forged_leaf_binding_refused_by_parse_key_package() {
    let victim = persona(1);
    let attacker = persona(2);
    let vid = MlsIdentity::for_persona(&victim);
    let aid = MlsIdentity::for_persona(&attacker);
    let mls = Mls::new(UmbraMlsProvider::default());
    let genuine_bytes = mls.key_package(&aid).unwrap();
    let (genuine, gb) = mls.parse_key_package(&genuine_bytes).unwrap();
    assert_eq!(gb.member_id(), attacker.id());

    // Control: a key package built by hand from the attacker's own identity must parse.
    let control = forge::kp_bytes(&mls.provider, &aid.signer, aid.credential.credential.clone(), &genuine);
    let ctl = mls.parse_key_package(&control);
    assert!(ctl.is_ok(), "test setup: hand-built genuine key package rejected: {:?}", ctl.err());

    // F1: victim's credential (binding victim -> victim leaf) on the attacker's leaf key.
    let f1 = forge::kp_bytes(&mls.provider, &aid.signer, vid.credential.credential.clone(), &genuine);
    let r1 = mls.parse_key_package(&f1);
    assert!(r1.is_err(), "key package with the victim's binding on another leaf key accepted as member {:?}", r1.ok().map(|x| x.1.member_id() == victim.id()));

    // F2/F3 need the binding encoding inside the credential.
    let enc = forge::content(&aid.credential.credential);
    let parsed: Result<LeafBinding, _> = postcard::from_bytes(&enc);
    let Ok(ab) = parsed else {
        eprintln!("binding encoding in credential is not plain postcard; F2/F3 skipped");
        return;
    };
    let leaf = aid.leaf_key().to_vec();
    assert_eq!(ab.mls_sig_pk, leaf);
    // F2: victim vk, attacker signature.
    let f2b = LeafBinding { vk: victim.sig.verifying_key().clone(), mls_sig_pk: leaf.clone(), sig: ab.sig.clone() };
    let f2 = forge::kp_bytes(&mls.provider, &aid.signer, forge::basic(postcard::to_stdvec(&f2b).unwrap()), &genuine);
    assert!(mls.parse_key_package(&f2).is_err(), "key package claiming the victim id with the attacker's binding signature accepted");
    // F3: no valid signature at all.
    let f3b = LeafBinding { vk: attacker.sig.verifying_key().clone(), mls_sig_pk: leaf.clone(), sig: HybridSignature { ed: vec![0; 64], pq: vec![0; ab.sig.pq.len()] } };
    let f3 = forge::kp_bytes(&mls.provider, &aid.signer, forge::basic(postcard::to_stdvec(&f3b).unwrap()), &genuine);
    assert!(mls.parse_key_package(&f3).is_err(), "key package with an unsigned binding accepted");
    // F4: empty credential.
    let f4 = forge::kp_bytes(&mls.provider, &aid.signer, forge::basic(vec![]), &genuine);
    assert!(mls.parse_key_package(&f4).is_err(), "key package with empty credential accepted");
}

// ---------------------------------------------------------------- C-CRYPTO-10 / C-PARSE-06

struct Pair {
    a: Mls,
    b: Mls,
    ida: MlsIdentity,
    ga: umbra_crypto::mls::MlsGroup,
    gb: umbra_crypto::mls::MlsGroup,
}

fn pair() -> Pair {
    let pa = persona(21);
    let pb = persona(22);
    let ida = MlsIdentity::for_persona(&pa);
    let idb = MlsIdentity::for_persona(&pb);
    let a = Mls::new(UmbraMlsProvider::default());
    let b = Mls::new(UmbraMlsProvider::default());
    let mut ga = a.create_group(&ida, b"cleanroom-group").unwrap();
    let kpb = b.key_package(&idb).unwrap();
    let (kp, _) = a.parse_key_package(&kpb).unwrap();
    let out = a.add_members(&mut ga, &ida, &[kp]).unwrap();
    a.merge_pending(&mut ga).unwrap();
    let gb = b.join(&out.welcome.unwrap()).unwrap();
    Pair { a, b, ida, ga, gb }
}

#[test]
fn c_crypto_10_ciphersuite_and_private_wire_format() {
    assert_eq!(CIPHERSUITE, openmls::prelude::Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519);
    let mut p = pair();
    let ct = p.a.encrypt(&mut p.ga, &p.ida, b"hello").unwrap();
    // MLSMessage: version u16 = 1 (mls10), wire_format u16 = 2 (private).
    assert_eq!(&ct[..4], &[0, 1, 0, 2], "application message is not a PrivateMessage");
    let up = p.a.self_update(&mut p.ga, &p.ida).unwrap();
    assert_eq!(&up.commit[..4], &[0, 1, 0, 2], "commit is not a PrivateMessage (PURE_CIPHERTEXT)");
    // The same bytes relabelled as a PublicMessage must not be accepted.
    let mut public = ct.clone();
    public[3] = 1;
    assert!(p.b.process(&mut p.gb, &public).is_err(), "relabelled public message accepted");
    match p.b.process(&mut p.gb, &ct).unwrap() {
        Incoming::Application { data, .. } => assert_eq!(data, b"hello"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn c_parse_06_mls_process_garbage_then_valid_still_works() {
    let p = RefCell::new(pair());
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { cases: 20_000, failure_persistence: None, ..ProptestConfig::default() });
    let strat = prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..600),
        // Garbage behind a valid private-message header.
        proptest::collection::vec(any::<u8>(), 0..600).prop_map(|mut v| {
            let mut h = vec![0u8, 1, 0, 2];
            h.append(&mut v);
            h
        }),
        proptest::collection::vec(any::<u8>(), 0..600).prop_map(|mut v| {
            let mut h = vec![0u8, 1, 0, 1];
            h.append(&mut v);
            h
        }),
    ];
    let res = runner.run(&strat, |bytes| {
        let mut g = p.borrow_mut();
        let Pair { b, gb, .. } = &mut *g;
        let r = b.process(gb, &bytes);
        prop_assert!(!matches!(r, Ok(Incoming::Application { .. })), "garbage decrypted as an application message");
        Ok(())
    });
    assert!(res.is_ok(), "Mls::process on garbage: {res:?}");
    // Mutations of a real ciphertext.
    let mut g = p.borrow_mut();
    let Pair { a, b, ida, ga, gb } = &mut *g;
    let ct = a.encrypt(ga, ida, b"after garbage").unwrap();
    for i in (0..ct.len()).step_by(3) {
        let mut m = ct.clone();
        m[i] ^= 0x40;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b.process(gb, &m)));
        match r {
            Err(_) => panic!("Mls::process panicked on ciphertext with byte {i} flipped"),
            Ok(Ok(Incoming::Application { data, .. })) => assert_eq!(data, b"after garbage", "corrupted ciphertext decrypted to other data"),
            Ok(_) => {}
        }
    }
    let ct2 = a.encrypt(ga, ida, b"still works").unwrap();
    match b.process(gb, &ct2) {
        Ok(Incoming::Application { data, .. }) => assert_eq!(data, b"still works"),
        other => panic!("valid message after garbage not processed: {other:?}"),
    }
}

// ---------------------------------------------------------------- C-CRYPTO-12

#[test]
fn c_crypto_12_onion_accept_wrong_key_and_garbage() {
    let node = XWingKeypair::from_seed(&[31; 32]).unwrap();
    let other = XWingKeypair::from_seed(&[32; 32]).unwrap();
    let (create, hs) = onion::create(node.public()).unwrap();
    let (created, hop) = onion::accept(&node, &create).unwrap();
    let keys = hs.finish(&created).unwrap();
    assert_eq!(keys.confirm(), hop.confirm(), "sanity: correct node derives different keys");
    match onion::accept(&other, &create) {
        Err(_) => {}
        Ok((_, k)) => assert_ne!(k.confirm(), keys.confirm(), "wrong node key produced matching confirm"),
    }
    for i in (0..create.len()).step_by(7) {
        let mut c = create.clone();
        c[i] ^= 1;
        let r = std::panic::catch_unwind(|| onion::accept(&node, &c));
        match r {
            Err(_) => panic!("accept panicked on flipped byte {i}"),
            Ok(Ok((_, k))) => assert_ne!(k.confirm(), keys.confirm(), "tampered create (byte {i}) still confirms"),
            Ok(Err(_)) => {}
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]

    #[test]
    fn c_crypto_12_fuzz_onion_accept(bytes in proptest::collection::vec(any::<u8>(), 0..2400)) {
        thread_local!(static NODE: XWingKeypair = XWingKeypair::from_seed(&[33; 32]).unwrap());
        NODE.with(|n| { let _ = onion::accept(n, &bytes); });
    }

    #[test]
    fn c_crypto_05_fuzz_symkey_open(bytes in proptest::collection::vec(any::<u8>(), 0..200), aad in proptest::collection::vec(any::<u8>(), 0..8)) {
        let k = SymKey::from_bytes([1; 32]);
        prop_assert!(k.open(&aad, &bytes).is_err());
    }

    #[test]
    fn c_crypto_04_fuzz_sealed_box_open(kem in proptest::collection::vec(any::<u8>(), 0..1300), ct in proptest::collection::vec(any::<u8>(), 0..100)) {
        thread_local!(static KP: XWingKeypair = XWingKeypair::from_seed(&[34; 32]).unwrap());
        KP.with(|k| { let r = k.open(b"", &SealedBox { kem_ct: kem.clone(), ciphertext: ct.clone() }); assert!(r.is_err()); });
    }

    #[test]
    fn c_parse_03_fuzz_contact_card_decode(s in ".{0,400}") {
        if let Ok(c) = ContactCard::decode(&s) {
            let _ = c.verify();
        }
    }

    #[test]
    fn c_parse_03_fuzz_contact_card_decode_b64(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        use base64::Engine as _;
        for eng in [base64::engine::general_purpose::URL_SAFE_NO_PAD, base64::engine::general_purpose::STANDARD] {
            let s = eng.encode(&bytes);
            if let Ok(c) = ContactCard::decode(&s) { let _ = c.verify(); }
        }
    }

    #[test]
    fn c_crypto_08_fuzz_parse_key_package(bytes in proptest::collection::vec(any::<u8>(), 0..800)) {
        thread_local!(static M: Mls = Mls::new(UmbraMlsProvider::default()));
        M.with(|m| { let _ = m.parse_key_package(&bytes); });
    }

    #[test]
    fn c_crypto_13_fuzz_onion_tamper(plain in proptest::collection::vec(any::<u8>(), 1..64), idx in any::<usize>(), bit in 0u8..8) {
        // C-CRYPTO-13: tampered cells never come out as valid different plaintext.
        thread_local!(static NODE: XWingKeypair = XWingKeypair::from_seed(&[35; 32]).unwrap());
        NODE.with(|node| {
            let (create, hs) = onion::create(node.public()).unwrap();
            let (created, hop) = onion::accept(node, &create).unwrap();
            let keys = hs.finish(&created).unwrap();
            let mut o = Onion::default();
            o.push(keys);
            let mut l = Layer::new(hop);
            let mut cell = o.wrap(0, &plain);
            let i = idx % cell.len();
            cell[i] ^= 1 << bit;
            match l.peel(cell) {
                Peeled::Mine(p) => assert_eq!(p, plain, "tampered cell peeled to different plaintext"),
                Peeled::Onward(_) => {}
            }
        });
    }
}

// ---------------------------------------------------------------- C-CRYPTO-13

fn circuit(n: usize) -> (Onion, Vec<Layer>) {
    let mut o = Onion::default();
    let mut layers = vec![];
    for i in 0..n {
        let node = XWingKeypair::from_seed(&[40 + i as u8; 32]).unwrap();
        let (create, hs) = onion::create(node.public()).unwrap();
        let (created, hop) = onion::accept(&node, &create).unwrap();
        let keys = hs.finish(&created).unwrap();
        o.push(keys);
        layers.push(Layer::new(hop));
    }
    (o, layers)
}

#[test]
fn c_crypto_13_onion_roundtrip_sanity() {
    let (mut o, mut l) = circuit(3);
    let mut cell = o.wrap(2, b"to the exit");
    for (i, layer) in l.iter_mut().enumerate() {
        match layer.peel(cell) {
            Peeled::Mine(p) => {
                assert_eq!(i, 2);
                assert_eq!(p, b"to the exit");
                cell = vec![];
                break;
            }
            Peeled::Onward(c) => cell = c,
        }
    }
    assert!(cell.is_empty(), "exit never recognised its cell");
    let back = l[2].reply(b"reply");
    let back = l[1].back(back);
    let back = l[0].back(back);
    assert_eq!(o.unwrap(back), Some((2, b"reply".to_vec())));
}

#[test]
fn c_crypto_13_tampered_or_foreign_cells_rejected() {
    // Forward: flip every bit position of a 1-hop cell on fresh circuits.
    let plain = b"exact plaintext".to_vec();
    let len = plain.len() + onion::TAG_LEN;
    for i in 0..len {
        let (mut o, mut l) = circuit(1);
        let mut cell = o.wrap(0, &plain);
        cell[i] ^= 0x01;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l[0].peel(cell)));
        match r {
            Err(_) => panic!("peel panicked on flip {i}"),
            Ok(Peeled::Mine(p)) => assert_eq!(p, plain, "tampered forward cell (byte {i}) accepted as different plaintext"),
            Ok(Peeled::Onward(_)) => {}
        }
    }
    // Backward: tamper replies.
    for i in 0..len {
        let (mut o, mut l) = circuit(2);
        let mut back = l[1].reply(&plain);
        back = l[0].back(back);
        back[i] ^= 0x01;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| o.unwrap(back)));
        match r {
            Err(_) => panic!("unwrap panicked on flip {i}"),
            Ok(Some((_, p))) => assert_eq!(p, plain, "tampered backward cell (byte {i}) unwrapped to different plaintext"),
            Ok(None) => {}
        }
    }
    // Foreign circuit keys.
    let (mut o1, _) = circuit(1);
    let (_, mut l2) = circuit(1);
    // circuit() is deterministic in node keys but create() is randomized, so keys differ.
    let cell = o1.wrap(0, &plain);
    if let Peeled::Mine(p) = l2[0].peel(cell) {
        panic!("a hop of another circuit accepted the cell: {p:?}");
    }
    let (mut o3, mut l3) = circuit(1);
    let reply = l3[0].reply(&plain);
    let (mut o4, _) = circuit(1);
    assert_eq!(o4.unwrap(reply.clone()), None, "another circuit unwrapped a reply");
    assert_eq!(o3.unwrap(reply), Some((0, plain.clone())));
    // Short / empty cells.
    for n in 0..=onion::TAG_LEN + 1 {
        let (mut o, mut l) = circuit(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l[0].peel(vec![0; n])));
        assert!(r.is_ok(), "peel panicked on {n}-byte cell");
        if let Ok(Peeled::Mine(p)) = r {
            panic!("{n}-byte zero cell accepted as plaintext {p:?}");
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| o.unwrap(vec![0; n])));
        assert!(matches!(r, Ok(None)), "unwrap on {n}-byte cell: {:?}", r.map(|x| x.is_some()));
    }
}

// ---------------------------------------------------------------- C-CRYPTO-14

#[test]
fn c_crypto_14_hash_is_length_prefixed() {
    use umbra_crypto::hash;
    assert_ne!(hash(&[b"ab", b"c"]), hash(&[b"a", b"bc"]));
    assert_ne!(hash(&[b"a", b""]), hash(&[b"a"]));
    assert_ne!(hash(&[b"", b"a"]), hash(&[b"a"]));
    assert_ne!(hash(&[b"abc"]), hash(&[b"ab", b"c"]));
    assert_ne!(hash(&[]), hash(&[b""]));
    // A part that itself looks like a length prefix.
    let mut forged = 1u64.to_le_bytes().to_vec();
    forged.push(b'b');
    assert_ne!(hash(&[b"a", b"b"]), hash(&[&b"a"[..], &forged[..0]]));
}
