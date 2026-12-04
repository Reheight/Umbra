//! Regression tests for findings of the security review (A-xx).

use umbra_crypto::identity::RootSecret;
use umbra_crypto::mls::{Incoming, Mls, MlsGroup, MlsIdentity, UmbraMlsProvider};

struct Client {
    mls: Mls,
    id: MlsIdentity,
}

fn client() -> Client {
    let p = RootSecret::generate().home_persona();
    Client { mls: Mls::new(UmbraMlsProvider::default()), id: MlsIdentity::for_persona(&p) }
}

/// a creates the group and adds b and c.
fn abc() -> (Client, Client, Client, MlsGroup, MlsGroup, MlsGroup) {
    let (a, b, c) = (client(), client(), client());
    let mut ga = a.mls.create_group(&a.id, b"group-a01").unwrap();
    let kps: Vec<_> =
        [&b, &c].iter().map(|x| a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0).collect();
    let out = a.mls.add_members(&mut ga, &a.id, &kps).unwrap();
    a.mls.merge_pending(&mut ga).unwrap();
    let gb = b.mls.join(out.welcome.as_ref().unwrap()).unwrap();
    let gc = c.mls.join(out.welcome.as_ref().unwrap()).unwrap();
    (a, b, c, ga, gb, gc)
}

/// A-01: a plain member sends a standalone Remove proposal. Umbra never uses
/// standalone proposals, so it must not ride along in the next commit someone
/// else makes (here a routine self-update by the creator).
#[test]
fn a01_a_members_proposal_does_not_ride_along_in_anothers_commit() {
    let (a, b, c, mut ga, mut gb, mut gc) = abc();
    let b_leaf = gc.members().find(|m| m.signature_key == b.id.leaf_key()).unwrap().index;
    let (prop, _) = gc.propose_remove_member(&c.mls.provider, &c.id.signer, b_leaf).unwrap();
    let prop = prop.to_bytes().unwrap();

    // a sees the proposal, then rotates its key.
    assert!(matches!(a.mls.process(&mut ga, &prop).unwrap(), Incoming::Proposal));
    let _ = b.mls.process(&mut gb, &prop);
    let up = a.mls.self_update(&mut ga, &a.id).unwrap();
    a.mls.merge_pending(&mut ga).unwrap();

    match b.mls.process(&mut gb, &up.commit).unwrap() {
        Incoming::Commit { we_were_removed, removed, .. } => {
            assert!(!we_were_removed, "b was removed by c's proposal under a's commit");
            assert!(removed.is_empty());
        }
        other => panic!("expected a commit, got {other:?}"),
    }
    assert!(matches!(c.mls.process(&mut gc, &up.commit).unwrap(), Incoming::Commit { .. }));
    for g in [&ga, &gb, &gc] {
        assert!(a.mls.member_ids(g).contains(&b.id.member_id), "b must still be a member");
    }
    assert_eq!(ga.epoch(), gb.epoch());
    assert_eq!(ga.epoch(), gc.epoch());
}

/// C-STORE-06: Argon2 parameters read from disk are bounded before Argon2
/// runs, so a hostile slot cannot make an unlock hang.
#[test]
fn hostile_argon2_params_are_refused_before_hashing() {
    use umbra_crypto::kdf::{PassphraseParams, passphrase_key};
    let salt = [1u8; 16];
    for p in [
        PassphraseParams { m_cost_kib: 8, t_cost: 1000, p_cost: 1 },
        PassphraseParams { m_cost_kib: 8, t_cost: u32::MAX, p_cost: 1 },
        PassphraseParams { m_cost_kib: u32::MAX, t_cost: 1, p_cost: 1 },
        PassphraseParams { m_cost_kib: 64 * 1024 * 1024, t_cost: 1, p_cost: 1 },
        PassphraseParams { m_cost_kib: 4 * 1024 * 1024, t_cost: 1, p_cost: 0xFF_FFFF },
    ] {
        let t = std::time::Instant::now();
        assert!(passphrase_key("pw", &salt, p).is_err(), "hostile params accepted: {p:?}");
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }
    assert!(passphrase_key("pw", &salt, PassphraseParams::TEST).is_ok());
}

/// A-05: a Welcome into a group that holds a leaf with a bad identity binding
/// is refused, and leaves nothing behind: a later, honest Welcome for the
/// same group id still works.
#[test]
fn a05_a_refused_welcome_leaves_no_group_behind() {
    use openmls::prelude::*;
    use umbra_crypto::mls::CIPHERSUITE;
    let gid = b"group-a05";
    let (a, x) = (client(), client());
    // a's leaf carries someone else's credential: its binding does not match
    // a's leaf key. OpenMLS itself does not care.
    let other = client();
    let forged = CredentialWithKey {
        credential: other.id.credential.credential.clone(),
        signature_key: a.id.credential.signature_key.clone(),
    };
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut bad =
        MlsGroup::new_with_group_id(&a.mls.provider, &a.id.signer, &cfg, GroupId::from_slice(gid), forged).unwrap();
    let kp = a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0;
    let out = a.mls.add_members(&mut bad, &a.id, &[kp]).unwrap();
    assert!(x.mls.join_expecting(out.welcome.as_ref().unwrap(), gid).is_err(), "bad binding accepted");
    assert!(x.mls.load_group(gid).unwrap().is_none(), "a refused Welcome left the group in storage");

    // An honest Welcome for the same group id still goes through.
    let h = client();
    let mut good = h.mls.create_group(&h.id, gid).unwrap();
    let kp = h.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0;
    let out = h.mls.add_members(&mut good, &h.id, &[kp]).unwrap();
    let gx = x.mls.join_expecting(out.welcome.as_ref().unwrap(), gid).expect("honest welcome");
    assert!(x.mls.member_ids(&gx).contains(&h.id.member_id));
}

/// A-02: a hop's layer keys must not be a function of the CREATE alone. If
/// they were, a CREATE recorded off the wire and replayed would rebuild the
/// same stream and sealing keys with the counters back at zero: the hop's
/// replies would reuse ChaCha20 keystream (XOR of two replies is the XOR of
/// their plaintexts) and ChaCha20-Poly1305 nonces.
#[test]
fn a02_the_same_create_accepted_twice_gives_unrelated_keys() {
    use umbra_crypto::{kem::XWingKeypair, onion};
    let node = XWingKeypair::generate();
    let (create, hs) = onion::create(node.public()).unwrap();
    let (first, k1) = onion::accept(&node, &create).unwrap();
    let (again, k2) = onion::accept(&node, &create).unwrap();
    assert_ne!(first.nonce, again.nonce, "the hop added no randomness of its own");
    assert_ne!(k1.confirm(), k2.confirm());

    // The same plaintext answered on both layers looks unrelated...
    let (mut a, mut b) = (onion::Layer::new(k1.clone()), onion::Layer::new(k2.clone()));
    assert_ne!(a.reply(b"same plaintext"), b.reply(b"same plaintext"), "replies to the same plaintext matched");
    // ...and two different plaintexts do not XOR through.
    let (mut a, mut b) = (onion::Layer::new(k1), onion::Layer::new(k2));
    let (p, q) = ([0x00u8; 64], [0x5au8; 64]);
    let (ra, rb) = (a.reply(&p), b.reply(&q));
    let x: Vec<u8> = ra.iter().zip(&rb).map(|(m, n)| m ^ n).take(64).collect();
    let pq: Vec<u8> = p.iter().zip(&q).map(|(m, n)| m ^ n).collect();
    assert_ne!(x, pq, "two-time pad: the XOR of the replies is the XOR of the plaintexts");

    // The sender ends up on the layer of the CREATED it was sent, only.
    let keys = hs.finish(&first).unwrap();
    let mut o = onion::Onion::default();
    o.push(keys);
    let mut hop = onion::Layer::new(onion::accept(&node, &create).unwrap().1);
    assert_eq!(o.unwrap(hop.reply(b"x")), None, "a replayed opening's layer must not talk to the real sender");
}

/// A-02: the sender checks the hop's answer before using the keys. Any change
/// to the nonce or the confirmation, an answer made for a different CREATE,
/// or one from a node without the onion key, is refused.
#[test]
fn a02_a_tampered_created_fails_confirmation() {
    use umbra_crypto::{kem::XWingKeypair, onion};
    let node = XWingKeypair::generate();
    for i in (0..onion::CREATED_LEN).step_by(5) {
        let (create, hs) = onion::create(node.public()).unwrap();
        let (created, _) = onion::accept(&node, &create).unwrap();
        let mut raw = created.to_bytes();
        raw[i] ^= 1 << (i % 8);
        assert!(hs.finish(&onion::Created::from_bytes(&raw).unwrap()).is_err(), "byte {i} changed and still confirmed");
    }
    // An answer to another CREATE to the same node.
    let (_, hs) = onion::create(node.public()).unwrap();
    let (other_create, _) = onion::create(node.public()).unwrap();
    let (other, _) = onion::accept(&node, &other_create).unwrap();
    assert!(hs.finish(&other).is_err());
    // Not the right length.
    assert!(onion::Created::from_bytes(&[0; onion::CREATED_LEN - 1]).is_none());
    assert!(onion::Created::from_bytes(&[0; onion::CREATED_LEN + 1]).is_none());
    // Control: untouched, it confirms.
    let (create, hs) = onion::create(node.public()).unwrap();
    let (created, theirs) = onion::accept(&node, &create).unwrap();
    assert_eq!(hs.finish(&created).unwrap().confirm(), theirs.confirm());
}
