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
