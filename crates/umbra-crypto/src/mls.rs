//! MLS (RFC 9420) group messaging with the PQ-hybrid ciphersuite
//! `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`.
//!
//! The group key schedule (confidentiality, forward secrecy and
//! post-compromise security) uses X-Wing, so it resists harvest-now /
//! decrypt-later attacks. MLS leaf signatures are Ed25519, as the
//! ciphersuite requires. Each leaf credential carries a **hybrid
//! (Ed25519 + ML-DSA-65) binding** of that Ed25519 key to the member's Umbra
//! identity, and every client checks it.
//!
//! All handshake and application messages use `PURE_CIPHERTEXT` wire format,
//! so relays can't see who joined or left.

use openmls::prelude::{
    tls_codec::{Deserialize as _, Serialize as _},
    *,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::{OpenMlsProvider, types::SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::{
    CryptoError,
    mls_storage::MemoryStorage,
    identity::Persona,
    sig::{HybridSignature, HybridVerifyingKey},
};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
const BINDING_CTX: &[u8] = b"mls-leaf-binding";

pub use openmls::group::MlsGroup;

fn mls_err(e: impl std::fmt::Debug) -> CryptoError {
    CryptoError::Mls(format!("{e:?}"))
}

/// OpenMLS provider: libcrux crypto plus an in-memory store. The caller
/// persists it through `umbra-store`, one sealed row per storage key, writing
/// only what [`take_changes`](Self::take_changes) reports.
pub struct UmbraMlsProvider {
    crypto: CryptoProvider,
    storage: MemoryStorage,
}

impl Default for UmbraMlsProvider {
    fn default() -> Self {
        Self { crypto: CryptoProvider::new().expect("libcrux init"), storage: MemoryStorage::default() }
    }
}

impl OpenMlsProvider for UmbraMlsProvider {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &CryptoProvider {
        &self.crypto
    }
}

/// Stored rows to write, and keys to delete.
pub type Changes = (Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<u8>>);

impl UmbraMlsProvider {
    /// Serialize all MLS state (to be encrypted at rest by the caller).
    pub fn snapshot(&self) -> Vec<u8> {
        let map = self.storage.values.read().expect("lock");
        let mut entries: Vec<(&Vec<u8>, &Vec<u8>)> = map.iter().collect();
        entries.sort();
        postcard::to_stdvec(&entries).expect("serializable")
    }

    /// Rebuild from a [`snapshot`](Self::snapshot). Every key counts as
    /// changed, so the next save writes all of it.
    pub fn restore(bytes: &[u8]) -> Result<Self, CryptoError> {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = postcard::from_bytes(bytes)?;
        let p = Self::default();
        {
            let mut values = p.storage.values.write().expect("lock");
            for (k, v) in entries {
                values.insert(k, v);
            }
        }
        Ok(p)
    }

    /// Rebuild from the rows as they are on disk: nothing counts as changed.
    pub fn from_rows(rows: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        let p = Self::default();
        p.storage.values.write().expect("lock").load(rows);
        p
    }

    /// The rows to write and the keys to delete since the last call.
    pub fn take_changes(&self) -> Changes {
        self.storage.values.write().expect("lock").take_changes()
    }

    /// Put back changes whose save failed, so the next save retries them.
    pub fn put_back(&self, puts: Vec<(Vec<u8>, Vec<u8>)>, dels: Vec<Vec<u8>>) {
        self.storage.values.write().expect("lock").mark(puts.into_iter().map(|(k, _)| k).chain(dels));
    }

    /// Total size of the stored state, in bytes.
    pub fn size(&self) -> usize {
        self.storage.values.read().expect("lock").iter().map(|(k, v)| k.len() + v.len()).sum()
    }
}

/// What a leaf credential carries: the member's hybrid identity key and a
/// hybrid signature binding it to the MLS leaf signature key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeafBinding {
    pub vk: HybridVerifyingKey,
    #[serde(with = "serde_bytes")]
    pub mls_sig_pk: Vec<u8>,
    pub sig: HybridSignature,
}

impl LeafBinding {
    pub fn member_id(&self) -> [u8; 32] {
        self.vk.id()
    }

    /// Whether the member's identity key really signed this leaf key.
    pub fn check(&self) -> Result<(), CryptoError> {
        self.vk.verify(BINDING_CTX, &self.mls_sig_pk, &self.sig)
    }

    /// Decode without checking the signature: for leaves already in a
    /// group, which were checked when they entered it.
    fn peek(c: &Credential) -> Option<Self> {
        let basic = BasicCredential::try_from(c.clone()).ok()?;
        postcard::from_bytes(basic.identity()).ok()
    }

    fn from_credential(c: &Credential) -> Result<Self, CryptoError> {
        let basic = BasicCredential::try_from(c.clone()).map_err(mls_err)?;
        let b: LeafBinding = postcard::from_bytes(basic.identity())?;
        b.vk.verify(BINDING_CTX, &b.mls_sig_pk, &b.sig)?;
        Ok(b)
    }

    /// Verify that this binding is valid **and** that it matches the leaf's
    /// actual signature key.
    fn check_leaf(c: &Credential, leaf_sig_pk: &[u8]) -> Result<Self, CryptoError> {
        let b = Self::from_credential(c)?;
        if b.mls_sig_pk != leaf_sig_pk {
            return Err(CryptoError::BadSignature);
        }
        Ok(b)
    }
}

const LEAF_SIG_CTX: &[u8] = b"umbra leaf statement v1";

/// Check a signature made with [`MlsIdentity::sign_leaf`].
pub fn verify_leaf_sig(leaf_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(leaf_key) else { return false };
    let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else { return false };
    pk.verify_strict(&[LEAF_SIG_CTX, msg].concat(), &sig).is_ok()
}

/// A persona's MLS signing material.
pub struct MlsIdentity {
    pub signer: SignatureKeyPair,
    pub credential: CredentialWithKey,
    pub member_id: [u8; 32],
}

impl MlsIdentity {
    /// The leaf identity of the profile's original device (and of every
    /// profile created before multi-device existed).
    pub fn for_persona(persona: &Persona) -> Self {
        Self::for_device(persona, None)
    }

    /// The leaf identity of one device. `None` is the original device, whose
    /// leaf key comes from the persona alone. Each device has its own leaf key,
    /// and every leaf carries the persona's hybrid signature over that key:
    /// that signature is the device's certificate.
    pub fn for_device(persona: &Persona, device: Option<&[u8; 16]>) -> Self {
        let seed = match device {
            Some(d) => persona.device_mls_seed(d),
            None => persona.mls_seed(),
        };
        let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk = ed.verifying_key().to_bytes().to_vec();
        let signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed.to_vec(), pk.clone());
        let binding = LeafBinding {
            vk: persona.sig.verifying_key().clone(),
            sig: persona.sig.sign(BINDING_CTX, &pk),
            mls_sig_pk: pk.clone(),
        };
        let cred = BasicCredential::new(postcard::to_stdvec(&binding).expect("serializable"));
        Self {
            signer,
            credential: CredentialWithKey { credential: cred.into(), signature_key: pk.into() },
            member_id: persona.id(),
        }
    }

    /// The leaf's MLS signature public key, which identifies this device's
    /// leaf inside a group.
    pub fn leaf_key(&self) -> &[u8] {
        self.credential.signature_key.as_slice()
    }

    /// Sign with this device's leaf key, outside MLS: for statements that
    /// must stay checkable after the group's epoch keys are gone.
    pub fn sign_leaf(&self, msg: &[u8]) -> Vec<u8> {
        use openmls_traits::signatures::Signer;
        self.signer.sign(&[LEAF_SIG_CTX, msg].concat()).expect("ed25519 signing")
    }
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(8)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 2000))
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(8)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 2000))
        .build()
}

/// Something that happened in a group as a result of an incoming message.
#[derive(Debug)]
pub enum Incoming {
    Application { sender: [u8; 32], data: Vec<u8> },
    /// A commit was merged; the epoch advanced. `by` is the member who made it.
    Commit { added: Vec<[u8; 32]>, removed: Vec<[u8; 32]>, epoch: u64, we_were_removed: bool, own: bool, by: [u8; 32] },
    /// A commit the caller refused for now. It can be merged later with
    /// [`Mls::merge_held`] as long as no other commit was merged meanwhile.
    Held(HeldCommit),
    /// A standalone proposal. Umbra never uses them, so it is dropped: it
    /// is not stored, and no later commit of ours can carry it.
    Proposal,
    /// A message we sent, echoed back to us. Skip it.
    Own,
}

/// A valid commit that was not merged (see [`Mls::process_with`]).
pub struct HeldCommit {
    staged: Box<StagedCommit>,
    epoch: u64,
    /// The member who made the commit.
    pub by: [u8; 32],
    /// The members whose leaves it removes.
    pub removes: Vec<[u8; 32]>,
}

impl std::fmt::Debug for HeldCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeldCommit(epoch {})", self.epoch)
    }
}

pub struct CommitOut {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
}

/// Thin, typed façade over OpenMLS.
pub struct Mls {
    pub provider: UmbraMlsProvider,
}

impl Mls {
    pub fn new(provider: UmbraMlsProvider) -> Self {
        Self { provider }
    }

    pub fn key_package(&self, id: &MlsIdentity) -> Result<Vec<u8>, CryptoError> {
        let kp = KeyPackage::builder()
            .build(CIPHERSUITE, &self.provider, &id.signer, id.credential.clone())
            .map_err(mls_err)?;
        MlsMessageOut::from(kp.key_package().clone()).to_bytes().map_err(mls_err)
    }

    /// Forget a KeyPackage we published that will not be used after all,
    /// with its private keys. A KeyPackage that a Welcome consumed is already
    /// gone, and this does nothing.
    pub fn discard_key_package(&self, bytes: &[u8]) -> Result<(), CryptoError> {
        use openmls_traits::storage::StorageProvider as _;
        let (kp, _) = self.parse_key_package(bytes)?;
        let r = kp.hash_ref(self.provider.crypto()).map_err(mls_err)?;
        // If a Welcome consumed it, its leaf key is the one we now use in
        // that group: there is nothing left to forget, and that key must stay.
        let unused: Option<KeyPackageBundle> = self.provider.storage().key_package(&r).map_err(mls_err)?;
        if unused.is_none() {
            return Ok(());
        }
        self.provider.storage().delete_key_package(&r).map_err(mls_err)?;
        self.provider.storage().delete_encryption_key_pair(kp.leaf_node().encryption_key()).map_err(mls_err)?;
        Ok(())
    }

    pub fn create_group(&self, id: &MlsIdentity, group_id: &[u8]) -> Result<MlsGroup, CryptoError> {
        MlsGroup::new_with_group_id(
            &self.provider,
            &id.signer,
            &create_config(),
            GroupId::from_slice(group_id),
            id.credential.clone(),
        )
        .map_err(mls_err)
    }

    pub fn load_group(&self, group_id: &[u8]) -> Result<Option<MlsGroup>, CryptoError> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id)).map_err(mls_err)
    }

    /// Drop all local state for a group (e.g. after we were removed), so a
    /// later Welcome for the same group id can be processed.
    pub fn delete_group(&self, group_id: &[u8]) -> Result<(), CryptoError> {
        if let Some(mut g) = self.load_group(group_id)? {
            g.delete(self.provider.storage()).map_err(mls_err)?;
        }
        Ok(())
    }

    /// Validate a serialized key package, returning the joiner's identity.
    pub fn parse_key_package(&self, bytes: &[u8]) -> Result<(KeyPackage, LeafBinding), CryptoError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_err)?;
        let kpi = match msg.extract() {
            MlsMessageBodyIn::KeyPackage(k) => k,
            _ => return Err(CryptoError::Mls("not a key package".into())),
        };
        let kp = kpi.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls_err)?;
        let leaf = kp.leaf_node();
        let b = LeafBinding::check_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
        Ok((kp, b))
    }

    /// Create (but do not merge) a commit adding members. Merge it with
    /// [`Mls::merge_pending`] once the ordering relay confirms it.
    pub fn add_members(
        &self,
        group: &mut MlsGroup,
        id: &MlsIdentity,
        key_packages: &[KeyPackage],
    ) -> Result<CommitOut, CryptoError> {
        self.drop_proposals(group)?;
        let (commit, welcome, _) = group.add_members(&self.provider, &id.signer, key_packages).map_err(mls_err)?;
        Ok(CommitOut {
            commit: commit.to_bytes().map_err(mls_err)?,
            welcome: Some(welcome.to_bytes().map_err(mls_err)?),
        })
    }

    /// Like [`Mls::add_members`], but the Welcome does not carry the tree of
    /// members. In a large group the tree is far bigger than one envelope:
    /// send [`Mls::export_tree`] (taken after the commit is merged) to the
    /// new member another way, for [`Mls::join_with_tree`].
    pub fn add_members_lean(
        &self,
        group: &mut MlsGroup,
        id: &MlsIdentity,
        key_packages: &[KeyPackage],
    ) -> Result<CommitOut, CryptoError> {
        self.drop_proposals(group)?;
        let bundle = group
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(key_packages.iter().cloned())
            .load_psks(self.provider.storage())
            .map_err(mls_err)?
            .use_ratchet_tree_extension(false)
            .build(self.provider.rand(), self.provider.crypto(), &id.signer, |_| true)
            .map_err(mls_err)?
            .stage_commit(&self.provider)
            .map_err(mls_err)?;
        let welcome = bundle.to_welcome_msg().ok_or_else(|| CryptoError::Mls("no welcome".into()))?;
        Ok(CommitOut {
            commit: bundle.into_commit().to_bytes().map_err(mls_err)?,
            welcome: Some(welcome.to_bytes().map_err(mls_err)?),
        })
    }

    /// The group's tree of members, for a Welcome made without it.
    pub fn export_tree(&self, group: &MlsGroup) -> Result<Vec<u8>, CryptoError> {
        group.export_ratchet_tree().tls_serialize_detached().map_err(mls_err)
    }

    pub fn remove_members(
        &self,
        group: &mut MlsGroup,
        id: &MlsIdentity,
        member_ids: &[[u8; 32]],
    ) -> Result<CommitOut, CryptoError> {
        let leaves: Vec<LeafNodeIndex> = group
            .members()
            .filter(|m| {
                LeafBinding::from_credential(&m.credential)
                    .map(|b| member_ids.contains(&b.member_id()))
                    .unwrap_or(false)
            })
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(CryptoError::Mls("no such member".into()));
        }
        self.drop_proposals(group)?;
        let (commit, welcome, _) = group.remove_members(&self.provider, &id.signer, &leaves).map_err(mls_err)?;
        Ok(CommitOut {
            commit: commit.to_bytes().map_err(mls_err)?,
            welcome: welcome.map(|w| w.to_bytes()).transpose().map_err(mls_err)?,
        })
    }

    /// Signature keys of every leaf in the group.
    pub fn leaf_keys(&self, group: &MlsGroup) -> Vec<Vec<u8>> {
        group.members().map(|m| m.signature_key).collect()
    }

    /// Remove specific leaves (devices), identified by signature key, leaving
    /// the member's other leaves in place.
    pub fn remove_leaves(
        &self,
        group: &mut MlsGroup,
        id: &MlsIdentity,
        leaf_keys: &[Vec<u8>],
    ) -> Result<CommitOut, CryptoError> {
        let leaves: Vec<LeafNodeIndex> =
            group.members().filter(|m| leaf_keys.contains(&m.signature_key)).map(|m| m.index).collect();
        if leaves.is_empty() {
            return Err(CryptoError::Mls("no such leaf".into()));
        }
        self.drop_proposals(group)?;
        let (commit, welcome, _) = group.remove_members(&self.provider, &id.signer, &leaves).map_err(mls_err)?;
        Ok(CommitOut {
            commit: commit.to_bytes().map_err(mls_err)?,
            welcome: welcome.map(|w| w.to_bytes()).transpose().map_err(mls_err)?,
        })
    }

    /// Key rotation for post-compromise security.
    pub fn self_update(&self, group: &mut MlsGroup, id: &MlsIdentity) -> Result<CommitOut, CryptoError> {
        self.drop_proposals(group)?;
        let bundle = group
            .self_update(&self.provider, &id.signer, LeafNodeParameters::default())
            .map_err(mls_err)?;
        Ok(CommitOut { commit: bundle.commit().to_bytes().map_err(mls_err)?, welcome: None })
    }

    /// Forget any queued proposals (a store written before proposals were
    /// refused may still hold some), so OpenMLS, whose commits take in the
    /// whole proposal store by default, cannot fold them into our commit.
    fn drop_proposals(&self, group: &mut MlsGroup) -> Result<(), CryptoError> {
        group.clear_pending_proposals(self.provider.storage()).map_err(mls_err)
    }

    pub fn merge_pending(&self, group: &mut MlsGroup) -> Result<(), CryptoError> {
        group.merge_pending_commit(&self.provider).map_err(mls_err)
    }

    /// Merge our own pending commit once the ordering relay has echoed it back
    /// (recognized by its exact bytes), reporting membership changes.
    pub fn merge_own_commit(&self, group: &mut MlsGroup) -> Result<Incoming, CryptoError> {
        let before = self.member_ids(group);
        group.merge_pending_commit(&self.provider).map_err(mls_err)?;
        let after = self.member_ids(group);
        Ok(Incoming::Commit {
            added: after.iter().filter(|m| !before.contains(m)).copied().collect(),
            removed: before.iter().filter(|m| !after.contains(m)).copied().collect(),
            epoch: group.epoch().as_u64(),
            we_were_removed: false,
            own: true,
            by: self.own_member_id(group),
        })
    }

    pub fn clear_pending(&self, group: &mut MlsGroup) -> Result<(), CryptoError> {
        group.clear_pending_commit(self.provider.storage()).map_err(mls_err)
    }

    pub fn join(&self, welcome: &[u8]) -> Result<MlsGroup, CryptoError> {
        self.join_inner(welcome, None)
    }

    /// Join from a Welcome only if it is for `group_id`; anything else is
    /// refused before any group state is written.
    pub fn join_expecting(&self, welcome: &[u8], group_id: &[u8]) -> Result<MlsGroup, CryptoError> {
        self.join_inner(welcome, Some(group_id))
    }

    /// Join from a Welcome that came without the tree. The tree is checked
    /// against the hash the Welcome signs, so it can come from anywhere.
    pub fn join_with_tree(&self, welcome: &[u8], group_id: &[u8], tree: &[u8]) -> Result<MlsGroup, CryptoError> {
        let tree = RatchetTreeIn::tls_deserialize_exact(tree).map_err(mls_err)?;
        self.join_tree(welcome, Some(group_id), Some(tree))
    }

    fn join_inner(&self, welcome: &[u8], expect: Option<&[u8]>) -> Result<MlsGroup, CryptoError> {
        self.join_tree(welcome, expect, None)
    }

    fn join_tree(&self, welcome: &[u8], expect: Option<&[u8]>, tree: Option<RatchetTreeIn>) -> Result<MlsGroup, CryptoError> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(mls_err)?;
        let w = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CryptoError::Mls("not a welcome".into())),
        };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), w, tree).map_err(mls_err)?;
        if let Some(id) = expect
            && staged.group_context().group_id().as_slice() != id
        {
            return Err(CryptoError::Mls("welcome is for another group".into()));
        }
        // Verify every member's identity binding before trusting the group,
        // and before anything is written: a refused Welcome must leave no
        // group behind, or a later honest Welcome for the same id would fail.
        for m in staged.members() {
            LeafBinding::check_leaf(&m.credential, m.signature_key.as_slice())?;
        }
        staged.into_group(&self.provider).map_err(mls_err)
    }

    pub fn encrypt(&self, group: &mut MlsGroup, id: &MlsIdentity, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        group.create_message(&self.provider, &id.signer, data).map_err(mls_err)?.to_bytes().map_err(mls_err)
    }

    /// Process an incoming handshake or application message. Commits are merged
    /// immediately, and membership changes are reported as member IDs.
    pub fn process(&self, group: &mut MlsGroup, bytes: &[u8]) -> Result<Incoming, CryptoError> {
        self.process_with(group, bytes, |_, _| false)
    }

    /// Like [`Mls::process`], but `hold(by, removes)` sees who made a commit
    /// and whose leaves it removes before it is merged. If it returns true
    /// the commit is handed back unmerged.
    pub fn process_with(
        &self,
        group: &mut MlsGroup,
        bytes: &[u8],
        hold: impl FnOnce(&[u8; 32], &[[u8; 32]]) -> bool,
    ) -> Result<Incoming, CryptoError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_err)?;
        let pm = msg.try_into_protocol_message().map_err(mls_err)?;
        let processed = group.process_message(&self.provider, pm).map_err(mls_err)?;
        let sender_cred = processed.credential().clone();
        // The sender's leaf as the group has it now, before anything is merged.
        let sender_leaf = match processed.sender() {
            Sender::Member(i) => group.member_at(*i),
            _ => None,
        };
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                // The credential must certify the key this leaf really signs
                // with. Without this a member could carry someone else's
                // credential on their own leaf and post as them.
                let leaf = sender_leaf.ok_or(CryptoError::BadSignature)?;
                let b = LeafBinding::check_leaf(&sender_cred, leaf.signature_key.as_slice())?;
                Ok(Incoming::Application { sender: b.member_id(), data: app.into_bytes() })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let before = self.member_ids(group);
                for add in staged.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    LeafBinding::check_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
                }
                // A leaf that changes must keep a valid certificate and must
                // stay the same member: nobody becomes someone else by
                // updating their leaf.
                for up in staged.update_proposals() {
                    let old = match up.sender() {
                        Sender::Member(i) => group.member_at(*i),
                        _ => None,
                    };
                    let leaf = up.update_proposal().leaf_node();
                    Self::check_leaf_change(old.as_ref(), leaf.credential(), leaf.signature_key().as_slice())?;
                }
                if let Some(leaf) = staged.update_path_leaf_node() {
                    Self::check_leaf_change(sender_leaf.as_ref(), leaf.credential(), leaf.signature_key().as_slice())?;
                }
                let by = LeafBinding::from_credential(&sender_cred)?.member_id();
                let removes: Vec<[u8; 32]> = staged
                    .remove_proposals()
                    .filter_map(|r| group.member_at(r.remove_proposal().removed()))
                    .filter_map(|m| LeafBinding::from_credential(&m.credential).ok())
                    .map(|b| b.member_id())
                    .collect();
                let held = HeldCommit { staged, epoch: group.epoch().as_u64(), by, removes };
                if hold(&held.by, &held.removes) {
                    return Ok(Incoming::Held(held));
                }
                let _ = before;
                self.merge_held(group, held)
            }
            // Never stored: a stored proposal would ride along in our next
            // commit, under our authority, without any of the checks above.
            ProcessedMessageContent::ProposalMessage(_) => Ok(Incoming::Proposal),
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => Ok(Incoming::Proposal),
            // Our own commit, echoed back by the ordering relay: it won the
            // race for this epoch, so merge it now.
            ProcessedMessageContent::OwnPendingCommit => {
                let before = self.member_ids(group);
                group.merge_pending_commit(&self.provider).map_err(mls_err)?;
                let after = self.member_ids(group);
                Ok(Incoming::Commit {
                    added: after.iter().filter(|m| !before.contains(m)).copied().collect(),
                    removed: before.iter().filter(|m| !after.contains(m)).copied().collect(),
                    epoch: group.epoch().as_u64(),
                    we_were_removed: false,
                    own: true,
                    by: self.own_member_id(group),
                })
            }
            ProcessedMessageContent::OwnPrivateMessage => Ok(Incoming::Own),
        }
    }

    /// Merge a commit that [`Mls::process_with`] handed back. Fails if the
    /// group has moved on since.
    pub fn merge_held(&self, group: &mut MlsGroup, held: HeldCommit) -> Result<Incoming, CryptoError> {
        if group.epoch().as_u64() != held.epoch {
            return Err(CryptoError::Mls("the group has moved on".into()));
        }
        let before = self.member_ids(group);
        group.merge_staged_commit(&self.provider, *held.staged).map_err(mls_err)?;
        let after = self.member_ids(group);
        Ok(Incoming::Commit {
            added: after.iter().filter(|m| !before.contains(m)).copied().collect(),
            removed: before.iter().filter(|m| !after.contains(m)).copied().collect(),
            epoch: group.epoch().as_u64(),
            we_were_removed: !group.is_active(),
            own: false,
            by: held.by,
        })
    }

    /// A value only members at this exact group state can compute. Two
    /// members at the same epoch with different values are in different
    /// groups: someone showed them different commits.
    pub fn epoch_authenticator(&self, group: &MlsGroup) -> Vec<u8> {
        group.epoch_authenticator().as_slice().to_vec()
    }

    /// A replaced leaf must carry a valid binding for its own key and belong
    /// to the same member as the leaf it replaces.
    fn check_leaf_change(old: Option<&Member>, cred: &Credential, leaf_sig_pk: &[u8]) -> Result<(), CryptoError> {
        let new = LeafBinding::check_leaf(cred, leaf_sig_pk)?;
        let old = old.ok_or(CryptoError::BadSignature)?;
        let was = LeafBinding::from_credential(&old.credential)?;
        if was.member_id() != new.member_id() {
            return Err(CryptoError::BadSignature);
        }
        Ok(())
    }

    fn own_member_id(&self, group: &MlsGroup) -> [u8; 32] {
        group
            .member_at(group.own_leaf_index())
            .and_then(|m| LeafBinding::from_credential(&m.credential).ok())
            .map(|b| b.member_id())
            .unwrap_or_default()
    }

    pub fn has_pending_commit(&self, group: &MlsGroup) -> bool {
        group.pending_commit().is_some()
    }

    pub fn group_id(&self, group: &MlsGroup) -> Vec<u8> {
        group.group_id().as_slice().to_vec()
    }

    pub fn epoch(&self, group: &MlsGroup) -> u64 {
        group.epoch().as_u64()
    }

    pub fn member_ids(&self, group: &MlsGroup) -> Vec<[u8; 32]> {
        group
            .members()
            .filter_map(|m| LeafBinding::from_credential(&m.credential).ok().map(|b| b.member_id()))
            .collect()
    }

    /// The binding of the leaf with this signature key, if it is in the group.
    pub fn leaf_binding(&self, group: &MlsGroup, leaf_key: &[u8]) -> Option<LeafBinding> {
        let m = group.members().find(|m| m.signature_key == leaf_key)?;
        LeafBinding::peek(&m.credential).filter(|b| b.mls_sig_pk == leaf_key)
    }

    pub fn member_bindings(&self, group: &MlsGroup) -> Vec<LeafBinding> {
        group.members().filter_map(|m| LeafBinding::from_credential(&m.credential).ok()).collect()
    }

    /// MLS exporter: derive secrets bound to the current epoch.
    pub fn export(&self, group: &MlsGroup, label: &str, context: &[u8], len: usize) -> Result<Vec<u8>, CryptoError> {
        group
            .export_secret(self.provider.crypto(), label, context, len)
            .map(|s| s.as_slice().to_vec())
            .map_err(mls_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RootSecret;

    struct Client {
        mls: Mls,
        id: MlsIdentity,
    }

    fn client() -> Client {
        let p = RootSecret::generate().home_persona();
        Client { mls: Mls::new(UmbraMlsProvider::default()), id: MlsIdentity::for_persona(&p) }
    }

    #[test]
    fn group_lifecycle_add_message_remove() {
        let a = client();
        let b = client();
        let c = client();
        let mut ga = a.mls.create_group(&a.id, b"group-1").unwrap();

        // a adds b and c
        let kps: Vec<_> = [&b, &c]
            .iter()
            .map(|x| a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0)
            .collect();
        let out = a.mls.add_members(&mut ga, &a.id, &kps).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        let mut gb = b.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        let mut gc = c.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        assert_eq!(b.mls.member_ids(&gb).len(), 3);

        // b sends; a and c decrypt and see b's PQ identity
        let ct = b.mls.encrypt(&mut gb, &b.id, b"hi all").unwrap();
        for (cl, g) in [(&a, &mut ga), (&c, &mut gc)] {
            match cl.mls.process(g, &ct).unwrap() {
                Incoming::Application { sender, data } => {
                    assert_eq!(sender, b.id.member_id);
                    assert_eq!(data, b"hi all");
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        // a removes c
        let out = a.mls.remove_members(&mut ga, &a.id, &[c.id.member_id]).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        match b.mls.process(&mut gb, &out.commit).unwrap() {
            Incoming::Commit { removed, .. } => assert_eq!(removed, vec![c.id.member_id]),
            other => panic!("unexpected {other:?}"),
        }
        match c.mls.process(&mut gc, &out.commit).unwrap() {
            Incoming::Commit { we_were_removed, .. } => assert!(we_were_removed),
            other => panic!("unexpected {other:?}"),
        }

        // c can no longer read new messages
        let ct = a.mls.encrypt(&mut ga, &a.id, b"secret").unwrap();
        assert!(c.mls.process(&mut gc, &ct).is_err());
        assert!(matches!(b.mls.process(&mut gb, &ct).unwrap(), Incoming::Application { .. }));

        // exporter secrets agree between members
        assert_eq!(
            a.mls.export(&ga, "umbra-sframe", b"chan", 32).unwrap(),
            b.mls.export(&gb, "umbra-sframe", b"chan", 32).unwrap()
        );
    }

    /// A member rewrites their own leaf to carry another member's credential
    /// (keeping their own signing key) and then posts. Everyone else must
    /// refuse the commit, and must never attribute a message to the victim.
    #[test]
    fn stolen_credential_is_refused() {
        let a = client();
        let b = client();
        let c = client();
        let mut ga = a.mls.create_group(&a.id, b"group-1").unwrap();
        let kps: Vec<_> = [&b, &c]
            .iter()
            .map(|x| a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0)
            .collect();
        let out = a.mls.add_members(&mut ga, &a.id, &kps).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        let mut gb = b.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        let mut gc = c.mls.join(out.welcome.as_ref().unwrap()).unwrap();

        // b claims a's credential on b's own leaf.
        let forged = CredentialWithKey {
            credential: a.id.credential.credential.clone(),
            signature_key: b.id.credential.signature_key.clone(),
        };
        let params = LeafNodeParameters::builder().with_credential_with_key(forged).build();
        let bundle = gb.self_update(&b.mls.provider, &b.id.signer, params).expect("the library allows it");
        let commit = bundle.commit().to_bytes().unwrap();
        gb.merge_pending_commit(&b.mls.provider).unwrap();

        assert!(a.mls.process(&mut ga, &commit).is_err());
        assert!(c.mls.process(&mut gc, &commit).is_err());
        // The honest members stay together on the old epoch.
        assert_eq!(ga.epoch(), gc.epoch());
        let ct = a.mls.encrypt(&mut ga, &a.id, b"still here").unwrap();
        assert!(matches!(c.mls.process(&mut gc, &ct).unwrap(), Incoming::Application { sender, .. } if sender == a.id.member_id));
        // And b, now alone on its own epoch, cannot post as a.
        let fake = b.mls.encrypt(&mut gb, &b.id, b"i am a").unwrap();
        assert!(c.mls.process(&mut gc, &fake).is_err());
    }

    /// a, b and d in a group; c outside it.
    fn three() -> (Client, Client, Client, MlsGroup, MlsGroup, MlsGroup) {
        let (a, b, d) = (client(), client(), client());
        let mut ga = a.mls.create_group(&a.id, b"group-1").unwrap();
        let kps: Vec<_> = [&b, &d].iter().map(|x| a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0).collect();
        let out = a.mls.add_members(&mut ga, &a.id, &kps).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        let gb = b.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        let gd = d.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        (a, b, d, ga, gb, gd)
    }

    #[test]
    fn nobody_is_added_under_a_copied_credential() {
        let (a, b, d, mut ga, mut gb, mut gd) = three();
        let c = client();
        // b copies c's credential (it is public, in c's key packages) onto
        // a key package signed with a fresh key b holds, and adds that.
        let fresh = MlsIdentity::for_persona(&RootSecret::generate().home_persona());
        let forged = CredentialWithKey { credential: c.id.credential.credential.clone(), signature_key: fresh.credential.signature_key.clone() };
        let kp = KeyPackage::builder().build(CIPHERSUITE, &b.mls.provider, &fresh.signer, forged).unwrap().key_package().clone();
        assert!(b.mls.parse_key_package(&MlsMessageOut::from(kp.clone()).to_bytes().unwrap()).is_err(), "an honest admitter refuses it");
        let out = b.mls.add_members(&mut gb, &b.id, &[kp]).unwrap();
        assert!(a.mls.process(&mut ga, &out.commit).is_err());
        assert!(d.mls.process(&mut gd, &out.commit).is_err());
        assert_eq!(a.mls.member_ids(&ga).len(), 3);
    }

    #[test]
    fn a_member_cannot_turn_into_another_identity() {
        let (a, b, d, mut ga, mut gb, mut gd) = three();
        // b holds a second, fully valid identity and moves its leaf onto it:
        // the certificate checks out, but the member changes.
        let other = MlsIdentity::for_persona(&RootSecret::generate().home_persona());
        let bundle = gb
            .commit_builder()
            .load_psks(b.mls.provider.storage())
            .unwrap()
            .build_with_new_signer(
                b.mls.provider.rand(),
                b.mls.provider.crypto(),
                &b.id.signer,
                NewSignerBundle { signer: &other.signer, credential_with_key: other.credential.clone() },
                |_| true,
            )
            .unwrap()
            .stage_commit(&b.mls.provider)
            .unwrap();
        let commit = bundle.into_commit().to_bytes().unwrap();
        assert!(a.mls.process(&mut ga, &commit).is_err());
        assert!(d.mls.process(&mut gd, &commit).is_err());
        assert!(a.mls.member_ids(&ga).contains(&b.id.member_id));
        assert!(!a.mls.member_ids(&ga).contains(&other.member_id));
    }

    #[test]
    fn a_welcome_for_another_group_is_refused() {
        let (a, x) = (client(), client());
        let mut g = a.mls.create_group(&a.id, b"group-other").unwrap();
        let kp = a.mls.parse_key_package(&x.mls.key_package(&x.id).unwrap()).unwrap().0;
        let out = a.mls.add_members(&mut g, &a.id, &[kp]).unwrap();
        a.mls.merge_pending(&mut g).unwrap();
        let err = x.mls.join_expecting(out.welcome.as_ref().unwrap(), b"group-1").unwrap_err();
        assert!(err.to_string().contains("another group"), "{err}");
    }

    #[test]
    fn only_changed_keys_are_saved() {
        let a = client();
        let mut g1 = a.mls.create_group(&a.id, b"g1").unwrap();
        let _g2 = a.mls.create_group(&a.id, b"g2").unwrap();
        let (first, _) = a.mls.provider.take_changes();
        assert!(!first.is_empty());
        assert!(a.mls.provider.take_changes().0.is_empty(), "nothing changed since");

        // A message in one group touches a few of that group's keys only.
        let _ = a.mls.encrypt(&mut g1, &a.id, b"x").unwrap();
        let (puts, dels) = a.mls.provider.take_changes();
        assert!(!puts.is_empty() && puts.len() < first.len());
        assert!(dels.is_empty());

        // Rows loaded from disk rebuild the same state, with nothing to save.
        let mut rows = first;
        for (k, v) in puts {
            rows.retain(|(rk, _)| *rk != k);
            rows.push((k, v));
        }
        let again = Mls::new(UmbraMlsProvider::from_rows(rows));
        assert!(again.provider.take_changes().0.is_empty());
        assert_eq!(again.load_group(b"g1").unwrap().unwrap().epoch(), g1.epoch());

        // Deleting a group reports its keys as deletions.
        a.mls.delete_group(b"g2").unwrap();
        let (_, dels) = a.mls.provider.take_changes();
        assert!(!dels.is_empty());

        // A failed save is retried.
        let _ = a.mls.encrypt(&mut g1, &a.id, b"y").unwrap();
        let (puts, dels) = a.mls.provider.take_changes();
        let n = puts.len();
        a.mls.provider.put_back(puts, dels);
        assert_eq!(a.mls.provider.take_changes().0.len(), n);
    }

    #[test]
    fn a_welcome_can_leave_the_tree_out() {
        let (a, b, c) = (client(), client(), client());
        let mut g = a.mls.create_group(&a.id, &[9; 32]).unwrap();
        let kps = [
            a.mls.parse_key_package(&b.mls.key_package(&b.id).unwrap()).unwrap().0,
            a.mls.parse_key_package(&c.mls.key_package(&c.id).unwrap()).unwrap().0,
        ];
        let full = a.mls.add_members(&mut g, &a.id, &kps).unwrap().welcome.unwrap();
        a.mls.clear_pending(&mut g).unwrap();
        let lean = a.mls.add_members_lean(&mut g, &a.id, &kps).unwrap().welcome.unwrap();
        a.mls.merge_pending(&mut g).unwrap();
        assert!(lean.len() + 5000 < full.len(), "{} vs {}", lean.len(), full.len());
        let tree = a.mls.export_tree(&g).unwrap();
        let gb = b.mls.join_with_tree(&lean, &[9; 32], &tree).unwrap();
        assert_eq!(b.mls.member_ids(&gb).len(), 3);
        assert_eq!(b.mls.epoch(&gb), a.mls.epoch(&g));
        // Another group's tree does not pass for this one.
        let other = a.mls.create_group(&a.id, &[8; 32]).unwrap();
        assert!(c.mls.join_with_tree(&lean, &[9; 32], &a.mls.export_tree(&other).unwrap()).is_err());
    }

    #[test]
    fn unused_key_packages_can_be_discarded() {
        let a = client();
        let base = a.mls.provider.size();
        let kp = a.mls.key_package(&a.id).unwrap();
        assert!(a.mls.provider.size() > base);
        a.mls.discard_key_package(&kp).unwrap();
        assert_eq!(a.mls.provider.size(), base);
        // Discarding again is harmless.
        a.mls.discard_key_package(&kp).unwrap();

        // A KeyPackage that was used to join is left alone: its leaf key is
        // the one the device now holds in that group.
        let b = client();
        let used = b.mls.key_package(&b.id).unwrap();
        let mut ga = a.mls.create_group(&a.id, b"g").unwrap();
        let out = a.mls.add_members(&mut ga, &a.id, &[a.mls.parse_key_package(&used).unwrap().0]).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        let mut gb = b.mls.join(out.welcome.as_ref().unwrap()).unwrap();
        b.mls.discard_key_package(&used).unwrap();
        let up = a.mls.self_update(&mut ga, &a.id).unwrap();
        a.mls.merge_pending(&mut ga).unwrap();
        assert!(matches!(b.mls.process(&mut gb, &up.commit).unwrap(), Incoming::Commit { .. }));
    }

    #[test]
    fn snapshot_restore() {
        let a = client();
        let mut g = a.mls.create_group(&a.id, b"g").unwrap();
        let _ = a.mls.encrypt(&mut g, &a.id, b"x").unwrap();
        let snap = a.mls.provider.snapshot();
        let restored = Mls::new(UmbraMlsProvider::restore(&snap).unwrap());
        let g2 = restored.load_group(b"g").unwrap().expect("group persisted");
        assert_eq!(g2.epoch(), g.epoch());
    }
}
