//! # umbra-ledger
//!
//! Every community has an append-only **DAG of signed operations**: role
//! changes, bans, channel and permission edits, ownership and policy. Each op names its
//! parent hashes and carries a Lamport clock. Every client folds the ops in the
//! same order, sorted by `(lamport, hash)`, which is a valid topological order.
//! Each op is checked against the state at that point, so every honest client
//! reaches the **same state** whatever order the ops arrived in.
//!
//! There is no token, miner or fee. The ledger replicates inside the
//! community's MLS group, so outsiders and relays never see governance
//! activity. Integrity comes from the hybrid (Ed25519 + ML-DSA-65) signatures
//! and the pinned genesis hash in the invite.

mod ledger;
mod ops;
mod state;

pub use ledger::{Founding, InsertOutcome, Ledger, LedgerError, Snapshot};
pub use ops::*;
pub use state::*;

pub type MemberId = [u8; 32];
pub type OpHash = [u8; 32];
pub type ChannelId = [u8; 16];
pub type RoleId = [u8; 16];
pub type CategoryId = [u8; 16];
pub type MessageId = [u8; 16];

/// ID of the implicit role every member has.
pub const EVERYONE_ROLE: RoleId = [0; 16];
/// ID of the role v1/v2 genesis gave the founder. v3 genesis does not create
/// it: the founder is the owner instead.
pub const FOUNDER_ROLE: RoleId = [0xff; 16];
