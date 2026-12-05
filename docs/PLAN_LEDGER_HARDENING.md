# Plan: ledger poisoning, abandoned communities, and signed grants

Status: implemented, 2026-12-04. See "Implementation status" at the end for what was built, where it differs from the plan, and what is left.

This plan covers:

- what happens when most of a community's trusted relays go offline;
- what happens when someone poisons the ledger during that time;
- what happens when a forked community keeps growing and the original team then returns;
- how to protect a community whose owner and moderators never come back, where the last active member invited bad actors.

It starts with tests that pin down how things behave today, then adds fixes in order of how much they reduce risk.

---

## 1. How authority works today

- **Relays have no authority over the ledger.** They store and forward ciphertext and never sign ops. Every client rebuilds the ledger from signed ops and enforces permissions itself. The first relay in the list is the *sequencer*: it orders MLS commits. A hostile sequencer can delay or censor commits, or split the group into two versions. It cannot forge anything. Members' beacons detect a split group (`engine/v4.rs` `on_beacon`).
- **Ordinary ops merge.** Ops from both sides of a split are combined into one DAG. Within an interval, an op that takes authority away is applied before anything its target did at the same time (restriction-first, `ledger.rs` `restriction_first`). Headcount and how many ops each side made never decide anything.
- **Spine ops are owner-only.** The upgrade, checkpoints and ownership transfer form the spine. Between two rival spines:
  - a spine that has reached two checkpoints wins (`is_final`);
  - otherwise the *further on* spine is adopted, meaning the higher tip lamport (`adopt_bundle`), but only if it extends our own spine (`extends`).
- **History for new members is off by default** (`history_for_new_members: false`).

## 2. Findings

| # | Finding | Where | Status |
|---|---|---|---|
| F1 | A hostile sequencer can delay, censor or fork MLS commits. It cannot forge them, and forks are detected by beacons. | `conv.rs` `sequencer`, `v4.rs` `on_beacon` | Confirmed in code |
| F2 | Two spines signed by the same owner key (a stolen key, or two owner devices on either side of a split): the busier side builds up a higher lamport and wins, unless the other side is already final. | `ledger.rs` `resolve`/`is_final`, `v4.rs` `adopt_bundle` | Confirmed in code; user-facing notice not yet checked |
| F3 | `@everyone` holds `INVITE` by default. An invite can allow up to 1000 uses and last up to 30 days. | `ops.rs` `default_everyone`, `engine.rs` `create_invite` | Confirmed |
| F4 | **Backdating:** a member can build a `Join` on old parents with a timestamp from before the invite expired, and so use an expired invite. Only an owner checkpoint (which voids ops beside the spine) limits this. Once the owner is gone, nothing does. | `ledger.rs` `add_ready` (only checks `ts >= parents`), `state.rs` `Join` | Inferred; test L9 checks it |
| F5 | The invite secret sits in plaintext inside `CreateInvite`, so every member can see and use every invite. | `ops.rs` `CreateInvite { secret }` | Confirmed |
| F6 | `LedgerPull.tip_lamport` is unsigned, so any member can claim a large value and trigger pulls. Pulls are rate-limited by `PULL_GAP_MS`. | `v4.rs` `on_ledger_pull` | Confirmed; impact limited |
| F7 | Any holder of `MANAGE_COMMUNITY` can repoint `SetRelays` while the moderators are away, and nobody is told. | `ops.rs` `SetRelays` | Confirmed in code; UX not yet checked |
| F8 | There is no owner succession. A community whose owner is gone can never checkpoint, transfer ownership or upgrade again. | `ops.rs` spine kinds | Confirmed |
| F9 | When a rival spine takes over, `write_again` re-authors the local user's lost ops against the new state. They may be rejected without anyone being told. | `v4.rs` `adopt_bundle` | Test E7 checks it |
| F10 | When a moderator's ban runs concurrently with a fork that admitted new members, the newcomers' joins are rejected, which unwinds the fork's growth. What those users see is unknown. | restriction-first fold | Test E6b checks it |

---

## 3. Workstreams

Dependencies: WS0 → WS1 → (WS2 ∥ WS3) → WS4 → WS5 → WS6. WS7 can run at any time after WS1.

The protocol changes in WS3–WS6 ship together as **protocol v5**, through one `Upgrade { proto: 5 }`, so communities upgrade once.

### WS0: test harness

- `crates/umbra-core/tests/common/relays.rs`:
  - `RelayHandle { url, db_path, stop(), restart() }`. A restarted relay comes back on the same port with its old data.
  - `HostileRelay`, an axum layer in front of a real relay, with policies `DropAll`, `DropFrom(mailbox)`, `Replay`, `Reorder`, `Delay`, `Withhold(fraction)` and `Fork(two groups see different commit orders)`.
- New debug hooks in `engine/debug.rs`:
  - `debug_inject_ops` sends raw signed ops past `author_checked`;
  - `debug_ledger_pull` sends a pull with forged heads, tip or lamport;
  - `debug_send_bundle` sends a hand-built `JoinBundle`;
  - `debug_partition` makes a client use only some relays;
  - `debug_author_on(parents, ts)` builds an op on chosen parents, for the backdating tests.
- `crates/umbra-ledger/tests/poisoning.rs` fixtures: `Net { keys, ledgers }` builds DAGs directly, with no network.

### WS1: test current behaviour

Tests that exercise a finding first assert **today's** behaviour and carry a `// FINDING Fx` comment. Each one is flipped to the fixed behaviour in the workstream that fixes it.

**Ledger level** (fast, in CI):
- **L1 Forged and malformed ops:** bad signature, wrong community, wrong genesis, wrong lamport, a timestamp below a parent's, `u64::MAX`, a second root. Each is refused with the matching error and the state hash is unchanged.
- **L2 Pending flood:** one deliverer is capped at `MAX_PENDING_EACH`, and an honest deliverer still gets through.
- **L3 Split, no owner:** a rogue admin makes N ∈ {10, 1k, 10k} ops. The merge result doesn't depend on delivery order or on N. A ban made during the split cuts off the rogue's later ops.
- **L4 The moderators return after the fact:** a ban authored after seeing the fork leaves the fork's history standing.
- **L5 Admissions on the fork:** list exactly which newcomers, and which of their ops, are rejected under a concurrent revocation (F10).
- **L6 Rival owner spines:** check which side wins on finality versus "further on", what gets voided, and that every replica converges (F2).
- **L7 A former owner's spine that skips their handover is refused.**
- **L8 Rebase boundary:** a pruned replica and a full replica agree.
- **L9 Backdated join through an expired invite** (F4).
- **P1 Proptest:** random splits, actions and delivery orders. States are identical, and no op is applied without the permission at its fold position.

**End to end** (3 or 5 relays; an owner, 2 moderators, the rogue member Mallory, 4 members; `#[ignore]` unless `UMBRA_SLOW=1`):
- **E1:** 2 of 3 relays down, the sequencer among them. Messages still flow, commits stall, and the group doesn't fork.
- **E2:** the remaining relay is hostile, tested with each policy. Nothing forged is accepted, replays are deduplicated, withheld data is recovered, and a split raises the alarm.
- **E3:** Mallory repoints `SetRelays` while the moderators are offline (F7).
- **E4:** a forged `tip_lamport` and a stale bundle. Nothing is adopted and resource use stays bounded (F6).
- **E5:** the fork grows: Mallory, as admin, bans a moderator, makes roles and creates an invite, and 20 newcomers join and chat.
- **E6:** the old relays and team return. (a) The moderators did nothing while away. (b) A moderator's ban ran during the split (F10).
- **E7:** a second device holding the owner key checkpoints twice on the fork, then the original owner returns (F2, F9).
- **E8:** E5 and E6 on a v3 community (`debug_create_old_community`).
- **E9:** the owner goes silent and the last active member invites 20 bad actors. (a) A moderator returns. (b) Nobody returns.

**Invariants checked after every E test:**
1. Honest clients converge on the same state hash, MLS epoch and member set.
2. No op is applied without its permission.
3. No op the local user authored is lost without them being told.
4. A relay can only delay, censor, or cause a detectable fork; it can never forge.

### WS2: quick fixes (no protocol change)

1. New communities no longer give `@everyone` the invite permission. The founding screen offers "Members can invite" as a choice, off by default. Existing communities keep their settings.
2. Show a notice when another member's `SetRelays` changes the relay list, with who did it and the old and new lists (F7).
3. Show a clear warning when this client adopts a rival spine or voids its own ops, listing what was lost and whether re-authoring succeeded (F2, F9).
4. Cap `tip_lamport` claims in `LedgerPull` at the claimant's own held heads plus a margin, and ignore anything beyond (F6).
5. Show a clear notice to newcomers whose seat was unwound by a merge (F10).

### WS3: probation and one-step cascade removal (v5)

- **Probation role:** a member admitted through an invite from a non-moderator starts in probation. They can read and post in one welcome channel. They can't invite, attach files, read history or see other channels.
- **Ending probation:** a moderator lifts it, or *k* full members vouch. *k* is a community setting.
- **`RemoveLineage { root, since }`:** a single moderator op that removes everyone admitted by `root`, directly or through people `root` admitted, since `since`. The admitter is already recorded as the author of each `Join` op.

### WS4: signed grants and co-signing (v5)

**Grant**, which replaces the shared invite secret (F5) and becomes the general way to hand someone a permission:

```
Grant {
  community, genesis,
  anchor:     latest checkpoint hash   // owner-signed time; ties the grant to this chain
  grantee:    recipient's public key
  perms:      subset of grantor's perms, plus a use limit
  valid_for:  N days after the anchor's ts
  nonce
}
grantor_sig  [+ cosigner_sigs]
-> sealed with X-Wing to the grantee and delivered through the group
```

- **Using a grant:** the grantee signs an `Act { grant }` op.
- **What every client checks:**
  - the anchor is on our spine;
  - the grantor held these permissions at the anchor;
  - the co-signers meet the policy (below);
  - the op's signer is the grantee;
  - `op.ts <= anchor.ts + valid_for`;
  - the use count is not exceeded.
- **Why the anchor matters:** the anchor's time is owner-signed. When the owner stops checkpointing, every grant expires within N days. This closes F4: backdating can't reach past the window.
- **Invite links** carry a grant sealed to whoever opens the link, instead of a secret that every member can see.

**Co-signing as a community security setting**:

```
SecurityPolicy {
  cosign: Off | Required { k },          // default Off; suggested 1 for new communities
  scope:  set of actions that need co-signing
          (default: INVITE grants, role grants, bans, SetRelays, policy changes)
  signers: roles whose holders can co-sign (default: moderators and up)
  fallback: None | WhenTooFewExist | WhenNoneRespond
}
```

- **Tier 1:** co-signers come from `signers`. The grantor doesn't count.
- **Fallback, "any available member"**. A co-signer from the fallback tier must:
  - have joined before the grant's anchor checkpoint (owner-signed time, so it can't be backdated);
  - not be in probation and not be timed out;
  - **not be in the grantor's admission lineage**, meaning the grantor didn't admit them directly or through people the grantor admitted. Without this rule, the last active member could co-sign with a friend they had invited earlier.
- **`WhenTooFewExist`** (strict): the fallback tier is allowed only if the state at the anchor has fewer than *k* eligible tier-1 signers, not counting the grantor. Every client can verify this exactly.
- **`WhenNoneRespond`** (lenient): clients accept a fallback co-signer at any time. The *client* first asks tier-1 signers and escalates to the fallback tier only after a timeout of *T*, a client setting with a default of 24h. A ledger can't know who was online, so this rule is only as strong as "two independent senior members". The settings screen says so.
- **If even the fallback tier can't supply *k* co-signers,** the action is blocked. No single-signature path exists.
- **Changing `SecurityPolicy`** needs the owner, or a co-signature under the *current* policy. A single admin can never weaken it alone.
- **Co-signing UX:** a co-sign request is sealed to each candidate signer, who sees what is being granted and to whom and can approve or decline. The approval travels back sealed as well.

### WS5: automatic checkpoints, succession and the recovery council (v5)

- **Automatic checkpoints:** while the owner's device is online, it checkpoints after a set number of ops or a set time. This limits backdating and keeps grant anchors fresh.
- **Recovery council:** the owner records `SetCouncil { members, k }` as a spine op.
- **`CouncilTransfer { to }`:** a spine op that needs *k* council signatures. It is valid only if the owner signed nothing for *D* days after the council's latest anchor; *D* is a setting, default 30. Council members sign anchors for liveness ("we are still here"), so grants keep working under the council while the owner is gone.
- **Rival spine handling:** a council transfer competes under the existing finality rule. The original owner returning first wins, because they can checkpoint twice.

### WS6: leaving and re-founding

- **"Start a new community from this one":** copies the channel layout, roles and a vetted member list (the people the user selects), and sends them invites. History isn't copied. The old community is marked as replaced on this device.
- This is the last-resort path when nobody with authority is coming back.

### WS7: documentation

- Update `docs/THREAT_MODEL.md` with relays' lack of ledger authority, the fork rules, owner-key compromise, abandoned communities, grants and co-signing, and the limits of `WhenNoneRespond`.

---

## 4. Tests added by the fixes

| Test | Workstream | Checks |
|---|---|---|
| L9 flipped | WS4 | A backdated join fails once its grant's window has passed |
| L10 | WS3 | Probation can't be escaped without vouches or a moderator |
| L11 | WS3 | `RemoveLineage` removes exactly the admission tree |
| L12 | WS4 | A grant on a fork or stale anchor, with the wrong signer, expired, or over its use limit is refused |
| L13 | WS4 | Co-sign: tier 1 works; a fallback signer from the grantor's lineage is refused; a fallback signer who joined after the anchor is refused |
| L14 | WS4 | `WhenTooFewExist` accepts the fallback tier only when tier 1 is too small; `WhenNoneRespond` accepts it at any time |
| L15 | WS4 | A policy downgrade without the owner or a co-signature is refused |
| L16 | WS5 | A council transfer is refused before *D* days and accepted after; a returning owner's two checkpoints win |
| E9 flipped | WS3–5 | The last member's invites stop working N days after the owner goes silent; bad actors stay in probation |
| E10 | WS4 | A co-sign request reaches candidate signers and the fallback tier after a timeout |

---

## 5. Decisions

1. **A concurrent ban during a split** (E6b): admissions made under a grant that was valid at the time **stand**, on protocol 5, when the ban is beside the admission rather than before it. The newcomer starts on probation, and `RemoveLineage` removes them in one step if needed. Protocol 4 keeps unwinding them, with a notice to the newcomer.
2. **A rival spine from the owner key** (E7): **warn after adopting.** The client takes the spine that wins, as before, then says what was voided and whether its own changes could be made again.
3. **Defaults:** grant window 14 days (at most 90), council silence 30 days, 2 vouches, co-signing **off** for new communities.
4. **Upgrading to v5:** owner-initiated only. Communities below v5 show the owner a card suggesting it (Community settings → Security).

## 6. Order of work

1. WS0 + WS1: tests pin down current behaviour; findings are confirmed or ruled out.
2. WS2: quick fixes ship in a normal release.
3. WS3 + WS4: probation, grants and co-signing, behind `PROTO_V5`.
4. WS5: automatic checkpoints and the council.
5. WS6 + WS7.

Each step ends with `scripts/check.ps1` passing.

---

## Implementation status

**Ledger** (`crates/umbra-ledger`): protocol 5 (`PROTO_V5`, now `PROTO_MAX`) with `Admit`/`Claim` ops carrying signed grants, `Cosigned`, `CouncilAnchor`, and the spine ops `SetCouncil` and `CouncilTransfer`; actions `SetSecurity`, `Vouch`, `EndProbation`, `RemoveLineage`. v5 state lives beside the v4 state (`State::v5`) and enters the digest and snapshots only on v5 ledgers, so v4 checkpoints hash as before. Checkpoints record anchors (at most one per 6 hours). Tests: `tests/poisoning.rs` (L1–L9, P1; L3 at 1k and 10k ops under `UMBRA_SLOW`) and `tests/grants.rs` (L9 flipped, L10–L16, E6b at ledger level, snapshot round trip).

**Engine** (`crates/umbra-core`): new communities start on v5, and `@everyone` may invite only if the founder says so. Invites in v5 are grants (`engine/v5.rs`); co-sign requests and answers, the council's daily check-ins, the fallback after 24 hours, council transfer and re-founding are there too. WS2 notices: relay list changed by another member, rival history adopted or own changes voided (with how many were made again), seat unwound by a merge; lead claims beyond the claimant's backing are ignored. Debug hooks: `debug_inject_ops`, `debug_ledger_pull`, `debug_send_bundle`, `debug_partition`, `debug_author_on`. End-to-end: `tests/common/relays.rs` (restartable relays; policies `DropAll`, `DropFrom`, `Replay`, `Delay`, `Withhold`) and `tests/ledger_e2e.rs` (E1, E2 in part, E3, E4, E6a/b, E10; `UMBRA_SLOW=1 cargo test -p umbra-core --test ledger_e2e -- --ignored`).

**App:** founding toggle "Members can invite" (off by default); Community settings → Security (v5 card for the owner, co-sign requests to approve or decline, co-signing, probation and time limits, recovery council, start a new community from this one); probation badges and Vouch / End probation / Remove everyone they let in on member cards; "waiting for co-signers" on invites. Commands `answer_cosign`, `set_council`, `council_transfer`, `refound_community` in the desktop shell and the web edition.

**Where it differs from the plan:**

- Grants are not sealed to one grantee. An invite grant is for whoever holds the link (`Grantee::Anyone`); its secret stays on the inviter's device, which admits the joiner, so the link works while that device is online. Role grants can name a member.
- Automatic checkpoints: as before after enough ops or a quiet spell, and on protocol 5 also every 12 hours while the owner is online, so grants keep working in a quiet community.
- Co-sign requests and answers travel inside the community's MLS group, not sealed to each signer: every member's device sees who asked whom to co-sign what.
- Pending grants and co-sign requests are stored on the device that made them, not synced to the user's other devices.
- Ledger level: two final rival owner spines stay split in the ledger (F2); the engine reconciles them by taking the one further on that carries on from its own.

**Not done:**

- `HostileRelay` policies `Reorder` and `Fork`; E2 is covered for replay and withholding only.
- E5, E7, E8 and E9 as end-to-end tests. Their ledger-level counterparts are L5–L7, L9 flipped and L16; E9 needs days of owner silence, which only the ledger tests can simulate.
- Inside a grant's window, the user of a grant can still pick the time they claim (THREAT_MODEL.md, "Backdating").

