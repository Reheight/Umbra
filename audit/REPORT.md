# Umbra clean-room audit and battle test

**Scope:** the whole app on branch `v4` (Rust crates, Tauri shell, Svelte UI)
**Branch with findings, tests and fixes:** `audit/cleanroom`
**Date:** 2026-12-03 to 2026-12-04

This was an internal audit run with Claude Code. It is not a substitute for an external audit by a security firm; the README's "not audited" caveat still applies until one is done.

## Method

The work was split so that the people writing tests never saw the implementation, and the people reading the implementation never saw the tests.

1. **Spec team.** It read only the README, `docs/THREAT_MODEL.md`, `api.rs` and the public signatures, and wrote [`SPEC_CLAIMS.md`](SPEC_CLAIMS.md): 144 testable claims, each naming an attacker, plus the threat model's 30 explicit non-goals. It did not read code bodies, tests or git history.
2. **Attack teams (3).** They wrote black-box tests from the claims and the public API only, one test per claim. These are the `cleanroom_*` test files.
3. **Review teams (2).** They read the implementation without seeing the attack tests and reported defects with file, line and a failure scenario.
4. **Reconciliation.** Each finding counted only once a test reproduced it, or once it was confirmed by reading the code when it cannot be tested (marked "read" below).

   Commit `bd9436a` holds the claims and tests exactly as the attack teams wrote them, failures included. Every fix after it is one commit, and its test fails on `bd9436a` and passes after.

`cargo-fuzz` and a nightly toolchain were not installed. Instead, every public decoder ran 20,000 proptest cases of random and mutated bytes under a counting allocator: no panic, and no allocation over 16 MiB. A real coverage-guided fuzz run is still worth doing (see Open items).

## Test files added

| Crate | Clean-room tests (from claims only) | Review tests (from code reading) |
|---|---|---|
| umbra-core | `cleanroom_engine.rs` (55), `cleanroom_ui.rs` (8) | `audit_review.rs` |
| umbra-ledger | `cleanroom_ledger.rs` (38) | `audit_review.rs` |
| umbra-crypto | `cleanroom_crypto.rs` (26) | `audit_review.rs` |
| umbra-store | `cleanroom_store.rs` (21) | `audit_review.rs` |
| umbra-proto | `cleanroom_parse.rs` (19) | — |
| umbra-relay | `cleanroom_relay.rs` (24) | `audit_review.rs` |
| umbra-net | `cleanroom_hop.rs` (20) | `audit_review.rs` |

## Summary

| Severity | Found | Fixed on this branch | Partly fixed, accepted or needing a decision | Open |
|---|---|---|---|---|
| High | 12 | 12 | 0 | 0 |
| Medium | 20 | 18 | 1 (M20) | 1 (M18) |
| Low | 21 | 10 | 2 (L11, L19 accepted) | 9 |

Sources: **CR** = a clean-room test failed (spec-driven, no code read); **RV** = found by reading the code; **CR+RV** = found independently by both, which is the strongest evidence. "read" means confirmed by reading code, with no automated test.

The baseline (`scripts/check.ps1` on `v4`) was green. So every finding below got past the project's own tests, clippy and svelte-check.

## Findings

### High

| ID | Finding | Source | Reproduced by | Fix |
|---|---|---|---|---|
| H1 | A former owner could take a community back. `adopt_bundle` replaced the ledger with any verifying snapshot that was further on, even one whose spine left out the owner's own `TransferOwnership`. Every member adopted the forged state: owner, bans, roles. | RV (B-01) | `umbra-core audit_review::b01_former_owner_cannot_roll_back_with_forged_snapshot` | `7f16da0` (adopt only a spine that extends ours), `231a595` (lamport overflow) |
| H2 | A moderator with server-wide Manage Channels could grant themselves View on a private channel they were denied, and so receive its MLS keys. Overwrite and move checks used server-wide permissions, and self-targeted overwrites skipped the rank check. | RV (B-03) | `umbra-ledger audit_review::b03_*` (3 tests) | `237bb16` |
| H3 | A plain member's standalone MLS Remove or Add proposal was stored unchecked. The next commit by anyone, including the owner's automatic key rotation, carried it under that committer's authority, so a member could remove others. A forged Add also forked the committer for good. | RV (A-01) | `umbra-crypto audit_review::a01_*` | `b7d8873` |
| H4 | Onion circuit keys came from the client's CREATE alone. A replayed CREATE rebuilt the circuit with identical keys and counters: keystream reuse, AEAD nonce reuse and a replay of the exit request. | RV (A-02) | `umbra-net audit_review::a02_replayed_create_is_refused`, `umbra-crypto audit_review` (handshake) | `788f053` (replay cache), `2063a54` (hop nonce in the handshake; **wire change**, approved) |
| H5 | Hop exit nodes connected to the member's own loopback and LAN (`127.0.0.1`, `localhost`, `192.168.x`, DNS rebinding). Exits came from community relay lists, so an admin or invite link could reach members' local services through their node. | CR+RV (C-HOP-05, B-02) | `cleanroom_hop::c_hop_05_exit_refuses_loopback_and_rebinding_names` | `4022be8` |
| H6 | Blocklist URLs set by a moderator were fetched by every member, including from `127.0.0.1` and the LAN (GET SSRF). | CR (C-NET-03, both attack teams) | `cleanroom_engine::c_net_03_*`, `cleanroom_ui::c_net_03_*` | `5367859`, `f954fec` (ledger) |
| H7 | A malicious relay could make clients work forever: `pow_bits: 64` in `/v1/info` was solved without a cap. | CR (C-NET-01) | `cleanroom_hop::c_net_01_hostile_pow_bits_bounded` | `80d5214` |
| H8 | A malicious relay could make clients allocate gigabytes: response bodies were read with no limit. | CR+RV (C-NET-01, B-15) | `cleanroom_hop::c_net_01_hostile_fetch_body_bounded` | `245ba2c` |
| H9 | One relay fetch could build about 4 GiB (2000 × 2 MiB blobs) in memory while holding the DB lock. | RV (A-03) | `umbra-relay audit_review::a03_*` | `d4c01b0` |
| H10 | Relay proof of work cost the same for 1 byte and 2 MiB and wasn't bound to a relay or a time, so storage could be flooded cheaply. The standalone relay defaulted to in-memory storage with no cap. A taken-down blob could be posted again. | RV (A-04) | `umbra-relay audit_review::a04_*` | `3cbc9dc` (cap, tombstones), `ba1ef60` (size-scaled, relay- and time-bound stamps with a replay cache; **wire change**, approved) |
| H11 | The v4 ledger could fork an honest device. When the owner checkpointed on one device while another of their devices transferred ownership, the checkpointing device never reached the state everyone else had. | CR (C-LEDGER-06 proptest) | `cleanroom_ledger::c_ledger_06_convergence_v4` (saved seed) | `5fdc9fe` (a place is settled once a checkpoint after it is followed by another; a final rival beats a lower non-final one). Its test is `umbra-ledger audit_review::c06_*`. 2,000 proptest cases each for v3 and v4 then ran clean |
| H12 | The TURN relay forwarded datagrams to loopback, the host's LAN and reserved ranges, and one credential request could be replayed for unlimited credentials. | CR+RV (C-RELAY-08, A-08) | `cleanroom_relay::c_relay_08_*`, `audit_review::a08a_*` | `3229c2d` |

### Medium

| ID | Finding | Source | Reproduced by | Fix |
|---|---|---|---|---|
| M1 | A DM wasn't limited to two people. Either side could admit a third or fourth member, and the opener kept full owner powers (roles, rename, overwrites that silence the peer). A third MLS leaf forced into a DM stayed there. `message_member`/`add_friend` could reuse a DM someone had only been written into. | CR+RV (C-DM-03, B-04, B-12) | `cleanroom_ledger::c_dm_03_*`, `cleanroom_engine::c_dm_03_*`, `umbra-core audit_review::b05_*`, `c_dm_03_forced_third_leaf_*` | `3956c03`, `03d87ac`, `0fd917a` |
| M2 | Blocking wasn't enforced in the core, despite the README: messages, reactions and call signals from a blocked member reached the core and its events. | CR (C-DM-04) | `cleanroom_engine::c_dm_04_*` (amended to the owner's "flag, don't drop" decision) | `d5786e4` |
| M3 | Changing the passphrase, dropping or requiring the hardware key, adding an unlock method and exporting a backup (which carries the root secret) needed no current passphrase. An unlocked session could lock out the owner, add passwordless unlock, or take everything away. | CR+RV (C-STORE-05, A-06) | `cleanroom_store::c_store_05_*` (3), `umbra-store audit_review::a06_*`, `umbra-core audit_review::a06_*` | `eff281c`, `d43793a` (UI prompts) |
| M4 | Deleting the `key_slots` rows made the next open succeed under any passphrase, with a fresh data key. | CR (C-STORE-03) | `cleanroom_store::c_store_03_deleted_slots_fail_closed` | `1893846` |
| M5 | Hostile Argon2 parameters in a slot (`t_cost = u32::MAX`) hung the unlock forever. | CR (C-STORE-06) | `cleanroom_store::c_store_06_*` | `1ccf44d` |
| M6 | Timeouts had no cap at the ledger (`u64::MAX` = a permanent ban), and community icons could be SVG or HTML. The checks lived only in the sending client. | CR (C-LEDGER-15, two teams) | `cleanroom_ledger::c_ledger_15_ledger_validates_content`, `cleanroom_engine::c_ledger_15a_*` | `30e31d2` |
| M7 | No length caps in the ledger: one op could put 1 MiB names, rules or reasons into every member's state and every checkpoint. Relay and blocklist lists accepted any scheme (`file:`, `javascript:`). | CR (C-PARSE-08, C-NET-02, C-DM-09) | `cleanroom_ledger::c_ledger_15_extra_caps_*`, `cleanroom_engine::c_net_02_*`, `c_dm_09b_*` | `f954fec`, `8390ae6` |
| M8 | Call offers carried the device's LAN address in the SDP `c=` line. | CR (C-CALL-01) | `cleanroom_engine::c_call_01_*` | `4a02cea` |
| M9 | A timed-out member still got call keys and TURN credentials. | CR (C-CALL-05) | `cleanroom_engine::c_call_05b/c` | `9315e6d` |
| M10 | One member's `LedgerSync{heads: []}` made every member re-broadcast its whole ledger (amplification). | RV (B-06) | `umbra-core audit_review::b06_*` | `c5ff7f1` |
| M11 | A routing secret planted before a removal outlived the removal. Worse than reported: a far-future secret made everyone post to an unwatched mailbox, taking the community offline. | RV (B-07) | `umbra-core audit_review::b07_*` | `ea9ad35` |
| M12 | A relay's node directory let LAN or loopback callers list any address (loopback, cloud metadata IPs, third parties) with no reachability probe. | CR+RV (C-RELAY-07, A-14) | `cleanroom_relay::c_relay_07_*` | `e28afb1` |
| M13 | One WebSocket client that stopped reading pinned up to about 8 GiB in the relay's broadcast ring. | RV (A-07) | `umbra-relay audit_review::a07_*` | `810a4ee` |
| M14 | A Welcome refused for a bad member binding still left the group in storage, so a later honest Welcome for the same group failed. | RV (A-05) | `umbra-crypto audit_review::a05_*` | `60e083f` |
| M15 | Circuits ignored the session guard node, exposing the client's IP to many first hops. | CR (C-HOP-09) | `cleanroom_hop::c_hop_09_*` (2) | `d208ad1` |
| M16 | The "Private" notification mode was left to the webview: Rust showed whatever title and body it was given. | manual check (C-SHELL-10) | `system::tests::private_notifications_never_carry_content` | `3df476c` |
| M17 | Relay settings (scope, UPnP, takedown) could be changed while the profile was locked. | RV (A-10) | `relay_host::tests::relay_changes_need_an_unlocked_profile` | `6c72963` |
| M18 | A revoked linked device can link itself again: the self-sync mailbox key comes from the root secret, which it still holds. | RV (B-05) | read | **Open**: needs a key held only by still-linked devices (redesign) |
| M19 | A non-viewer with a modified client could found a private channel's MLS group before the owner did. | RV (B-14) | read (no hook can drive it) | `7c62354` |
| M20 | Message `lamport`, `ts` and `channel` are plaintext columns not bound to the sealed row, so someone with disk access can reorder or move local history undetected. | CR+RV (C-STORE-08, A-09) | `cleanroom_store::c_store_08_reordered_metadata_is_detected` (still fails; marked `#[ignore]` until the migration) | **Partly**: documented as intentional in the crate. Binding them needs a storage-format migration |

### Low

| ID | Finding | Source | Fix |
|---|---|---|---|
| L1 | An empty `admin_token` accepted `Authorization: Bearer ` for takedowns. | CR (C-RELAY-02) | `fe27761` |
| L2 | Fetch returned blobs past their TTL until gc ran. | CR (C-RELAY-04) | `1b31309` |
| L3 | `::ffff:a.b.c.d` node addresses dodged the one-node-per-/24 path rule. | CR (C-HOP-04) | `983cee4` |
| L4 | A panic in the takedown log line when an ID was padded with multibyte whitespace (while holding a mutex). | RV (A-11) | `d667470` |
| L5 | A low moderator could ban a departed higher-ranked admin. | RV (B-09) | `400f1d4` (owner-only for departed members) |
| L6 | Editing @everyone could grant bits the editor lacks (`upgrade_legacy` ran after the check). | RV (B-10) | `7953bfb` |
| L7 | A timed-out member could still admit people with an existing invite. | RV (B-11) | `2df2b0b` |
| L8 | CSP lacked `base-uri`, `form-action` and `frame-ancestors`. | manual check (C-SHELL-01) | `ce78c7e` |
| L9 | Secrets not zeroized: the persona inbox secret, and the clipboard's UTF-16 copy of the recovery phrase (leaked unzeroed on failure). | RV (A-15) | `f83433d` |
| L10 | A ledger op at lamport `u64::MAX` overflowed the clock (debug panic, release wrap). | RV (B-01) | `231a595` |
| L11 | The ledger accepts ops dated near `u64::MAX`. The engine drops ops more than an hour ahead, so this can't be reached through the network. | CR (C-LEDGER-20) | **Accepted**: engine-only by design. The test is kept, marked `#[ignore]` with the reason |
| L12 | Backfill can bring back a message its author retracted (the retraction proof is optional). | RV (B-08) | **Open**: needs replicated author tombstones |
| L13 | Permissions above 2^53 (ADMIN, bit 62) lose precision in the UI's JS numbers. | RV (B-13) | **Open**: needs perms sent as strings or BigInt in the UI |
| L14 | `/metrics` and `/v1/info` are unauthenticated and show live client and call counts. | RV (A-12) | **Open** |
| L15 | SFU slots can be held by never-connecting clients, and the room counts lag. | RV (A-13) | **Open** |
| L16 | `HybridSigningKey::sign` panics on a context over 242 bytes. All contexts are constants today. | RV (A-16) | **Open** (informational) |
| L17 | Node descriptors publish per-relay exit hashes, so an admin who adds a unique relay URL learns members' IPs from the public directory. | RV (B-02b) | **Open**: needs a coarse exit flag or a public relay list (design) |
| L18 | Re-auth checks don't count towards the unlock throttle, so an unlocked session can guess the passphrase at Argon2 speed. | found while fixing M3 | **Open** |
| L19 | A DM's relay list can no longer be changed (DMs take no actions), so a DM opened by a device that later moves its public relay keeps the old relays. | side effect of M1 | **Accepted** (owner's decision): DMs stay closed to every action, `SetRelays` included |
| L20 | Through a SOCKS proxy the proxy resolves names, so blocklist and exit checks see only the URL. A local non-Tor proxy could still reach the LAN. | found while fixing H6 | **Open** |
| L21 | Clients don't filter internal addresses out of the downloaded node directory before dialling a first hop. | found while fixing H5 | **Open** |

## Verification

Run on a clean worktree of `audit/cleanroom` (no uncommitted changes), with its own build directory:

- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace`: green. The exception is one pre-existing flaky test, below.
  - On the baseline `bd9436a`, 30 clean-room tests failed. All of them now pass except two kept on purpose, both marked `#[ignore]` with the reason (they still run with `--ignored`):
    - `c_ledger_20`, accepted as L11.
    - `c_store_08_reordered_metadata_is_detected`, M20, which needs a storage migration.
  - `c_dm_04` was amended to the owner's "flag, don't drop" decision.
- `cargo audit`: no vulnerabilities (see Dependencies).
- `svelte-check`: 0 errors, 0 warnings.
- UI changes were checked in the `umbra-ui` preview with the mock backend: the re-auth fields for sign-in methods, passphrase change and backup export.

**A test race this branch exposed.** `umbra-core tests/private.rs` started failing about one run in three after the proof-of-work change (`ba1ef60`, found by bisect). The relay refused no stamp. The cause was a race in the test, and the product behaves correctly:
- A newly added member can join a channel group from the Welcome before the adding device has seen its own commit come back.
- Until then, that device still encrypts at the old epoch, which the new member was never part of.
- Slightly different relay timings made the race common.

Fix: `be8507c` makes the new member post first and waits until the adder reads it. 10 of 10 runs now pass.

**Pre-existing flaky test.** `cleanroom_engine::c_dm_14_pushed_out_device_told_and_members_see_rejoined` fails with "INCONCLUSIVE: the takeover did not happen" in roughly 1 run in 4. It failed 2 of 8 runs on the baseline `bd9436a` and 1 of 5 on this branch. Each run either passes in about 3 seconds or hangs the full 60, so it is probably a liveness race in the rejoin path rather than slowness (Open items).

## Dependencies

`cargo audit` reports no vulnerabilities. It does report seven unmaintained crates (chrono, paste, pin-utils, proc-macro-error2, zbus_names, zvariant, zvariant_derive), all transitive through Tauri or the D-Bus stack, and one yanked version (pin-project-lite 0.2.18). Run `cargo update -p pin-project-lite`.

## Claims verified

Of the 144 claims, the attack teams covered 120 with tests. The rest were skipped, with reasons recorded in the test files. These areas held up under attack:
- **Hybrid signatures:** both halves are required, contexts are domain-separated, and IDs bind both keys.
- **AEAD and the store:** random nonces, rows that can't be swapped or moved, and no plaintext on disk.
- **Parsers:** 20,000 cases each, as described under Method.
- **Markdown and HTML sanitizing:** 35 obfuscated `javascript:` and `data:` variants were all neutralized, raw HTML is escaped and nothing loads remotely.
- **Ledger:**
  - Forged or replayed ops are refused, and so are ops from another community.
  - Role hierarchy and bans hold.
  - Op order doesn't matter in v3.
  - Tampered snapshots are refused.
- **Friend requests and DM invites:**
  - Forged requests are refused, and invites can't be replayed to another recipient.
  - Closing a DM sends nothing.
  - Declined requests can't be replayed.
  - Rejoining can't push the owner out.
- **Backfill:** tampered history is refused, and private channels aren't served to non-viewers.
- **Backups and device links:** backups fail closed, and link codes are single-use.
- **Updater:** signature required, no downgrade.
- **Debug hooks:** none are reachable from Tauri commands.

## Wire and storage compatibility

- **Onion handshake (`2063a54`):** a hop now returns its own nonce in CREATED, and the keys mix it in. Hop nodes on older builds can't build circuits with new clients, and the other way round.
- **Proof of work (`ba1ef60`):**
  - Stamps are version 2: `SHA3("umbra-pow-v2", tag, relay_id, minute, H(body), nonce)`, sent as `x-umbra-pow: <minute>:<nonce>`.
  - `/v1/info` advertises `pow_version`, `pow_id` and `time`.
  - Old clients can't write to new relays (428), and new clients refuse to write to old relays. Reads and subscriptions still work both ways.
  - Writes need the client's clock within ±10 minutes of the relay's; clients correct the skew from `time`.
  - A 2 MiB chunk now costs about 2^9 to 2^10 times a short message.
  - When the replay cache is full (250,000 stamps) the relay answers 503. Someone with enough CPU could hold that for up to about 20 minutes.
- **Onion forward secrecy:** the hop nonce stops replays but isn't an ephemeral key exchange. Recorded traffic to a hop is readable if that hop's onion key is later stolen. Onion keys are fresh each time a node starts, which limits this. An ephemeral X25519 share is follow-up work.
- **Ledger rules (`30e31d2`, `f954fec`, `3956c03`, `400f1d4`, `7953bfb`, `2df2b0b`, `237bb16`):** these are deterministic, so honest new peers agree with each other. Peers on older builds still accept the ops new peers refuse; a mixed community diverges only if someone authors such an op, which honest clients never do.
- **Tauri commands:** `change_passphrase`, `enroll_method` and `export_backup` gained a current-passphrase argument. The UI in this branch passes it.
- **Storage:** nothing changed format. Stores written by `v4` still open.

## Open items

1. **M18, revoked devices:** design key rotation for the self-sync mailbox on unlink.
2. **M20, A-09:** bind `channel`, `lamport` and `ts` into the row AAD with a store migration.
3. **L12 to L21** as listed above.
4. **Coverage-guided fuzzing:** run `cargo fuzz` (needs nightly) on the three existing targets. Proptest is not a substitute.
5. **External review:** have the PQ handshake change and the new PoW stamp reviewed externally before release.
6. **Ledger fork choice (H11):** the fix changes one case: a "final" checkpoint candidate now beats a lower non-final rival. One case is still out of reach: the owner's two devices each building two checkpoints on different branches while cut off from each other. Neither device keeps enough history to switch.
7. **Onion forward secrecy:** add an ephemeral X25519 share to the hop handshake.
8. **Rejoin takeover flake:** find out why `c_dm_14` sometimes never completes a rejoin takeover (1 run in 4, baseline included). If the cause is in the engine, a real device could stay locked out of a seat it may take over.
