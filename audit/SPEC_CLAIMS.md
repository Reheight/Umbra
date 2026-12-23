# Umbra: specification claims for the clean-room audit

Written by the spec team from README.md, docs/THREAT_MODEL.md (TM), crates/umbra-core/src/api.rs, public
signatures (`pub fn/struct/enum/...` lines only), Tauri command names, tauri.conf.json, and the
capability/config JSON beside it. No function bodies, tests, fuzz targets or git history were read.

Each claim lists:

- **Attacker.** MP = malicious peer/member (modified client inside the community); MO = malicious owner or
  admin; MR = malicious relay or sequencer; NO = network observer; SD = stolen disk or backup file;
  HC = hostile content (text, images, files or URLs rendered by an honest client); OUT = outsider holding
  an invite, card or link code; LD = linked or stolen device; LOC = local process or someone at the desk.
- **Source.** The document and section, or "implied" (implied by the design: any secure app of this design
  must hold it).
- **Falsify.** A black-box test that would break the claim, and the public API it drives.

The `debug_*` methods on `Core` (`debug_send_app`, `debug_force_add`, `debug_forged_friend_request`,
`debug_force_remove`, `debug_send_beacon`, `debug_tamper_history`, `debug_key_package`) are the natural way to
play a modified client. Where they don't reach far enough, use the lower crates directly (`Ledger::author`,
`SignedOp::sign`, `RoutingSecret::seal`, `NetHub::post`).

---

## C-CRYPTO: primitives, identities, MLS binding

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-CRYPTO-01 | MP | A hybrid signature is valid only if **both** Ed25519 and ML-DSA-65 halves verify. Swapping either half for another key's valid one, or zeroing it, is rejected. | README Crypto; TM Crypto | `umbra_crypto::sig::HybridSigningKey::sign`; change one half of `HybridSignature`, then `HybridVerifyingKey::verify` must return Err. Repeat through `SignedOp::verify` and `ContactCard::verify`. |
| C-CRYPTO-02 | MP | Signing contexts are domain-separated: a signature made under context A never verifies under context B, so a ledger-op signature can't be replayed as a message, card, leaf binding or DM invite signature. | README Crypto | `sign(ctxA,m)` then `verify(ctxB,m)` for every context string used. Cross-feed a `SignedOp` signature into `Signed::verify`, `LeafBinding::check` and `DmInvitePayload::verify`. |
| C-CRYPTO-03 | MP | `HybridVerifyingKey::id()` binds both public keys. Two keys that share the Ed25519 half but differ in the ML-DSA half get different ids. | implied | Build two `HybridVerifyingKey`s that differ only in the ML-DSA key and compare `id()`. |
| C-CRYPTO-04 | MP/MR | A sealed box (`XWingKeypair::seal/open`) fails to open under the wrong key, the wrong AAD, or with any bit flipped in the KEM ciphertext, nonce or body. | TM Crypto (sealed boxes) | `kem::XWingKeypair::seal`, mutate the `SealedBox`, then `open` must Err without panicking. |
| C-CRYPTO-05 | SD | `SymKey::open` rejects wrong AAD, truncated input (shorter than nonce plus tag) and bit flips, and never panics on short input. | implied | `aead::SymKey::open(aad, &[])`, `open` on 1..40-byte inputs, `open` with swapped AAD. |
| C-CRYPTO-06 | OUT | Personas are unlinkable: `community_persona(c1,false)` and `community_persona(c2,false)` share no public key material, and neither matches `home_persona()`. With `linked=true` they are equal by design. | README Anonymity; How 1 | `RootSecret::community_persona` for 2 ids: compare `Persona::id()`, the card keys and `MlsIdentity::leaf_key`. |
| C-CRYPTO-07 | OUT | The mnemonic round-trips (`from_mnemonic(mnemonic())` gives the same root). A wrong checksum, wrong word count or non-wordlist word is rejected, not silently accepted. | README Accounts | `RootSecret::from_mnemonic` with a 23/25-word phrase, one word swapped, or a bad checksum. |
| C-CRYPTO-08 | MP | Every MLS leaf must carry a `LeafBinding` with a valid hybrid persona signature over the leaf's MLS signature key. A key package whose binding is missing, signed by another persona, or bound to another leaf key is refused. | README Crypto (leaf binding) | `Mls::parse_key_package` with a forged binding; `debug_force_add` such a package, then honest peers must reject the commit or exclude the leaf (`debug_group`). |
| C-CRYPTO-09 | MP | `LeafBinding::member_id()` is derived from the verified persona key, so an attacker can't claim another member's id with their own leaf. | implied | Build a binding with victim id and attacker signature; `check()` must fail. |
| C-CRYPTO-10 | NO/MR | The MLS ciphersuite in use is exactly `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` with `PURE_CIPHERTEXT`. Plaintext (`PublicMessage`) handshake or application messages from a peer are rejected. | README Crypto; TM | Inject a PublicMessage commit or app message via `Mls::process`/relay post; must be dropped. Check the ciphersuite in `Mls::key_package` output. |
| C-CRYPTO-11 | MP | Call keys are per sender and per epoch: `call_key` for sender A differs from sender B and changes on epoch change, and a non-member of a private channel can't derive that channel's key. | README Calls; TM Crypto (media) | `Core::call_key(conv, channel)` on two members and across a commit (`EpochChanged`); `call_key` on a private channel by a non-viewer must Err. |
| C-CRYPTO-12 | NO | `onion::accept` on a malformed or garbage create message returns Err, and `LayerKeys::confirm` from two sides matches only for the correct node key. | README Hops | `onion::create(pk_A)` then `accept(kp_B, ..)`, and feed random bytes to `accept`. |
| C-CRYPTO-13 | NO | `Onion::unwrap`/`Layer::peel` with wrong keys or a tampered cell returns None or "not for me". It never panics and never hands corrupted plaintext up as valid. | README Hops | Flip bits in `Onion::wrap` output, then `unwrap`/`peel`. |
| C-CRYPTO-14 | MP | Hashing uses length-prefixed parts, so `hash(&[b"ab", b"c"]) != hash(&[b"a", b"bc"])`. | README Crypto | `umbra_crypto::hash`. |

## C-LEDGER: signed op DAG and permissions

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-LEDGER-01 | MP | An op whose signature doesn't verify, or whose `author_id` doesn't match the signing key, is rejected by `Ledger::insert`. | README goal 3 | `SignedOp::decode`, mutate a field, `Ledger::insert` must Err or reject. |
| C-LEDGER-02 | MP | A member without the required permission (`Action::required_perm`) can't make any action take effect, for every `Action` variant. | README How 6; TM Malicious member | For each `ActionInput`, author it with a plain member key (`Ledger::author` or a `Core::act` patched client) and check `Ledger::rejection(h)` is Some and `State` is unchanged. |
| C-LEDGER-03 | MP | Nobody can grant a permission they lack: CreateRole/EditRole/SetOverwrite with bits outside the actor's own perms are rejected, Administrator included unless the actor has it. | README How 6 | Member with ManageRoles but not Administrator creates a role with bit 62; `State::perms` of the assignee must not include it. |
| C-LEDGER-04 | MO | Administrators can't act on members or roles at or above their own highest role (kick/ban/timeout/assign/unassign/edit/delete/reorder/nickname). | README How 6; TM non-goals | Admin at rank r targets a member at rank ≥ r; expect reject. Also ReorderRoles that moves a role above the actor's own. |
| C-LEDGER-05 | MO | The owner can't be kicked, banned, timed out or demoted, and only the owner can `TransferOwnership`. | TM non-goals (owner power) | An Admin authors Kick/Ban/Timeout on the owner, or TransferOwnership; reject. |
| C-LEDGER-06 | MP | The state machine is deterministic: the same op set inserted in any order (and via `from_snapshot` vs full replay) gives an identical `State::digest()`. | README How 6, 7 | Shuffle insertion order of ops in two `Ledger`s and compare `state().digest()`. |
| C-LEDGER-07 | MP | Channel permission resolution follows @everyone, then role denies, then role allows, then the member overwrite. A synced channel uses its category's overwrites. | README How 6 | Build state via ops, compare `State::channel_perms` against a reference model for random overwrite sets. |
| C-LEDGER-08 | MP | A kicked, banned or demoted member can't backdate an op (by Lamport/ts/parent choice) so that it is ordered before the restriction. Concurrent ops by the target are void. | README How 7 (v4) | After a Ban, the target authors ops with parents from before the ban and old ts; `Ledger::is_void`/`rejection` must be set and the state unaffected. |
| C-LEDGER-09 | MP | In v4, any op that neither leads up to the latest spine op nor builds on it is void. | README How 7 | Author an op whose parents skip the latest checkpoint; `is_void` must be true. |
| C-LEDGER-10 | MP/MR | A `Snapshot` loaded with `Ledger::from_snapshot(.., verify=true)` is rejected unless its spine chains to the pinned genesis and the checkpoint digest equals the recomputed `State::digest()`. | README How 7, How 3 | Tamper with one field of a snapshot (add a role, change the owner), or splice a snapshot from another community; must Err. |
| C-LEDGER-11 | MP | A checkpoint signed by anyone but the owner (current owner per spine) is rejected, and so is a checkpoint whose digest doesn't match. | README How 7 | `Ledger::checkpoint` with a non-owner key, then insert at a peer. |
| C-LEDGER-12 | MP | Ops for another community (another community id or genesis) are rejected even with a valid signature. | implied | Insert op from ledger A into ledger B. |
| C-LEDGER-13 | MP | Duplicate insertion is idempotent: a replayed op changes nothing and doesn't double-count (invite uses, emoji count). | TM Returning members ("replayed op is a duplicate") | Insert the same `SignedOp` twice and compare the digest. |
| C-LEDGER-14 | MP | Ops with missing parents are held or rejected, never applied out of causal order, and a parent cycle or self-reference can't hang or crash insert. | implied | Craft op whose parent is its own hash or an unknown hash; `insert` must return promptly. |
| C-LEDGER-15 | MP | Ledger-level validation (not only `ActionInput::into_action`) enforces emoji image format and size, the name rule, at most 100 emoji, the icon format, `Policy::valid`, and the timeout cap (28 days). | README Features (emoji); api.rs | Author `Action::AddEmoji` with an SVG/HTML/oversized image, a 101st emoji, `Timeout{until_ts:u64::MAX}`, or an invalid `Policy` directly via `Ledger::author`; must be rejected on peers. |
| C-LEDGER-16 | MP | `Perms` bits outside the defined set (`from_bits_truncate`) can't smuggle permissions, and bit 62 (Administrator) round-trips through JSON without precision loss in the core. | README Known limitations | `Core::act` with `perms = 2^62 + 2^63`, then read `CommunityDto.roles[].perms`. |
| C-LEDGER-17 | MP | Invite max_uses and expiry are enforced by admitting members: a join past max uses, after expiry, or after `revoke_invite` is refused. | TM Join admission | `create_invite(conv,1,1)`, join twice, `revoke_invite`, then `join`. |
| C-LEDGER-18 | MP | A banned member is refused at join, before the rejoin flow, and can't rejoin via another invite. | TM Returning members | Ban, then `Core::join` with a fresh invite. |
| C-LEDGER-19 | MP | `SetGovernance` (unsupported) and voting ops have no effect on state. | api.rs describe | Author `Action::SetGovernance`; state unchanged. |
| C-LEDGER-20 | MP | The timestamps an op claims are clamped: an op with ts far in the future can't extend a timeout, dodge slowmode or make itself sort last forever. | README How 5 (clamped claims) | Author ops with ts = u64::MAX via `Ledger::author(.., now_ms=MAX)`; check ordering/effects on peers. |

## C-MSG: application messages, ordering, backfill

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-MSG-01 | MP | In upgraded communities, a message, edit or retraction whose device signature (`Signed::verify`) fails, or that names another author, is dropped. | README Messaging (signed) | `debug_send_app` with a body claiming another author's id; the victim's `messages()` must not show it. |
| C-MSG-02 | MP | Only the author can edit or retract their message. Others' edits/retractions are ignored (mods use DeleteMessage). | README Messaging; TM | `debug_send_app` Edit targeting another member's message id. |
| C-MSG-03 | MP | Lamport claims are clamped: a message with lamport = u64::MAX or ts in the far future/past doesn't pin itself to the end/top permanently or break later ordering. | README How 5 | `debug_send_app(conv, body, ts=Some(MAX), lamport=Some(MAX))`, then normal messages must still sort after it. |
| C-MSG-04 | MP | Server-side rules are enforced on receipt: a timed-out member, a member lacking SendMessages, sending during slowmode, attachments when the policy forbids them, reactions/edits/pins when disabled. All are dropped by honest clients. | README Features (storage policy, slowmode) | `debug_send_app` in each forbidden situation; `messages()` on a peer. |
| C-MSG-05 | MP | Backfill: the responder can omit but can't invent or alter messages. Every item must verify against the author's signature, and unsigned or tampered items are discarded. | README Messaging; How 9 | `debug_tamper_history(conv,true)` on responder, `request_history` on asker, then compare. |
| C-MSG-06 | MP | Backfill is limited to what the asker may read: no private-channel items they can't view, and no pre-join history when `history_for_new_members=false`. | README How 9 | Asker without view on private channel calls `request_history(conv, privChan)`; and policy false. |
| C-MSG-07 | MP | Private-channel content that arrives through the community-wide group (not the channel's own group) is dropped. | TM Malicious member | `debug_send_app` a Chat with `channel = private id` through the community group; the viewer must not show it. |
| C-MSG-08 | MP | Retention is enforced locally: after `retention_days`, messages and cached files are deleted (no longer returned by `messages`/`search`/`attachment`). | README How 9 | Set policy retention 1 day; age messages (clock); query. |
| C-MSG-09 | MP | Mentions can't be spoofed into `mentions_me` by text that only looks like a mention, and a role mention of a non-mentionable role by someone without the permission doesn't ping. | implied | `send_message` with crafted mention syntax; check `MessageDto.mentions_me`. |

## C-STORE: local storage at rest, unlock

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-STORE-01 | SD | No plaintext message text, names, keys, persona ids, relay URLs or prefs appear in the DB file. | TM Device thief | `Core::create`, send messages, then grep the raw SQLite file for known strings and hex ids. |
| C-STORE-02 | SD | Each value's AAD binds table and row key: copying a ciphertext into another row or key makes `get`/`get_message`/`file_get` fail, not return the moved value. | README Crypto (at rest) | Open the DB with rusqlite, swap two value blobs, reopen with `Store::open`, then `get_raw`. |
| C-STORE-03 | SD | Wrong passphrase → `Store::open` Err; a tampered slot (wrapped key bytes flipped) → Err, never a store opened with a garbage key. | TM Device thief | `Store::open(path,"wrong",..)`; mutate the slot row. |
| C-STORE-04 | LOC | The passphrase slot can't be removed (`remove_slot` on it → Err). After `require_key`, every other standalone slot is gone and the passphrase alone no longer opens the store. | README How 2; TM Unlock methods | `Store::remove_slot(passphrase_id)`; `require_key`, then `Store::open` with passphrase only and `open_with(Unlock::Slot..)` for old slots. |
| C-STORE-05 | LOC | `relax_key` and `change_passphrase` require proof of the current secret, and the old passphrase stops working after a change. | implied | `change_passphrase`, then `Store::open(old)`. |
| C-STORE-06 | SD | Argon2id parameters stored per slot can't be downgraded by editing the file to make the **legitimate** user's next unlock re-wrap with weak params, and absurd params (huge memory) are refused rather than OOMing. | TM Wrong-passphrase delays; README | Edit slot params in the DB to m=8KiB or m=64GiB; `Store::slots_at`, `open`. |
| C-STORE-07 | LOC | `retry_after` grows with failed attempts, and `Core::unlock` refuses before the delay is up. | README Accounts | Repeated `Core::unlock(wrong)`, then `Core::retry_after`. |
| C-STORE-08 | SD | Tampering is detected: deleting/replaying rows for a conversation is reported by `verify_rows` (tamper summaries), not silently accepted. | README Repo layout (store) | Delete a message row, then `Store::verify_rows(conv)` must be false. |
| C-STORE-09 | LOC | After `lock` (Tauri `lock`), every core command fails until unlock, and no decrypted DTO is served. | TM Unlocked desk | Call `lock`, then `messages`, `profile`, `export_backup` via the command layer. |
| C-STORE-10 | SD | Deleted messages and conversations (`delete_messages`, `delete_conversation`, retention) leave no recoverable plaintext, and ciphertext is reclaimed (`reclaim`) on schedule. | README How 9 | Delete, then raw-scan the DB; `Store::usage().free_bytes`. |
| C-STORE-11 | SD | The bundled relay folder and the failed-attempt counter contain no keys, persona ids or message plaintext. | README Relay; TM | Grep the `relay` dir and the counter file after use. |

## C-BACKUP and C-DEV: backups and linked devices

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-DEV-01 | SD | `backup::open` with a wrong passphrase, a truncated file, or any flipped byte (header included) fails. | TM Backup file | `backup::seal` then mutate each byte region, then `open`. |
| C-DEV-02 | SD | The backup header's KDF params can't be lowered by an attacker to weaken a re-saved backup, and hostile params (huge memory/iterations) are refused instead of hanging. | implied | Edit header params, then `backup::open`. |
| C-DEV-03 | SD | `import_backup` of a hostile but correctly encrypted `Dump` (bad keys, oversized fields, bogus conv ids) fails cleanly without corrupting the existing profile. | implied | `Store::restore` with fuzzed `Dump`, then `Core::import_backup`. |
| C-DEV-04 | SD | A restored device rotates its keys in every group soon after restore. | TM Backups are clones | `import_backup`, wait, then `debug_group` leaf keys/epoch changed. |
| C-DEV-05 | OUT | A link code expires after 10 minutes and works once. Answering after `link_cancel`, expiry or a completed link fails. | TM Link codes | `link_start`, then `link` after the TTL or twice. |
| C-DEV-06 | OUT | Nothing is sent to the new device until `link_confirm` on the existing device, and the six digits shown (`LinkRequest.digits`) are derived from the answering device's X-Wing key and id, so a MITM answer shows different digits. | TM Link codes | Two devices answer the same code; compare the digits, and confirm that no bundle arrives without `link_confirm`. |
| C-DEV-07 | OUT | The link bundle is sealed to the X-Wing key behind the digits. A relay or interceptor without that key can't open it. | TM Link codes | Capture the relay blob for the bundle and try opening with other keys. |
| C-DEV-08 | LD | After `revoke_device`, the revoked device's leaves are removed from every group and routing rotates. It can't read new messages or post accepted ones. | README How 12; TM | Revoke, send, then the revoked `Core::messages` must not see new text and its `send_message` must not reach others. |
| C-DEV-09 | MP | A member can't add a leaf for **another** persona: the leaf binding must be signed by that persona. | TM Device adds | `debug_force_add` with a key package bound to a victim persona but signed by the attacker. |
| C-DEV-10 | LD | Sync-mailbox messages (`ReadElsewhere`, `ProfileChanged`, `HistorySynced`) are accepted only from this identity's devices, not from a peer who guesses or learns the mailbox. | TM Linked devices | Post a forged sync message to the self mailbox with another key. |

## C-RELAY: relay server

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-RELAY-01 | OUT | Every write (`store`, node announce, TURN creds, SFU join) requires a valid PoW bound to the mailbox and body hash at the configured bits. A stamp can't be reused for another body or mailbox. | README Privacy; Standalone | HTTP post through `router()` with a nonce for another body; `pow::verify` with swapped mailbox. |
| C-RELAY-02 | OUT | `DELETE /v1/admin/blob/{id}` without the admin token, with a wrong token, or when no token is configured returns 401/404 and deletes nothing. | README Standalone | Hit `router(Relay::new(cfg))` with no or wrong `Authorization`. |
| C-RELAY-03 | OUT | Blob size caps are enforced (no-files mode: ≤260 KiB; otherwise `blob_cap()`), and an oversized body is rejected before it is buffered unboundedly. | README Standalone | POST 10 MiB to a `--no-files` relay; POST 1 GiB streamed. |
| C-RELAY-04 | OUT | The storage cap drops the oldest blobs, and TTL `gc()` removes expired blobs. Fetch never returns expired blobs. | README Standalone | `Relay::store` past the cap; advance time and `gc`, then `fetch`. |
| C-RELAY-05 | OUT | `fetch` with a huge limit, a negative/overflowing cursor or a malformed mailbox is bounded and doesn't panic. | implied | `Relay::fetch(FetchRequest{..})` with extreme values. |
| C-RELAY-06 | OUT | WebSocket clients sending garbage, huge frames or many subscriptions don't crash the relay or exhaust memory. | implied | `WsClientMsg` fuzz against `serve`. |
| C-RELAY-07 | OUT | `/v1/nodes` lists a node only after PoW and a reachability check, and listings expire after 10 minutes. A node can't announce an address it doesn't control (for example the relay's own loopback or a victim IP), so the relay can't be made to probe arbitrary targets. | README Standalone | `announce_node` with addr=127.0.0.1 or a third-party IP; check `nodes()`. |
| C-RELAY-08 | OUT | Public TURN refuses to relay to private, loopback and link-local addresses (v4 and v6, including IPv4-mapped IPv6, 0.0.0.0, and 100.64/10). | README Standalone; TM TURN | Allocate with `TurnCreds` and send to 127.0.0.1, ::ffff:10.0.0.1, 169.254.x, [::1]. |
| C-RELAY-09 | OUT | TURN credentials expire (12 h) and can't be forged without the relay secret. | TM TURN | Use expired creds; mutate the username timestamp. |
| C-RELAY-10 | MP | SFU rooms are isolated: a client that doesn't know the room secret can't join a room or receive its streams, and stream labels don't reveal member ids. | TM Relays that carry calls | `Sfu::join(room_other, ..)`; check that labels are `hash(secret, member)`. |
| C-RELAY-11 | MR | A relay can't tell which community a mailbox belongs to without an invite: mailbox ids from different periods of the same routing secret are unlinkable, and envelopes carry no community id in clear. | TM Relay operator | `RoutingSecret::mailbox(p)` vs `mailbox(p+1)`; inspect `Envelope::encode` for constant fields. |
| C-RELAY-12 | OUT | `GET /v1/ip` stores nothing. `/metrics` exposes no mailbox ids or client IPs. | README Standalone | Scrape `/metrics` after traffic. |

## C-NET and C-HOP: client networking and the hop network

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-HOP-01 | NO | With hops=N>0 and fewer than N usable nodes, the client makes **no** direct connection to any relay (status `path` is "blocked"/offline). It never builds a shorter path. | README Hops; TM hop network | Start `Core` with hops=3 and 1 node; capture TCP connects (or a relay log of client IPs); check `StatusDto.path`. |
| C-HOP-02 | NO | With a SOCKS5 proxy set and the proxy down, nothing connects directly (fail closed), including updater checks, blocklist fetches, invite preview relay checks and `web_route`. | README Privacy; TM proxy | Set `Settings.socks5` to a dead port, then `preview_invite`, `join`, `update_check`, blocklist refresh; capture sockets. |
| C-HOP-03 | NO | With a proxy, hostnames are resolved by the proxy (socks5h); `normalize_proxy` turns `socks5://` into remote DNS or rejects it. No local DNS queries leak. | README Privacy (socks5h) | `relay::normalize_proxy("socks5://..")`; watch DNS with the proxy set. |
| C-HOP-04 | NO | A path never uses two nodes from the same /24 (IPv4) or /48 (IPv6), and never uses this device's own node. | README How 10; TM | `select_path` with candidates in one /24 or /48, plus self. |
| C-HOP-05 | MP | An exit node opens streams only to relays it uses itself (`ExitPolicy::allows`). It doesn't connect to arbitrary hosts, loopback, the LAN or other ports. Datagrams go only to unprivileged ports of its relays. | TM hop network | `Circuit::connect("127.0.0.1",22)`, `connect("169.254.169.254",80)`, and a relay host on another port; `connect_datagrams(relay, 53)`. Also check DNS rebinding: a relay hostname that resolves to 127.0.0.1. |
| C-HOP-06 | MP | All cells are exactly `CELL_SIZE` on the wire. `Cell::decode` and `RelayMsg::decode` never panic, and a lying length field is rejected. | README How 10 | Fuzz `Cell::decode`, `RelayMsg::decode`, `Deframer::push/next` with lengths > body. |
| C-HOP-07 | MP | A hop node is protected from resource abuse: bounded circuits per link, streams per circuit and buffered bytes, so one client can't exhaust memory or FDs. | implied | Open thousands of circuits/streams against `Node::serve`. |
| C-HOP-08 | LOC | The loopback SOCKS5 proxy offered by `HopNet::proxy_url` requires its password. Another local process can't use it to borrow the circuit. | README How 10 | Connect to the proxy port without or with the wrong credentials. |
| C-HOP-09 | NO | The first hop is fixed for the session (guard-like), so repeated circuit rebuilds don't expose the client to many first hops. | TM hop network | Build circuits repeatedly; check that `Circuit::path()[0]` is constant. |
| C-HOP-10 | NO | Call media with call_hops>0 uses only the loopback tunnel (`CallServersDto.hops=true`, ice entries are loopback). With too few nodes, `call_servers` fails instead of handing out the real TURN address. | TM hop network (calls) | `Core::call_servers` with call_hops=2 and 1 node. |
| C-HOP-11 | NO | When the protected path is lost mid-session, `NetworkCut` fires and nothing reconnects another way. | api.rs CoreEvent::NetworkCut; TM | Kill circuits (`HopNet::drop_circuits`) or the proxy; observe events and sockets. |
| C-HOP-12 | OUT | libp2p/P2P is never started, even when `Settings.p2p_bootstrap` is non-empty or `Anonymity::Standard` is set (whose doc comment says "direct peer-to-peer when possible"). `StatusDto.peers` stays 0. | TM Member IP addresses | `update_settings` with bootstrap peers; check `status().peers` and listening sockets. |
| C-NET-01 | MR | A relay can't make the client do unbounded work: hostile `RelayInfo` (pow_bits=64, huge max sizes), oversized `FetchResponse`s and endless WS streams are bounded. | implied | Fake relay returning `pow_bits: 64` and a 2 GiB fetch body; check `RelayClient::post` returns promptly and memory stays bounded. |
| C-NET-02 | MR | Relay URLs (from invites, `SetRelays`, contact cards, card relays, `Sfu{relay}`) are limited to http/https. A hostile value (file:, javascript:, internal metadata IPs) is refused or never dialed outside the hop/proxy path. | implied | `act(SetRelays{["file:///etc/passwd","http://169.254.169.254"]})`; join an invite with such hints. |
| C-NET-03 | MO | Blocklist URLs set by a moderator (`SetBlocklists`) are fetched with a size limit (`fetch_text(max)`) and only over http(s), and aren't sent to loopback/LAN targets of each member (no SSRF against members' local services). | TM Blocklist hosts | `SetBlocklists{["http://127.0.0.1:7700/v1/admin/..."]}`; check what members fetch. |

## C-DM: DMs, friends, blocks, rejoin

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-DM-01 | MP | Friend or DM requests can't be forged: a request that claims identity X but isn't signed by X (`DmInvitePayload::verify`) is dropped. | README Messaging; signature `debug_forged_friend_request` | `debug_forged_friend_request(to, posing_as=victim)`; the recipient's `conversations().2` must not list it as from the victim. |
| C-DM-02 | MP | A DM invite is bound to its recipient and to the friend flag: a payload for Bob can't be replayed to Carol, and a plain message request can't be upgraded to a friend request. | signature `DmInvitePayload::verify(friend,to)` | Re-seal Bob's payload to Carol; flip `friend`. |
| C-DM-03 | MP | DMs have no moderators: kick/ban/role/policy/rename ops in a DM ledger by either party are rejected, and neither party can add a third member. | api.rs; README DMs | `act(dm, Kick{peer})`, `act(dm, CreateRole)`, `debug_force_add(dm, kp3)`. |
| C-DM-04 | MP | Blocking is enforced in the core: a blocked member's reactions, typing, calls and DM/friend requests produce no events or notifications; their messages are kept but flagged `blocked` and never mention you. *(Amended by owner decision during the audit: originally "messages don't appear in `messages`"; flagging keeps history so unblocking shows it.)* | README Messaging; Known limitations | `update_prefs` with blocked=[conv:member]; the blocked member sends each kind; `subscribe()` must stay silent. |
| C-DM-05 | MP | Blocking can't be dodged by sending through a different community persona or a fresh DM request from the same identity. Requests keyed by `from_id` are suppressed. | api.rs DmRequestDto.from_id | Block via DM request; resend from another community card of the same root. |
| C-DM-06 | MP | `close_dm` sends nothing to the peer. The DM reopens with history when either side writes. | README Messaging | `close_dm`, check the relay for posts; the peer sends; the DM reappears with old messages. |
| C-DM-07 | MP | `decline_dm` notifies nothing that reveals the decliner's persona beyond what the request already knew. A declined request can't be replayed to reappear. | implied | Decline, then re-post the same envelope. |
| C-DM-08 | MP | `set_friend(conv,true)` only completes friendship with mutual consent. One side can't mark the other "friends" unilaterally. | README; recent behavior | Peer A calls `set_friend(true)` with no request from B; B's `ConvSummary.friend` must not be "friends". |
| C-DM-09 | MP | Contact cards (`ContactCard::decode`) whose signature doesn't verify, or whose relays are hostile, are refused by `start_dm`/`add_friend`. | implied | Tamper with the card name and relays. |
| C-DM-10 | OUT | Rejoin flow: an admitting member accepts a Leave only if it is signed by the seat's own persona key, the ledger still counts that member, and the request is held. Nobody can remove another member this way. | TM Returning members | Sign a Leave for victim with the attacker key; send with a join request. |
| C-DM-11 | OUT | A replayed join request or Leave from a relay does nothing (the answer goes to an unread mailbox, the op is a duplicate). | TM Returning members | Replay captured envelopes to the invite mailbox. |
| C-DM-12 | OUT | "Wait" answers are capped: the joiner waits for the longest answer, capped at 25 h, then asks again. A "wait until u64::MAX" doesn't block forever. | TM Returning members | Respond with an extreme wait; check `PendingJoinDto.wait_until` ≤ now+25h. |
| C-DM-13 | OUT | The owner can't be pushed out via the rejoin path (an owner must transfer first). | TM Returning members | A recovery-phrase holder of the owner identity joins; must be refused. |
| C-DM-14 | OUT | Pushed-out devices are told ("someone may hold your phrase"), and members see `MemberDto.rejoined`. | TM Recovery phrase theft | Do the takeover; check `Notice` on the old device and `rejoined` on members. |

## C-CALL: calls and signaling

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-CALL-01 | MP | The core drops every ICE candidate that isn't `typ relay`, and blanks `raddr/rport` on relay candidates, whatever the UI passes to `call_signal`. This includes candidates embedded in the SDP of Offer/Answer (`a=candidate` lines and `c=` lines). | TM Member IP addresses | `call_signal(..Ice{candidate:"... typ host 192.168.1.5"})`; `Offer{sdp}` with host/srflx candidates and `c=IN IP4 <real ip>`; inspect what peers receive (`CoreEvent::Call`). |
| C-CALL-02 | MP | Offers, answers and ICE are sealed to the one recipient. Other members see only that a call exists. | TM Malicious member | 3 members; A sends an Offer to B; C's event stream must not contain the SDP. |
| C-CALL-03 | MP | A `Move` signal takes effect only when the sender holds MoveMembers over the target (hierarchy). A forged Move from a plain member is ignored. | api.rs CallSignalDto::Move | `debug_send_app` with CallKind::Move from an unprivileged member. |
| C-CALL-04 | MP | An `Sfu{relay}` announcement is followed only if the relay is already in the community's relay list. | TM Who moves a call | `call_signal(Sfu{relay:"http://evil"})`; check that the peer doesn't `sfu_join` it. |
| C-CALL-05 | MP | A member who can't connect to a voice channel (`can_connect` false, timed out, or not viewer of a private channel) can't get `call_key` or `call_servers` credentials for it. | implied | `call_key` as a timed-out or non-viewer member. |

## C-PARSE: hostile input never panics or hangs

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-PARSE-01 | MR | `Envelope::decode` on arbitrary bytes returns Err/Ok without panic, and `RoutingSecret::open` rejects wrong-period and tampered envelopes. | README Testing (robustness) | Fuzz `Envelope::decode`; `open(period±1)`. |
| C-PARSE-02 | MP | `AppMessage::decode`, `SignedOp::decode`, `Wire` variants (`JoinRequest`, `JoinAcceptV4`, `JoinBundle`), `HistoryData` and `EmojiBlob` reject hostile input (huge declared lengths, deep nesting) without panic or giant allocation. | README Testing | Fuzz each decoder with postcard length prefixes of 2^60. |
| C-PARSE-03 | OUT | `Invite::decode`/`decode_with_hint` and `ContactCard::decode` handle any string (empty, huge, non-base64, wrong version, unicode) without panic. | implied | Fuzz; `Core::preview_invite("umbra://join/" + junk)`. |
| C-PARSE-04 | MR | `padding::unpad` on any input (empty, all-zero, length field > buffer) returns Err, never panics, and `pad` output sizes are only from the documented buckets. | README Privacy (padding) | Fuzz `unpad`; compute `pad(n).len()` for n in 0..2^20. |
| C-PARSE-05 | MP | The `JoinBundle` checks run (hash, spine, tree) before anything is trusted, and a bundle with a mismatched tree or ledger is rejected without panic. | README How 3 | Alter the tree bytes in the bundle; `Mls::join_with_tree` must Err. |
| C-PARSE-06 | MP | `Mls::process` on garbage, a commit from a stale epoch, or a commit with a removed sender returns Err without corrupting the group (later valid messages still decrypt). | implied | Feed junk into `process`, then a valid message. |
| C-PARSE-07 | MP | `api::unhex` and all `ActionInput` conversions reject malformed hex with `CoreError::BadInput`, never panic. | api.rs | `Core::act` with ids "zz", "", 1000-char strings. |
| C-PARSE-08 | MP | Huge inputs are bounded: message text, names, nicknames, topics, rules, role names, emoji names, reasons, greeting and display name have length caps enforced on receipt (not just in the UI). | implied | `debug_send_app` with 50 MB text; `act(Rename{1MB})` via ledger; peers stay responsive and store size is bounded. |
| C-PARSE-09 | MP | `parse_blocklist` on arbitrary text (binary, 100 MB, odd hex) is bounded and doesn't panic. | implied | `umbra_core::parse_blocklist` fuzz. |
| C-PARSE-10 | MP | Attachments: a chunk count or size that doesn't match the manifest, or a wrong hash, is rejected. `attachment()` never returns bytes whose hash doesn't match. | README Messaging (files) | Post an attachment with altered chunks; call `Core::attachment`. |

## C-SHELL: Tauri shell, CSP, updater, OS integration

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-SHELL-01 | HC | CSP blocks script injection: no inline script, no `unsafe-eval`, scripts only from 'self'. `object-src`/`frame-src` fall back to 'self'. | tauri.conf.json | Load a page with `<script>`/`onerror` handlers in rendered content and check CSP violation logs. Note: `base-uri` and `form-action` aren't covered by default-src, and `style-src 'unsafe-inline'` allows CSS injection. |
| C-SHELL-02 | HC | The webview can't connect to arbitrary origins (`connect-src 'self' ipc:`). Remote images/fonts/media in content can't load (`img-src 'self' data: blob:`), so a message can't beacon the viewer's IP. | tauri.conf.json; TM IP | Render a message/emoji/icon containing `<img src=http://attacker/>` or CSS `url(http://..)` (style-src unsafe-inline). Check network. |
| C-SHELL-03 | HC | `open_url` opens only http(s) (maybe mailto) URLs, never `file:`, `javascript:`, UNC paths (`\\host\share`, which leak NTLM hashes on Windows), `ms-*:`/custom protocol handlers, or local executables. | implied | Invoke the `open_url` command with `file:///C:/Windows/System32/calc.exe`, `\\\\attacker\\x`, `ms-settings:`, `search-ms:`. |
| C-SHELL-04 | HC | Clicking a link in message content never navigates the main webview away from the app origin, and there's no way to open a new webview with IPC access. | implied | Render `[x](http://evil)`, click it, and check the window URL. |
| C-SHELL-05 | LOC | Capabilities are minimal: only `core:default` plus window controls. No fs/shell/http plugin permissions are exposed to the webview. | capabilities/default.json | Call `plugin:fs|read_file` or `plugin:shell|open` from the webview; must be denied. |
| C-SHELL-06 | OUT | Updates install only with a valid release signature from the configured pubkey, and the signature must cover the announced version (no rollback). With empty `pubkey`/`endpoints` the updater does nothing. With `autoUpdateChecks` off (the default) nothing contacts the update server unless the user presses "Check for updates". | README Releases | `update_check` against a fake endpoint with an unsigned package, a package signed for an older version, or a mismatched version field; with automatic checks off, leave the app unlocked and capture sockets. Note: `requireSignedVersion` is enforced by tauri-plugin-updater 2.14 (`verify_signed_version`, version field of the signature's trusted comment, which `tauri build` and `tauri signer sign --app-version` write). |
| C-SHELL-07 | NO | Update checks follow privacy settings: none while `NetworkCut`/blocked, through SOCKS5 when set, and through hops when hops>0 (or none). Never direct when the user chose hops/proxy. | README Releases | Set the proxy dead and hops=3 with 0 nodes; trigger `update_check`; capture sockets. |
| C-SHELL-08 | LOC | Auto-lock fires after `auto_lock_minutes` idle, on OS session lock and sleep, and drops decrypted state. While locked, commands such as `export_backup`, `copy_secret`-adjacent flows and `messages` fail. | TM Unlocked desk | `touch` stops; wait; call commands. |
| C-SHELL-09 | LOC | `copy_secret` keeps the phrase out of clipboard history and cloud sync, and clears it after ~60 s if unchanged. | README Accounts; TM Clipboard | `umbra_auth::clipboard::copy_secret`, wait, read the clipboard; check the Windows clipboard-history formats. |
| C-SHELL-09b | LOC | The `copy_secret` command copies only text it is given and doesn't expose the root secret on request without unlock. | implied | Invoke while locked. |
| C-SHELL-10 | LOC | In `NotifyMode::Private` (default), OS notifications contain no sender, place or text, even if the UI passes them to the `notify` command. | TM Notifications; api.rs NotifyMode | Set Private, then invoke `notify(title="Alice", body="secret")`; inspect the toast. |
| C-SHELL-11 | LOC | `debug_*` methods (forging, tampering, grace overrides such as `debug_set_stranger_grace`/`debug_set_rejoin_quiet`) aren't reachable from Tauri commands or release builds. | implied (signatures exist on `Core`) | Check the release binary for the symbols; enumerate the invoke handler list. |
| C-SHELL-12 | LOC | The relay-host commands (`relay_takedown`, `relay_save`, `relay_detect`) can't be driven by hostile message content (no XSS path), and `relay_detect(via)` contacts only the chosen relay. | README Relay; TM Hosting | Combine with C-UI XSS tests; call `relay_detect` with a `via` of `file:`/internal URL. |
| C-SHELL-13 | LOC | The bundled relay defaults to loopback only (127.0.0.1:7700) and binds wider only when the user picks LAN/internet. UPnP mappings are removed when it stops. | README Getting started; Relay | Start the app fresh; `netstat` for 0.0.0.0:7700 / 7711. |
| C-SHELL-14 | LOC | The hop node (TCP 7711) doesn't listen when `relay_for_others=false`, hops=0 via `Prefs::direct()`, or when SOCKS5/High mode is set. | TM hop network ("such a device runs no node") | Set the proxy; check listening sockets. |

## C-UI: rendering untrusted content

| ID | Attacker | Claim | Source | Falsify |
|---|---|---|---|---|
| C-UI-01 | HC | `markdown::render`/`render_with` output (`MessageDto.html`) is sanitized: raw HTML, `<script>`, event handlers, `<iframe>`, `<svg onload>`, `<style>`, `<base>`, `<form>`, `<meta>` are escaped or stripped. | api.rs MessageDto.html | Feed an XSS corpus (OWASP cheat sheet, mXSS, nested markdown/HTML, entity tricks) to `render`; parse the output with an HTML parser and assert no active content. |
| C-UI-02 | HC | Links in rendered markdown use only http/https (maybe mailto) schemes. `javascript:`, `data:`, `vbscript:`, `file:`, entity-obfuscated (`jav&#x61;script:`), whitespace/control-char split schemes and autolinks are neutralized. | implied | `render("[x](javascript:alert(1))")`, `<javascript:...>`, `[x](  JaVaScRiPt:..)`, `[x](java\tscript:)`. |
| C-UI-03 | HC | Mentions and custom-emoji tokens (`render_with`, `emoji_tokens`) can't inject attributes: a mention display name or emoji name with quotes/angle brackets is escaped inside generated tags. | implied | `render_with(text, [Mention{name:"\"><img src=x onerror=..>"}])`. |
| C-UI-04 | HC | Every other untrusted string is rendered as text, not HTML: display names, nicknames, channel/category/role names, topics, rules, mod-log `summary` (from `describe`, which interpolates names and reasons), DM greeting, device names, attachment names, `Notice.text`, relay error strings. | implied | Set each field to `<img src=x onerror=alert(1)>` via `act`/ledger ops and check the DOM. |
| C-UI-05 | HC | Images reach the UI only as raster `data:` URLs whose type is sniffed (`icon_url`): PNG/JPEG/GIF/WebP. SVG or HTML disguised with a PNG prefix can't execute (rendered via `<img>`, never as a document/`<object>`). | api.rs icon_url | Icon/emoji bytes = `\x89PNG` + `<svg onload>`; check rendering. Attachment with mime `image/svg+xml` or `text/html`: must not be rendered inline or opened in the webview. |
| C-UI-06 | HC | Attachment downloads/saves can't escape the chosen directory (names such as `../../x.exe`, `CON`, NTFS ADS `a:b`) and keep no executable auto-open behavior. | implied | `send_file(name="..\\..\\evil.bat")`; save on the receiver. |
| C-UI-07 | HC | Typing events and reactions with hostile names/emoji (very long, RTL override, zero-width) don't break layout security (for example spoofing "Owner" badges) and don't execute. | implied | `react(emoji="<img..>")`, `reaction_key` fuzz. |
| C-UI-08 | MP | A display name can't impersonate system UI: names identical to another member are distinguishable by fingerprint, and the `owner`/role badges come from ledger state only. | implied | Two members named the same; check that `MemberDto.fingerprint` is shown in the profile. |
| C-UI-09 | HC | Custom emoji images from another community appear in a DM only when `share_emojis_in_dms` and the community's `emojis_shared` allow it. Emoji images never leak a community's private emoji to non-members. | README Features (emoji safeguards) | Use `:emoji:` from a non-shared community in a DM; check what the peer receives via `emoji_images`. |

---

## Explicit non-goals (do NOT file these as findings)

From docs/THREAT_MODEL.md "Explicit non-goals and residual risks" and README "Known limitations":

1. Endpoint compromise (malware as the user).
2. Members leaking content: screenshots, exports. Retract and edit are requests to honest clients, not deletion.
3. Global-observer traffic analysis or timing correlation. There is no cover traffic.
4. A sequencer relay delaying or censoring membership changes and commits (it must not *forge*).
5. Total owner power inside a community. Admins can view every channel.
6. Members seeing who sends sealed DM/friend requests to whom inside the community. Accepting a request reveals the profile name and safety number to that person.
7. Private channel names, topics, overwrites and access lists being visible to a modified client.
8. A malicious key-holder leaking private-channel content or delaying removals.
9. A home-hosted relay exposing the host's IP, and "detect public address" and UPnP being direct (not via Tor). The relay config/db is unencrypted.
10. A leaked invite admitting anyone until it expires or is revoked.
11. Recovery-phrase theft allowing seat takeover after a quiet day, and a malicious admitter stalling a return indefinitely with false "wait" answers. Someone holding the same invite stalling a join. In-use devices not being told about a failed takeover attempt.
12. Relays seeing client IPs (without Tor/hops). The relay carrying a call seeing participants' IPs.
13. A proxy dying mid-call doesn't tear down the call.
14. Hop network: the first hop sees your IP; the anonymity set is the online relaying members; Sybil (one party running many nodes) is limited only by /24 and /48 diversity; the initial node-list fetch is direct; relays learn "this IP runs Umbra"; 0 hops is a deliberate direct mode; the network isn't equivalent to Tor.
15. Media forwarder or anyone on the media path replaying frames within the current key epoch (no SFrame replay check), or dropping and delaying frames.
16. TURN usable by strangers who solve PoW (bandwidth abuse).
17. Unlock strength = weakest enabled slot. "Stay signed in" = OS account. Offline Argon2id guessing of a copied file or backup. Wrong-passphrase delays are app-enforced only.
18. JavaScript strings holding secrets not being wiped from WebView memory.
19. "Full" notification mode exposing content to the OS.
20. Other programs reading the clipboard during the 60 s window. The plain clipboard on non-Windows platforms.
21. The blocklist host learning who fetched (and their IP without a proxy). Blocklists aren't fetched via hops and match exact SHA-256 only.
22. Linked devices sharing one root secret: a stolen or revoked device can still impersonate the identity and derive sibling leaf seeds. **Device adds are checked by leaf binding, not by which device committed.**
23. Link codes: an interceptor within 10 min can answer if the user approves without comparing digits.
24. Backup clones diverging if both copies run.
25. Writing-style or timing persona linkage.
26. Disk encryption being per-value AEAD: row counts and approximate sizes are visible.
27. Local-only prefs (mutes, notes, blocks) not syncing, and blocked members not being told.
28. Untested-in-the-real-world items: NAT traversal, real 7-person SFU move, real UPnP, real FIDO2 key.
29. A new private-channel viewer not seeing earlier messages. Keys reaching a viewer only while a holder is online.
30. Non-v4 communities replaying the whole log (performance, not security).

Things that look like non-goals but **are** in scope: forging (vs. censoring) by a sequencer; IP leaks to *other members* (TM says never); direct connections when hops/proxy are required (TM says never); private-channel *content*, reactions, pins and call keys leaking.
