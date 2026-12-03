# Umbra

A community chat app (servers, channels, roles, DMs, voice/video) built around three goals:

- **Anonymity.** No phone number, email or account server. Each community sees a different persona that cannot be linked to your others. Relays see only rotating mailbox IDs and padded ciphertext. Tor is supported.
- **Post-quantum encryption.** Messages use MLS (RFC 9420) with the X-Wing hybrid KEM (ML-KEM-768 + X25519). Identities use hybrid Ed25519 + ML-DSA-65 signatures. Call media is encrypted per frame with keys exported from MLS.
- **Works like Discord.** Each community has one owner and Discord-style roles: a role hierarchy, channel and category permission overwrites, private channels, nicknames, pins, slowmode, timeouts, kicks and bans. Every change is a signed op in a hash-linked ledger that every client checks on its own, so nobody can fake a moderator action or exceed their permissions. There are no tokens and no chain to pay for.

There is no company server in the loop. Anyone can run a relay, including from the app itself (Settings → Relay), and relays store only ciphertext they cannot read.

> **Status: working prototype, not audited.** Do not rely on it where real-world safety depends on it until an independent security review has happened. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Layout

| Path | What it is |
|---|---|
| `crates/umbra-crypto` | Hybrid signatures, X-Wing sealed boxes, Argon2id, AEAD, identity/personas, OpenMLS wrapper |
| `crates/umbra-ledger` | Signed op DAG and deterministic state machine: owner, roles, the permission and overwrite algorithm, channels and categories |
| `crates/umbra-proto` | Wire types: envelopes, routing secrets, invites, padding, proof-of-work |
| `crates/umbra-store` | Encrypted local SQLite storage (per-value XChaCha20-Poly1305 under a data key wrapped by one or more unlock slots) |
| `crates/umbra-relay` | Store-and-forward relay (HTTP + WebSocket), PoW anti-spam, TTL expiry, storage cap, takedown endpoint, metrics, TURN and media forwarder. A library the app embeds, plus a standalone binary |
| `crates/umbra-net` | Relay client (optionally via SOCKS5/Tor). The libp2p code (gossipsub, mDNS, Kademlia, relay/DCUtR) is present but never started |
| `crates/umbra-core` | App engine: joins, commits, sync, messages, files, roles and moderation, private-channel groups, call keys, mentions, blocklists, encrypted backups |
| `crates/umbra-auth` | Platform code: OS credential store, Windows Hello, FIDO2 keys, session-lock detection, protected clipboard |
| `apps/desktop` | Tauri 2 shell + SvelteKit (Svelte 5) UI, including the WebRTC/SFrame call stack and the bundled relay host |
| `scripts/check.ps1` | Runs everything: clippy, all tests, the UI type check and `cargo audit` |
| `fuzz/` | cargo-fuzz targets for the wire decoders (nightly, Linux). The same properties run on stable in `crates/*/tests/robustness.rs` |

## Running it

Requirements: Rust (stable), Node 20+, and on Windows the WebView2 runtime (preinstalled on Windows 11).

**1. Run the desktop app:**

```powershell
cd apps/desktop; npm install; npm run tauri dev
```

To try two users on one machine, build once, then launch the binary twice with separate data directories:

```powershell
cd apps/desktop; npm run tauri build -- --debug --no-bundle; cd ../..
```

```powershell
$env:UMBRA_DATA_DIR = "$PWD\.umbra-a"; Start-Process .\target\debug\umbra-desktop.exe
```

```powershell
$env:UMBRA_DATA_DIR = "$PWD\.umbra-b"; Start-Process .\target\debug\umbra-desktop.exe
```

**2. Give it a relay.** The quickest is the built-in one: in one instance open Settings → Relay, choose who can connect, press **Start relay**, then **Use for <community>** (or put its address in Settings → Privacy & network → Default relays before you create a community). A standalone relay works the same way:

```powershell
cargo run --release -p umbra-relay -- --db relay.db
```

Then create a community in one instance, copy an invite (right-click the community → Invite people), and paste it into **Join** in the other. Any online member with invite rights admits the join automatically.

**UI-only preview:** `npm run dev` in `apps/desktop` and open http://localhost:5173. In a plain browser the UI runs against an in-memory demo backend: no crypto, no network.

**Tests:**

```powershell
cargo test --workspace
```

```powershell
cd apps/desktop; npm run check
```

## Running a relay for others

**From the app.** Settings → Relay runs the same relay inside Umbra. Pick who can connect: this computer, your local network, or the internet. For the internet you need your public address (the app can ask one of your relays or your router) and the TCP port forwarded to you; the app can ask the router to do that with UPnP, and removes the mapping when the relay stops. TURN and the media forwarder are two switches. The relay can start with Umbra, before you unlock, and keep running in the tray when the window closes. Its settings and data live in a `relay` folder next to your profile, unencrypted: they contain no keys. Read the warnings on that page first; the main one is that hosting shows your IP address to everyone who uses the relay and ties it to the communities that use it.

**Standalone.**

```powershell
cargo run --release -p umbra-relay -- --listen 0.0.0.0:7700 --db relay.db --ttl-days 14 --pow-bits 14 --admin-token <secret> --policy-url https://example.org/abuse
```

- Put it behind TLS (Caddy, nginx) and give clients the `https://` URL.
- Blobs expire after `--ttl-days`. `--max-mb` caps storage; the oldest blobs are dropped to make room. The relay holds no keys and cannot read content.
- `GET /v1/ip` answers with the caller's address, so people setting up their own relay can learn their public IP. Nothing is stored.
- To honor a takedown for a specific blob ID: `DELETE /v1/admin/blob/{id}` with `Authorization: Bearer <secret>`.
- `GET /metrics` exposes Prometheus counters.
- **Calls (optional).** Add `--public-ip <address clients reach you at>` and either or both of:
  - `--turn-listen 0.0.0.0:3478` runs a TURN/STUN server, so calls connect between people behind strict networks. Open that UDP port and the relay range (`--turn-min-port` to `--turn-max-port`, default 49152–49999).
  - `--sfu-listen 0.0.0.0:7701` runs the media forwarder that calls move to when a seventh person joins. Open that UDP port.

  Clients find both on their own through `/v1/info`; nobody configures anything. Credentials are time-limited and handed to anyone who solves the proof of work, so there are no accounts. Media is end-to-end encrypted and you cannot read it, but you carry its bandwidth and you see the IP addresses of people in calls. A public TURN server refuses to relay into private and loopback address ranges.
- You are still the operator of a server. Know the rules where you run it. The design minimizes what you hold, but it does not make that question go away.

## How the pieces fit

1. **Identity.** A 24-word phrase derives a root secret. Each community gets its own persona keys, derived deterministically, so restoring the phrase restores them all.
   **Unlocking.** Local data is encrypted under one random data key. Each way of unlocking (the passphrase, "stay signed in" through the OS credential store, Windows Hello, a FIDO2 security key) is a slot that wraps that same key, so methods can be added and removed without re-encrypting anything. The passphrase always remains. A profile can instead require passphrase *and* security key together (Settings → Sign-in & security).
2. **Joining.** An invite (`umbra://join/…`) carries the community ID, the pinned genesis hash, relay hints and a one-time secret. The joiner posts a sealed join request. Any online member with invite rights validates it, records a `Join` op in the ledger and adds the joiner to the MLS group.
3. **Messaging.** Each community is one MLS group. Messages are MLS `PrivateMessage`s wrapped in an outer envelope keyed by a per-community routing secret. They are padded to size buckets and posted to every relay in the community's relay set. Nothing is sent member to member.
4. **Ordering.** Commits go to the first relay (the "sequencer") so that every member sees one commit order per epoch. Application messages use Lamport clocks.
5. **Owner and roles.** Every moderation or settings change is a signed op, applied when its author holds the permission, the same way on every client. The rules follow Discord's: the owner can do anything and can hand ownership to someone else; Administrator grants every permission but still cannot act on members or roles at or above the holder's own highest role; nobody can grant a permission they lack. Channel permissions are worked out from @everyone, then roles (denies, then allows), then the member's own overwrite, and a channel synced to its category uses the category's. A kick or ban triggers an MLS remove and a routing-secret rotation. Communities made with the old governance models keep working; their proposals and votes are no longer accepted.
6. **Private channels.** A channel that @everyone cannot view gets its own MLS group under the community. Members who can view it publish key packages; any member who already holds the channel's keys adds new viewers and removes members who lost access (a role change, an overwrite, a kick). Messages, reactions, pins and calls in the channel use that group, and members drop anything for a private channel that arrives through the community group.
7. **Calls. WebRTC full mesh up to 6 people; when one more joins, everyone moves to a media forwarder on one of the community's relays, which passes on frames it cannot decrypt. Signaling travels inside MLS. Each frame is AES-256-GCM encrypted in a worker, with per-sender keys derived from the MLS exporter for that epoch. Relays that run TURN are used automatically.

## Known limitations

These are real gaps, not polish items:

- **Private channels** have Discord's behaviour except for history: someone given access sees only messages sent after their device joined the channel's key group (MLS forward secrecy). Channel names, topics and permissions are part of the community ledger that every member holds, so the UI hides private channels you cannot see, but a modified client could list their *names*; it never gets their content. The owner and Administrators can view every channel, so their devices hold every private channel's keys. Keys reach a new viewer only when a member who already holds them is online. A new private channel is set up by the owner at once, or by another viewer after 90 seconds.
- **The bundled relay** serves plain HTTP. That is enough for the content, which is end-to-end encrypted, but relay traffic (mailbox IDs, sizes, timing) is not hidden from your network; put a TLS proxy in front for a long-running public relay, as with the standalone one. UPnP does not open the TURN relay port range. The reachability check runs from your own network, and many routers cannot connect to their own public address, so a failed check is not proof that others cannot reach you.
- **Large calls** need a relay in the community's list that runs the media forwarder (`--sfu-listen`); without one, calls stay capped at 6 people. A forwarded call is limited to 50 people, sends every participant every other participant's video at full quality (no simulcast or bandwidth adaptation), and does not move back to a mesh when people leave. The forwarder supports VP8 video and Opus audio only.
- **Calls never connect members directly**, in any mode, because that would show each caller's IP address to the others. Media goes through TURN on the community's relays (`--turn-listen`), a TURN server you add in Settings, or a relay's media forwarder. A community whose relays offer none of these has no calls. Only relayed ICE candidates leave a device (the core drops anything else), STUN is not used, and offers, answers and candidates are sealed to the one member they are for, so other members of the community cannot read them. Relay TURN is UDP only, so networks that block UDP entirely still cannot call. Relayed calls end after 12 hours, when the credentials expire.
- **Hops.** By default every connection to a relay goes through 3 other members' devices, and call media through 2, in the way Tor builds circuits; the relay sees the last member's address, not yours. Both counts are set per device (0 to 10) in Settings → Privacy & network, and each device relays for others unless that is turned off. With fewer members relaying than the count asks for, Umbra stays offline (or the call is not placed) rather than connect another way; 0 is a direct connection and shows relays your IP address. The first member on a path sees your IP address, protection depends on how many members are relaying, a device behind a router must have TCP port 7711 forwarded to relay for others, and the code has had no outside review. See `docs/THREAT_MODEL.md` for the full list of limits.
- **Calls and proxies.** A SOCKS5 proxy (or High anonymity) replaces hops, and call media is UDP and does not go through the proxy. In that setup other callers never see your IP address, but the relay that runs TURN or the forwarder does. A TURN server added in Settings is not used for calls made through hops.
- **Proxy settings fail closed.** High anonymity with no proxy, or a proxy address Umbra cannot use, means no connections at all rather than direct ones. Only SOCKS5 proxies are supported (`socks5h://host:port`; the proxy resolves names). Shared blocklists must be `https` (or an onion service).
- **Security keys (FIDO2)** have never been tested against a real key. The code uses the Windows WebAuthn API with the `hmac-secret` extension, needs Windows 11 (WebAuthn API version 4 or later) and a key that supports `hmac-secret`, and works on Windows only. Other platforms offer the passphrase and "stay signed in" only. If you choose "passphrase and key required" and lose the key, the only way back in is restoring from your recovery phrase.
- **"Stay signed in"** keeps a key in the OS credential store, so anyone who can use your OS account can open Umbra at launch without a passphrase. It is off by default. It is used only at launch: after an auto-lock the lock screen appears.
- **Wrong-passphrase delays** (after 3 failures, doubling up to 5 minutes) are enforced by the app. Someone who copies the data file can guess offline at Argon2id speed, so the passphrase still has to be strong.
- **Tor** works through an external SOCKS5 proxy (for example, Tor Browser or the tor daemon). It is not embedded.
- **Linked devices** (Settings → Devices) all hold the same recovery secret. Unlinking a device removes it from every group, so it reads nothing new, but it cannot make that device forget your identity; if a device is stolen while unlocked, treat the identity as exposed. A link code is good for 10 minutes and one use; always compare the six check digits before approving. Linking without a proxy shows the new device's IP address to your relays. A device that stays offline for more than about two weeks can miss changes and may need linking again. Calls are not coordinated between your devices: answer on one.
- **Restoring from the phrase** recovers your identities but not your memberships or history. An encrypted backup file (Settings → Backup) restores both. A backup is a copy of one device, not a second device: run only one copy, and expect a backup older than about two weeks to need fresh invites, because group keys move on and relays only keep two weeks of traffic.
- **Shared blocklists** match exact files only (one SHA-256 per line). They are checked when a file is sent or downloaded, so a blocked file's name and size still appear in the message. Each client fetches the lists itself through its proxy settings; the list's host can see that someone fetched it.
- **No ledger checkpoints.** Every member keeps and replays the whole governance log. Launch no longer re-verifies signatures of ops already in the local store, but a new member still downloads and verifies everything. A checkpoint that new members could trust without replaying needs a finality rule the ledger does not have yet.
- **Notifications** are local only (no push service), so nothing arrives while Umbra is closed or locked.
- **Disk encryption** is app-level (per-value AEAD) rather than SQLCipher. Metadata such as row counts and approximate sizes is visible to someone with the file.
- **Permission bit 62 (Administrator)** exceeds JavaScript's safe-integer precision. The UI handles it arithmetically, but treat it carefully when you extend the UI.
- **Untested in the running app:** muting a DM from its header, @mention autocomplete in a real community (tested in the demo only), syncing read state between linked devices, a real seven-person call moving to the forwarder (tested with a lowered limit), and calls across real NATs and the public internet (tested on one machine with relay-only connections). Of the v3 features, a non-owner setting up a private channel after the 90-second wait, two viewers setting one up at the same moment, drag-to-reorder against a real community, and UPnP against a real router have only been exercised in tests or the demo.
- **Friends and messaging community members.** Right-click anyone to message them or send a friend request. The request goes through the community's group, sealed to that member's community persona, so other members see only that you sent them something sealed, not what it is. Accepting shows the sender's profile name and safety number, which link the community member to their identity elsewhere. Friendship is kept in the 1:1 DM; there is no online status, since showing it would leak activity.
- **Local-only preferences.** Per-channel mutes, notification levels, notes and blocks are kept on one device and do not sync to your linked devices. Blocking only hides messages on your screen; the blocked member is not told and can still read and reply.
- **No external audit.** OpenMLS's post-quantum ciphersuite is a release candidate.

## On liability

Using a ledger does not make anyone immune from the law. This design reduces exposure structurally:

- No central operator exists.
- Relays hold only short-lived ciphertext.
- Each community's owner and moderators moderate it, with every action recorded in its signed audit log.
- Relay operators get a takedown hook and expiry.

Anyone deploying or operating it should get their own legal advice.
