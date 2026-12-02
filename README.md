# Umbra

A community chat app (servers, channels, roles, DMs, voice/video) built around three goals:

- **Anonymity.** No phone number, email or account server. Each community sees a different persona that cannot be linked to your others. Relays see only rotating mailbox IDs and padded ciphertext. Tor is supported.
- **Post-quantum encryption.** Messages use MLS (RFC 9420) with the X-Wing hybrid KEM (ML-KEM-768 + X25519). Identities use hybrid Ed25519 + ML-DSA-65 signatures. Call media is encrypted per frame with keys exported from MLS.
- **Self-governance.** Each community runs on a signed, hash-linked governance ledger: roles, bans, channels, rules, relays, proposals and votes. Every client checks it independently. There are no tokens and no chain to pay for. It is a ledger and nothing more.

There is no company server in the loop. Anyone can run a relay, and relays store only ciphertext they cannot read.

> **Status: working prototype, not audited.** Do not rely on it where real-world safety depends on it until an independent security review has happened. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Layout

| Path | What it is |
|---|---|
| `crates/umbra-crypto` | Hybrid signatures, X-Wing sealed boxes, Argon2id, AEAD, identity/personas, OpenMLS wrapper |
| `crates/umbra-ledger` | Governance op DAG, deterministic state machine, permissions, proposals and votes (4 models) |
| `crates/umbra-proto` | Wire types: envelopes, routing secrets, invites, padding, proof-of-work |
| `crates/umbra-store` | Encrypted local SQLite storage (per-value XChaCha20-Poly1305 under a data key wrapped by one or more unlock slots) |
| `crates/umbra-relay` | Store-and-forward relay (HTTP + WebSocket), PoW anti-spam, TTL expiry, takedown endpoint, metrics |
| `crates/umbra-net` | Relay client (optionally via SOCKS5/Tor) and libp2p (gossipsub, mDNS, Kademlia, relay/DCUtR) |
| `crates/umbra-core` | App engine: joins, commits, sync, messages, files, governance, call keys, mentions, blocklists, encrypted backups |
| `crates/umbra-auth` | Platform code: OS credential store, Windows Hello, FIDO2 keys, session-lock detection, protected clipboard |
| `apps/desktop` | Tauri 2 shell + SvelteKit (Svelte 5) UI, including the WebRTC/SFrame call stack |
| `scripts/check.ps1` | Runs everything: clippy, all tests, the UI type check and `cargo audit` |
| `fuzz/` | cargo-fuzz targets for the wire decoders (nightly, Linux). The same properties run on stable in `crates/*/tests/robustness.rs` |

## Running it

Requirements: Rust (stable), Node 20+, and on Windows the WebView2 runtime (preinstalled on Windows 11).

**1. Start a relay** (in its own terminal):

```powershell
cargo run --release -p umbra-relay -- --db relay.db
```

**2. Run the desktop app:**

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

Then create a community in one instance, copy an invite (community menu → Invite people), and paste it into **Join** in the other. Any online member admits the join automatically.

**UI-only preview:** `npm run dev` in `apps/desktop` and open http://localhost:5173. In a plain browser the UI runs against an in-memory demo backend: no crypto, no network.

**Tests:**

```powershell
cargo test --workspace
```

```powershell
cd apps/desktop; npm run check
```

## Running a relay for others

```powershell
cargo run --release -p umbra-relay -- --listen 0.0.0.0:7700 --db relay.db --ttl-days 14 --pow-bits 14 --admin-token <secret> --policy-url https://example.org/abuse
```

- Put it behind TLS (Caddy, nginx) and give clients the `https://` URL.
- Blobs expire after `--ttl-days`. The relay holds no keys and cannot read content.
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
3. **Messaging.** Each community is one MLS group. Messages are MLS `PrivateMessage`s wrapped in an outer envelope keyed by a per-community routing secret. They are padded to size buckets and posted to every relay in the community's relay set (plus gossip to LAN/P2P peers in standard mode).
4. **Ordering.** Commits go to the first relay (the "sequencer") so that every member sees one commit order per epoch. Application messages use Lamport clocks.
5. **Governance.** Every moderation or policy change is a signed op. Low-impact actions (delete message, timeout, kick, create channel) apply directly if you hold the permission. Under the democratic models, high-impact ones (ban, roles, policy) need a passed proposal. An enacted ban triggers an MLS remove and a routing-secret rotation.
6. **Calls.** WebRTC full mesh up to 6 people; when one more joins, everyone moves to a media forwarder on one of the community's relays, which passes on frames it cannot decrypt. Signaling travels inside MLS. Each frame is AES-256-GCM encrypted in a worker, with per-sender keys derived from the MLS exporter for that epoch. Relays that run TURN are used automatically.

## Known limitations

These are real gaps, not polish items:

- **Large calls** need a relay in the community's list that runs the media forwarder (`--sfu-listen`); without one, calls stay capped at 6 people. A forwarded call is limited to 50 people, sends every participant every other participant's video at full quality (no simulcast or bandwidth adaptation), and does not move back to a mesh when people leave. The forwarder supports VP8 video and Opus audio only.
- **TURN/STUN** comes from the community's relays when they run it (`--turn-listen`), or from servers you add in Settings. Without either, calls only connect between people who can reach each other directly. In high-anonymity mode, calls use TURN only. Relay TURN is UDP only, so networks that block UDP entirely still cannot call. Relayed calls end after 12 hours, when the credentials expire.
- **Calls and Tor.** Call media is UDP and does not go through the SOCKS5 proxy. In high-anonymity mode peers never see your IP address, but the relay that runs TURN or the forwarder does.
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
- **Untested in the running app:** muting a DM from its header, @mention autocomplete in a real community (tested in the demo only), syncing read state between linked devices, a real seven-person call moving to the forwarder (tested with a lowered limit), and calls across real NATs and the public internet (tested on one machine with relay-only connections).
- **No external audit.** OpenMLS's post-quantum ciphersuite is a release candidate.

## On liability

Using a ledger does not make anyone immune from the law. This design reduces exposure structurally:

- No central operator exists.
- Relays hold only short-lived ciphertext.
- Each community moderates itself, in public, through its own ledger.
- Relay operators get a takedown hook and expiry.

Anyone deploying or operating it should get their own legal advice.
