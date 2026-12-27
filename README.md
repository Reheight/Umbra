# Umbra

Umbra is a community chat app with servers, channels, roles, DMs, friends, voice, video and screen share. It is built around three goals:

- **Anonymity.** You sign up with no phone number, email or account server. Each community you join sees its own persona, and nobody can link it to your others. Relays see only rotating mailbox IDs and padded ciphertext. By default, every connection to a relay goes through a circuit of other members' devices, much as Tor does it, so the relay never sees your IP address. Tor is built in too: each device chooses **Umbra hops**, **Tor**, or **Tor + hops**, and a relay can be hosted as a Tor onion service.
- **Post-quantum encryption.** Messages use MLS (RFC 9420) with the X-Wing hybrid KEM (ML-KEM-768 + X25519). Identities sign with hybrid Ed25519 + ML-DSA-65, and both signatures must verify. Call media is encrypted frame by frame with keys exported from MLS.
- **Works like Discord.** Each community has one owner and Discord-style roles: a role hierarchy, channel and category permission overwrites, private channels, nicknames, pins, slowmode, timeouts, kicks, bans and custom emoji. Every change is a signed op in a hash-linked ledger, and every client checks the whole ledger itself. Nobody can fake a moderator action or exceed their permissions. There are no tokens and no blockchain to pay for.

No company server is involved. Anyone can run a relay, including from inside the app (Settings → Relay, on by default for this computer). Relays store only short-lived ciphertext they cannot read.

> **Status: working prototype (v0.3.0), not audited.** Until an independent security review has happened, do not rely on Umbra where someone's safety depends on it. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Getting started](#getting-started)
- [Web edition](#web-edition)
- [Running a relay for others](#running-a-relay-for-others)
- [How the pieces fit](#how-the-pieces-fit)
- [Cryptography at a glance](#cryptography-at-a-glance)
- [Testing](#testing)
- [Releases and updates](#releases-and-updates)
- [Known limitations](#known-limitations)
- [On liability](#on-liability)
- [License](#license)

---

## Features

### Communities and moderation
- Text channels, voice channels and categories, with drag-to-reorder.
- An owner, who can hand ownership on, plus a Discord-style role hierarchy. The Administrator role holds every permission but is still limited by the hierarchy.
- Permission overwrites on channels and categories, for @everyone, for a role or for a single member. A channel can stay synced with its category.
- **Private channels.** Each one has its own MLS group, so members who cannot view it never get its keys.
- Nicknames, pins, slowmode, timeouts, kicks and bans. Every action goes into a signed audit log.
- **Custom emoji** stored in the ledger, as PNG, GIF or WebP, up to 100 per community. They can be used in other communities and DMs, with safeguards against leaking them where they should not go.
- **Storage policy.** A community decides how long messages are kept, overall and per channel. It can switch off attachments, reactions, editing, pins, nicknames, custom emoji, the community icon and private channels, and it decides whether new members can read history from before they joined. Every member's app enforces this.

### Messaging
- Markdown, replies, edits, retractions, reactions, @mentions with autocomplete, typing indicators and search.
- File attachments, encrypted and sent in chunks over relays, with a local cache that has a size limit.
- **Signed messages.** In upgraded communities, the sending device signs every message, edit and retraction. A member who missed history asks another member for it and keeps only what the authors' signatures cover. The member who answers can leave messages out but cannot invent or change any.
- DMs and friends. You can right-click anyone to message them or send a friend request. Closing a DM only hides it on your side: the other person isn't told, and it comes back with its history when either of you writes again. Blocking is enforced in the core, not only hidden in the UI.

### Voice and video
- Calls are a WebRTC full mesh for up to 6 people. When a 7th joins, the call moves to a media forwarder (SFU) on one of the community's relays, which handles up to 50 people.
- Every frame is SFrame-style AES-256-GCM encrypted in a worker. Signaling travels inside MLS and is sealed to the one member it is for.
- Camera, screen share, device pickers that switch live during a call, a mic test and voice processing. Members with the right permission can move others between voice channels.
- Voice isolation on the device, in three strengths: Standard (the WebView's own suppression), Light (RNNoise, fine on any computer) and Strong (DeepFilterNet 3, which removes typing, dogs, traffic and music). Strong drops to Light by itself when the computer can't keep up. A slider limits how far the background is turned down.
- Calls never connect members to each other directly. Media goes over TURN, over the forwarder, or through its own hop circuit.

### Privacy and the network
- **Hop network.** Relay traffic leaves through a circuit of 0–10 members' devices (default 3), and calls use a separate circuit (default 2). With too few relaying members, Umbra stays offline instead of falling back to a direct connection.
- **Three routes to relays**, chosen per device: Umbra hops; Tor; or Tor, then hops (the links to member nodes ride on Tor, so not even the first hop sees your address). Tor is built in ([Arti](https://gitlab.torproject.org/tpo/core/arti)), with circuits isolated per relay, or uses your own tor daemon or Tor Browser. "High anonymity" allows only the Tor routes. Every route fails closed: if it can't be used, nothing connects.
- Relays at `.onion` addresses work in every route, always through Tor and never any other way. Calls, which Tor cannot carry, go through member hops over Tor in the Tor routes, or are refused.
- Padding to size buckets, mailbox IDs that rotate daily, and proof of work on every relay write.

### Accounts and devices
- A 24-word recovery phrase. Each community persona is derived from it, so restoring the phrase restores every identity.
- Unlock slots: a passphrase (always present), "stay signed in" through the OS credential store, Windows Hello, a FIDO2 security key (`hmac-secret`), or passphrase *and* key together.
- Auto-lock when idle, when the OS session locks, and on sleep. Failed passphrase attempts add increasing delays.
- Linked devices with a one-time link code and six check digits to compare. Each device has its own MLS leaf.
- Encrypted backup files that restore both memberships and history.
- Local notifications, with names and text hidden by default.
- Protected clipboard for the recovery phrase: kept out of Windows clipboard history and cloud sync, and cleared after a minute.

### Running the network yourself
- A relay is bundled in the app, with LAN, internet or **Tor onion service** exposure, UPnP port mapping, a reachability check, a public-address hint, optional TURN and media forwarder, and a tray mode.
- A standalone `umbra-relay` binary with TTL expiry, a storage cap, a takedown endpoint and Prometheus metrics.
- Signed updates from GitHub releases, off unless you turn them on, that follow your privacy settings.

---

## Architecture

```
┌──────────────────────────── apps/desktop ─────────────────────────────┐
│  SvelteKit (Svelte 5) UI · WebRTC + SFrame worker · Tauri 2 shell       │
│  tray · updater · bundled relay host · OS integration (umbra-auth)      │
└───────────────────────────────┬────────────────────────────────────────┘
                                │ Tauri commands + CoreEvent stream
┌───────────────────────────────▼────────────────────────────────────────┐
│ umbra-core   engine: joins, commits, sync, messages, files, roles,      │
│              private channels, calls, devices, friends, emoji, backups, │
│              storage policy, backfill, footprint                        │
├──────────────┬──────────────┬──────────────┬──────────────┬────────────┤
│ umbra-ledger │ umbra-crypto │ umbra-proto  │ umbra-store  │ umbra-net  │
│ signed op DAG│ MLS, X-Wing, │ envelopes,   │ encrypted    │ relay      │
│ + permission │ hybrid sigs, │ invites, PoW,│ SQLite,      │ client,    │
│ state machine│ onion layers │ padding      │ unlock slots │ hop network│
└──────────────┴──────────────┴──────────────┴──────────────┴─────┬──────┘
                                                                  │ HTTP / WS
                                     (through hops, SOCKS5, or direct)
                                                                  ▼
                        ┌─────────────────────────────────────────────────┐
                        │ umbra-relay  store-and-forward mailboxes, PoW,  │
                        │ TTL, node directory, TURN, media forwarder      │
                        └─────────────────────────────────────────────────┘
```

Messages never travel member to member. Every client posts sealed envelopes to all of the community's relays and fetches from them. The first relay in a community's list is its **sequencer**: it decides the order of MLS commits.

---

## Repository layout

| Path | What it is |
|---|---|
| `crates/umbra-crypto` | Hybrid signatures, X-Wing sealed boxes, Argon2id, AEAD, identity and personas, the OpenMLS wrapper and its storage, onion layer keys for the hop network |
| `crates/umbra-ledger` | The signed op DAG and its deterministic state machine: owner, roles, the permission and overwrite algorithm, channels and categories, emoji, storage policy, and the v4 checkpoint spine |
| `crates/umbra-proto` | Wire types: envelopes, routing secrets, invites, app messages, padding, proof of work, the relay API |
| `crates/umbra-store` | Encrypted local SQLite: values sealed one by one with XChaCha20-Poly1305 under a data key wrapped by one or more unlock slots, schema migrations, tamper summaries, usage reports |
| `crates/umbra-tor` | The built-in Tor (Arti): a password-protected SOCKS5 proxy on loopback with per-relay circuit isolation, and onion services for hosted relays |
| `crates/umbra-net` | Relay client (HTTP + WebSocket, optionally over SOCKS5/Tor), `NetHub` fan-out, and the hop network (cells, nodes, telescoping circuits, path selection, a loopback SOCKS5 proxy and a UDP tunnel for calls). libp2p code is present but never started |
| `crates/umbra-relay` | Store-and-forward relay (HTTP + WebSocket), PoW anti-spam, TTL expiry, storage cap, takedown endpoint, metrics, hop node directory, TURN and media forwarder. A library the app embeds, plus a standalone binary |
| `crates/umbra-core` | The app engine: one `Core` per unlocked profile, with an async API and an event stream for the UI. `examples/demo.rs` seeds a local relay and two profiles |
| `crates/umbra-auth` | Platform code: OS credential store, Windows Hello, FIDO2 keys, session-lock detection, protected clipboard |
| `apps/desktop` | Tauri 2 shell + SvelteKit (Svelte 5) UI, including the WebRTC/SFrame call stack, the bundled relay host, tray, devices and updater. The same UI is the web edition (`src/lib/web`) |
| `apps/desktop/voice` | Voice isolation (RNNoise and DeepFilterNet 3) as WebAssembly for an AudioWorklet. Its own Cargo workspace; `npm run build:voice` builds it into `static/voice/`, and `dev` and `build` run that first |
| `crates/umbra-web` | The engine for the web edition: `umbra-core` behind a wasm-bindgen API that mirrors the desktop app's commands |
| `Dockerfile`, `docker-compose.yml`, `deploy/` | Relay and web edition images and the Caddy config; see `docs/DEPLOY_COOLIFY.md` |
| `docs/THREAT_MODEL.md` | What Umbra protects, from whom, and where that protection stops |
| `scripts/check.ps1` | Runs every check: clippy, all tests, the UI type check and `cargo audit` |
| `fuzz/` | cargo-fuzz targets for the wire decoders and ledger ops (nightly, Linux). The same properties run on stable in `crates/*/tests/robustness.rs` |

---

## Getting started

**Requirements:** Rust (stable, edition 2024) with the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`, for voice isolation), Node 20+, and on Windows the WebView2 runtime (preinstalled on Windows 11).

### Run the desktop app

```powershell
cd apps/desktop; npm install; npm run tauri dev
```

A new profile points at `http://127.0.0.1:7700`, the relay bundled in the app, which starts with Umbra and listens on this computer only. This is enough to try Umbra alone. To let other computers join, open Settings → Relay and choose "local network" or "internet", or add another relay under Settings → Privacy & network → Default relays.

### Try two users on one machine

Build once:

```powershell
cd apps/desktop; npm run tauri build -- --debug --no-bundle; cd ../..
```

Then launch the binary twice, with separate data directories:

```powershell
$env:UMBRA_DATA_DIR = "$PWD\.umbra-a"; Start-Process .\target\debug\umbra-desktop.exe
```

```powershell
$env:UMBRA_DATA_DIR = "$PWD\.umbra-b"; Start-Process .\target\debug\umbra-desktop.exe
```

Two devices cannot hide behind each other, so set **hops to 0** in both profiles (during onboarding, or in Settings → Privacy & network). Then create a community in one instance, copy an invite (right-click the community → Invite people) and paste it into **Join** in the other. Any online member with invite rights admits the join automatically.

### Ready-made demo

To skip the setup, seed a relay and two profiles (Alice and Bob) that already share a community and a conversation:

```powershell
cargo run --release -p umbra-core --example demo -- .\demo
```

Keep it running, since it is the relay. Start the app with `UMBRA_DATA_DIR` set to `.\demo\alice` and then to `.\demo\bob`. The passphrase for both is in `crates/umbra-core/examples/demo.rs`.

### UI-only preview

```powershell
cd apps/desktop; npm run dev
```

Then open http://localhost:5173. In a plain browser, the UI runs against an in-memory demo backend (`src/lib/mock.ts`), with no crypto and no network.

### Web edition

The same app also runs in a browser, with the engine compiled to WebAssembly in a worker and the profile stored in the browser's own storage (OPFS, or IndexedDB where OPFS is missing). It needs a relay on its own origin:

```powershell
cargo run -p umbra-relay -- --listen 127.0.0.1:7710
$env:UMBRA_DEV_RELAY = 'http://127.0.0.1:7710'; npm --prefix apps/desktop run dev:web
```

Building it needs the `wasm32-unknown-unknown` target, clang, and `wasm-bindgen-cli` at the version in `Cargo.lock` (`npm run build:wasm` says which). What the browser cannot do is hidden in the app with a reason: the hop network, the built-in Tor and SOCKS5 proxies, hosting a relay, Windows Hello and hardware keys, the tray and the updater.

A browser still chooses who sees its address (Settings → Privacy & network → Route to relays):

- **Direct.** The browser connects to each relay itself, and **each relay sees the user's IP address**. Plain-`http://` relays (such as those hosted from the desktop app) still go through the site's server, the only way an https page can reach them.
- **Through this site.** Every relay through the gateway of the server the app came from (`umbra-relay --gateway`, on by default in `docker-compose.yml`): relays see the server's address, the server sees the user's and which relays they use, never what they send. https relays go through it too, over TLS from the server on (`/v1/vias/`), with their certificates checked.
- **Tor Browser.** For a page open in Tor Browser, which carries everything the page fetches: no relay and not the site learns the address, and `.onion` relays can be reached. Umbra can't tell which browser it runs in, so choosing it asks first. "High anonymity" allows only this route.

With either of the last two, calls are refused unless the user allows them: call media can't take the gateway or Tor, and goes straight to the call's relay. Every route fails closed. The server also delivers the app's code on every visit. For those reasons the desktop app stays the private option.

On phones and tablets the web edition is the app: there is no App Store version. The app offers to install itself (iOS: Share → Add to Home Screen; Android and desktop Chromium: Install). Installing gives it its own icon and window. It also keeps the profile from being cleared: Safari can delete a site's data after 7 days without a visit, and other browsers can clear it under storage pressure. A service worker keeps the app shell and engine on the device, so it opens offline; it never handles relay traffic.

`scripts/build.ps1` builds both editions: the web edition (`dist/umbra-web-<version>.zip`) and the Windows installers.

---

## Running a relay for others

### With Docker or Coolify

`docker-compose.yml` runs the relay and the [web edition](#web-edition) on one domain: Caddy serves the app and proxies `/v1` to the relay. Desktop apps can use the same `https://` address as a relay. Nothing needs to be configured: the relay finds the server's public IP itself (STUN), and every variable has a default. [docs/DEPLOY_COOLIFY.md](docs/DEPLOY_COOLIFY.md) has the setup, the optional variables and the UDP ports calls need.

```powershell
docker compose up -d --build
```

### From the app

Settings → Relay runs the same relay inside Umbra. Choose who can connect: this computer, your local network, the internet, or anyone through Tor.

- **Tor onion service** needs no port forwarding and shows nobody your IP address. The relay listens on this computer only and is published at a `.onion` address, which stays the same between runs (its key is in the `tor` folder next to your profile). Members' desktop apps reach it through Tor by themselves, whatever route they use. It runs without TURN, the media forwarder and the hop-node directory, which would reveal where it is; a community can list a second relay for calls.

- For the internet, you need your public address and TCP port 7700 forwarded to you. The app can ask one of your relays or your router for the address. It can also ask the router to forward the port with UPnP, and it removes that mapping when the relay stops. If you would otherwise be listed by IP, it suggests a dynamic DNS name.
- While the relay is open beyond this computer, everything you hand out names its public address: invites, new communities, contact cards and link codes. Communities you can manage move to that address, and if your IP changes, the host moves them off the old one.
- TURN and the media forwarder are two switches. You can also run the relay without attachments.
- The relay can start with Umbra, before you unlock, and keep running in the tray when the window closes. Its settings and data live in a `relay` folder next to your profile, unencrypted. They contain no keys.
- The hop node (TCP 7711) also asks the router to forward its port, and Privacy & network shows why a node is not listed.

Read the warnings on that page first. The main one: hosting shows your IP address to everyone who uses the relay and ties it to the communities that use it.

### Standalone

```powershell
cargo run --release -p umbra-relay -- --listen 0.0.0.0:7700 --db relay.db --ttl-days 14 --pow-bits 14 --admin-token <secret> --policy-url https://example.org/abuse
```

| Flag (env var `UMBRA_RELAY_*`) | Default | Meaning |
|---|---|---|
| `--listen` | `0.0.0.0:7700` | HTTP + WebSocket address |
| `--db` | — | SQLite file for stored blobs |
| `--name` | `umbra-relay` | Name reported in `/v1/info` |
| `--pow-bits` | `14` | Base proof-of-work difficulty for writes: +1 bit per doubling past 4 KiB, at most 24. Stamps are bound to this relay and valid for ±10 minutes |
| `--ttl-days` | `14` | How long blobs are kept |
| `--max-mb` | `0` (no cap) | Storage cap; the oldest blobs are dropped to make room |
| `--no-files` | off | Refuse blobs over 260 KiB (no attachments), and say so in `/v1/info` |
| `--admin-token` | — | Enables `DELETE /v1/admin/blob/{id}` for takedowns |
| `--policy-url` | — | Abuse or policy page shown to clients |
| `--public-ip` | — | Address clients reach you at (needed for TURN and the forwarder) |
| `--turn-listen` | — | Run TURN/STUN, for example `0.0.0.0:3478` (UDP) |
| `--turn-min-port` / `--turn-max-port` | `49152` / `49999` | TURN relay port range |
| `--sfu-listen` | — | Run the media forwarder, for example `0.0.0.0:7701` (UDP) |
| `--onion` | off | Also publish the relay as a Tor onion service (port 80 of a `.onion` address, printed at start). With `--listen 127.0.0.1:7700` it is reachable only that way. Turns off the node directory; refuses TURN and the forwarder when listening on loopback only |
| `--tor-dir` | `tor` | Tor's state, including the onion service's key: keep it (and back it up) to keep the address |
| `--trusted-proxies` | — | Comma-separated addresses or ranges of reverse proxies whose `X-Forwarded-For` is believed. Without it the header is ignored |

Notes:

- Put the relay behind TLS (Caddy, nginx) and give clients the `https://` URL. Set `--trusted-proxies` to the proxy's address so `/v1/ip` and node listings see the real client.
- `GET /v1/ip` returns the caller's address, so people setting up a relay can learn their public IP. Nothing is stored.
- `GET /v1/info` reports limits, TURN and forwarder details. Clients pick these up by themselves.
- `GET /v1/nodes` is the hop node directory. Nodes solve a proof of work and pass a reachability check, and each listing lasts 10 minutes.
- `GET /metrics` exposes Prometheus counters.
- TURN credentials are time-limited and given to anyone who solves the proof of work, so there are no accounts. Media is end-to-end encrypted and you cannot read it, but you carry its bandwidth and see the IP addresses of the people in calls. A public TURN server refuses to relay into private and loopback address ranges.
- You are still the operator of a server, so know the rules where you run it. The design keeps what you hold to a minimum, but it does not make that question go away.

---

## How the pieces fit

1. **Identity.** A 24-word phrase derives a root secret. Each community gets its own persona keys, derived deterministically, so restoring the phrase restores them all.

2. **Unlocking.** Local data is encrypted under one random data key. Each way of unlocking is a slot that wraps that same key: the passphrase, "stay signed in" through the OS credential store, Windows Hello, or a FIDO2 key. Methods can be added and removed without re-encrypting anything. The passphrase slot always remains. A profile can instead require passphrase *and* security key together (Settings → Sign-in & security).

3. **Joining.** An invite (`umbra://join/…`) carries:
   - the community ID and the pinned genesis hash
   - relay hints: the community's relays plus up to 8 of the inviter's default relays
   - a size hint and a one-time secret

   Before joining, the app shows the community's name, size and retention, and whether its relays answer. The joiner posts a sealed join request. Any online member with invite rights validates it, records a `Join` op and adds the joiner to the MLS group. In upgraded communities, the joiner then downloads a bundle in chunks (the ledger from its last snapshot, and the MLS tree) and checks its hash, its spine and the tree before joining.

4. **Messaging.** Each community is one MLS group. Messages are MLS `PrivateMessage`s wrapped in an outer envelope keyed by a per-community routing secret. They are padded to size buckets and posted to every relay in the community's relay set. Mailbox IDs rotate daily.

5. **Ordering.** Commits go to the sequencer relay, so every member sees one commit order per epoch. Members publish a beacon of their group state. If two members at the same epoch hold different states, the sequencer has shown them different commits, and both are warned. Application messages use Lamport clocks, with clamped claims.

6. **Owner and roles.** Every moderation or settings change is a signed op. It takes effect when its author holds the permission, and every client applies it the same way. The rules follow Discord's:
   - The owner can do anything and can hand ownership on.
   - Administrator grants every permission, but its holder still cannot act on members or roles at or above their own highest role.
   - Nobody can grant a permission they lack.
   - Channel permissions are resolved from @everyone, then roles (denies, then allows), then the member's own overwrite. A synced channel uses its category's permissions.
   - A kick or ban triggers an MLS remove and a rotation of the routing secret.

7. **Ledger v4: checkpoints.** The owner can upgrade a community. After that, the upgrade, every checkpoint and every handover of ownership form a signed **spine**, and any op that neither leads up to the latest spine op nor builds on it is void.
   - The owner's devices write a checkpoint after 64 ops, after five quiet minutes, or soon after someone's authority is taken away.
   - A checkpoint signs a hash of the compacted state, and every member recomputes it.
   - After the second checkpoint, older ops are dropped, and a new member starts from a snapshot it can check against the pinned genesis.
   - An op that removes authority is ordered before whatever its target did at the same time, so a kicked, banned or demoted member cannot backdate an op to get in first.
   - Members that fall behind catch up from others: a few missing ops, or the whole ledger from its snapshot.

8. **Private channels.** A channel that @everyone cannot view gets its own MLS group under the community. Members who can view it publish key packages. Any member who already holds the channel's keys adds new viewers and removes members who lost access. Messages, reactions, pins and calls in that channel use its group.

9. **History and storage.** Retention is enforced on every device. Messages past their retention are deleted along with their cached files, and the store shrinks after deletes. Missed history (backfill) comes from one other member, is sealed to the asker, is limited to what the asker may read, and is checked against the authors' signatures. Community settings show the community's **footprint**: what it costs on every member's device, how fast it grows, and warnings when its relays cannot carry what it uses.

10. **Routes and Tor.** Relay traffic leaves a device by its route: hops (below), Tor, or Tor then hops. The built-in Tor is offered to the rest of the app as a SOCKS5 proxy on loopback, the same shape as the hop network's, so the relay client needs nothing new. It starts without contacting the network and bootstraps on first use. In Tor + hops the hop network dials member nodes and fetches its directory through Tor. Onion relays are dialled only through Tor, in every route.

11. **Hops.** Each device can run a hop node and list it on its relays. A client builds a telescoping circuit through N nodes. Each node holds one layer key and passes only fixed-size cells. The circuit is offered to the rest of the app as a password-protected SOCKS5 proxy on loopback. Nodes from the same /24 (or /48) are never used twice in one path, and the exit node connects only to relays it uses itself.

12. **Calls.** Full mesh up to 6 people, then a media forwarder on one of the community's relays, which passes on frames it cannot decrypt. Clients follow a move only to a relay already in the community's list. With hops on, the app gets a UDP tunnel on loopback in place of the TURN or forwarder address, and datagrams leave from the last hop. Only relayed ICE candidates ever leave a device: the core drops anything else.

13. **Devices and backups.** A linked device gets its own MLS leaf, bound to the persona by a signature. Unlinking removes its leaves and rotates routing in every group. A backup is an Argon2id + XChaCha20-Poly1305 file holding one device's full state.

---

## Cryptography at a glance

| Purpose | Construction |
|---|---|
| Group messaging | MLS, ciphersuite `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, `PURE_CIPHERTEXT` wire format |
| MLS leaf binding | Each leaf credential carries a hybrid signature by the persona over the MLS signature key |
| Identity signatures | Ed25519 + ML-DSA-65; both must verify; every signing context is domain-separated |
| Sealed boxes | X-Wing KEM + HKDF + XChaCha20-Poly1305 |
| Outer envelope | XChaCha20-Poly1305 under a key from the routing secret; mailbox = HKDF(routing secret, day) |
| Call media | AES-256-GCM per frame; key = HKDF(MLS exporter, epoch, sender) |
| Hop circuits | X-Wing per hop, then ChaCha20 layers over fixed-size cells |
| At rest | XChaCha20-Poly1305 per value, AAD = table and row key; data key wrapped per unlock slot |
| Passphrases | Argon2id, with parameters stored per slot and raised when the defaults go up |
| Hashing | SHA3-256 with length-prefixed parts |

The full table, adversaries and residual risks are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## Testing

Run everything before committing (clippy with warnings as errors, all tests, the UI type check, `cargo audit`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/check.ps1
```

Add `-Quick` to skip the end-to-end tests and the audit. Or run the pieces yourself:

```powershell
cargo test --workspace
```

```powershell
cd apps/desktop; npm run check
```

What the suites cover:

| Suite | Covers |
|---|---|
| `umbra-core/tests/e2e.rs`, `phase2.rs`, `private.rs`, `devices.rs`, `friends.rs`, `emoji.rs`, `calls.rs`, `hops.rs`, `tor.rs`, `v4.rs` | Multi-profile end-to-end runs against real relays: joins, roles, private channels, linking, DMs, emoji, call keys, hop circuits, the Tor routes, ledger v4 upgrade and catch-up |
| `umbra-core/tests/attacks.rs` | A modified client among honest members: clocks set to extreme values, forged or edited messages, unauthorized group changes, forked groups, banned members returning. Each test was confirmed to fail with its defence switched off |
| `umbra-ledger/tests/roles.rs`, `robustness.rs` | Permission algorithm and property tests on the ledger |
| `umbra-net/tests/hop.rs`, `hopnet.rs`, `tor_route.rs`, `relay_roundtrip.rs` | Cells, circuits, path selection, node directory, hops over Tor, onion relays only through Tor, relay client |
| `umbra-tor` | The SOCKS5 proxy and its password; `cargo test -p umbra-tor -- --ignored` also connects through the real Tor network |
| `umbra-relay/tests/host.rs`, `media.rs` | Relay hosting, TURN and the forwarder |
| `umbra-proto/tests/robustness.rs`, `fuzz/` | Decoders for hostile input |

---

## Releases and updates

The desktop app updates itself from this repository's GitHub releases, and only when you ask. Settings → Updates has "Check for updates", which asks GitHub once, and "Check for updates automatically", which is **off by default**. With it off, Umbra never contacts GitHub on its own. With it on, Umbra checks every few hours while a profile is unlocked. Either way a new version downloads in the background and installs at the next restart or when Umbra quits, and Settings → Updates offers "Restart to update".

- Checks follow your privacy settings: none while the network is cut, and through your SOCKS5 proxy when one is set. Without a proxy, GitHub sees your address when Umbra checks.
- The app reads `latest.json` from the latest release (`plugins.updater.endpoints` in `apps/desktop/src-tauri/tauri.conf.json`). Every package must carry the release signature, and the signature must name the version it announces (`requireSignedVersion`), so an old release cannot be passed off as a new one. NSIS installs update with the NSIS package and MSI installs with the MSI.
- The updater stays inert until `plugins.updater.pubkey` is set. Release builds produce signed update packages when `TAURI_SIGNING_PRIVATE_KEY` is set, and the installers alone when it is not:

```powershell
cd apps/desktop; npm run release
```

To publish a version, bump it everywhere it is written (Cargo, npm, Tauri, the voice crate), which commits and tags it, then push the tag:

```powershell
node scripts/bump-version.mjs patch   # or minor, major, or an exact X.Y.Z
git push origin main v0.3.1
```

GitHub Actions then publishes release `vX.Y.Z` with the MSI and NSIS installers and `umbra-web-<version>.zip`, and pushes the server images tagged with the version. Every push to `main` replaces the `nightly` pre-release with that build (the updater never offers it). With the `TAURI_SIGNING_PRIVATE_KEY` (and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`) repository secrets set, version releases also carry signed update packages and `latest.json`.

To turn the updater on, once, in PowerShell from `apps/desktop` (after `npm ci`, so `npx` runs this repository's Tauri CLI), with the GitHub CLI signed in as a repository admin:

```powershell
$k = "$HOME\.tauri\umbra-updater.key"
npx tauri signer generate -w $k
gh secret set TAURI_SIGNING_PRIVATE_KEY -R Reheight/Umbra --body (Get-Content -Raw $k).Trim()
gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD -R Reheight/Umbra
Get-Content "$k.pub"
```

1. `signer generate` asks for a password and writes the private key and `umbra-updater.key.pub`. Make the key on your own machine, never in CI. Keep the private key and its password safe: Tauri has no command to change the password, and a new key cuts off every installed copy, so losing either means installed copies can no longer update.
2. The private key must reach the secret with no line break after it, or signing fails ("failed to decode base64 secret key"); `.Trim()` sees to that. The second `gh secret set` asks for the password.
3. Paste what `Get-Content "$k.pub"` prints into `plugins.updater.pubkey` in `apps/desktop/src-tauri/tauri.conf.json` and release as usual.

A version release whose app has an update address stops before anything is built or published if `plugins.updater.pubkey` is empty or the `TAURI_SIGNING_PRIVATE_KEY` secret is missing (the preflight job). After the build, it stops before publishing if the build did not sign both update packages, or if a signature does not name the release's version or was made with another key (`scripts/check-update-signature.py`), because installed copies would refuse it. Copies older than the first release with the key cannot update themselves: they need that release installed by hand once.

Hand-written release notes go in `docs/releases/vX.Y.Z.md`. The release shows them above GitHub's generated list of changes, and the app shows them under "What is new".

---

## Known limitations

These are real gaps, not polish items. The threat model has the complete list.

- **No external audit.** OpenMLS's post-quantum ciphersuite is a release candidate, and the hop network is new anonymity code with no outside review. Do not treat it as equal to Tor.
- **Hops.**
  - The first hop sees your IP address, as a Tor guard does.
  - You are hidden only among the members relaying at that moment.
  - With fewer relaying members than the hop count, Umbra stays offline (or the call is not placed). 0 hops is a direct connection and shows relays your IP address.
  - A device behind a router that neither supports UPnP nor has TCP 7711 forwarded cannot relay for others.
  - Each call hop adds delay.
- **Calls.**
  - Without TURN or a forwarder on the community's relays (or a TURN server you add), there are no calls.
  - Relay TURN is UDP only.
  - Relayed calls end after 12 hours, when the credentials expire.
  - Large calls need a relay running `--sfu-listen`. A forwarded call is limited to 50 people, VP8 and Opus only, with no simulcast. It does not move back to a mesh when people leave.
  - Tor carries no UDP. In the Tor routes call media goes through member hops (over Tor); with call hops at 0, calls are refused there. In the hop route with call hops at 0, the relay carrying the call sees your address.
- **Private channels.**
  - A new viewer sees only messages sent after their device joined the channel's group.
  - Channel names, topics and permissions live in the shared ledger, so a modified client could list them.
  - The owner and Administrators hold every private channel's keys.
  - Keys reach a new viewer only while a member who already holds them is online.
- **Ledger.** Communities that have not been upgraded to v4 still replay the whole governance log. In upgraded ones, a sequencer relay can still delay or censor membership changes. It cannot forge them.
- **The bundled relay** serves plain HTTP. Content is end-to-end encrypted, but mailbox IDs, sizes and timing are visible on your network, so put a TLS proxy in front of a long-running public relay. UPnP does not open the TURN port range. The reachability check runs from your own network and can fail on routers that cannot connect to their own public address.
- **Security keys (FIDO2)** have not been tested against a real key. They need Windows 11 (WebAuthn API v4+) and a key with `hmac-secret`. Other platforms offer the passphrase and "stay signed in" only.
- **"Stay signed in"** lets anyone who can use your OS account open Umbra at launch. It is off by default.
- **Wrong-passphrase delays** are enforced by the app. Someone who copies the data file can guess offline at Argon2id speed.
- **Tor** is built in with Arti, which is newer than the C Tor daemon and less battle-tested, above all for onion services. You can point Umbra at your own tor daemon or Tor Browser instead. Tor's state (`tor/` next to the profile) is not encrypted. The web edition has no Tor of its own: opened in Tor Browser, with the Tor Browser route, it reaches onion relays through Tor Browser's Tor.
- **Onion relays** carry no calls (no UDP over Tor) and list no hop nodes. A new onion service can take a few minutes to become reachable.
- **Linked devices** share one root secret. Unlinking cuts a device off from new traffic, but it cannot make that device forget your identity. A device offline for more than about two weeks may need linking again. Calls are not coordinated between your devices.
- **Restoring from the phrase** recovers your identities but not your memberships or history. Use a backup file for those, run only one copy, and expect a backup older than about two weeks to need fresh invites.
- **Shared blocklists** match exact files (SHA-256) only. The list's host can see that someone fetched it, and lists are not fetched through hops.
- **Notifications** are local only, so nothing arrives while Umbra is closed or locked.
- **Disk encryption** is per-value AEAD, not SQLCipher. Row counts and approximate sizes are visible to someone with the file.
- **Local-only preferences.** Mutes, notification levels, notes and blocks stay on one device. Blocking hides a member on your side; they are not told.
- **Permission bit 62 (Administrator)** is beyond JavaScript's safe-integer range. The UI handles it, but take care when extending it.
- **Untested in the running app:** calls across real NATs and the public internet, a real seven-person move to the forwarder, UPnP against a real router, and some multi-device edge cases. These have been exercised only in tests or the demo.

---

## On liability

Using a ledger does not put anyone above the law. The design reduces exposure structurally:

- No central operator exists.
- Relays hold only short-lived ciphertext, with expiry and a takedown hook.
- Each community's owner and moderators moderate it, and every action is recorded in its signed audit log.
- Communities can limit what is kept and for how long.

Anyone deploying or operating Umbra should get their own legal advice.

---

## License

Umbra is **source-available** under the [Umbra Terms 1.0](LICENSE.md). Individuals also get the PolyForm Noncommercial License 1.0.0.

**Individuals** (a person acting only for themselves) may:

- Fork, modify, and share it at no charge, including changed versions.
- Use it for personal projects, hobbies, study, research, and experiments.

**Organizations** (any company, nonprofit, school, or group, and any government, agency, military, intelligence or law-enforcement body, plus anyone acting for one) may only:

- Run the official, unmodified release builds from the [releases page](https://github.com/Reheight/Umbra/releases) to talk among their own people and with those they deal with.

Organizations may not modify it, build it from source, run unofficial builds, redistribute it, sell it, or host it for others. Individuals using it commercially get only the organizations' rights. Anything else needs a separate written license.

**Nobody may** use Umbra, a version of it, or knowledge of its code to poison or forge network state, disrupt networks they don't run, deanonymize or surveil users, or break its encryption or governance. Doing so ends all your rights under the license at once. Good-faith security research on your own network, or with the operator's permission, is allowed if you report what you find privately first.

Umbra also includes third-party components under their own licenses (MIT, Apache-2.0, BSD, MPL-2.0 and others). The Umbra Terms do not limit your rights in those components. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists them, with their license texts and where to get their source, and ships with every release.

Anyone you share a copy with must also get the license terms and the `Required Notice:` lines at the top of [LICENSE.md](LICENSE.md).

For other licensing, open an issue or contact the maintainer.
