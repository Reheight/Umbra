# Threat model

What Umbra tries to protect, from whom, and where the protection stops.

## Assets

1. **Message and file content.** This includes call audio and video.
2. **Social graph.** Who is in which community, and who talks to whom.
3. **Identity.** Linking a persona to a real person, or one persona to another.
4. **Community integrity.** Nobody can forge moderation, permissions or membership.
5. **Private channel content** from members who are not allowed to view the channel.

## Adversaries and what they get

| Adversary | Sees | Cannot |
|---|---|---|
| **Relay operator** | Envelope sizes (padded to buckets), timing, rotating mailbox IDs, client IPs (unless Tor is used), proof-of-work stamps | Read content. Learn sender identities. Tell which community a mailbox belongs to without an invite. Forge or reorder messages undetected (MLS authenticates; reordering commits only stalls clients). |
| **Network observer** | That you talk to relays (including the ones carrying your calls), plus TLS metadata. | Read content. High mode adds Tor for relay traffic, which hides your IP from relays other than those carrying your calls. |
| **Store-now-decrypt-later (quantum)** | Recorded ciphertext | Decrypt it: key agreement is X-Wing (ML-KEM-768 + X25519) at every layer (MLS, sealed boxes, SFrame keys come from MLS). |
| **Malicious member** | Everything in communities they belong to that they are allowed to view, as long as they are members. Who is in a call, but not the offers, answers and ICE candidates exchanged in it, and never another member's IP address. The names, topics and permissions of private channels (see below). | Read a private channel they cannot view: its content is encrypted to a separate MLS group they are not in, and clients drop private-channel content that arrives any other way. Read messages after removal: a ban or kick is an MLS remove plus a routing rotation. Forge others' messages or ledger ops (hybrid signatures). Exceed their ledger permissions; every client re-validates. |
| **Malicious owner or Administrator** | Everything in the community, including every private channel: they can always view them, so their devices hold the keys | Act as another member (signatures). Read anything outside the community. Rewrite history: past ops stay in the signed log, and a transfer of ownership is itself a signed op. |
| **Someone you let use your bundled relay** | What any relay operator sees, from the other side: your relay's IP address, which is your home address if you host from home | Read content or learn which persona is yours from the relay alone. |
| **Malicious invitee/relay serving a fake community** | n/a | Substitute a different community: the invite pins the genesis hash. |
| **Someone with a backup file** | One encrypted blob and its size | Read it without the backup passphrase (Argon2id, then XChaCha20-Poly1305 over the whole file, header included). They can guess passphrases offline, so the backup passphrase should be strong. |
| **Someone at your unlocked desk** | Whatever is open | Come back later: Umbra locks after 15 idle minutes by default and when the OS session locks or the machine sleeps (both adjustable). Locking closes the store and drops decrypted state from the UI. Not during a call. |
| **Device thief (machine off or signed out)** | An encrypted SQLite file, the list of unlock methods and the failed-attempt counter | Read it without the passphrase, the Windows Hello gesture or the security key (each unwraps the data key; then per-value AEAD bound to table and row). The OS credential store entry for "stay signed in" is protected by the OS account password. With "passphrase and key required", they need both. |
| **Someone using your OS account** | With "stay signed in": everything, by launching Umbra | Without it: open Umbra without the passphrase, Hello gesture or key. Hello needs a PIN or biometric each time. |

## Explicit non-goals and residual risks

- **Endpoint compromise.** Malware on your device sees everything you see. No messenger protects against that.
- **Members leaking content.** Anyone in a community can screenshot or export it. Retracting or editing a message is a request to honest clients, not deletion.
- **Traffic analysis by a global observer.** Padding and mailbox rotation raise the cost. Without Tor plus cover traffic, timing correlation remains possible. Umbra does not send cover traffic yet.
- **Sequencer relay.** The first relay in a community's list orders commits. A malicious sequencer can delay or censor membership changes; it cannot forge them. Members with Manage community can replace it.
- **Owner power is total inside a community.** The owner bypasses every permission and the role hierarchy, cannot be kicked or banned, and alone can transfer ownership. This is Discord's model by choice: a community is only as trustworthy as its owner. Administrators are bounded by the hierarchy but can still view every channel.
- **Friend and message requests from a community.** Each member posts a contact card for their community persona into the community group, so other members can seal requests to them. A member can therefore write to that persona's inbox, and sees when one member sends another a sealed message (who to whom, not what it is). Sending or accepting a request reveals your profile name and safety number to that one person, linking your community persona to your identity elsewhere; the UI says so before sending.
- **Private channel names are not secret.** Channels, categories, topics and permission overwrites are part of the community ledger every member replays. The UI hides channels you cannot view; a modified client could list their names and see who has access. Content, reactions, pins and call keys are protected by the channel's own MLS group.
- **Private channel membership is maintained by members.** Any member who already holds a channel's keys adds new viewers' devices (when their leaf is in the community group and the ledger says they can view) and removes those who lost access. A malicious member who holds the keys could leak content, as with any member, or delay removals, which other key holders also perform. A member who is removed from the channel reads nothing sent after the removal commit.
- **Hosting a relay from home.** The bundled relay listens on your machine. Everyone whose client uses it learns your IP address, and anyone who sees a community's relay list can tie that address to the community, including people outside it if the list leaks through an invite. This holds even in high-anonymity mode, which only routes your own client's traffic through Tor. "Detect public address" connects to the chosen relay directly, not through Tor, and UPnP tells your router which ports to open. The relay's config and database are not encrypted; they hold only ciphertext and settings. Operators see client IPs and timing, as for any relay.
- **Join admission.** Any online member with invite rights admits joiners. A leaked invite admits whoever holds it until it expires, runs out of uses, or is revoked.
- **Member IP addresses.** No traffic goes member to member: direct peer-to-peer (gossip, LAN discovery, DHT) is never started, and calls use relay-only ICE in every mode. The core drops every ICE candidate that is not a relayed address before it is sent, blanks the related address on those that are, and seals offers, answers and candidates to a per-call key of the one recipient, so a modified UI or a WebView bug cannot hand an address to other members. STUN is not used. What remains: the relays you use see your IP address (unless you use Tor or a VPN), and the relay carrying a call always does.
- **A required proxy that is missing or unusable** leaves Umbra offline. It does not fall back to connecting directly. If a proxy stops working mid-session, existing relay connections through it fail and are not re-made another way; an established call is not torn down by the app (its media never used the proxy).
- **The hop network.** By default a client reaches relays through 3 other members' devices ("hops", 0 to 10, set per device), in the way Tor builds circuits: each hop holds one layer key, sees only the step before and after it, and passes fixed-size cells. The relay sees the last hop's address. The last hop sees which relay, and TLS ciphertext where the relay uses `https`; it connects only to relays it uses itself. Limits, stated plainly:
  - The first hop sees your IP address, as a Tor guard does. It does not see the relay or the content. One first hop is kept per session.
  - Relays see the IP address of every device that relays for others (it has to be listed to be found), and the first fetch of that list is direct. So relays learn "this address runs Umbra", not which mailboxes or personas are its.
  - You are hidden among the members relaying at that moment. With few of them, an observer of the network, or one party running several nodes, can link you to your traffic by timing or by holding both ends of a path. Nodes on one /24 (or /48) are not used twice in a path; nothing else limits one party running many nodes.
  - With fewer relaying members than hops, the client stays offline. It never builds a shorter path or connects directly on its own. 0 hops is the user's explicit choice and shows relays the IP address.
  - A SOCKS5 proxy (or High mode) replaces hops; such a device runs no node.
  - A device behind a router that does not forward its node port cannot relay for others.
  - Calls are not carried through hops: with hops on, the client offers no call servers, so calls are unavailable. Shared blocklists are not fetched through hops either.
  - This is new anonymity code without outside review. Do not treat it as equal to Tor.

- **Relays that carry calls.** A relay running TURN or the media forwarder sees the IP address of everyone whose call goes through it, when, for how long and how much they send, even in high mode: call media is UDP and does not use the SOCKS5 proxy. It cannot read media (SFrame keys come from MLS) or signaling (inside MLS). A forwarding room is named by a hash of a random secret sent inside MLS, and each member's stream label is a hash of that secret and their member id, so the relay sees a room with numbered streams, not a community or its members. It can drop or delay frames. Altered frames fail authentication, but frames carry no replay check, so a forwarder (like anyone on the media path) could replay frames from the current key epoch.
- **TURN credentials** are given to anyone who solves the relay's proof of work, and work for 12 hours. They are not tied to a community, so a relay's TURN server is usable by strangers; operators pay for that bandwidth. A public TURN server refuses to relay to private, loopback and link-local addresses, so it cannot be used to reach the operator's internal network.
- **Who moves a call to a forwarder.** Any call participant can announce the move, and clients only follow it to a relay already in the community's relay list, so a member cannot redirect a call's media to a server of their choosing.
- **Unlock methods are only as strong as the weakest enabled one.** Any standalone slot opens the store. "Stay signed in" reduces protection to the OS account; Windows Hello to the Hello PIN or biometric on this machine; a security key to possession of the key and its PIN if it has one. The passphrase slot is always there, so a weak passphrase weakens every setup except "passphrase and key required", which removes every other unlock method and folds the key's `hmac-secret` output into the passphrase's wrapping key.
- **Wrong-passphrase delays** are stored unencrypted next to the database and enforced by the app. They slow down someone at the lock screen, not someone who copies the file and guesses offline. Argon2id parameters are stored per slot and raised on the next unlock when the defaults go up.
- **Secrets in memory.** Passphrases and recovery phrases are wiped from Rust memory after use, and the UI clears its inputs. JavaScript strings in the WebView cannot be wiped, so they stay in that process's memory until it reuses it.
- **Notifications.** The default mode shows no names or text. "Full" mode hands the sender, place and message start to the operating system, which may show them on the lock screen and keep them in its notification history.
- **Clipboard.** The recovery phrase is copied with markers that keep it out of Windows clipboard history and cloud sync, and is cleared after a minute. Any program running as you can still read the clipboard during that minute. On other platforms the plain clipboard is used.
- **Blocklist hosts.** A community's shared blocklist is fetched from its URL by each member. The host learns that a client fetched it, and from which address unless a proxy is configured.
- **Linked devices share one root secret.** Each device has its own MLS leaf, bound to the persona by a signature, so other members see one member with several leaves. Any device that holds the root secret can derive every sibling's leaf key seed, read and write the self-addressed sync mailbox, and link further devices. Unlinking removes the device's leaves and rotates routing in every group, which cuts it off from new traffic, but a malicious or stolen device still knows the root secret and can impersonate you. The only full remedy is a new identity.
- **Link codes.** The code carries a mailbox secret, not key material. Someone who intercepts it within its 10 minutes can answer in place of the real device; the six check digits (a hash of the answering device's X-Wing key and id) are what catches this, so approving without comparing them defeats the protection. The bundle is sealed to the X-Wing key shown by those digits, and relays see only ciphertext.
- **Device adds are checked by leaf, not by committer.** A group accepts a new leaf for an existing member when the persona's signature binds it; it does not check which member's device committed the add.
- **Backups are clones.** Restoring a backup and continuing to run the original gives two devices the same group state; they fall out of step and lose messages. A restored device rotates its keys in every group soon after, in case the file was exposed.
- **Persona linkage by behavior.** Unlinkable keys do not stop writing-style or timing correlation across communities.
- **Implementation risk.** The code is unaudited, and the OpenMLS post-quantum ciphersuite is a release candidate. Treat this as a prototype.

## Cryptographic choices

| Purpose | Construction |
|---|---|
| Group messaging | MLS, ciphersuite `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, `PURE_CIPHERTEXT` wire format |
| MLS leaf binding | Each leaf credential carries a hybrid (Ed25519 + ML-DSA-65) signature by the persona over the MLS signature key |
| Identity signatures | Ed25519 + ML-DSA-65. Both must verify. Every signing context is domain-separated. |
| Sealed boxes (join requests, DM invites) | X-Wing KEM + HKDF + XChaCha20-Poly1305 |
| Outer envelope | XChaCha20-Poly1305 under a key derived from the per-community routing secret. Mailbox = HKDF(routing secret, day). |
| Media | AES-256-GCM per frame. Per-sender key = HKDF(MLS exporter "umbra-sframe-v1" for the channel, epoch, sender ID). |
| At rest | A random data key used for XChaCha20-Poly1305 per value, AAD = table and row key. The data key is wrapped once per unlock slot. |
| Unlock slots | Passphrase: Argon2id (parameters stored per slot). Other slots: HKDF of a 32-byte secret from the OS credential store, a Windows Hello signature over a per-slot challenge, or a FIDO2 key's `hmac-secret` output. "Passphrase and key required" mixes the `hmac-secret` output into the passphrase slot's key. |
| Hashing | SHA3-256 with length-prefixed parts |
