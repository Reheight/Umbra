# Threat model

What Umbra tries to protect, from whom, and where the protection stops.

## Assets

1. **Message and file content.** This includes call audio and video.
2. **Social graph.** Who is in which community, and who talks to whom.
3. **Identity.** Linking a persona to a real person, or one persona to another.
4. **Community integrity.** Nobody can forge moderation, votes or membership.

## Adversaries and what they get

| Adversary | Sees | Cannot |
|---|---|---|
| **Relay operator** | Envelope sizes (padded to buckets), timing, rotating mailbox IDs, client IPs (unless Tor is used), proof-of-work stamps | Read content. Learn sender identities. Tell which community a mailbox belongs to without an invite. Forge or reorder messages undetected (MLS authenticates; reordering commits only stalls clients). |
| **Network observer** | That you talk to relays, plus TLS metadata. In standard mode, also P2P peers and WebRTC endpoints. | Read content. High mode adds Tor and relay-only ICE, which hide your IP from relays and peers. |
| **Store-now-decrypt-later (quantum)** | Recorded ciphertext | Decrypt it: key agreement is X-Wing (ML-KEM-768 + X25519) at every layer (MLS, sealed boxes, SFrame keys come from MLS). |
| **Malicious member** | Everything in communities they belong to, as long as they are members | Read messages after removal: a ban or kick is an MLS remove plus a routing rotation. Forge others' messages or ledger ops (hybrid signatures). Exceed their ledger permissions; every client re-validates. |
| **Malicious invitee/relay serving a fake community** | n/a | Substitute a different community: the invite pins the genesis hash. |
| **Someone with a backup file** | One encrypted blob and its size | Read it without the backup passphrase (Argon2id, then XChaCha20-Poly1305 over the whole file, header included). They can guess passphrases offline, so the backup passphrase should be strong. |
| **Someone at your unlocked desk** | Whatever is open | Come back later: Umbra locks after 15 idle minutes by default and when the OS session locks or the machine sleeps (both adjustable). Locking closes the store and drops decrypted state from the UI. Not during a call. |
| **Device thief** | An encrypted SQLite file | Read it without the passphrase (Argon2id, then a wrapped data key, then per-value AEAD bound to table and row). |

## Explicit non-goals and residual risks

- **Endpoint compromise.** Malware on your device sees everything you see. No messenger protects against that.
- **Members leaking content.** Anyone in a community can screenshot or export it. Retracting or editing a message is a request to honest clients, not deletion.
- **Traffic analysis by a global observer.** Padding and mailbox rotation raise the cost. Without Tor plus cover traffic, timing correlation remains possible. Umbra does not send cover traffic yet.
- **Sequencer relay.** The first relay in a community's list orders commits. A malicious sequencer can delay or censor membership changes; it cannot forge them. Communities can vote to replace it.
- **Join admission.** Any online member with invite rights admits joiners. A leaked invite admits whoever holds it until it expires, runs out of uses, or is revoked.
- **WebRTC in standard mode** reveals your IP to call peers, and to any STUN/TURN server you configure. Use high mode with your community's own TURN server to avoid this.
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
| At rest | Argon2id passphrase key, which wraps a random data key used for XChaCha20-Poly1305 per value with AAD = table and row key |
| Hashing | SHA3-256 with length-prefixed parts |
