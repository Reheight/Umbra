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
| **Device thief** | An encrypted SQLite file | Read it without the passphrase (Argon2id, then a wrapped data key, then per-value AEAD bound to table and row). |

## Explicit non-goals and residual risks

- **Endpoint compromise.** Malware on your device sees everything you see. No messenger protects against that.
- **Members leaking content.** Anyone in a community can screenshot or export it. Retracting or editing a message is a request to honest clients, not deletion.
- **Traffic analysis by a global observer.** Padding and mailbox rotation raise the cost. Without Tor plus cover traffic, timing correlation remains possible. Umbra does not send cover traffic yet.
- **Sequencer relay.** The first relay in a community's list orders commits. A malicious sequencer can delay or censor membership changes; it cannot forge them. Communities can vote to replace it.
- **Join admission.** Any online member with invite rights admits joiners. A leaked invite admits whoever holds it until it expires, runs out of uses, or is revoked.
- **WebRTC in standard mode** reveals your IP to call peers, and to any STUN/TURN server you configure. Use high mode with your community's own TURN server to avoid this.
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
