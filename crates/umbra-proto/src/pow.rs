//! Hashcash-style proof of work attached to relay writes. It rate-limits spam
//! without accounts or IP tracking (useless behind Tor anyway).
//!
//! Version 2. A stamp is `(minute, nonce)`, sent as `x-umbra-pow:
//! <minute>:<nonce>`. The work is SHA3 over
//!
//! * the tag: the mailbox for a post, or a fixed tag per endpoint,
//! * the relay's id (`pow_id` in its `/v1/info`), so a stamp is only good at
//!   the relay it was made for,
//! * the minute (Unix time / 60), which the relay accepts within
//!   [`WINDOW_MINUTES`] of its own clock, remembering every stamp it took
//!   until it falls out of the window, so a stamp is good once,
//! * a hash of the body, and the nonce.
//!
//! The work asked for grows with the body: [`required_bits`] adds a bit each
//! time the size doubles past [`SIZE_STEP`], so storing a 2 MiB blob costs
//! about a thousand times what a short message does.

use crate::relay_api::RelayInfo;

/// The proof-of-work version this build speaks. Relays advertise theirs in
/// [`RelayInfo::pow_version`]; one that says otherwise (or nothing: an older
/// relay) is refused with a clear error instead of being sent stamps it
/// cannot check.
pub const VERSION: u32 = 2;
/// Body size each extra bit of work pays for, doubling.
pub const SIZE_STEP: usize = 4096;
/// The most bits [`required_bits`] asks for over a relay's base, whatever
/// the size. Equal to the most a client solves (`umbra_net::relay::MAX_POW_BITS`).
pub const MAX_BITS: u32 = 24;
/// How many minutes a stamp's time may be from the relay's clock.
pub const WINDOW_MINUTES: u64 = 10;

/// Bits of work a body of `len` bytes needs at a relay whose base is
/// `base`: `base + ceil(log2(max(1, len / SIZE_STEP)))`, capped at
/// [`MAX_BITS`] (or at `base`, if a relay asks for more than that anyway).
pub fn required_bits(base: u32, len: usize) -> u32 {
    let units = len.div_ceil(SIZE_STEP).max(1) as u64;
    let extra = u64::BITS - (units - 1).leading_zeros();
    base.saturating_add(extra).min(MAX_BITS.max(base))
}

/// A solved proof of work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stamp {
    /// Unix time in minutes, by the relay's clock.
    pub minute: u64,
    pub nonce: u64,
}

impl Stamp {
    /// The `x-umbra-pow` header value.
    pub fn header(&self) -> String {
        format!("{}:{}", self.minute, self.nonce)
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (m, n) = s.trim().split_once(':')?;
        Some(Self { minute: m.parse().ok()?, nonce: n.parse().ok()? })
    }

    /// Whether this stamp's time is within [`WINDOW_MINUTES`] of `now_minute`.
    pub fn fresh(&self, now_minute: u64) -> bool {
        self.minute.abs_diff(now_minute) <= WINDOW_MINUTES
    }

    /// What a relay remembers to refuse this stamp a second time.
    pub fn replay_key(&self, tag: &[u8; 32], body_hash: &[u8; 32]) -> [u8; 32] {
        umbra_crypto::hash(&[b"umbra-pow-seen-v2", tag, body_hash, &self.minute.to_le_bytes(), &self.nonce.to_le_bytes()])
    }
}

/// The current minute by a clock `offset_secs` ahead of this one.
pub fn minute_now(offset_secs: i64) -> u64 {
    (crate::now_ms() / 1000).saturating_add_signed(offset_secs) / 60
}

/// The work hash of one attempt.
pub fn work(tag: &[u8; 32], relay: &[u8; 32], minute: u64, body_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-pow-v2", tag, relay, &minute.to_le_bytes(), body_hash, &nonce.to_le_bytes()])
}

pub fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

pub fn body_hash(body: &[u8]) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-pow-body", body])
}

/// Solve at exactly `bits` (see [`required_bits`] for what a relay asks).
pub fn solve(tag: &[u8; 32], relay: &[u8; 32], minute: u64, body: &[u8], bits: u32) -> Stamp {
    let bh = body_hash(body);
    let mut nonce: u64 = u64::from_le_bytes(umbra_crypto::random_bytes());
    loop {
        if leading_zero_bits(&work(tag, relay, minute, &bh, nonce)) >= bits {
            return Stamp { minute, nonce };
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Whether `stamp` carries `bits` of work for this tag, relay and body. The
/// time window and the replay check are the relay's to do.
pub fn verify(tag: &[u8; 32], relay: &[u8; 32], body: &[u8], stamp: &Stamp, bits: u32) -> bool {
    leading_zero_bits(&work(tag, relay, stamp.minute, &body_hash(body), stamp.nonce)) >= bits
}

/// What a client needs from a relay's `/v1/info` to make stamps for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowParams {
    pub base_bits: u32,
    /// The relay's id.
    pub relay: [u8; 32],
    /// How far the relay's clock is ahead of this one, in seconds.
    pub clock_offset: i64,
}

impl PowParams {
    pub fn from_info(info: &RelayInfo) -> Result<Self, String> {
        if info.pow_version == 0 {
            return Err(format!(
                "it runs an older Umbra (no proof-of-work version; this app speaks version {VERSION}) and needs updating"
            ));
        }
        if info.pow_version != VERSION {
            return Err(format!(
                "the relay uses proof-of-work version {} and this app version {VERSION}; one of them needs updating",
                info.pow_version
            ));
        }
        let relay = hex::decode(&info.pow_id).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()).ok_or("the relay gave no valid proof-of-work id")?;
        let clock_offset = if info.time == 0 { 0 } else { info.time as i64 - (crate::now_ms() / 1000) as i64 };
        Ok(Self { base_bits: info.pow_bits, relay, clock_offset })
    }

    /// Bits a body of `len` bytes needs at this relay.
    pub fn bits_for(&self, len: usize) -> u32 {
        required_bits(self.base_bits, len)
    }

    /// The current minute by the relay's clock.
    pub fn minute(&self) -> u64 {
        minute_now(self.clock_offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_verify() {
        let s = solve(&[1; 32], &[2; 32], 100, b"body", 10);
        assert!(verify(&[1; 32], &[2; 32], b"body", &s, 10));
        assert!(!verify(&[1; 32], &[2; 32], b"other", &s, 20));
        assert_eq!(Stamp::parse(&s.header()), Some(s));
        assert_eq!(Stamp::parse("123"), None);
        assert_eq!(Stamp::parse("x:1"), None);
    }

    #[test]
    fn bits_grow_with_size() {
        assert_eq!(required_bits(14, 0), 14);
        assert_eq!(required_bits(14, 4096), 14);
        assert_eq!(required_bits(14, 4097), 15);
        assert_eq!(required_bits(14, 8192), 15);
        assert_eq!(required_bits(14, 8193), 16);
        assert_eq!(required_bits(14, 64 * 1024), 18);
        assert_eq!(required_bits(14, 2 * 1024 * 1024), 23);
        assert_eq!(required_bits(14, 2 * 1024 * 1024 + 4096), 24);
        assert_eq!(required_bits(20, 2 * 1024 * 1024), MAX_BITS);
        assert_eq!(required_bits(0, 2 * 1024 * 1024), 9);
        assert_eq!(required_bits(30, 1), 30, "a relay's own base is never lowered");
    }
}
