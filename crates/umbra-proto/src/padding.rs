//! Size-bucket padding so ciphertext length reveals only a coarse size class.

use crate::ProtoError;

pub const BUCKETS: &[usize] = &[256, 1024, 4096, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024];

/// `len(u32 LE) || data || zeros` rounded up to the next bucket. Payloads above
/// the largest bucket are rounded up to a multiple of it.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let need = data.len() + 4;
    let target = BUCKETS.iter().copied().find(|b| *b >= need).unwrap_or_else(|| {
        let max = *BUCKETS.last().expect("non-empty");
        need.div_ceil(max) * max
    });
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(target, 0);
    out
}

pub fn unpad(padded: &[u8]) -> Result<&[u8], ProtoError> {
    if padded.len() < 4 {
        return Err(ProtoError::Padding);
    }
    let n = u32::from_le_bytes(padded[..4].try_into().expect("4 bytes")) as usize;
    padded.get(4..4 + n).ok_or(ProtoError::Padding)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn buckets() {
        assert_eq!(pad(b"").len(), 256);
        assert_eq!(pad(&[1; 252]).len(), 256);
        assert_eq!(pad(&[1; 253]).len(), 1024);
        assert_eq!(pad(&[1; 3_000_000]).len(), 3 * 1024 * 1024);
        let p = pad(b"hello");
        assert_eq!(unpad(&p).unwrap(), b"hello");
    }
}
