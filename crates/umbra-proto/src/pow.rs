//! Hashcash-style proof of work attached to relay writes. It rate-limits spam
//! without accounts or IP tracking (useless behind Tor anyway).

/// Work hash: SHA3-256 of the mailbox, body hash and nonce.
fn work(mailbox: &[u8; 32], body_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    umbra_crypto::hash(&[b"umbra-pow-v1", mailbox, body_hash, &nonce.to_le_bytes()])
}

fn leading_zero_bits(h: &[u8; 32]) -> u32 {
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

pub fn solve(mailbox: &[u8; 32], body: &[u8], bits: u32) -> u64 {
    let bh = body_hash(body);
    let start: u64 = u64::from_le_bytes(umbra_crypto::random_bytes());
    let mut nonce = start;
    loop {
        if leading_zero_bits(&work(mailbox, &bh, nonce)) >= bits {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn verify(mailbox: &[u8; 32], body: &[u8], nonce: u64, bits: u32) -> bool {
    leading_zero_bits(&work(mailbox, &body_hash(body), nonce)) >= bits
}

#[cfg(test)]
mod tests {
    #[test]
    fn solve_verify() {
        let n = super::solve(&[1; 32], b"body", 10);
        assert!(super::verify(&[1; 32], b"body", n, 10));
        assert!(!super::verify(&[1; 32], b"other", n, 20));
    }
}
