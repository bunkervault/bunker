//! Winternitz one-time signatures (w = 256) with a checksum.
//!
//! Based on the scheme in the `solana-winternitz` 0.1.1 crate (keccak256 truncated
//! to 28 bytes per chain step, chains of length 256, the signer hashes a secret
//! 256 - d times and the verifier hashes the signature element d more times).
//!
//! Changes against that crate, and why:
//! - 28 message digits (the first 28 bytes of keccak256(message)) plus 2 checksum
//!   digits, 30 chains in total. The crate signs all 32 digest bytes with no
//!   checksum, so anyone holding a signature can hash elements forward and sign
//!   any digest that is digit-wise lower (a forgery on a different recipient).
//!   Here a forger can only lower digits, and lowering any message digit raises
//!   C = sum(255 - d_i), which would need a checksum digit to rise: impossible
//!   without inverting the hash.
//! - The pubkey hash is keccak256 over the 30 chain ends concatenated (one hash),
//!   not a merkle tree of 32 leaves.
//! - Messages carry a per-instruction tag and bind the program id and vault.
#![no_std]

use solana_nostd_keccak::{hash, hashv};

/// Bytes per chain element (keccak256 truncated).
pub const N: usize = 28;
/// Message digits: the first 28 bytes of keccak256(message).
pub const MSG_DIGITS: usize = 28;
/// Message digits plus 2 checksum digits.
pub const CHAINS: usize = 30;
/// Signature length in bytes.
pub const SIG_LEN: usize = CHAINS * N;
/// Chain length (steps from secret to public end).
pub const CHAIN_LEN: usize = 256;

pub const CLOSE_TAG: &[u8] = b"lastkey:close:v1";
pub const SPLIT_TAG: &[u8] = b"lastkey:split:v1";
pub const SECRET_TAG: &[u8] = b"lastkey:sk:v1";

#[inline(always)]
fn step(x: &[u8; N]) -> [u8; N] {
    let h = hash(x);
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    out
}

#[inline(always)]
pub fn chain(mut x: [u8; N], times: usize) -> [u8; N] {
    for _ in 0..times {
        x = step(&x);
    }
    x
}

/// Digits signed for a message digest: 28 message digits then the checksum
/// C = sum(255 - d_i) as two big-endian base-256 digits.
pub fn digits(digest: &[u8; 32]) -> [u8; CHAINS] {
    let mut out = [0u8; CHAINS];
    out[..MSG_DIGITS].copy_from_slice(&digest[..MSG_DIGITS]);
    let mut c: u16 = 0;
    for d in &digest[..MSG_DIGITS] {
        c += 255 - *d as u16;
    }
    out[MSG_DIGITS] = (c >> 8) as u8;
    out[MSG_DIGITS + 1] = (c & 0xff) as u8;
    out
}

/// Number of chain steps the verifier performs for these digits.
pub fn verify_steps(digits: &[u8; CHAINS]) -> u32 {
    digits.iter().map(|d| *d as u32).sum()
}

pub fn close_message_digest(program_id: &[u8; 32], vault: &[u8; 32], refund: &[u8; 32]) -> [u8; 32] {
    hashv(&[CLOSE_TAG, program_id, vault, refund])
}

pub fn split_message_digest(
    program_id: &[u8; 32],
    vault: &[u8; 32],
    amount: u64,
    split: &[u8; 32],
    refund: &[u8; 32],
) -> [u8; 32] {
    hashv(&[SPLIT_TAG, program_id, vault, &amount.to_le_bytes(), split, refund])
}

/// Recover the pubkey hash a signature commits to for the given digits.
pub fn recover_pubkey_hash(sig: &[u8; SIG_LEN], digits: &[u8; CHAINS]) -> [u8; 32] {
    let mut ends = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let mut el = [0u8; N];
        el.copy_from_slice(&sig[i * N..(i + 1) * N]);
        let end = chain(el, digits[i] as usize);
        ends[i * N..(i + 1) * N].copy_from_slice(&end);
    }
    hash(&ends)
}

/// Secret chain starts derived from a 32-byte seed.
pub fn secret_from_seed(seed: &[u8; 32]) -> [[u8; N]; CHAINS] {
    let mut sk = [[0u8; N]; CHAINS];
    for (i, s) in sk.iter_mut().enumerate() {
        let h = hashv(&[SECRET_TAG, seed, &[i as u8]]);
        s.copy_from_slice(&h[..N]);
    }
    sk
}

pub fn pubkey_hash(seed: &[u8; 32]) -> [u8; 32] {
    let sk = secret_from_seed(seed);
    let mut ends = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        ends[i * N..(i + 1) * N].copy_from_slice(&chain(sk[i], CHAIN_LEN));
    }
    hash(&ends)
}

pub fn sign(seed: &[u8; 32], digits: &[u8; CHAINS]) -> [u8; SIG_LEN] {
    let sk = secret_from_seed(seed);
    let mut sig = [0u8; SIG_LEN];
    for i in 0..CHAINS {
        let el = chain(sk[i], CHAIN_LEN - digits[i] as usize);
        sig[i * N..(i + 1) * N].copy_from_slice(&el);
    }
    sig
}

#[cfg(test)]
mod tests {
    use super::*;

    const PID: [u8; 32] = [7u8; 32];
    const VAULT: [u8; 32] = [8u8; 32];

    #[test]
    fn sign_verify() {
        let seed = [1u8; 32];
        let d = digits(&close_message_digest(&PID, &VAULT, &[9u8; 32]));
        let sig = sign(&seed, &d);
        assert_eq!(recover_pubkey_hash(&sig, &d), pubkey_hash(&seed));
        let d2 = digits(&close_message_digest(&PID, &VAULT, &[10u8; 32]));
        assert_ne!(recover_pubkey_hash(&sig, &d2), pubkey_hash(&seed));
    }

    /// The attack the checksum stops: hash signature elements forward to sign
    /// lower digits. Without the checksum this produces a valid signature.
    #[test]
    fn forward_hash_forgery_rejected() {
        let seed = [2u8; 32];
        let pk = pubkey_hash(&seed);
        let d = digits(&close_message_digest(&PID, &VAULT, &[3u8; 32]));
        let sig = sign(&seed, &d);
        // find a message digit > 0 and lower it by one, advancing that chain
        let i = (0..MSG_DIGITS).find(|&i| d[i] > 0).unwrap();
        let mut forged_digits = d;
        forged_digits[i] -= 1;
        let mut forged_sig = sig;
        let mut el = [0u8; N];
        el.copy_from_slice(&sig[i * N..(i + 1) * N]);
        forged_sig[i * N..(i + 1) * N].copy_from_slice(&chain(el, 1));
        // message chains alone would verify (this is the upstream weakness)
        let mut ends_ok = true;
        for j in 0..MSG_DIGITS {
            let mut a = [0u8; N];
            a.copy_from_slice(&forged_sig[j * N..(j + 1) * N]);
            let mut b = [0u8; N];
            b.copy_from_slice(&sig[j * N..(j + 1) * N]);
            ends_ok &= chain(a, forged_digits[j] as usize) == chain(b, d[j] as usize);
        }
        assert!(ends_ok, "forward hashing gives valid message chains");
        // but the checksum of the forged digits went up, so it cannot verify:
        let mut fd = [0u8; 32];
        fd[..MSG_DIGITS].copy_from_slice(&forged_digits[..MSG_DIGITS]);
        let real_forged_digits = digits(&fd);
        assert!(
            (real_forged_digits[MSG_DIGITS] as u16) << 8 | real_forged_digits[MSG_DIGITS + 1] as u16
                > (d[MSG_DIGITS] as u16) << 8 | d[MSG_DIGITS + 1] as u16
        );
        assert_ne!(recover_pubkey_hash(&forged_sig, &real_forged_digits), pk);
    }

    #[test]
    fn close_and_split_domains_differ() {
        let r = [4u8; 32];
        assert_ne!(
            close_message_digest(&PID, &VAULT, &r),
            split_message_digest(&PID, &VAULT, 0, &r, &r)
        );
    }

    #[test]
    fn checksum_bounds() {
        let d = digits(&[0u8; 32]);
        assert_eq!((d[28], d[29]), ((28 * 255 >> 8) as u8, (28 * 255 & 0xff) as u8));
        let d = digits(&[255u8; 32]);
        assert_eq!((d[28], d[29]), (0, 0));
        assert_eq!(verify_steps(&d), 28 * 255);
    }
}
