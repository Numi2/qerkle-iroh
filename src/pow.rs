// qrmt-core/src/pow.rs
use blake3::{hash, Hasher};

/// Deterministic challenge for epoch work.
pub fn challenge(prev_root: [u8; 32], epoch: u64, schedule_commitment: [u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"qrmt-chal:v1");
    h.update(&prev_root);
    h.update(&epoch.to_be_bytes());
    h.update(&schedule_commitment);
    *h.finalize().as_bytes()
}

/// Check PoW with fast hash (BLAKE3). Return (ok, pow_hash).
pub fn check_pow_fast(chal: [u8; 32], miner_pk: [u8; 32], nonce: u64, target: [u8; 32]) -> (bool, [u8; 32]) {
    let buf = [&chal[..], &miner_pk[..], &nonce.to_be_bytes()[..]].concat();
    let pow = *hash(&buf).as_bytes();
    (pow_le_be(&pow) < pow_le_be(&target), pow)
}

/// Optional memory-hard PoW using Argon2id (slow verify). Feature: argon2_pow.
#[cfg(feature = "argon2_pow")]
pub fn check_pow_argon2(chal: [u8; 32], miner_pk: [u8; 32], nonce: u64, target: [u8; 32], m_kib: u32, t_cost: u32) -> (bool, [u8; 32]) {
    use argon2::{Algorithm::Argon2id, Argon2, Params, Version::V0x13};
    let salt = [&miner_pk[..], &chal[..]].concat();
    let params = Params::new(m_kib, t_cost, 1, None).expect("params");
    let a2 = Argon2::new(Argon2id, V0x13, params);
    let mut out = [0u8; 32];
    let input = [&chal[..], &miner_pk[..], &nonce.to_be_bytes()[..]].concat();
    a2.hash_password_into(&input, &salt, &mut out).expect("argon2");
    (pow_le_be(&out) < pow_le_be(&target), out)
}

fn pow_le_be(x: &[u8; 32]) -> [u8; 32] { *x }

/// Convert difficulty bits to a big-endian target.
pub fn target_from_bits(bits: u8) -> [u8; 32] {
    let mut t = [0xffu8; 32];
    let whole = (bits / 8) as usize;
    let rem = bits % 8;
    for i in 0..whole { t[i] = 0x00; }
    if rem > 0 && whole < 32 { t[whole] = 0xffu8 >> rem; }
    t
}