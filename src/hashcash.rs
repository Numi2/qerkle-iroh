// qrmt-core/src/hashcash.rs
use blake3::Hasher;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stamp {
    pub ver: u8,        // 1
    pub bits: u8,       // leading zero bits in BLAKE3 hash
    pub date_unix: i64, // seconds
    pub resource: String,
    pub rand64: u64,
    pub nonce: u64,
}

impl Stamp {
    pub fn mint(resource: &str, bits: u8, max_iters: u64) -> Self {
        let mut rng = OsRng;
        let rand64 = rng.next_u64();
        let date_unix = now_secs() as i64;
        let mut stamp = Stamp { ver: 1, bits, date_unix, resource: resource.to_string(), rand64, nonce: 0 };
        for _ in 0..max_iters {
            let h = stamp.hash();
            if leading_zero_bits(&h) >= bits {
                return stamp;
            }
            stamp.nonce = stamp.nonce.wrapping_add(1);
        }
        stamp
    }

    pub fn verify(&self, now: SystemTime, window: Duration, resource: &str) -> bool {
        if self.ver != 1 || self.resource != resource {
            return false;
        }
        let now = now.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs()).unwrap_or(0);
        let delta = now.abs_diff(self.date_unix as u64);
        if delta > window.as_secs() {
            return false;
        }
        leading_zero_bits(&self.hash()) >= self.bits
    }

    fn hash(&self) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(&[self.ver, self.bits]);
        hasher.update(&(self.date_unix as i128).to_be_bytes());
        hasher.update(self.resource.as_bytes());
        hasher.update(&self.rand64.to_be_bytes());
        hasher.update(&self.nonce.to_be_bytes());
        *hasher.finalize().as_bytes()
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn leading_zero_bits(h: &[u8; 32]) -> u8 {
    let mut total = 0u8;
    for b in h {
        let lz = b.leading_zeros() as u8;
        total += lz;
        if lz != 8 {
            break;
        }
    }
    total
}