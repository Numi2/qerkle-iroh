// qrmt-iroh-node/src/util.rs
use rand::{rngs::OsRng, RngCore};

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn parse_hex32(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 { anyhow::bail!("expected 64 hex chars"); }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i*2..i*2+2], 16)?;
    }
    Ok(out)
}

pub fn hex32(x: [u8; 32]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}