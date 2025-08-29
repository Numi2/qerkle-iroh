// qerkle-iroh/src/lib.rs - Protocol layer over Iroh
use anyhow::Result;
use bincode::{DefaultOptions, Options};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const ALPN: &[u8] = b"iroh/qerkle/1";

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum QerkleMsg {
    // Core qerkle protocol messages
    GetRoot { epoch: u64 },
    GetProof { root: [u8; 32], leaf_index: u64, hashcash: Option<Hashcash> },
    AnnounceRoot { root: [u8; 32], epoch: u64, blob_hash: Option<[u8; 32]> },
    Proof { root: [u8; 32], leaf_index: u64, path: Vec<[u8; 32]>, leaf_hash: [u8; 32] },
    /// Reference to a large proof stored out-of-band (e.g., iroh-blobs)
    ProofRef { root: [u8; 32], leaf_index: u64, blob_hash: [u8; 32] },
    Ack { accepted: bool, reason: String },
    
    // Optional PoW challenge logic for consensus layers  
    WorkAnnounce { epoch: u64, challenge: [u8; 32], target: [u8; 32] },
    GetWork { epoch: u64 },
    Work { epoch: u64, challenge: [u8; 32], target: [u8; 32] },
    Submit { epoch: u64, root: [u8; 32], miner_pk: [u8; 32], nonce: u64, pow_hash: [u8; 32] },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Hashcash {
    pub ver: u8,
    pub bits: u8,
    pub date_unix: i64,
    pub resource: String,
    pub rand64: u64,
    pub nonce: u64,
}

const MAX_FRAME: usize = 1 << 20;

pub async fn write_msg<W: AsyncWriteExt + Unpin, T: Serialize>(mut w: W, msg: &T) -> Result<()> {
    let opts = DefaultOptions::new().with_varint_encoding();
    let bytes = opts.serialize(msg)?;
    let len = bytes.len() as u32;
    w.write_u32(len).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_msg<R: AsyncReadExt + Unpin, T: for<'de> Deserialize<'de>>(mut r: R) -> Result<T> {
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        anyhow::bail!("frame too large: {}", len);
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    let opts = DefaultOptions::new().with_varint_encoding();
    Ok(opts.deserialize(&buf)?)
}

// Re-export core modules
pub mod merkle;
pub mod hashcash;
pub mod pow;

// Re-export main types for convenience
pub use merkle::{MerkleTree, MerkleProof};
pub use hashcash::Stamp;