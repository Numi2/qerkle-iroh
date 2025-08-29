// qerkle-iroh/src/client.rs - Qerkle protocol client
use anyhow::Result;
use iroh::Endpoint;

use qerkle_iroh::{
    QerkleMsg, Hashcash, ALPN,
    hashcash::Stamp,
    pow,
    write_msg, read_msg,
    merkle::verify_proof_against_root,
};

use crate::util::{hex32, parse_hex32, random32};

/// Request the Merkle root for a specific epoch
pub async fn get_root(addr: String, epoch: u64) -> Result<()> {
    let ep = Endpoint::builder().discovery_n0().bind().await?;
    let node_id: iroh::PublicKey = addr.parse()?;
    let node_addr = iroh::NodeAddr::new(node_id);
    let conn = ep.connect(node_addr, ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    
    write_msg(&mut send, &QerkleMsg::GetRoot { epoch }).await?;
    
    match read_msg(&mut recv).await? {
        QerkleMsg::AnnounceRoot { root, epoch: resp_epoch, blob_hash } => {
            println!("Root for epoch {}: {}", resp_epoch, hex32(root));
            if let Some(blob_hash) = blob_hash {
                println!("Associated blob: {}", hex32(blob_hash));
            }
        }
        QerkleMsg::Ack { accepted: false, reason } => {
            println!("Request rejected: {}", reason);
        }
        _ => anyhow::bail!("Unexpected response"),
    }
    
    Ok(())
}

/// Request a Merkle proof with optional hashcash anti-spam
pub async fn get_proof(addr: String, root_hex: &str, leaf_index: u64, bits: u8) -> Result<()> {
    let ep = Endpoint::builder().discovery_n0().bind().await?;
    let node_id: iroh::PublicKey = addr.parse()?;
    let node_addr = iroh::NodeAddr::new(node_id);
    let conn = ep.connect(node_addr, ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    let root = parse_hex32(root_hex)?;
    
    // Generate hashcash for anti-spam
    let resource = format!("qerkle:getproof:{}", root_hex);
    let stamp = Stamp::mint(&resource, bits, 10_000_000);
    
    let hashcash = Some(Hashcash {
        ver: stamp.ver,
        bits: stamp.bits,
        date_unix: stamp.date_unix,
        resource: stamp.resource,
        rand64: stamp.rand64,
        nonce: stamp.nonce,
    });

    let msg = QerkleMsg::GetProof {
        root,
        leaf_index,
        hashcash,
    };
    
    write_msg(&mut send, &msg).await?;
    
    match read_msg(&mut recv).await? {
        QerkleMsg::Proof { root: proof_root, leaf_index: proof_leaf, path, leaf_hash } => {
            println!("Received proof:");
            println!("  Root: {}", hex32(proof_root));
            println!("  Leaf index: {}", proof_leaf);
            println!("  Leaf hash: {}", hex32(leaf_hash));
            println!("  Path length: {}", path.len());
            
            // Verify the proof
            let proof = qerkle_iroh::merkle::MerkleProof {
                leaf_index: proof_leaf,
                leaf_hash,
                path,
            };
            
            let valid = verify_proof_against_root(&proof, proof_root);
            println!("  Proof valid: {}", valid);
            
            if !valid {
                anyhow::bail!("Received invalid proof!");
            }
        }
        QerkleMsg::ProofRef { root: proof_root, leaf_index: proof_leaf, blob_hash } => {
            println!("Received proof reference:");
            println!("  Root: {}", hex32(proof_root));
            println!("  Leaf index: {}", proof_leaf);
            println!("  Blob: {}", hex32(blob_hash));
            println!("  TODO: fetch blob via iroh-blobs and verify proof.");
        }
        QerkleMsg::Ack { accepted: false, reason } => {
            println!("Proof request rejected: {}", reason);
        }
        other => anyhow::bail!("Unexpected response: {:?}", other),
    }
    
    Ok(())
}

// Legacy PoW functions for backward compatibility
pub async fn get_work(addr: String, epoch: u64) -> Result<()> {
    let ep = Endpoint::builder().discovery_n0().bind().await?;
    let node_id: iroh::PublicKey = addr.parse()?;
    let node_addr = iroh::NodeAddr::new(node_id);
    let conn = ep.connect(node_addr, ALPN).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    
    write_msg(&mut send, &QerkleMsg::GetWork { epoch }).await?;
    
    match read_msg(&mut recv).await? {
        QerkleMsg::Work { epoch, challenge, target } => {
            println!("epoch={} challenge={} target={}", epoch, hex32(challenge), hex32(target));
        }
        _ => anyhow::bail!("unexpected reply"),
    }
    Ok(())
}

pub async fn submit(addr: String, epoch: u64, nonce: u64) -> Result<()> {
    let ep = Endpoint::builder().discovery_n0().bind().await?;
    let node_id: iroh::PublicKey = addr.parse()?;
    let node_addr = iroh::NodeAddr::new(node_id);
    let conn = ep.connect(node_addr, ALPN).await?;

    // First fetch work to get chal+target
    let (mut s1, mut r1) = conn.open_bi().await?;
    write_msg(&mut s1, &QerkleMsg::GetWork { epoch }).await?;
    
    let QerkleMsg::Work { challenge, target, .. } = read_msg(&mut r1).await? else {
        anyhow::bail!("unexpected work reply")
    };

    let miner_pk = random32();
    let (ok, pow_hash) = pow::check_pow_fast(challenge, miner_pk, nonce, target);
    if !ok {
        anyhow::bail!("nonce does not meet target");
    }

    // Submit
    let (mut s2, mut r2) = conn.open_bi().await?;
    let root = random32();
    let msg = QerkleMsg::Submit { epoch, root, miner_pk, nonce, pow_hash };
    write_msg(&mut s2, &msg).await?;
    
    match read_msg(&mut r2).await? {
        QerkleMsg::Ack { accepted, reason } => {
            println!("accepted={} reason={}", accepted, reason);
        }
        _ => anyhow::bail!("unexpected ack"),
    }
    Ok(())
}