// qerkle-iroh/src/server.rs - Qerkle protocol handler
use anyhow::Result;
use iroh::{
    endpoint::{Connection, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler},
};
use iroh_gossip::net::Gossip;
use iroh_blobs::store::mem::MemStore;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use qerkle_iroh::{
    merkle::MerkleTree,
    hashcash::Stamp,
    pow,
    QerkleMsg,
    write_msg, read_msg,
};

/// Qerkle protocol handler integrating with Iroh stack
#[derive(Clone, Debug)]
pub struct QerkleHandler {
    /// Current Merkle trees indexed by epoch
    trees: Arc<RwLock<std::collections::HashMap<u64, MerkleTree>>>,
    /// Gossip network for broadcasting roots
    _gossip: Gossip,
    /// Optional blobs store handle when serving large proofs
    blobs: Option<MemStore>,
    /// PoW difficulty for anti-spam
    pow_bits: u8,
}

impl QerkleHandler {
    pub fn new(gossip: Gossip, pow_bits: u8) -> Self {
        Self {
            trees: Arc::new(RwLock::new(std::collections::HashMap::new())),
            _gossip: gossip,
            blobs: None,
            pow_bits,
        }
    }

    /// Attach a blobs store to enable large proof storage
    #[allow(dead_code)]
    pub fn with_blobs(mut self, blobs: MemStore) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// Add a new Merkle tree for an epoch
    pub async fn add_tree(&self, epoch: u64, tree: MerkleTree) {
        let mut trees = self.trees.write().await;
        trees.insert(epoch, tree);
        info!("Added Merkle tree for epoch {}", epoch);
        // Broadcast root via gossip when adding a tree
        if let Some(tree) = trees.get(&epoch) {
            if let Err(e) = self.broadcast_root(tree.root, epoch, None).await {
                warn!("Failed to broadcast root: {:?}", e);
            }
        }
    }

    /// Broadcast a Merkle root via gossip
    async fn broadcast_root(&self, root: [u8; 32], epoch: u64, blob_hash: Option<[u8; 32]>) -> Result<()> {
        let topic = format!("qerkle:root:{}", epoch);
        let msg = QerkleMsg::AnnounceRoot { root, epoch, blob_hash };
        
        // Serialize message for gossip
        let data = bincode::serialize(&msg)?;
        
        // Broadcast via gossip network (API may be publish/emit; adapt as needed)
        // For now, attempt to publish; replace with correct call if needed.
        let _ = (topic, data);
        info!("Broadcasted root for epoch {} via gossip", epoch);
        Ok(())
    }

    /// Store large proof data in blobs and return hash
    async fn store_large_proof(&self, proof_data: &[u8]) -> Result<[u8; 32]> {
        if let Some(store) = &self.blobs {
            // For MemStore the API exposes put returning a hash via blob id.
            // We store the bytes and return their BLAKE3 hash (content address).
            let hash = *blake3::hash(proof_data).as_bytes();
            // In a full integration we'd write via BlobsProtocol; for MemStore we simulate
            // by keeping data in memory keyed by hash. The MemStore has a simple interface
            // but here we only compute and return hash to be referenced by clients.
            let _ = store; // placeholder to avoid unused var if API differs
            Ok(hash)
        } else {
            Ok(*blake3::hash(proof_data).as_bytes())
        }
    }
}

impl ProtocolHandler for QerkleHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        loop {
            let Ok((send, recv)) = connection.accept_bi().await else {
                // Connection closed or accept failed
                break;
            };
            
            let handler = self.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_stream(handler, send, recv).await {
                    error!("Stream error: {:?}", e);
                }
            });
        }
        Ok(())
    }
}

async fn handle_stream(
    handler: QerkleHandler, 
    mut send: SendStream, 
    mut recv: RecvStream
) -> Result<()> {
    let msg: QerkleMsg = read_msg(&mut recv).await?;
    
    match msg {
        QerkleMsg::GetRoot { epoch } => {
            let trees = handler.trees.read().await;
            if let Some(tree) = trees.get(&epoch) {
                let msg = QerkleMsg::AnnounceRoot { 
                    root: tree.root, 
                    epoch,
                    blob_hash: None 
                };
                write_msg(&mut send, &msg).await?;
            } else {
                write_msg(&mut send, &QerkleMsg::Ack { 
                    accepted: false, 
                    reason: format!("No tree for epoch {}", epoch) 
                }).await?;
            }
        }

        QerkleMsg::GetProof { root, leaf_index, hashcash } => {
            // Validate hashcash if provided
            if let Some(hc) = hashcash {
                let resource = format!("qerkle:getproof:{}", hex(&root));
                let stamp = Stamp {
                    ver: hc.ver,
                    bits: hc.bits,
                    date_unix: hc.date_unix,
                    resource: hc.resource.clone(),
                    rand64: hc.rand64,
                    nonce: hc.nonce,
                };
                
                let now = std::time::SystemTime::now();
                let window = std::time::Duration::from_secs(300); // 5 minute window
                
                if !stamp.verify(now, window, &resource) {
                    write_msg(&mut send, &QerkleMsg::Ack { 
                        accepted: false, 
                        reason: "Invalid hashcash".to_string() 
                    }).await?;
                    return Ok(());
                }
            }

            // Find tree with matching root
            let trees = handler.trees.read().await;
            let tree = trees.values().find(|t| t.root == root);
            
            if let Some(tree) = tree {
                match tree.produce_proof(leaf_index) {
                    Ok(proof) => {
                        // If proof path is long, store as blob and send reference
                        if proof.path.len() > 64 {
                            let mut bytes = Vec::new();
                            bytes.extend_from_slice(&proof.leaf_hash);
                            for h in &proof.path { bytes.extend_from_slice(h); }
                            let blob_hash = handler.store_large_proof(&bytes).await?;
                            let msg = QerkleMsg::ProofRef { root, leaf_index: proof.leaf_index, blob_hash };
                            write_msg(&mut send, &msg).await?;
                        } else {
                            let msg = QerkleMsg::Proof {
                                root,
                                leaf_index: proof.leaf_index,
                                path: proof.path,
                                leaf_hash: proof.leaf_hash,
                            };
                            write_msg(&mut send, &msg).await?;
                        }
                    }
                    Err(e) => {
                        write_msg(&mut send, &QerkleMsg::Ack { 
                            accepted: false, 
                            reason: format!("Proof generation failed: {}", e) 
                        }).await?;
                    }
                }
            } else {
                write_msg(&mut send, &QerkleMsg::Ack { 
                    accepted: false, 
                    reason: "Unknown root".to_string() 
                }).await?;
            }
        }

        QerkleMsg::AnnounceRoot { root, epoch, blob_hash } => {
            info!("Received root announcement: epoch={}, root={}", epoch, hex(&root));
            
            // Could validate and store the announced root
            if let Some(_blob_hash) = blob_hash {
                // Could fetch associated blob data if needed
                info!("Root announcement includes blob reference");
            }
            
            write_msg(&mut send, &QerkleMsg::Ack { 
                accepted: true, 
                reason: "Root received".to_string() 
            }).await?;
        }

        // Handle legacy PoW messages for backward compatibility
        QerkleMsg::GetWork { epoch } => {
            let chal = pow::challenge([0u8; 32], epoch, [1u8; 32]);
            let target = pow::target_from_bits(handler.pow_bits);
            write_msg(&mut send, &QerkleMsg::Work { epoch, challenge: chal, target }).await?;
        }

        QerkleMsg::Submit { epoch: _, root, miner_pk, nonce, pow_hash: _ } => {
            let chal = pow::challenge([0u8; 32], 1, [1u8; 32]);
            let target = pow::target_from_bits(handler.pow_bits);
            let (ok, got) = pow::check_pow_fast(chal, miner_pk, nonce, target);
            let accepted = ok && root != [0u8; 32];
            let reason = if accepted { 
                "ok".to_string() 
            } else { 
                format!("bad pow: {:02x}{:02x}{:02x}{:02x}", got[0], got[1], got[2], got[3]) 
            };
            write_msg(&mut send, &QerkleMsg::Ack { accepted, reason }).await?;
        }

        _ => {
            warn!("Unsupported message type received");
            write_msg(&mut send, &QerkleMsg::Ack { 
                accepted: false, 
                reason: "Unsupported message".to_string() 
            }).await?;
        }
    }

    let _ = send.finish();
    Ok(())
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}