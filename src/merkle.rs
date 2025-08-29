// qerkle-iroh/src/merkle.rs - Merkle tree operations
use blake3::Hasher;
use anyhow::Result;

/// Domain separation for leaf vs internal node hashing
const LEAF_DOMAIN: &[u8] = b"qerkle:leaf:v1";
const INTERNAL_DOMAIN: &[u8] = b"qerkle:internal:v1";

#[derive(Debug, Clone)]
pub struct MerkleTree {
    pub leaves: Vec<[u8; 32]>,
    pub root: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
}

#[derive(Debug, Clone)]
pub struct MerkleProof {
    pub leaf_index: u64,
    pub leaf_hash: [u8; 32], 
    pub path: Vec<[u8; 32]>,
}

impl MerkleTree {
    /// Build a Merkle tree from data blocks
    pub fn build_from_data(data_blocks: &[&[u8]]) -> Self {
        let leaves: Vec<[u8; 32]> = data_blocks.iter().map(|data| hash_leaf(data)).collect();
        Self::build_from_leaves(leaves)
    }

    /// Build a Merkle tree from pre-hashed leaves
    pub fn build_from_leaves(mut leaves: Vec<[u8; 32]>) -> Self {
        if leaves.is_empty() {
            // Empty tree has zero root
            return MerkleTree {
                leaves: vec![],
                root: [0u8; 32],
                levels: vec![],
            };
        }

        // Duplicate odd leaf to make even number (standard Merkle tree behavior)
        if leaves.len() % 2 == 1 {
            leaves.push(*leaves.last().unwrap());
        }

        let original_leaves = leaves.clone();
        let mut levels = vec![leaves.clone()];
        let mut current_level = leaves;

        // Build tree bottom-up
        while current_level.len() > 1 {
            let mut next_level = Vec::new();
            
            for chunk in current_level.chunks(2) {
                let left = chunk[0];
                let right = chunk.get(1).copied().unwrap_or(left); // Duplicate if odd
                next_level.push(hash_internal(left, right));
            }
            
            levels.push(next_level.clone());
            current_level = next_level;
        }

        let root = current_level[0];
        
        MerkleTree {
            leaves: original_leaves,
            root,
            levels,
        }
    }

    /// Generate a proof for a specific leaf index
    pub fn produce_proof(&self, leaf_index: u64) -> Result<MerkleProof> {
        let leaf_idx = leaf_index as usize;
        
        if leaf_idx >= self.leaves.len() {
            anyhow::bail!("leaf index {} out of bounds (tree has {} leaves)", leaf_index, self.leaves.len());
        }

        let leaf_hash = self.leaves[leaf_idx];
        let mut path = Vec::new();
        let mut current_idx = leaf_idx;

        // Traverse up the tree, collecting sibling hashes
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling_idx = if current_idx % 2 == 0 {
                current_idx + 1
            } else {
                current_idx - 1
            };

            // Get sibling hash, or duplicate current if at edge
            let sibling_hash = if sibling_idx < level.len() {
                level[sibling_idx]
            } else {
                level[current_idx]
            };
            
            path.push(sibling_hash);
            current_idx /= 2;
        }

        Ok(MerkleProof {
            leaf_index,
            leaf_hash,
            path,
        })
    }

    /// Verify a Merkle proof against this tree's root
    pub fn verify_proof(&self, proof: &MerkleProof) -> bool {
        verify_proof_against_root(proof, self.root)
    }
}

/// Verify a Merkle proof against a specific root hash
pub fn verify_proof_against_root(proof: &MerkleProof, expected_root: [u8; 32]) -> bool {
    let mut current_hash = proof.leaf_hash;
    let mut current_idx = proof.leaf_index;

    // Reconstruct root by hashing up the path
    for &sibling_hash in &proof.path {
        current_hash = if current_idx % 2 == 0 {
            // We are left child
            hash_internal(current_hash, sibling_hash)
        } else {
            // We are right child  
            hash_internal(sibling_hash, current_hash)
        };
        current_idx /= 2;
    }

    current_hash == expected_root
}

/// Hash a leaf with domain separation
fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Hash internal node with domain separation
fn hash_internal(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(INTERNAL_DOMAIN);
    hasher.update(&left);
    hasher.update(&right);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_basic() {
        let data = vec![b"block1", b"block2", b"block3", b"block4"];
        let tree = MerkleTree::build_from_data(&data);
        
        // Test proof generation and verification
        let proof = tree.produce_proof(1).unwrap();
        assert!(tree.verify_proof(&proof));
        assert!(verify_proof_against_root(&proof, tree.root));
        
        // Test invalid proof
        let mut bad_proof = proof.clone();
        bad_proof.leaf_hash[0] ^= 1;
        assert!(!tree.verify_proof(&bad_proof));
    }

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::build_from_data(&[]);
        assert_eq!(tree.root, [0u8; 32]);
        assert_eq!(tree.leaves.len(), 0);
    }

    #[test]
    fn test_single_leaf() {
        let data = vec![b"single"];
        let tree = MerkleTree::build_from_data(&data);
        let proof = tree.produce_proof(0).unwrap();
        assert!(tree.verify_proof(&proof));
    }
}
