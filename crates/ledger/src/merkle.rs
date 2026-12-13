//! The Merkle tree certificate files are anchored in, named by [`ALGORITHM`].
//! Anyone can rebuild it from a file and its proof, so it is fixed:
//!
//! ```text
//! leaf = SHA-256(0x00 ‖ file SHA-256)
//! node = SHA-256(0x01 ‖ left ‖ right)
//! ```
//!
//! The leaves are in the anchor's order. A level with an odd count passes its
//! last node up unchanged; it is never paired with itself, so no two
//! different lists of files share a root. The prefixes keep a leaf from ever
//! passing for an inner node (RFC 6962's domain separation). A proof lists,
//! from the leaf up, each sibling and the side it is on; a passed-up node has
//! no step at that level.
//!
//! Trees join into larger ones: [`combine`] builds the same tree over the
//! roots of others, so one root on the ledger covers any number of anchors.
//! A file's proof followed by its anchor's proof in the larger tree is one
//! proof, from the file to that root, checked by the same rule.

use crate::{Digest32, Error, hash_bytes, sha256};
use serde::{Deserialize, Serialize};

pub const ALGORITHM: &str = "certigniter-merkle-v1";

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Which side of the path a proof step's sibling is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Left,
    Right,
}

/// One level of a proof, stored and published as `{"side": .., "hash": ..}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    pub side: Side,
    pub hash: String,
}

/// A built tree: its root, and each file's proof in the files' order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    pub root: String,
    pub proofs: Vec<Vec<ProofStep>>,
}

/// The leaf hash of a file, from the file's SHA-256.
pub fn leaf(document_sha256: &str) -> Result<String, Error> {
    Ok(hex::encode(leaf_bytes(document_sha256)?))
}

/// The inner node over two child hashes.
pub fn node(left: &str, right: &str) -> Result<String, Error> {
    Ok(hex::encode(node_bytes(&hash_bytes(left)?, &hash_bytes(right)?)))
}

/// The root over these files' SHA-256s, and each one's proof.
pub fn build<S: AsRef<str>>(document_sha256s: &[S]) -> Result<Tree, Error> {
    if document_sha256s.is_empty() {
        return Err(Error::EmptyTree);
    }

    let leaves = document_sha256s
        .iter()
        .map(|document| leaf_bytes(document.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(tree(leaves))
}

/// The root over hashes that are already nodes (the roots of other trees,
/// or leaves of another kind, hashed under their own prefix), and each
/// one's proof up to it.
pub fn combine<S: AsRef<str>>(nodes: &[S]) -> Result<Tree, Error> {
    if nodes.is_empty() {
        return Err(Error::EmptyTree);
    }
    let nodes = nodes
        .iter()
        .map(|node| hash_bytes(node.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(tree(nodes))
}

fn tree(lowest: Vec<Digest32>) -> Tree {
    let count = lowest.len();
    let mut levels = vec![lowest];
    while levels[levels.len() - 1].len() > 1 {
        let next = levels[levels.len() - 1]
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => node_bytes(left, right),
                [passed_up] => *passed_up,
                _ => unreachable!("chunks of two"),
            })
            .collect();
        levels.push(next);
    }

    Tree {
        root: hex::encode(levels[levels.len() - 1][0]),
        proofs: (0..count).map(|index| proof(&levels, index)).collect(),
    }
}

/// The root a file and its proof lead to.
pub fn root_from(document_sha256: &str, proof: &[ProofStep]) -> Result<String, Error> {
    climb(&leaf(document_sha256)?, proof)
}

/// The root a node and its proof lead to.
pub fn climb(node: &str, proof: &[ProofStep]) -> Result<String, Error> {
    let mut hash = hash_bytes(node)?;
    for step in proof {
        let sibling = hash_bytes(&step.hash)?;
        hash = match step.side {
            Side::Left => node_bytes(&sibling, &hash),
            Side::Right => node_bytes(&hash, &sibling),
        };
    }
    Ok(hex::encode(hash))
}

/// Whether a file and its proof lead to `root`, in either case: ledgers
/// print hex in capitals.
pub fn verify(document_sha256: &str, proof: &[ProofStep], root: &str) -> Result<bool, Error> {
    Ok(root_from(document_sha256, proof)? == root.to_ascii_lowercase())
}

fn proof(levels: &[Vec<Digest32>], leaf_index: usize) -> Vec<ProofStep> {
    let mut steps = Vec::new();
    let mut index = leaf_index;
    for level in &levels[..levels.len() - 1] {
        let (sibling, side) = if index % 2 == 1 {
            (index - 1, Side::Left)
        } else {
            (index + 1, Side::Right)
        };
        if let Some(hash) = level.get(sibling) {
            steps.push(ProofStep {
                side,
                hash: hex::encode(hash),
            });
        }
        index /= 2;
    }
    steps
}

fn leaf_bytes(document_sha256: &str) -> Result<Digest32, Error> {
    Ok(sha256(&[&[LEAF_PREFIX], &hash_bytes(document_sha256)?]))
}

fn node_bytes(left: &Digest32, right: &Digest32) -> Digest32 {
    sha256(&[&[NODE_PREFIX], left, right])
}
