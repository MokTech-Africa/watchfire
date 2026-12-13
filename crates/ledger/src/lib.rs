//! Certigniter's tamper-evident records: the canonical JSON they hash, the
//! audit trails' hash chains, the Merkle trees certificate files are anchored
//! in, and the revocation registry's chain.
//!
//! Every format here is a contract with the browser's proof checker and
//! anyone verifying a published record, so the output must stay byte for
//! byte what it is. All hashes are SHA-256 as lowercase hex.

pub mod anchor;
pub mod audit;
pub mod canonical_json;
pub mod merkle;
pub mod registry;

use jiff::Timestamp;
use sha2::{Digest, Sha256};

/// Why a hash could not be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("hashes are 64 hexadecimal characters")]
    InvalidHash,
    #[error("a Merkle tree needs at least one file")]
    EmptyTree,
}

/// The first entry of a chain that is missing, altered or out of place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the chain is broken at entry {sequence}")]
pub struct ChainBreak {
    pub sequence: i64,
}

/// A moment as every chain hashes it: UTC, truncated to the second, as
/// `2026-11-06T09:00:00Z`.
#[must_use]
pub fn hashed_time(at: Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

type Digest32 = [u8; 32];

/// A SHA-256 given as hex, upper or lower case.
fn hash_bytes(hex: &str) -> Result<Digest32, Error> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hex, &mut bytes).map_err(|_| Error::InvalidHash)?;
    Ok(bytes)
}

fn sha256(parts: &[&[u8]]) -> Digest32 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn sha256_hex(parts: &[&[u8]]) -> String {
    hex::encode(sha256(parts))
}
