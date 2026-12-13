//! An organization's public revocation registry: what its issuer says, over
//! time, about each anchored certificate file. Append-only and hash-chained
//! by [`ALGORITHM`]:
//!
//! ```text
//! key    = SHA-256(0x02 ‖ the file's SHA-256)
//! hash_0 = 32 zero bytes
//! hash_n = SHA-256(hash_{n-1} ‖ "{sequence}|{key}|{status}|{at}")
//! ```
//!
//! where `at` is [`hashed_time`]. To anchor the registry as it stands at an
//! entry, that entry's hash goes into the anchoring Merkle tree
//! (`merkle::combine`) under a prefix of its own, so it can never pass for a
//! certificate file or an inner node:
//!
//! ```text
//! checkpoint = SHA-256(0x03 ‖ hash_n)
//! ```
//!
//! A file's status is its latest entry's; a
//! file with none is valid. The key is derived rather than the file's hash
//! itself, so the public list gives nobody a hash to look a certificate up
//! by.

use crate::{ChainBreak, Error, hash_bytes, hashed_time, sha256_hex};
use jiff::Timestamp;
use std::fmt;
use std::str::FromStr;

pub const ALGORITHM: &str = "certigniter-registry-v1";

/// The `type` of a published registry document.
pub const TYPE: &str = "CertigniterRevocationRegistry";

const GENESIS: [u8; 32] = [0; 32];
const KEY_PREFIX: u8 = 0x02;
const CHECKPOINT_PREFIX: u8 = 0x03;

/// What the registry says about a file. Published: never rename a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryStatus {
    /// Revoked by its issuer.
    Revoked,
    /// Revoked because it was reissued as a new certificate.
    Replaced,
    /// Deleted (or erased) by its issuer.
    Deleted,
    /// An earlier version of a certificate that was corrected.
    Superseded,
    /// Valid again: a revocation was reversed.
    Valid,
}

impl RegistryStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Replaced => "replaced",
            Self::Deleted => "deleted",
            Self::Superseded => "superseded",
            Self::Valid => "valid",
        }
    }
}

impl fmt::Display for RegistryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A status name the registry doesn't use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown registry status {0:?}")]
pub struct UnknownStatus(pub String);

impl FromStr for RegistryStatus {
    type Err = UnknownStatus;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [
            Self::Revoked,
            Self::Replaced,
            Self::Deleted,
            Self::Superseded,
            Self::Valid,
        ]
        .into_iter()
        .find(|status| status.as_str() == name)
        .ok_or_else(|| UnknownStatus(name.to_owned()))
    }
}

/// One entry of a registry, as stored and published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub sequence: i64,
    /// The file's [`status_key`].
    pub key: String,
    pub status: RegistryStatus,
    pub at: Timestamp,
    /// The chain's hash after this entry.
    pub hash: String,
}

/// A file's key in the registry, from its SHA-256.
pub fn status_key(document_sha256: &str) -> Result<String, Error> {
    Ok(sha256_hex(&[&[KEY_PREFIX], &hash_bytes(document_sha256)?]))
}

/// What anchors the registry as it stands at the entry with this hash: its
/// node in the anchoring Merkle tree.
pub fn checkpoint(entry_hash: &str) -> Result<String, Error> {
    Ok(sha256_hex(&[&[CHECKPOINT_PREFIX], &hash_bytes(entry_hash)?]))
}

/// The chain's hash after an entry, from the hash before it.
pub fn entry_hash(
    previous: &str,
    sequence: i64,
    key: &str,
    status: RegistryStatus,
    at: Timestamp,
) -> Result<String, Error> {
    Ok(link(&hash_bytes(previous)?, sequence, key, status, at))
}

/// Recomputes the chain from its first entry, in sequence order with no
/// gaps, and finds the first entry that is out of place or doesn't hash to
/// what it says.
pub fn verify<'a>(entries: impl IntoIterator<Item = &'a RegistryEntry>) -> Result<(), ChainBreak> {
    let mut previous = GENESIS;
    for (expected, entry) in (1..).zip(entries) {
        let hash = link(&previous, entry.sequence, &entry.key, entry.status, entry.at);
        if entry.sequence != expected || hash != entry.hash {
            return Err(ChainBreak { sequence: expected });
        }
        previous = hash_bytes(&hash).expect("a SHA-256 in hex");
    }
    Ok(())
}

fn link(previous: &[u8; 32], sequence: i64, key: &str, status: RegistryStatus, at: Timestamp) -> String {
    let text = format!("{sequence}|{key}|{status}|{}", hashed_time(at));
    sha256_hex(&[previous, text.as_bytes()])
}
