//! What makes a certificate checkable without asking us: an organization's
//! signing keys, the compact JWS an Open Badges 3.0 VC-JWT travels in, Data
//! Integrity proofs (`eddsa-rdfc-2022`) over a credential's canonical RDF,
//! and the badge image the credential is baked into.
//!
//! Every format here is a contract with the browser's checker and every
//! other verifier, held to vectors from the reference
//! implementations, so the output must stay byte for byte what it is.

pub mod data_integrity;
pub mod jws;
pub mod keys;
pub mod linked_data;
pub mod png;

/// Base58btc (the Bitcoin alphabet), as multibase's "z" prefix means it.
pub mod base58 {
    #[must_use]
    pub fn encode(bytes: &[u8]) -> String {
        bs58::encode(bytes).into_string()
    }

    /// The bytes, or `None` when `text` has a character base58 has no place for.
    #[must_use]
    pub fn decode(text: &str) -> Option<Vec<u8>> {
        bs58::decode(text).into_vec().ok()
    }
}
