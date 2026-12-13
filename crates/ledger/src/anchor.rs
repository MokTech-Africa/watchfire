//! What an anchor transaction carries in its Data field: upper-case hex of
//! the canonical JSON `{"alg", "root", "v"}`. Nothing about any organization
//! or certificate, so the ledger learns nothing but a hash.
//!
//! Certigniter writes it; anyone holding a certificate's proof reads it back
//! from the ledger to see that the root the proof leads to was published.

use serde_json::{Value, json};

/// The version of the Data field's layout.
pub const DATA_VERSION: u64 = 1;

/// The Data field for a Merkle root built with `algorithm`.
#[must_use]
pub fn data_hex(algorithm: &str, root: &str) -> String {
    let data = json!({ "v": DATA_VERSION, "alg": algorithm, "root": root });
    hex::encode_upper(crate::canonical_json::encode(&data))
}

/// The root a Data field carries, if it is an anchor of `algorithm`.
#[must_use]
pub fn root_in_data(data_hex: Option<&str>, algorithm: &str) -> Option<String> {
    let data: Value = serde_json::from_slice(&hex::decode(data_hex?).ok()?).ok()?;
    let root = data["root"].as_str()?;
    let is_hash = root.len() == 64 && root.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    (data["v"].as_u64() == Some(DATA_VERSION) && data["alg"] == algorithm && is_hash).then(|| root.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_reads_back_from_its_data() {
        let root = "ab".repeat(32);
        let data = data_hex("certigniter-merkle-v1", &root);
        assert_eq!(root_in_data(Some(&data), "certigniter-merkle-v1"), Some(root));
        assert_eq!(root_in_data(Some(&data), "another"), None);
        assert_eq!(root_in_data(Some("00"), "certigniter-merkle-v1"), None);
        assert_eq!(root_in_data(None, "certigniter-merkle-v1"), None);
    }
}
