use serde_json::{Value, json};

use crate::keys::{Keys, Signer, open};
use crate::{Digest, Error, FORMAT};

/// Where the log stands after an entry: signed, and anchored every 15
/// minutes, so a backup can prove nothing was dropped, even by Certigniter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub sequence: u64,
    pub chain: String,
    /// How many certificates are live (issued or revoked).
    pub count: u64,
    pub digest: Digest,
}

impl Head {
    pub fn sign(&self, signer: &Signer) -> Result<String, trust::keys::Error> {
        crate::sign(
            signer,
            &json!({
                "format": FORMAT,
                "kind": "head",
                "sequence": self.sequence,
                "chain": self.chain,
                "count": self.count,
                "digest": self.digest.hex(),
            }),
        )
    }

    pub fn open(text: &str, trusted: &Keys) -> Result<Self, Error> {
        let payload = open(text, trusted)?.payload;
        let number = |name: &str| payload.get(name).and_then(Value::as_u64).ok_or(Error::Malformed);
        let text_of = |name: &str| payload.get(name).and_then(Value::as_str).ok_or(Error::Malformed);
        if payload.get("kind").and_then(Value::as_str) != Some("head") {
            return Err(Error::Malformed);
        }
        Ok(Self {
            sequence: number("sequence")?,
            chain: text_of("chain")?.to_owned(),
            count: number("count")?,
            digest: Digest::from_hex(text_of("digest")?)?,
        })
    }
}
