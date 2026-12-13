//! The JSON-LD contexts a document may name: our copies of the ones the Open
//! Badges credentials use, each pinned by the SHA-256 it is published with.
//! A verifier reading the published copy gets the same RDF, so the same
//! canonical form and signature. Any other context is refused, never fetched.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

use super::{Error, Result};

pub struct Context {
    pub url: &'static str,
    pub sha256: &'static str,
    pub json: &'static str,
}

pub const CONTEXTS: [Context; 2] = [
    // The digest the VC Data Model 2.0 Recommendation lists for it.
    Context {
        url: "https://www.w3.org/ns/credentials/v2",
        sha256: "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734",
        json: include_str!("../../contexts/credentials-v2.json"),
    },
    Context {
        url: "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json",
        sha256: "3d34f4d4ef1bce691106e63798beb5e7b862ba841423f5ee1e53ab7ddf3bca84",
        json: include_str!("../../contexts/ob-v3p0-context-3.0.3.json"),
    },
];

/// The `@context` of the document at `url`.
pub(super) fn load(url: &str) -> Result<&'static Value> {
    static LOADED: OnceLock<HashMap<&'static str, Value>> = OnceLock::new();
    let loaded = LOADED.get_or_init(|| {
        CONTEXTS
            .iter()
            .map(|context| {
                let document: Value = serde_json::from_str(context.json).expect("a vendored context is JSON");
                (context.url, document)
            })
            .collect()
    });
    let document = loaded
        .get(url)
        .ok_or_else(|| Error::new("loading remote context failed"))?;
    document
        .get("@context")
        .ok_or_else(|| Error::new("invalid remote context"))
}
