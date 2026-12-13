//! W3C Data Integrity proofs with the `eddsa-rdfc-2022` cryptosuite: what
//! wallets that don't read VC-JWT verify an Open Badges credential by. The
//! document and the proof's options are each canonicalized (JSON-LD, then
//! RDFC-1.0), the SHA-256 of the options followed by the SHA-256 of the
//! document is signed with Ed25519, and the signature is the proof's
//! `proofValue`, base58btc.
//!
//! The proof carries no `created` date: it is optional, and leaving it out
//! keeps the signature deterministic, so the same certificate gives the same
//! credential.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::linked_data::{self, canonical};
use crate::{base58, keys};

pub const TYPE: &str = "DataIntegrityProof";
pub const CRYPTOSUITE: &str = "eddsa-rdfc-2022";
pub const PURPOSE: &str = "assertionMethod";

/// The document with its proof, signed by `sign` (raw Ed25519 over the bytes
/// it is given) as `verification_method`. A document a verifier in safe mode
/// would refuse is refused here too.
pub fn sign<E: From<linked_data::Error>>(
    document: &Map<String, Value>,
    verification_method: &str,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<Map<String, Value>, E> {
    let options = Map::from_iter([
        ("type".to_owned(), Value::from(TYPE)),
        ("cryptosuite".to_owned(), Value::from(CRYPTOSUITE)),
        ("verificationMethod".to_owned(), Value::from(verification_method)),
        ("proofPurpose".to_owned(), Value::from(PURPOSE)),
    ]);
    let signature = sign(&hash_data(document, &options)?)?;
    let mut proof = options;
    proof.insert(
        "proofValue".to_owned(),
        Value::String(format!("z{}", base58::encode(&signature))),
    );
    let mut signed = document.clone();
    signed.insert("proof".to_owned(), Value::Object(proof));
    Ok(signed)
}

/// Whether the document's one proof is an `eddsa-rdfc-2022` proof for
/// assertions whose signature checks out against `public_key` (the 32 bytes
/// of the Ed25519 key its verification method names). Anything it can't
/// canonicalize is not verified.
#[must_use]
pub fn verify(document: &Map<String, Value>, public_key: &[u8]) -> bool {
    let Some(Value::Object(proof)) = document.get("proof") else {
        return false;
    };
    let is = |key: &str, expected: &str| proof.get(key).and_then(Value::as_str) == Some(expected);
    if !is("type", TYPE) || !is("cryptosuite", CRYPTOSUITE) || !is("proofPurpose", PURPOSE) {
        return false;
    }
    let Some(signature) = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .and_then(|value| value.strip_prefix('z'))
        .and_then(base58::decode)
    else {
        return false;
    };

    let mut unsecured = document.clone();
    unsecured.remove("proof");
    let mut options = proof.clone();
    options.remove("proofValue");
    // A proof that names its own context must name the document's.
    if let Some(context) = options.remove("@context")
        && context != document.get("@context").cloned().unwrap_or(Value::Null)
    {
        return false;
    }

    hash_data(&unsecured, &options).is_ok_and(|hash| keys::verify_ed25519(public_key, &hash, &signature))
}

/// What is signed: SHA-256 of the canonical proof options (with the
/// document's context), then of the canonical document.
fn hash_data(document: &Map<String, Value>, options: &Map<String, Value>) -> linked_data::Result<Vec<u8>> {
    let mut config = Map::from_iter([(
        "@context".to_owned(),
        document.get("@context").cloned().unwrap_or(Value::Null),
    )]);
    config.extend(options.clone());
    let options_hash = Sha256::digest(canonical(&Value::Object(config))?.as_bytes());
    let document_hash = Sha256::digest(canonical(&Value::Object(document.clone()))?.as_bytes());
    Ok([options_hash.as_slice(), document_hash.as_slice()].concat())
}
