//! An organization's signing keys, one current key per algorithm:
//! - RS256: a 2048-bit RSA key signs the VC-JWT baked into a badge image,
//!   the algorithm every Open Badges 3.0 verifier supports.
//! - `EdDSA` (Ed25519) signs the Data Integrity proof of the credential as
//!   JSON, for wallets that read only those.
//!
//! Both are deterministic (RSASSA-PKCS1-v1_5, Ed25519), so the same
//! credential signed twice is the same badge. A private key is kept as RSA
//! PKCS#8 PEM or base64 of the Ed25519 keypair's 64 bytes; the app encrypts
//! it at rest.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::sha2::Sha256;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey, PublicKey};
use serde_json::{Value, json};

use crate::{base58, jws};

pub const RSA_BITS: usize = 2048;

/// The multicodec prefix of an Ed25519 public key (0xed, as a varint).
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the organization's signing key could not be used")]
    Unusable,
    #[error("a signing key could not be made")]
    Generation,
}

/// What a key signs with, as JOSE names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Rs256,
    EdDsa,
}

impl Algorithm {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::EdDsa => "EdDSA",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
}

/// A new key: its public half as a JWK, and its private half as stored.
pub struct NewKey {
    pub public_jwk: Value,
    pub private_key: String,
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewKey")
            .field("public_jwk", &self.public_jwk)
            .finish_non_exhaustive()
    }
}

pub fn generate(algorithm: Algorithm) -> Result<NewKey, Error> {
    match algorithm {
        Algorithm::EdDsa => {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed).map_err(|_| Error::Generation)?;
            let key = SigningKey::from_bytes(&seed);
            Ok(NewKey {
                public_jwk: json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": jws::base64url_encode(key.verifying_key().as_bytes()),
                }),
                private_key: STANDARD.encode(key.to_keypair_bytes()),
            })
        }
        Algorithm::Rs256 => {
            let key = PrivateKey::new(&mut getrandom::SysRng, RSA_BITS).map_err(|_| Error::Generation)?;
            let pem = key.to_pkcs8_pem(LineEnding::LF).map_err(|_| Error::Generation)?;
            Ok(NewKey {
                public_jwk: json!({
                    "kty": "RSA",
                    "n": jws::base64url_encode(&key.n_bytes()),
                    "e": jws::base64url_encode(&key.e_bytes()),
                }),
                private_key: pem.to_string(),
            })
        }
    }
}

/// The raw signature of `input` with the key.
pub fn sign(algorithm: Algorithm, private_key: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
    match algorithm {
        Algorithm::EdDsa => {
            let bytes: [u8; 64] = STANDARD
                .decode(private_key)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(Error::Unusable)?;
            let key = SigningKey::from_keypair_bytes(&bytes).map_err(|_| Error::Unusable)?;
            Ok(key.sign(input).to_bytes().to_vec())
        }
        Algorithm::Rs256 => {
            let key = PrivateKey::from_pkcs8_pem(private_key).map_err(|_| Error::Unusable)?;
            key.pkcs1v15_sign::<Sha256>(input).map_err(|_| Error::Unusable)
        }
    }
}

/// Whether `signature` is the key's over `input`.
#[must_use]
pub fn verify(algorithm: Algorithm, public_jwk: &Value, input: &[u8], signature: &[u8]) -> bool {
    match algorithm {
        Algorithm::EdDsa => ed25519_public_key(public_jwk).is_some_and(|key| verify_ed25519(&key, input, signature)),
        Algorithm::Rs256 => {
            let part = |name: &str| public_jwk.get(name)?.as_str().and_then(jws::base64url_decode);
            let (Some(n), Some(e)) = (part("n"), part("e")) else {
                return false;
            };
            PublicKey::new(
                BoxedUint::from_be_slice_vartime(&n),
                BoxedUint::from_be_slice_vartime(&e),
            )
            .is_ok_and(|key| key.pkcs1v15_verify::<Sha256>(input, signature).is_ok())
        }
    }
}

/// Whether `signature` is the Ed25519 signature of `input` by the 32-byte `public_key`.
#[must_use]
pub fn verify_ed25519(public_key: &[u8], input: &[u8], signature: &[u8]) -> bool {
    let (Ok(public_key), Ok(signature)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(signature)) else {
        return false;
    };
    VerifyingKey::from_bytes(&public_key).is_ok_and(|key| {
        key.verify_strict(input, &ed25519_dalek::Signature::from_bytes(&signature))
            .is_ok()
    })
}

/// The public JWK as published and put in a credential's header: only its
/// public members, whatever else was stored.
#[must_use]
pub fn public_jwk(algorithm: Algorithm, stored: &Value) -> Value {
    let member = |name: &str| stored.get(name).cloned().unwrap_or(Value::Null);
    match algorithm {
        Algorithm::Rs256 => json!({ "kty": "RSA", "n": member("n"), "e": member("e") }),
        Algorithm::EdDsa => json!({ "kty": "OKP", "crv": "Ed25519", "x": member("x") }),
    }
}

/// An Ed25519 key as a Multikey's `publicKeyMultibase`: base58btc ("z") of
/// the multicodec prefix and the 32-byte key, the form `eddsa-rdfc-2022`
/// verifiers read.
#[must_use]
pub fn public_key_multibase(public_jwk: &Value) -> Option<String> {
    let key = ed25519_public_key(public_jwk)?;
    Some(format!(
        "z{}",
        base58::encode(&[ED25519_MULTICODEC.as_slice(), &key].concat())
    ))
}

/// The 32 bytes of a Multikey's Ed25519 public key, or `None` when it isn't one.
#[must_use]
pub fn ed25519_from_multibase(multibase: &str) -> Option<[u8; 32]> {
    let bytes = base58::decode(multibase.strip_prefix('z')?)?;
    let key = bytes.strip_prefix(ED25519_MULTICODEC.as_slice())?;
    key.try_into().ok()
}

fn ed25519_public_key(public_jwk: &Value) -> Option<[u8; 32]> {
    let bytes = jws::base64url_decode(public_jwk.get("x")?.as_str()?)?;
    bytes.try_into().ok()
}
