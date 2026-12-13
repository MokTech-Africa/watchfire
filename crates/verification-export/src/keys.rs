use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use trust::jws;
use trust::keys::{self, Algorithm};

use crate::Error;

const TYPE: &str = "certigniter-export+jws";

/// The export keys a backup trusts, by `kid`, as public JWKs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Keys(BTreeMap<String, Value>);

impl Keys {
    /// The keys of a JWKS (`{"keys": [{"kid": .., "kty": "OKP", ..}]}`).
    #[must_use]
    pub fn from_jwks(jwks: &Value) -> Self {
        let keys = jwks.get("keys").and_then(Value::as_array).into_iter().flatten();
        Self(
            keys.filter_map(|jwk| Some((jwk.get("kid")?.as_str()?.to_owned(), jwk.clone())))
                .collect(),
        )
    }

    pub fn insert(&mut self, kid: impl Into<String>, jwk: Value) {
        self.0.insert(kid.into(), jwk);
    }

    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&Value> {
        self.0.get(kid)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.0.iter()
    }
}

/// An export key, to sign with.
#[derive(Debug, Clone)]
pub struct Signer {
    pub kid: String,
    pub private_key: String,
}

impl Signer {
    /// A new key, and its public half as a JWK with its `kid`.
    pub fn generate(kid: impl Into<String>) -> Result<(Self, Value), keys::Error> {
        let kid = kid.into();
        let key = keys::generate(Algorithm::EdDsa)?;
        let mut jwk = key.public_jwk;
        jwk["kid"] = json!(kid);
        Ok((
            Self {
                kid,
                private_key: key.private_key,
            },
            jwk,
        ))
    }
}

/// What a signature over a payload proved.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    pub kid: String,
    pub payload: Map<String, Value>,
    /// The SHA-256 of the compact text as it was written: what an entry
    /// names the record by.
    pub hash: String,
}

/// `payload` as a compact JWS signed by `signer`.
pub fn sign(signer: &Signer, payload: &Value) -> Result<String, keys::Error> {
    let header = json!({ "alg": Algorithm::EdDsa.name(), "typ": TYPE, "kid": signer.kid });
    jws::encode(&header, payload, |input| {
        keys::sign(Algorithm::EdDsa, &signer.private_key, input)
    })
}

/// The payload of `text`, once its signature checks against a trusted key.
/// Only `EdDSA` is accepted whatever the header says.
pub fn open(text: &str, trusted: &Keys) -> Result<Signed, Error> {
    let decoded = jws::decode(text).ok_or(Error::Malformed)?;
    let header = |name: &str| decoded.header.get(name).and_then(Value::as_str);
    if header("alg") != Some(Algorithm::EdDsa.name()) || header("typ") != Some(TYPE) {
        return Err(Error::Malformed);
    }
    let kid = header("kid").ok_or(Error::Malformed)?;
    let jwk = trusted.get(kid).ok_or_else(|| Error::UnknownKey(kid.to_owned()))?;
    if !keys::verify(Algorithm::EdDsa, jwk, decoded.input.as_bytes(), &decoded.signature) {
        return Err(Error::BadSignature);
    }
    Ok(Signed {
        kid: kid.to_owned(),
        payload: decoded.payload,
        hash: hex::encode(Sha256::digest(text.trim().as_bytes())),
    })
}
