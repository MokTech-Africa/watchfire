//! A JSON Web Signature in compact serialization (RFC 7515):
//! `base64url(header).base64url(payload).base64url(signature)`, the
//! signature over the first two parts as they are written. Open Badges 3.0
//! carries a VC-JWT credential this way.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

/// A compact JWS taken apart; its signature not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    /// The signing input: the first two parts, as written.
    pub input: String,
    pub signature: Vec<u8>,
}

/// `header` and `payload` as a compact JWS, signed by `sign` (the raw
/// signature of the signing input).
pub fn encode<E>(header: &Value, payload: &Value, sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>) -> Result<String, E> {
    let input = format!(
        "{}.{}",
        base64url_encode(header.to_string().as_bytes()),
        base64url_encode(payload.to_string().as_bytes())
    );
    let signature = sign(input.as_bytes())?;
    Ok(format!("{input}.{}", base64url_encode(&signature)))
}

/// The parts of a compact JWS, or `None` when it isn't one: three base64url
/// parts, the first two JSON objects with at least one member.
#[must_use]
pub fn decode(jws: &str) -> Option<Decoded> {
    let parts: Vec<&str> = jws.trim().split('.').collect();
    let [header, payload, signature] = parts.as_slice() else {
        return None;
    };
    let signature = base64url_decode(signature).filter(|signature| !signature.is_empty())?;
    let object = |part: &str| match serde_json::from_slice(&base64url_decode(part)?) {
        Ok(Value::Object(map)) if !map.is_empty() => Some(map),
        _ => None,
    };
    Some(Decoded {
        header: object(header)?,
        payload: object(payload)?,
        input: format!("{header}.{payload}"),
        signature,
    })
}

#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The bytes, or `None` for anything but unpadded base64url.
#[must_use]
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()
}
