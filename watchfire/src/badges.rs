//! Open Badges from the copy: the badge image with its credential baked in,
//! and checking a badge someone holds. Nothing is signed here (this server
//! holds no keys): every credential is the one Certigniter signed and sent
//! in a certificate's record, which was itself checked against Certigniter's
//! signature before it was stored.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use trust::jws;

use crate::models::StoredRecord;

/// Where Open Badges 2.0 and 3.0 put a baked credential in a PNG.
pub const PNG_KEYWORD: &str = "openbadgecredential";

/// The longest credential a badge check reads.
pub const MAX_LENGTH: usize = 64_000;

/// The path of the achievement image a VC-JWT names, as this server keeps
/// documents: by path, whatever host the credential printed.
#[must_use]
pub fn image_path(credential: &str) -> Option<String> {
    let payload = Value::Object(jws::decode(credential)?.payload);
    let image = &payload["credentialSubject"]["achievement"]["image"];
    let url = image.get("id").unwrap_or(image).as_str()?;
    path_of(url)
}

fn path_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = &rest[rest.find('/')?..];
    Some(path.split(['?', '#']).next().unwrap_or(path).to_owned())
}

/// The badge: the achievement's image with the certificate's credential
/// baked in, byte for byte what Certigniter bakes.
pub async fn baked(record: &StoredRecord) -> laravel::Result<Option<Vec<u8>>> {
    let Some(credential) = record.payload.get("credential").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(image) = crate::pages::badge_image(record).await? else {
        return Ok(None);
    };
    let Some(png) = image
        .payload
        .get("body")
        .and_then(Value::as_str)
        .and_then(|body| STANDARD.decode(body).ok())
    else {
        return Ok(None);
    };
    Ok(trust::png::with_text(&png, PNG_KEYWORD, credential).ok())
}

/// The certificate a badge was issued for, if it is one this server serves
/// and the badge is the one Certigniter signed for it: the VC-JWT exactly,
/// or the JSON form with a Data Integrity proof by a key in the issuer's
/// DID document as this server keeps it.
pub async fn verified(credential: &str) -> laravel::Result<Option<StoredRecord>> {
    let credential = credential.trim();
    if credential.is_empty() || credential.len() > MAX_LENGTH {
        return Ok(None);
    }
    if credential.starts_with('{') {
        verified_document(credential).await
    } else {
        verified_jwt(credential).await
    }
}

async fn verified_jwt(token: &str) -> laravel::Result<Option<StoredRecord>> {
    let Some(decoded) = jws::decode(token) else {
        return Ok(None);
    };
    let Some(record) = certificate_named(&Value::Object(decoded.payload)).await? else {
        return Ok(None);
    };
    let kept = record.payload.get("credential").and_then(Value::as_str);
    Ok((kept == Some(token)).then_some(record))
}

async fn verified_document(json: &str) -> laravel::Result<Option<StoredRecord>> {
    let Ok(Value::Object(document)) = serde_json::from_str::<Value>(json) else {
        return Ok(None);
    };
    let Some(record) = certificate_named(&Value::Object(document.clone())).await? else {
        return Ok(None);
    };
    // The same credential as the one kept: its issuer and its subject.
    let kept = record
        .payload
        .get("credential")
        .and_then(Value::as_str)
        .and_then(jws::decode)
        .map(|decoded| Value::Object(decoded.payload));
    let Some(kept) = kept else {
        return Ok(None);
    };
    let issuer = issuer_id(&Value::Object(document.clone()));
    if issuer.is_none()
        || issuer != issuer_id(&kept)
        || document.get("credentialSubject").and_then(|subject| subject.get("id"))
            != kept["credentialSubject"].get("id")
    {
        return Ok(None);
    }
    let method = document
        .get("proof")
        .and_then(|proof| proof.get("verificationMethod"))
        .and_then(Value::as_str);
    let Some(method) = method else {
        return Ok(None);
    };
    let Some(public_key) = issuer_key(issuer.as_deref().unwrap_or_default(), method).await? else {
        return Ok(None);
    };
    Ok(trust::data_integrity::verify(&document, &public_key).then_some(record))
}

fn issuer_id(credential: &Value) -> Option<String> {
    let issuer = credential.get("issuer")?;
    issuer.get("id").unwrap_or(issuer).as_str().map(str::to_owned)
}

/// The served certificate whose page a credential's id is.
async fn certificate_named(credential: &Value) -> laravel::Result<Option<StoredRecord>> {
    let id = credential
        .get("jti")
        .or_else(|| credential.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(public_id) = id.strip_suffix('/').unwrap_or(id).rsplit('/').next() else {
        return Ok(None);
    };
    if public_id.is_empty() || public_id.len() > 64 || !id.contains("/verified-certificates/") {
        return Ok(None);
    }
    StoredRecord::certificate(public_id).await
}

/// The Ed25519 key `method` names in the DID document of `did`, from the
/// documents this server keeps.
async fn issuer_key(did: &str, method: &str) -> laravel::Result<Option<Vec<u8>>> {
    let documents = StoredRecord::query()
        .filter(StoredRecord::kind.eq("document"))
        .get()
        .await?;
    for document in documents {
        let Some(body) = document.payload.get("body").and_then(Value::as_str) else {
            continue;
        };
        let Ok(Value::Object(did_document)) = serde_json::from_str::<Value>(body) else {
            continue;
        };
        if did_document.get("id").and_then(Value::as_str) != Some(did) {
            continue;
        }
        if let Some(key) = method_key(&did_document, method) {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn method_key(did_document: &Map<String, Value>, method: &str) -> Option<Vec<u8>> {
    let methods = did_document.get("verificationMethod")?.as_array()?;
    let found = methods
        .iter()
        .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(method))?;
    if let Some(multibase) = found.get("publicKeyMultibase").and_then(Value::as_str) {
        return trust::keys::ed25519_from_multibase(multibase).map(|key| key.to_vec());
    }
    jws::base64url_decode(found.get("publicKeyJwk")?.get("x")?.as_str()?)
}
