//! Whatever else verifiers fetch (DID documents, status lists,
//! achievements), served exactly as Certigniter signed it: they check its
//! signature, so not a byte may change.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::prelude::*;

use crate::http::security::DOCUMENT_POLICY;
use crate::models::StoredRecord;

pub async fn show(request: Request) -> laravel::Result<Response> {
    // Decoded once, as Certigniter names a document: `/dids/did:web:…`
    // however the client encoded it.
    let path = percent_decoded(request.path());
    if path == "/" {
        return Ok(Redirect::to("/verification").into_response());
    }
    let document = StoredRecord::query()
        .filter(StoredRecord::kind.eq("document"))
        .filter(StoredRecord::subject.eq(&path))
        .first()
        .await?;
    let Some(document) = document else {
        laravel::abort!(404);
    };
    let text = |name: &str| document.payload.get(name).and_then(serde_json::Value::as_str);
    let (Some(body), Some(content_type)) = (text("body"), text("content_type")) else {
        laravel::abort!(404);
    };
    // An image travels as base64; everything else as the text it is.
    let bytes = if text("encoding") == Some("base64") {
        let Ok(bytes) = STANDARD.decode(body) else {
            laravel::abort!(404);
        };
        bytes
    } else {
        body.as_bytes().to_vec()
    };
    Ok(bytes
        .into_response()
        .with_header("content-type", content_type)
        .with_header("access-control-allow-origin", "*")
        .with_header("content-security-policy", DOCUMENT_POLICY)
        .with_header("cache-control", "no-cache")
        .with_header("x-robots-tag", "noindex, nofollow"))
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = (bytes[index] == b'%')
            .then(|| text.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(byte) = escaped {
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}
