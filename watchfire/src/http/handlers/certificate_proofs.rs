//! A certificate's anchor: its file's hash, the Merkle proof and the
//! ledger transaction, for anyone to check against the ledger themselves.

use laravel::prelude::*;
use serde_json::json;

use super::served;

pub async fn show(Params(certificate): Params<String>) -> laravel::Result<Response> {
    let record = served(&certificate).await?;
    let (Some(file), Some(anchor)) = (record.payload.get("file"), record.payload.get("anchor")) else {
        laravel::abort!(404);
    };
    if anchor.is_null() {
        laravel::abort!(404);
    }
    Ok(Json(json!({
        "certificate": record.subject,
        "algorithm": ledger::merkle::ALGORITHM,
        "file": file,
        "anchor": anchor,
    }))
    .into_response()
    .with_header("access-control-allow-origin", "*"))
}
