//! The organization's revocation registry, built from the entries and
//! checkpoints copied one by one, in the shape Certigniter publishes it:
//! the same pages, cursor and `howToVerify`. A verifier checks the chain
//! and the checkpoints against the ledger, so these pages prove as much as
//! Certigniter's do.

use laravel::prelude::*;
use serde_json::{Map, Value, json};

use crate::models::StoredRecord;

/// Checkpoints listed with each page, newest first, as Certigniter lists them.
const CHECKPOINTS_LISTED: u64 = 10;

#[laravel::query]
pub struct Page {
    /// The sequence of the last entry already read.
    cursor: Option<u32>,
}

pub async fn show(Query(page): Query<Page>, request: Request) -> laravel::Result<Response> {
    let Some(header) = StoredRecord::query()
        .filter(StoredRecord::kind.eq("registry"))
        .first()
        .await?
    else {
        laravel::abort!(404);
    };
    let path = header.payload.get("path").and_then(Value::as_str).unwrap_or_default();
    if path != request.path() {
        laravel::abort!(404);
    }
    let per_page = header.payload.get("per_page").and_then(Value::as_u64).unwrap_or(1_000);
    let after = format!("registry_entry:{:020}", page.cursor.unwrap_or_default());

    let mut entries = StoredRecord::query()
        .filter(StoredRecord::kind.eq("registry_entry"))
        .filter(StoredRecord::subject.gt(&after))
        .order_by(StoredRecord::subject.asc())
        .limit(per_page + 1)
        .get()
        .await?;
    let more = entries.len() as u64 > per_page;
    entries.truncate(usize::try_from(per_page)?);
    let head = StoredRecord::query()
        .filter(StoredRecord::kind.eq("registry_entry"))
        .order_by(StoredRecord::subject.desc())
        .first()
        .await?
        .map(|last| fields(&last));
    let checkpoints: Vec<Value> = StoredRecord::query()
        .filter(StoredRecord::kind.eq("checkpoint"))
        .order_by(StoredRecord::subject.desc())
        .limit(CHECKPOINTS_LISTED)
        .get()
        .await?
        .iter()
        .map(fields)
        .collect();
    let data: Vec<Value> = entries.iter().map(fields).collect();
    let next = match data.last() {
        Some(last) if more => Some(format!("{path}?cursor={}", last["sequence"])),
        _ => None,
    };
    let said = |name: &str| header.payload.get(name).cloned().unwrap_or(Value::Null);

    Ok(Json(json!({
        "type": said("type"),
        "version": said("registry_version"),
        "algorithm": said("algorithm"),
        "issuer": said("issuer"),
        "registry": said("registry"),
        "head": head.map(|head| json!({ "sequence": head["sequence"], "hash": head["hash"] })),
        "checkpoints": checkpoints,
        "data": data,
        "links": { "next": next },
        "meta": { "perPage": per_page },
        "howToVerify": said("how_to_verify"),
    }))
    .into_response()
    .with_header("access-control-allow-origin", "*")
    .with_header("cache-control", "no-cache")
    .with_header("x-robots-tag", "noindex, nofollow"))
}

/// A record's own fields, without what makes it a record.
fn fields(record: &StoredRecord) -> Value {
    let mut fields: Map<String, Value> = record.payload.as_object().cloned().unwrap_or_default();
    for name in ["format", "kind", "subject", "version"] {
        fields.remove(name);
    }
    Value::Object(fields)
}
