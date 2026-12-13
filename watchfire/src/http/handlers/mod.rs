pub mod admin;
pub mod badge_checks;
pub mod certificate_badges;
pub mod certificate_credentials;
pub mod certificate_files;
pub mod certificate_proofs;
pub mod certificates;
pub mod documents;
pub mod file_checks;
pub mod revocation_registries;
pub mod verification;
pub mod webhooks;

use laravel::prelude::*;
use laravel::view::View;

use crate::models::StoredRecord;

/// A page: never cached, so a revocation that has synced shows at once.
fn page(view: View) -> Response {
    view.into_response()
        .with_header("cache-control", "no-cache")
        .with_header("x-robots-tag", "noindex")
}

/// Text as one segment of a path or one value of a query.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// The certificate a public id names, if this backup serves it. Archived
/// certificates are never served.
async fn served(id: &str) -> laravel::Result<StoredRecord> {
    if id.len() > 64 {
        laravel::abort!(404);
    }
    match StoredRecord::certificate(id).await? {
        Some(record) => Ok(record),
        None => laravel::abort!(404),
    }
}
