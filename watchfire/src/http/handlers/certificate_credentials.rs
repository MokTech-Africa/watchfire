//! The Open Badge credential as JSON with its Data Integrity proof, for
//! wallets that read those rather than a baked image: exactly as
//! Certigniter signed it.

use laravel::http::Download;
use laravel::prelude::*;

use super::served;
use crate::checks::{self, Look};
use crate::pages;

pub async fn show(Params(certificate): Params<String>, request: Request) -> laravel::Result<Response> {
    let record = served(&certificate).await?;
    let Some(document) = record
        .payload
        .get("credential_document")
        .filter(|document| document.is_object())
    else {
        laravel::abort!(404);
    };
    let json = serde_json::to_string_pretty(document)?;
    checks::record(
        Look {
            certificate: &record.subject,
            action: "downloaded",
            channel: "page",
            result: pages::standing(&record).as_str(),
        },
        &request,
    )
    .await;
    Ok(Download::new(format!("badge-{}.json", record.subject), json)
        .into_response()
        .with_header("content-type", "application/vc")
        .with_header("cache-control", "private, no-store")
        .with_header("x-robots-tag", "noindex, nofollow")
        .with_header("x-content-type-options", "nosniff"))
}
