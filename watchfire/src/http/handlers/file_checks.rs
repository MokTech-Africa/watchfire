//! A file checked by its SHA-256, which the visitor's browser works out:
//! the file itself never reaches this server. Only the check is logged,
//! for Certigniter's analytics.

use laravel::prelude::*;
use laravel::validation::ValidRequest;
use serde_json::{Value, json};

use super::encoded;
use crate::checks::{self, Look};
use crate::models::StoredRecord;
use crate::pages;

#[laravel::input]
#[validate(anyone)]
pub struct FileCheck {
    #[validate(
        required.message("That file could not be read. Choose the certificate PDF again."),
        regex("^[0-9a-fA-F]{64}$").message("That file could not be read. Choose the certificate PDF again.")
    )]
    sha256: String,
}

pub async fn store(check: ValidRequest<FileCheck>) -> laravel::Result<Response> {
    let sha256 = check.sha256.to_ascii_lowercase();
    let found = StoredRecord::query()
        .filter(StoredRecord::kind.eq("certificate"))
        .filter(StoredRecord::file_sha256.eq(&sha256))
        .first()
        .await?;
    let body: Value = match found {
        Some(record) => {
            let result = pages::standing(&record).as_str();
            checks::record(
                Look {
                    certificate: &record.subject,
                    action: "viewed",
                    channel: "file",
                    result,
                },
                check.request(),
            )
            .await;
            json!({
                "result": result,
                "certificate": record.subject,
                "page": format!("/verified-certificates/{}", encoded(&record.subject)),
            })
        }
        None => json!({ "result": "not_found" }),
    };
    Ok(Json(body).into_response().with_header("cache-control", "no-store"))
}
