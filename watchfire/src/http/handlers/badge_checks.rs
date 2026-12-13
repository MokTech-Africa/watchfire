//! One Open Badge checked: the browser reads the credential out of the
//! badge image (or takes the credential file) and sends only that. The
//! answer is the certificate it was signed for, if this backup serves it,
//! and where that certificate stands now.

use laravel::prelude::*;
use laravel::validation::ValidRequest;
use serde_json::{Value, json};

use super::encoded;
use crate::checks::{self, Look};
use crate::{badges, pages};

#[laravel::input]
#[validate(anyone)]
pub struct BadgeCheck {
    #[validate(
        required.message("That badge could not be read. Choose the badge image or credential file again."),
        max_length(64000).message("That badge could not be read. Choose the badge image or credential file again.")
    )]
    credential: String,
}

pub async fn store(form: ValidRequest<BadgeCheck>) -> laravel::Result<Response> {
    let body: Value = match badges::verified(&form.credential).await? {
        Some(record) => {
            let result = pages::standing(&record).as_str();
            checks::record(
                Look {
                    certificate: &record.subject,
                    action: "viewed",
                    channel: "file",
                    result,
                },
                form.request(),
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
    Ok(Json(body)
        .into_response()
        .with_header("cache-control", "no-store")
        .with_header("x-robots-tag", "noindex, nofollow"))
}
