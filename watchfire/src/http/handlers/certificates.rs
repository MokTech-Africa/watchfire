//! A certificate's verification page, as the QR code on it leads here.

use laravel::prelude::*;

use super::{encoded, page, served};
use crate::checks::{self, Look};
use crate::pages;

#[laravel::query]
pub struct Visit {
    /// Where the visit came from: `qr` from the printed code.
    via: Option<String>,
}

pub async fn show(
    Params(certificate): Params<String>,
    Query(visit): Query<Visit>,
    request: Request,
) -> laravel::Result<Response> {
    let record = served(&certificate).await?;
    let channel = match visit.via.as_deref() {
        Some("qr") => "qr",
        _ => "link",
    };
    checks::record(
        Look {
            certificate: &record.subject,
            action: "viewed",
            channel,
            result: pages::standing(&record).as_str(),
        },
        &request,
    )
    .await;
    // As at Certigniter: the scan is counted, then the page has one address.
    if visit.via.is_some() {
        return Ok(Redirect::to(format!("/verified-certificates/{}", encoded(&record.subject))).into_response());
    }
    Ok(page(pages::certificate(&record).await?))
}
