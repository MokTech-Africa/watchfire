//! A certificate's Open Badge: its achievement's image with the signed
//! credential baked in, for any Open Badges backpack.

use laravel::http::Download;
use laravel::prelude::*;

use super::served;
use crate::checks::{self, Look};
use crate::{badges, pages};

pub async fn show(Params(certificate): Params<String>, request: Request) -> laravel::Result<Response> {
    let record = served(&certificate).await?;
    let Some(png) = badges::baked(&record).await? else {
        laravel::abort!(404);
    };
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
    Ok(Download::new(format!("badge-{}.png", record.subject), png)
        .into_response()
        .with_header("content-type", "image/png")
        .with_header("cache-control", "private, no-store")
        .with_header("x-robots-tag", "noindex, nofollow")
        .with_header("x-content-type-options", "nosniff"))
}
