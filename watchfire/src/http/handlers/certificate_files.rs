//! The PDF isn't kept here (records only): it returns with Certigniter,
//! and any copy of it can be checked here meanwhile.

use laravel::prelude::*;

use super::{page, served};
use crate::pages;

pub async fn show(Params(certificate): Params<String>) -> laravel::Result<Response> {
    let record = served(&certificate).await?;
    Ok(page(pages::file_unavailable(&record).await?)
        .with_status(503)
        .with_header("retry-after", "3600"))
}
