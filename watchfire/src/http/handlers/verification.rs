//! Check a file in the visitor's own browser, or look a certificate up by
//! its ID.

use laravel::prelude::*;

use super::{encoded, page};
use crate::models::StoredRecord;
use crate::pages;

#[laravel::query]
pub struct Lookup {
    #[validate(max_length(64))]
    certificate: Option<String>,
}

pub async fn show(Query(lookup): Query<Lookup>) -> laravel::Result<Response> {
    let asked = lookup.certificate.as_deref().map(str::trim).filter(|id| !id.is_empty());
    if let Some(id) = asked
        && let Some(record) = StoredRecord::certificate(id).await?
    {
        return Ok(Redirect::to(format!("/verified-certificates/{}", encoded(&record.subject))).into_response());
    }
    Ok(page(pages::verification(asked).await?))
}
