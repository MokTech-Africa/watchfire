use laravel::prelude::*;
use serde_json::json;

use super::back;
use crate::{activity, archive};

#[laravel::input]
#[validate(anyone)]
pub struct Restoration {
    #[validate(required, max_length(64))]
    subject: String,
}

/// Asks Certigniter for the certificate back, as `archive:restore` does.
/// It is served here again once an Owner confirms it there.
pub async fn store(Valid(form): Valid<Restoration>) -> laravel::Result<Redirect> {
    let asked = archive::restore(&form.subject).await;
    activity::record(
        "restoration.requested",
        Some(&form.subject),
        json!({
            "from": "archive",
            "outcome": match &asked {
                Ok(true) => "sent".to_owned(),
                Ok(false) => "not_archived".to_owned(),
                Err(failure) => failure.to_string(),
            },
        }),
    )
    .await?;
    Ok(match asked {
        Ok(true) => back(
            "/admin/archive",
            "success",
            format!(
                "Asked Certigniter to restore {}. An Owner confirms it there; then the next sync serves it here again.",
                form.subject
            ),
        ),
        Ok(false) => back(
            "/admin/archive",
            "error",
            format!("{} is not in the archive.", form.subject),
        ),
        Err(failure) => back(
            "/admin/archive",
            "error",
            format!("Certigniter was not asked: {failure}"),
        ),
    })
}
