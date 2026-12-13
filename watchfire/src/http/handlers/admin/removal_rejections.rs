use laravel::prelude::*;
use serde_json::json;

use super::back;
use super::removal_acceptances::Decision;
use crate::{activity, held_removals};

/// Rejects the chosen held removals: the certificates stay served here.
pub async fn store(Valid(form): Valid<Decision>) -> laravel::Result<Redirect> {
    let (filter, subjects) = form.chosen().await?;
    if subjects.is_empty() {
        return Ok(back(&filter.link(), "error", "Choose at least one removal first."));
    }
    let rejected = held_removals::reject(&subjects).await?;
    activity::record(
        "removals.rejected",
        None,
        json!({ "chosen": subjects, "rejected": rejected }),
    )
    .await?;
    Ok(back(
        &filter.link(),
        "success",
        format!(
            "{rejected} removal{} rejected: {} served here. Under Rejected, ask Certigniter to restore {}.",
            if rejected == 1 { "" } else { "s" },
            if rejected == 1 {
                "the certificate stays"
            } else {
                "the certificates stay"
            },
            if rejected == 1 { "it" } else { "them" },
        ),
    ))
}
