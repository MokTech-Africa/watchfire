use laravel::prelude::*;
use serde_json::json;

use super::back;
use super::held_removals::Filter;
use super::syncs::plural;
use crate::{activity, held_removals};

/// Which held removals a decision is about.
#[laravel::input]
#[validate(anyone)]
pub struct Decision {
    /// The one whose own button was pressed.
    #[validate(max_length(64))]
    only: Option<String>,
    /// The ones ticked.
    #[validate(max_items(500), each(max_length(64)))]
    subjects: Option<Vec<String>>,
    /// Every one the list's filter matches, on every page.
    everything: Option<bool>,
    status: Option<String>,
    cause: Option<String>,
    #[validate(max_length(100))]
    q: Option<String>,
}

impl Decision {
    /// The list the decision came from, and the certificates it names.
    pub(super) async fn chosen(self) -> laravel::Result<(Filter, Vec<String>)> {
        let filter = Filter::new(self.status.as_deref(), self.cause, self.q);
        let subjects = match (self.only, self.everything) {
            (Some(only), _) => vec![only],
            (None, Some(true)) => filter.subjects().await?,
            (None, _) => self.subjects.unwrap_or_default(),
        };
        Ok((filter, subjects))
    }
}

/// Accepts the chosen held removals: they stop being served and move to
/// the archive, where they can still be restored.
pub async fn store(Valid(form): Valid<Decision>) -> laravel::Result<Redirect> {
    let (filter, subjects) = form.chosen().await?;
    if subjects.is_empty() {
        return Ok(back(&filter.link(), "error", "Choose at least one removal first."));
    }
    let accepted = held_removals::accept(&subjects).await?;
    activity::record(
        "removals.accepted",
        None,
        json!({ "chosen": subjects, "accepted": accepted }),
    )
    .await?;
    Ok(back(
        &filter.link(),
        "success",
        format!(
            "{accepted} removal{} accepted and moved to the archive.",
            plural(accepted)
        ),
    ))
}
