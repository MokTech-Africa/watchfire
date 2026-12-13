//! Syncing from the panel, and the history of every sync.

use laravel::prelude::*;
use laravel::view::View;
use serde_json::json;

use super::{back, link, page, paging, per_page, sync_row, tab};
use crate::activity;
use crate::models::Sync;
use crate::sync::{self, Options};

const PATH: &str = "/admin/syncs";

/// The kinds of sync the history can be narrowed to, as it stores them.
const MODES: [(&str, &str); 3] = [("feed", "Changes"), ("export", "Full copy"), ("repair", "Repair")];

#[laravel::query]
pub struct Listing {
    outcome: Option<String>,
    mode: Option<String>,
    #[default = 1]
    #[validate(min_value(1))]
    page: u64,
}

pub async fn index(Query(listing): Query<Listing>) -> laravel::Result<View> {
    let outcome = listing.outcome.filter(|outcome| outcome == "ok" || outcome == "failed");
    let mode = listing.mode.filter(|mode| MODES.iter().any(|(value, _)| value == mode));
    let of_mode = || match &mode {
        Some(mode) => Sync::query().filter(Sync::mode.eq(mode)),
        None => Sync::query(),
    };
    let all = of_mode().count().await?;
    let failed = of_mode().filter(Sync::outcome.eq("failed")).count().await?;
    let syncs = match &outcome {
        Some(outcome) => of_mode().filter(Sync::outcome.eq(outcome)),
        None => of_mode(),
    };
    let total = syncs.clone().count().await?;
    let query = [("outcome", outcome.as_deref()), ("mode", mode.as_deref())];
    let per_page = per_page().await?;
    let paging = paging(PATH, &query, listing.page, total, per_page);
    let syncs = syncs
        .order_by(Sync::id.desc())
        .offset((paging.page - 1) * per_page)
        .limit(per_page)
        .get()
        .await?;

    let of = [("mode", mode.as_deref())];
    page(
        "admin.syncs",
        json!({
            "syncs": syncs.iter().map(sync_row).collect::<Vec<_>>(),
            "outcome": outcome,
            "mode": mode,
            "modes": MODES.iter().map(|(value, label)| json!({ "value": value, "label": label })).collect::<Vec<_>>(),
            "tabs": [
                tab("All", all, &link(PATH, &of), outcome.is_none()),
                tab("Succeeded", all - failed, &link(PATH, &[("outcome", Some("ok")), of[0]]), outcome.as_deref() == Some("ok")),
                tab("Failed", failed, &link(PATH, &[("outcome", Some("failed")), of[0]]), outcome.as_deref() == Some("failed")),
            ],
            "clear": PATH,
            "paging": paging.shown,
        }),
    )
    .await
}

#[laravel::input]
#[validate(anyone)]
pub struct SyncRequest {
    /// Take a new export and reconcile.
    repair: Option<bool>,
}

/// Syncs now, as `backup:sync` does; a repair takes a new export first.
pub async fn store(Valid(form): Valid<SyncRequest>) -> laravel::Result<Redirect> {
    let repair = form.repair.unwrap_or(false);
    let ran = sync::run(Options {
        repair,
        accept_removals: false,
    })
    .await;
    activity::record("sync.requested", None, sync::described(repair, false, &ran)).await?;
    Ok(match ran {
        Ok(outcome) if outcome.held > 0 => back(
            "/admin",
            "warning",
            format!(
                "Synced {} change{}. {} removal{} held back, waiting for your decision.",
                outcome.entries,
                plural(outcome.entries),
                outcome.held,
                plural(outcome.held)
            ),
        ),
        Ok(outcome) => back("/admin", "success", said(&outcome, repair)),
        Err(failure) => back("/admin", "error", format!("The sync failed: {failure}")),
    })
}

/// What a sync did, in a sentence.
fn said(outcome: &sync::Outcome, repair: bool) -> String {
    let changes = format!("{} change{}", outcome.entries, plural(outcome.entries));
    match (repair, outcome.mode) {
        (true, _) => format!(
            "Repaired from a new export, then applied {changes}: {} removed.",
            outcome.removed
        ),
        (false, "export") => format!("Took a full copy from Certigniter, then applied {changes}."),
        _ => format!("Synced {changes}."),
    }
}

pub(super) fn plural(count: u32) -> &'static str {
    if count == 1 { "" } else { "s" }
}
