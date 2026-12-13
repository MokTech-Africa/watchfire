//! The admin panel, for whoever runs this server: how the copy stands, the
//! actions the commands offer (sync, repair, verify), the certificates it
//! serves, the held removals to decide on, the sync history and the archive. Plain HTML templates in
//! `resources/views/admin`, styled by `public/admin/admin.css` and helped by
//! `public/admin/admin.js`, so an organization can change them without
//! rebuilding this program.

pub mod account_password;
pub mod activity;
pub mod admins;
pub mod archive;
pub mod archive_codes;
pub mod archive_emptyings;
pub mod archive_restorations;
pub mod certificates;
pub mod held_removal_restorations;
pub mod held_removals;
pub mod logo;
pub mod removal_acceptances;
pub mod removal_rejections;
pub mod sessions;
pub mod settings;
pub mod syncs;
pub mod verifications;

use laravel::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use laravel::view::View;
use serde_json::{Value, json};

use super::encoded;
use crate::alerts;
use crate::models::{Alert, ArchivedRecord, HeldRemoval, Panel, StoredRecord, Sync, SyncState};
use crate::sync::settings;

/// A sync this long ago means the copy is behind.
pub const BEHIND_AFTER_MINUTES: i64 = 60;

/// Recent syncs on the overview.
const RECENT_SYNCS: u64 = 8;

/// A page of the panel, with what every page shows.
pub(super) async fn page(name: &str, mut data: Value) -> laravel::Result<View> {
    let said = organization_said().await?;
    let name_said = said.as_ref().and_then(|said| said.get("name")?.as_str());
    data["organization"] = json!(name_said.map_or_else(|| settings().organization, str::to_owned));
    data["panel"] = Panel::current().await?.shown(logo_of(said.as_ref()));
    // The page's name, which the navigation marks as the current one.
    data["section"] = json!(name.rsplit('.').next());
    data["waiting"] = json!(HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?);
    Ok(view(name, data))
}

/// The organization as Certigniter last described it.
async fn organization_said() -> laravel::Result<Option<Value>> {
    Ok(StoredRecord::query()
        .filter(StoredRecord::kind.eq("organization"))
        .first()
        .await?
        .map(|record| record.payload))
}

fn logo_of(said: Option<&Value>) -> Option<&str> {
    said?.get("logo")?.get("path")?.as_str()
}

/// Where this server serves the logo Certigniter sent, if it sent one.
async fn organization_logo() -> laravel::Result<Option<String>> {
    Ok(logo_of(organization_said().await?.as_ref()).map(str::to_owned))
}

/// Rows a list shows at a time, as the settings page sets it.
async fn per_page() -> laravel::Result<u64> {
    Ok(Panel::current().await?.per_page)
}

pub async fn overview(session: Session) -> laravel::Result<View> {
    let state = SyncState::current().await?;
    let last = Sync::query().order_by(Sync::id.desc()).first().await?;
    let recent = Sync::query()
        .order_by(Sync::id.desc())
        .limit(RECENT_SYNCS)
        .get()
        .await?;
    let held = HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?;
    let rejected = HeldRemoval::query().filter(HeldRemoval::is_rejected()).count().await?;
    let served = StoredRecord::query()
        .filter(StoredRecord::kind.eq("certificate"))
        .count()
        .await?;
    let documents = StoredRecord::query()
        .filter(StoredRecord::kind.ne("certificate"))
        .count()
        .await?;
    let archived = ArchivedRecord::query().count().await?;
    let erased_waiting = ArchivedRecord::query()
        .filter(ArchivedRecord::cause.eq("erased"))
        .count()
        .await?;

    page(
        "admin.overview",
        json!({
            "health": health(state.as_ref(), last.as_ref(), held, &alerts::current().await?),
            "state": state.as_ref().map(|state| json!({
                "synced_at": state.synced_at.map(time),
                "cursor": state.cursor,
                "count": state.count,
            })),
            "figures": {
                "served": served,
                "documents": documents,
                "archived": archived,
                "erased_waiting": erased_waiting,
                "held": held,
                "rejected": rejected,
            },
            "recent": recent.iter().map(sync_row).collect::<Vec<_>>(),
            "verification": session.get::<Value>("verification"),
        }),
    )
    .await
}

/// What needs attention, worst first, each with what to do about it.
fn health(state: Option<&SyncState>, last: Option<&Sync>, held: u64, open: &[Alert]) -> Vec<Value> {
    let mut health = Vec::new();
    // What only an alert knows: the copy's own check and the ledger's.
    for alert in open {
        let (title, advice) = match alert.kind.as_str() {
            "verify_failed" => (
                "The last verify found a problem",
                "Run a repair to take a fresh copy from Certigniter. If the problem stays, tell Certigniter's support.",
            ),
            "anchor_mismatch" => (
                "An anchor does not match the XRP Ledger",
                "Tell Certigniter's support, with the transaction verify names.",
            ),
            _ => continue,
        };
        health.push(json!({
            "tone": "error",
            "title": title,
            "detail": alert.message.lines().next().unwrap_or_default(),
            "advice": advice,
            "action": null,
        }));
    }
    if let Some(last) = last.filter(|last| last.outcome == "failed") {
        health.push(json!({
            "tone": "error",
            "title": "The last sync failed",
            "detail": last.error.clone().unwrap_or_else(|| "It gave no reason.".to_owned()),
            "advice": "The schedule tries again every minute. If it keeps failing, check WATCHFIRE_CERTIGNITER_URL and WATCHFIRE_API_KEY, or run a repair.",
            "action": { "label": "Sync history", "href": "/admin/syncs?outcome=failed" },
        }));
    }
    match state.and_then(|state| state.synced_at) {
        None => health.push(json!({
            "tone": "warning",
            "title": "This backup has not synced yet",
            "detail": "It serves nothing until its first sync has taken a full copy.",
            "advice": "Sync now, or wait for the schedule.",
            "action": null,
        })),
        Some(at) if at < laravel::now().timestamp() - BEHIND_AFTER_MINUTES.minutes() => health.push(json!({
            "tone": "warning",
            "title": "The copy is more than an hour behind",
            "detail": format!("It last synced at {}.", time(at)["text"].as_str().unwrap_or_default()),
            "advice": "Revocations made since then are not shown. Check that the scheduler is running.",
            "action": null,
        })),
        Some(_) => {}
    }
    if held > 0 {
        health.push(json!({
            "tone": "warning",
            "title": format!("{held} removal{} held back", if held == 1 { " is" } else { "s are" }),
            "detail": "More certificates were erased or deleted at Certigniter than one sync should remove, so they are still served.",
            "advice": "Review them: accept the ones that were meant, and reject the ones that were not.",
            "action": { "label": "Review removals", "href": "/admin/held-removals" },
        }));
    }
    health
}

/// A moment as the templates show it: readable text, and the ISO form the
/// page's script turns into "5 minutes ago".
fn time(at: Timestamp) -> Value {
    json!({
        "iso": at.to_string(),
        "text": at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
    })
}

fn sync_row(sync: &Sync) -> Value {
    json!({
        "started_at": time(sync.started_at),
        "mode": match sync.mode.as_str() {
            "export" => "Full copy",
            "feed" => "Changes",
            "repair" => "Repair",
            other => other,
        },
        "outcome": sync.outcome,
        "entries": sync.entries,
        "removed": sync.removed,
        "held": sync.held,
        "error": sync.error,
    })
}

/// How a cause reads in the panel.
fn cause_label(cause: &str) -> &str {
    match cause {
        "erased" => "Erased at a recipient's request",
        "deleted" => "Deleted",
        "corrected" => "Replaced by a correction",
        "missing" => "Missing from an export",
        other => other,
    }
}

/// A cause in a word, for a filter.
fn cause_word(cause: &str) -> &str {
    match cause {
        "erased" => "Erased",
        "deleted" => "Deleted",
        "corrected" => "Corrected",
        "missing" => "Missing",
        other => other,
    }
}

/// A path with its query, leaving out what isn't set.
fn link(path: &str, query: &[(&str, Option<&str>)]) -> String {
    let query: Vec<String> = query
        .iter()
        .filter_map(|(key, value)| Some(format!("{key}={}", encoded(value.filter(|value| !value.is_empty())?))))
        .collect();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", query.join("&"))
    }
}

/// Where a list stands among its pages.
struct Paging {
    /// The page shown: the one asked for, or the last when there are fewer.
    page: u64,
    /// What the template's pager shows.
    shown: Value,
}

fn paging(path: &str, query: &[(&str, Option<&str>)], asked: u64, total: u64, per_page: u64) -> Paging {
    let pages = total.div_ceil(per_page).max(1);
    let page = asked.clamp(1, pages);
    let at = |page: u64| {
        let page = page.to_string();
        link(path, &[query, &[("page", Some(page.as_str()))]].concat())
    };
    Paging {
        page,
        shown: json!({
            "page": page,
            "pages": pages,
            "total": total,
            "from": if total == 0 { 0 } else { (page - 1) * per_page + 1 },
            "to": (page * per_page).min(total),
            "previous": (page > 1).then(|| at(page - 1)),
            "next": (page < pages).then(|| at(page + 1)),
        }),
    }
}

/// One choice of a list's filter, with how many it would show.
fn tab(label: &str, count: u64, href: &str, current: bool) -> Value {
    json!({ "label": label, "count": count, "href": href, "current": current })
}

/// Where to go back to after an action, with a message for the next page.
fn back(to: &str, tone: &str, message: impl Into<String>) -> Redirect {
    Redirect::to(to.to_owned()).with("flash", json!({ "tone": tone, "message": message.into() }))
}
