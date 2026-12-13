//! The activity log: who signed in and what each admin or command changed,
//! newest first, and whether the log still holds together.

use laravel::prelude::*;
use laravel::view::View;
use serde_json::{Value, json};

use super::{link, page, paging, per_page, tab, time};
use crate::activity;
use crate::models::{Admin, AdminEvent};

const PATH: &str = "/admin/activity";

/// The kinds of event the log can be narrowed to, and the actions of each.
const KINDS: [(&str, &str, &[&str]); 6] = [
    (
        "sign-ins",
        "Sign-ins",
        &["admin.signed_in", "admin.sign_in_failed", "admin.signed_out"],
    ),
    (
        "admins",
        "Admins",
        &[
            "admin.created",
            "admin.removed",
            "admin.password_set",
            "admin.password_changed",
        ],
    ),
    (
        "removals",
        "Removals",
        &["removals.accepted", "removals.rejected", "restoration.requested"],
    ),
    (
        "archive",
        "Archive",
        &[
            "archive_code.requested",
            "archive_code.cancelled",
            "archive.emptied",
            "archive.emptying_refused",
        ],
    ),
    ("syncs", "Syncs and checks", &["sync.requested", "verification.run"]),
    ("settings", "Settings", &["settings.updated"]),
];

#[laravel::query]
pub struct Listing {
    kind: Option<String>,
    admin: Option<String>,
    #[default = 1]
    #[validate(min_value(1))]
    page: u64,
}

pub async fn index(Query(listing): Query<Listing>) -> laravel::Result<View> {
    let kind = KINDS.iter().find(|(value, ..)| Some(*value) == listing.kind.as_deref());
    let admins = Admin::query().order_by(Admin::name).get().await?;
    let admin = admins
        .iter()
        .find(|admin| Some(admin.public_id.as_str()) == listing.admin.as_deref());
    let of_admin = || match admin {
        Some(admin) => AdminEvent::query().filter(AdminEvent::admin_id.eq(admin.id)),
        None => AdminEvent::query(),
    };
    let events = match kind {
        Some((_, _, actions)) => of_admin().filter(AdminEvent::action.is_in(actions.to_vec())),
        None => of_admin(),
    };

    let admin_id = admin.map(|admin| admin.public_id.as_str());
    let mut tabs = vec![tab(
        "All",
        of_admin().count().await?,
        &link(PATH, &[("admin", admin_id)]),
        kind.is_none(),
    )];
    for (value, label, actions) in KINDS {
        tabs.push(tab(
            label,
            of_admin()
                .filter(AdminEvent::action.is_in(actions.to_vec()))
                .count()
                .await?,
            &link(PATH, &[("kind", Some(value)), ("admin", admin_id)]),
            kind.is_some_and(|(current, ..)| *current == value),
        ));
    }

    let total = events.clone().count().await?;
    let query = [("kind", kind.map(|(value, ..)| *value)), ("admin", admin_id)];
    let per_page = per_page().await?;
    let paging = paging(PATH, &query, listing.page, total, per_page);
    let events = events
        .order_by(AdminEvent::id.desc())
        .offset((paging.page - 1) * per_page)
        .limit(per_page)
        .get()
        .await?;

    let standing = activity::check().await?;
    page(
        "admin.activity",
        json!({
            "events": events.iter().map(row).collect::<Vec<_>>(),
            "tabs": tabs,
            "kind": kind.map(|(value, ..)| *value),
            "admin": admin_id,
            "admins": admins.iter().map(|admin| json!({ "value": admin.public_id, "label": admin.name })).collect::<Vec<_>>(),
            "clear": PATH,
            "paging": paging.shown,
            "standing": {
                "events": standing.events,
                "last_hash": standing.last_hash,
                "broken": standing.broken.map(|broken| json!({ "event": broken.event, "reason": broken.reason })),
            },
        }),
    )
    .await
}

fn row(event: &AdminEvent) -> Value {
    json!({
        "id": event.id,
        "occurred_at": time(event.occurred_at),
        "actor": event.actor,
        "console": event.actor.starts_with("console"),
        "failed": event.action == "admin.sign_in_failed" || event.action == "archive.emptying_refused",
        "said": said(event),
        "ip": event.ip,
        "user_agent": event.user_agent,
    })
}

/// The event in a sentence.
fn said(event: &AdminEvent) -> String {
    let details = &event.details;
    let subject = event.subject.as_deref().unwrap_or_default();
    let number = |key: &str| details.get(key).and_then(Value::as_u64).unwrap_or_default();
    let count = |key: &str, one: &str, many: &str| {
        let number = number(key);
        format!("{number} {}", if number == 1 { one } else { many })
    };
    let certificates = || match details.get("certificates").and_then(Value::as_array) {
        Some(chosen) if chosen.len() == 1 => chosen[0].as_str().unwrap_or_default().to_owned(),
        Some(chosen) => format!("{} certificates", chosen.len()),
        None => "the whole archive".to_owned(),
    };
    match event.action.as_str() {
        "admin.signed_in" => "Signed in".to_owned(),
        "admin.signed_out" => "Signed out".to_owned(),
        "admin.sign_in_failed" => {
            if details.get("known").and_then(Value::as_bool) == Some(true) {
                "Failed to sign in: wrong password".to_owned()
            } else {
                "Failed to sign in: no admin has this email address".to_owned()
            }
        }
        "admin.created" => format!("Added {subject} as an admin"),
        "admin.removed" => format!("Removed {subject} as an admin"),
        "admin.password_set" => format!("Set the password of {subject}"),
        "admin.password_changed" => "Changed their own password".to_owned(),
        "settings.updated" => {
            let changed: Vec<&str> = details
                .get("changed")
                .and_then(Value::as_array)
                .map_or_default(|changed| changed.iter().filter_map(Value::as_str).collect());
            format!("Changed the panel's settings: {}", changed.join(", ").replace('_', " "))
        }
        "sync.requested" => {
            let what = match (
                details.get("repair").and_then(Value::as_bool),
                details.get("accept_removals").and_then(Value::as_bool),
                details.get("mode").and_then(Value::as_str),
            ) {
                (Some(true), ..) => "Ran a repair",
                (_, Some(true), _) => "Synced, accepting held removals",
                (.., Some("export")) => "Synced, taking a full copy",
                _ => "Synced",
            };
            match details.get("outcome").and_then(Value::as_str) {
                Some("ok") => format!(
                    "{what}: {}, {} removed, {} held back",
                    count("entries", "change", "changes"),
                    number("removed"),
                    number("held")
                ),
                _ => format!(
                    "{what}, which failed: {}",
                    details.get("error").and_then(Value::as_str).unwrap_or_default()
                ),
            }
        }
        "verification.run" => format!(
            "Verified the copy: {} checked, {}",
            count("checked", "record", "records"),
            count("problems", "problem", "problems")
        ),
        "removals.accepted" => format!(
            "Accepted {}; they moved to the archive",
            count("accepted", "held removal", "held removals")
        ),
        "removals.rejected" => format!(
            "Rejected {}; they stay served",
            count("rejected", "held removal", "held removals")
        ),
        "restoration.requested" => match details.get("outcome").and_then(Value::as_str) {
            Some("sent") => format!("Asked Certigniter to restore {subject}"),
            Some("not_archived" | "not_rejected") => {
                format!("Tried to restore {subject}, which had nothing to restore")
            }
            Some(error) => format!("Tried to restore {subject}, but Certigniter was not asked: {error}"),
            None => format!("Asked to restore {subject}"),
        },
        "archive_code.requested" => match details.get("outcome").and_then(|outcome| outcome.get("sent_to")) {
            Some(sent) => format!(
                "Asked for a code to empty {}; it went to {sent} owner(s)",
                certificates()
            ),
            None => format!("Asked for a code to empty {}, but none was sent", certificates()),
        },
        "archive_code.cancelled" => "Stopped waiting for a code to empty the archive".to_owned(),
        "archive.emptied" => format!(
            "Emptied {} from the archive: {} deleted for good",
            certificates(),
            details
                .get("outcome")
                .and_then(|outcome| outcome.get("removed"))
                .and_then(Value::as_u64)
                .map_or_else(|| "records".to_owned(), |removed| format!("{removed} record(s)"))
        ),
        "archive.emptying_refused" => format!("Tried to empty {} with a code that didn't work", certificates()),
        other => other.to_owned(),
    }
}
