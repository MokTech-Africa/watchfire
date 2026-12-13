//! The removals the guard held back, to decide on one or many at a time:
//! accept (to the archive) or reject (stays served).

use laravel::db::Builder;
use laravel::prelude::*;
use laravel::view::View;
use serde_json::{Value, json};

use super::{cause_label, cause_word, link, page, paging, per_page, tab, time};
use crate::models::{HeldRemoval, StoredRecord};

/// The causes the list can be narrowed to.
const CAUSES: [&str; 3] = ["erased", "deleted", "missing"];

const PATH: &str = "/admin/held-removals";

#[laravel::query]
pub struct Listing {
    status: Option<String>,
    cause: Option<String>,
    #[validate(max_length(100))]
    q: Option<String>,
    #[default = 1]
    #[validate(min_value(1))]
    page: u64,
}

/// Which held removals a list shows, and so which "all of them" means.
pub(super) struct Filter {
    rejected: bool,
    cause: Option<String>,
    q: Option<String>,
}

impl Filter {
    pub(super) fn new(status: Option<&str>, cause: Option<String>, q: Option<String>) -> Self {
        Self {
            rejected: status == Some("rejected"),
            cause: cause.filter(|cause| CAUSES.contains(&cause.as_str())),
            q: q.map(|q| q.trim().to_owned()).filter(|q| !q.is_empty()),
        }
    }

    fn held(&self) -> Builder<HeldRemoval> {
        let mut held = HeldRemoval::query().filter(if self.rejected {
            HeldRemoval::is_rejected()
        } else {
            HeldRemoval::is_waiting()
        });
        if let Some(cause) = &self.cause {
            held = held.filter(HeldRemoval::cause.eq(cause));
        }
        if let Some(q) = &self.q {
            held = held.filter(HeldRemoval::subject.like(format!("%{}%", q.replace(['%', '_'], ""))));
        }
        held
    }

    /// Every certificate the filter matches, on every page.
    pub(super) async fn subjects(&self) -> laravel::Result<Vec<String>> {
        self.held().pluck(HeldRemoval::subject).await
    }

    fn status(&self) -> Option<&'static str> {
        self.rejected.then_some("rejected")
    }

    /// The list as this filter shows it, to come back to after a decision.
    pub(super) fn link(&self) -> String {
        link(
            PATH,
            &[
                ("status", self.status()),
                ("cause", self.cause.as_deref()),
                ("q", self.q.as_deref()),
            ],
        )
    }
}

pub async fn index(Query(listing): Query<Listing>) -> laravel::Result<View> {
    let filter = Filter::new(listing.status.as_deref(), listing.cause, listing.q);
    let total = filter.held().count().await?;
    let query = [
        ("status", filter.status()),
        ("cause", filter.cause.as_deref()),
        ("q", filter.q.as_deref()),
    ];
    let per_page = per_page().await?;
    let paging = paging(PATH, &query, listing.page, total, per_page);
    let held = filter
        .held()
        .order_by(HeldRemoval::id.asc())
        .offset((paging.page - 1) * per_page)
        .limit(per_page)
        .get()
        .await?;
    let mut removals = Vec::with_capacity(held.len());
    for removal in &held {
        removals.push(present(removal).await?);
    }

    let waiting = HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?;
    let rejected = HeldRemoval::query().filter(HeldRemoval::is_rejected()).count().await?;
    let narrowed = [("cause", filter.cause.as_deref()), ("q", filter.q.as_deref())];
    page(
        "admin.held_removals",
        json!({
            "removals": removals,
            "status": filter.status().unwrap_or("waiting"),
            "cause": filter.cause,
            "q": filter.q,
            "tabs": [
                tab("Waiting", waiting, &link(PATH, &narrowed), !filter.rejected),
                tab("Rejected", rejected, &link(PATH, &[&[("status", Some("rejected"))], &narrowed[..]].concat()), filter.rejected),
            ],
            "causes": CAUSES.iter().map(|cause| json!({ "value": cause, "label": cause_word(cause) })).collect::<Vec<_>>(),
            "clear": link(PATH, &[("status", filter.status())]),
            "paging": paging.shown,
            "counts": { "waiting": waiting, "rejected": rejected },
        }),
    )
    .await
}

async fn present(removal: &HeldRemoval) -> laravel::Result<Value> {
    let served = StoredRecord::certificate(&removal.subject).await?;
    let said = |field: &str| {
        served
            .as_ref()
            .and_then(|record| record.payload.get(field)?.as_str().map(str::to_owned))
    };
    Ok(json!({
        "subject": removal.subject,
        "name": said("name"),
        "program": said("program"),
        "cause": removal.cause,
        "cause_label": cause_label(&removal.cause),
        "actor": removal.actor,
        "held_at": time(removal.held_at),
        "rejected_at": removal.rejected_at.map(time),
        "restoration_requested_at": removal.restoration_requested_at.map(time),
    }))
}
