//! The archive: every certificate that left the served records, kept as it
//! arrived. Restoring asks Certigniter for it back; emptying needs a code
//! emailed to the archive's owners.

use laravel::prelude::*;
use laravel::view::View;
use serde_json::{Value, json};

use super::{cause_label, cause_word, link, page, paging, per_page, tab, time};
use crate::models::ArchivedRecord;
use crate::sync::settings;

/// What a code was sent to empty, waiting for it to be typed in.
pub(super) const PENDING: &str = "admin.archive_code";

const PATH: &str = "/admin/archive";

/// The causes the list can be narrowed to.
const CAUSES: [&str; 4] = ["erased", "deleted", "corrected", "missing"];

#[laravel::query]
pub struct Listing {
    cause: Option<String>,
    #[validate(max_length(100))]
    q: Option<String>,
    #[default = 1]
    #[validate(min_value(1))]
    page: u64,
}

pub async fn index(Query(listing): Query<Listing>, session: Session) -> laravel::Result<View> {
    let cause = listing.cause.filter(|cause| CAUSES.contains(&cause.as_str()));
    let search = listing.q.map(|q| q.trim().to_owned()).filter(|q| !q.is_empty());
    let mut query = ArchivedRecord::query();
    if let Some(cause) = &cause {
        query = query.filter(ArchivedRecord::cause.eq(cause));
    }
    if let Some(search) = &search {
        query = query.filter(ArchivedRecord::subject.like(format!("%{}%", search.replace(['%', '_'], ""))));
    }
    let total = query.clone().count().await?;
    let filters = [("cause", cause.as_deref()), ("q", search.as_deref())];
    let per_page = per_page().await?;
    let paging = paging(PATH, &filters, listing.page, total, per_page);
    let records = query
        .order_by(ArchivedRecord::id.desc())
        .offset((paging.page - 1) * per_page)
        .limit(per_page)
        .get()
        .await?;

    let searched = [("q", search.as_deref())];
    let all = ArchivedRecord::query().count().await?;
    let mut tabs = vec![tab("All", all, &link(PATH, &searched), cause.is_none())];
    for option in CAUSES {
        let count = ArchivedRecord::query()
            .filter(ArchivedRecord::cause.eq(option))
            .count()
            .await?;
        tabs.push(tab(
            cause_word(option),
            count,
            &link(PATH, &[("cause", Some(option)), searched[0]]),
            cause.as_deref() == Some(option),
        ));
    }
    page(
        "admin.archive",
        json!({
            "records": records.iter().map(present).collect::<Vec<_>>(),
            "cause": cause,
            "q": search,
            "tabs": tabs,
            "all": all,
            "clear": link(PATH, &[("cause", cause.as_deref())]),
            "paging": paging.shown,
            "pending": session.get::<Value>(PENDING),
            "owners": settings().archive_owners.is_some_and(|owners| !owners.trim().is_empty()),
        }),
    )
    .await
}

fn present(record: &ArchivedRecord) -> Value {
    // What the record said of the certificate, never more than its page did.
    let said = trust_payload(&record.jws);
    json!({
        "id": record.id,
        "subject": record.subject,
        "name": said.get("name").and_then(Value::as_str),
        "program": said.get("program").and_then(Value::as_str),
        "cause": record.cause,
        "cause_label": cause_label(&record.cause),
        "actor": record.actor,
        "version": record.version,
        "archived_at": time(record.archived_at),
    })
}

/// A signed record's fields, read without checking it: it was checked when
/// it arrived, and nothing here acts on what it says.
fn trust_payload(jws: &str) -> serde_json::Map<String, Value> {
    jws.split('.')
        .nth(1)
        .and_then(|payload| {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()
        })
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}
