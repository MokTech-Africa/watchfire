//! The certificates this server serves: to look one up, and to see what a
//! verifier would be shown.

use laravel::db::{self, Builder, Driver};
use laravel::prelude::*;
use laravel::view::View;
use serde_json::{Value, json};

use super::{link, page, paging, per_page, tab, time};
use crate::models::{HeldRemoval, StoredRecord};
use crate::pages::standing;

const PATH: &str = "/admin/certificates";

#[laravel::query]
pub struct Listing {
    status: Option<String>,
    #[validate(max_length(100))]
    q: Option<String>,
    #[default = 1]
    #[validate(min_value(1))]
    page: u64,
}

pub async fn index(Query(listing): Query<Listing>) -> laravel::Result<View> {
    let status = listing
        .status
        .filter(|status| status == "revoked" || status == "issued");
    let search = listing.q.map(|q| q.trim().to_owned()).filter(|q| !q.is_empty());

    let matching = found(search.as_deref());
    let all = matching.clone().count().await?;
    let revoked = matching
        .clone()
        .filter(StoredRecord::status.eq("revoked"))
        .count()
        .await?;
    let certificates = match status.as_deref() {
        Some("revoked") => matching.filter(StoredRecord::status.eq("revoked")),
        Some(_) => matching.filter(StoredRecord::status.ne("revoked") | StoredRecord::status.is_null()),
        None => matching,
    };
    let total = certificates.clone().count().await?;
    let query = [("status", status.as_deref()), ("q", search.as_deref())];
    let per_page = per_page().await?;
    let paging = paging(PATH, &query, listing.page, total, per_page);
    let records = certificates
        .order_by(StoredRecord::id.desc())
        .offset((paging.page - 1) * per_page)
        .limit(per_page)
        .get()
        .await?;
    let held: Vec<String> = HeldRemoval::query()
        .filter(HeldRemoval::subject.is_in(records.iter().map(|record| record.subject.clone()).collect::<Vec<_>>()))
        .pluck(HeldRemoval::subject)
        .await?;

    let searched = [("q", search.as_deref())];
    page(
        "admin.certificates",
        json!({
            "certificates": records.iter().map(|record| present(record, &held)).collect::<Vec<_>>(),
            "status": status,
            "q": search,
            "tabs": [
                tab("All", all, &link(PATH, &searched), status.is_none()),
                tab("Not revoked", all - revoked, &link(PATH, &[("status", Some("issued")), searched[0]]), status.as_deref() == Some("issued")),
                tab("Revoked", revoked, &link(PATH, &[("status", Some("revoked")), searched[0]]), status.as_deref() == Some("revoked")),
            ],
            "clear": link(PATH, &[("status", status.as_deref())]),
            "paging": paging.shown,
        }),
    )
    .await
}

/// The certificates whose ID, serial or recipient's name holds `search`.
fn found(search: Option<&str>) -> Builder<StoredRecord> {
    let certificates = StoredRecord::query().filter(StoredRecord::kind.eq("certificate"));
    let Some(search) = search else {
        return certificates;
    };
    // Whatever the letters' case, in each database's own words for it...
    let like = format!("%{}%", search.replace(['%', '_'], ""));
    let (name, serial) = (like.clone(), like.clone());
    let matching = match db::default_connection().map(|connection| connection.driver()) {
        Ok(Driver::Postgres) => {
            db::raw!("(subject ILIKE {like} OR payload ->> 'name' ILIKE {name} OR payload ->> 'serial' ILIKE {serial})")
        }
        Ok(Driver::MySql | Driver::MariaDb) => db::raw!(
            "(LOWER(subject) LIKE LOWER({like})
              OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.name'))) LIKE LOWER({name})
              OR LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.serial'))) LIKE LOWER({serial}))"
        ),
        _ => db::raw!(
            "(subject LIKE {like} OR json_extract(payload, '$.name') LIKE {name}
              OR json_extract(payload, '$.serial') LIKE {serial})"
        ),
    };
    certificates.filter(matching)
}

fn present(record: &StoredRecord, held: &[String]) -> Value {
    let said = |field: &str| record.payload.get(field).and_then(Value::as_str);
    json!({
        "subject": record.subject,
        "name": said("name"),
        "program": said("program"),
        "serial": said("serial"),
        "standing": standing(record).as_str(),
        "issued_at": said("issued_at").and_then(|at| at.parse().ok()).map(time),
        "version": record.version,
        "held": held.contains(&record.subject),
    })
}
