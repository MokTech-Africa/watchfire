//! The public pages, drawn here rather than copied from Certigniter's: a
//! verifier sees the name, the program, the dates and where the certificate
//! stands, and every page says how fresh the copy is. The templates are in
//! `resources/views/site`, and wear the look the admin panel's settings give.

use laravel::time::Timestamp;
use laravel::view::{View, view};
use serde_json::{Map, Value, json};

use crate::models::{Panel, StoredRecord, SyncState};
use crate::sync::settings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Valid,
    Revoked,
    /// Revoked because another certificate took its place.
    Replaced,
    Expired,
}

impl Standing {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Revoked => "revoked",
            Self::Replaced => "replaced",
            Self::Expired => "expired",
        }
    }
}

/// Where a certificate stands now. Expiry is never stored as a status: the
/// record carries the date and this server reads its own clock.
#[must_use]
pub fn standing(record: &StoredRecord) -> Standing {
    match &record.payload {
        Value::Object(payload) => standing_of(record.status.as_deref(), payload),
        _ => standing_of(record.status.as_deref(), &Map::new()),
    }
}

/// Where a certificate with this status and record stands now.
#[must_use]
pub fn standing_of(status: Option<&str>, payload: &Map<String, Value>) -> Standing {
    if status == Some("revoked") {
        let replaced = payload.get("replaced").and_then(Value::as_bool) == Some(true);
        return if replaced {
            Standing::Replaced
        } else {
            Standing::Revoked
        };
    }
    let expired = payload
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(|date| date.parse::<Timestamp>().ok())
        .is_some_and(|date| date <= laravel::now().timestamp());
    if expired { Standing::Expired } else { Standing::Valid }
}

pub async fn certificate(record: &StoredRecord) -> laravel::Result<View> {
    let anchored =
        record.payload.get("file").is_some() && record.payload.get("anchor").is_some_and(|anchor| !anchor.is_null());
    page(
        "site.certificate",
        json!({
            "id": record.subject,
            "standing": standing(record).as_str(),
            "name": text(record, "name"),
            "program": text(record, "program"),
            "serial": text(record, "serial"),
            "issued": date(text(record, "issued_at")),
            "expires": date(text(record, "expires_at")),
            "revoked": date(text(record, "revoked_at")),
            "revocation_reason": text(record, "revocation_reason"),
            "file_sha256": record.file_sha256,
            "anchored": anchored,
            "credential": text(record, "credential").is_some(),
            "badge": badge_image(record).await?.is_some(),
            "replaced_by": served_id(text(record, "replaced_by")).await?,
            "renewed_by": served_id(text(record, "renewed_by")).await?,
        }),
    )
    .await
}

/// The certificate a record points to, when this backup serves it.
async fn served_id(id: Option<&str>) -> laravel::Result<Option<String>> {
    match id {
        Some(id) => Ok(StoredRecord::certificate(id).await?.map(|record| record.subject)),
        None => Ok(None),
    }
}

/// The badge image of a certificate's achievement, as this backup keeps it:
/// the image the credential names, at its path on the verification domain.
pub async fn badge_image(record: &StoredRecord) -> laravel::Result<Option<StoredRecord>> {
    let Some(credential) = text(record, "credential") else {
        return Ok(None);
    };
    let Some(image) = crate::badges::image_path(credential) else {
        return Ok(None);
    };
    StoredRecord::query()
        .filter(StoredRecord::kind.eq("document"))
        .filter(StoredRecord::subject.eq(image))
        .first()
        .await
}

pub async fn file_unavailable(record: &StoredRecord) -> laravel::Result<View> {
    page("site.file_unavailable", json!({ "id": record.subject })).await
}

/// The page to check a file or look a certificate up. `missing` is an ID
/// someone looked up that this server doesn't serve.
pub async fn verification(missing: Option<&str>) -> laravel::Result<View> {
    page("site.verification", json!({ "missing": missing })).await
}

/// A public page, with what every one of them shows: whose backup this is,
/// its logo, the look the panel's settings give, and how fresh the copy is.
async fn page(name: &str, mut data: Value) -> laravel::Result<View> {
    // The organization as Certigniter last said it: its name, and its logo
    // when it has one, served from this copy.
    let said = StoredRecord::query()
        .filter(StoredRecord::kind.eq("organization"))
        .first()
        .await?
        .map(|record| record.payload);
    let sent = said.as_ref().and_then(|said| said.get("logo"));
    let sent_path = sent.and_then(|logo| logo.get("path")?.as_str());
    let panel = Panel::current().await?;
    let shown = panel.shown(sent_path);
    // The organization's own upload, else the logo Certigniter sent.
    let logo = if panel.logo == "upload" {
        json!({ "src": shown["logo_url"] })
    } else {
        sent_path.map_or(Value::Null, |path| {
            json!({ "src": path, "width": sent.and_then(|logo| logo.get("width")), "height": sent.and_then(|logo| logo.get("height")) })
        })
    };

    data["organization"] = json!(
        said.as_ref()
            .and_then(|said| said.get("name")?.as_str())
            .map_or_else(|| settings().organization, str::to_owned)
    );
    data["logo"] = logo;
    data["panel"] = shown;
    data["updated"] = json!(
        SyncState::current()
            .await?
            .and_then(|state| state.synced_at)
            .map(|at| json!({
                "iso": at.to_string(),
                "text": at.strftime("%-d %B %Y, %H:%M UTC").to_string(),
            }))
    );
    Ok(view(name, data))
}

/// A date as a page shows it, with the moment itself for `<time>`. What
/// isn't a moment is shown as it was written.
fn date(written: Option<&str>) -> Value {
    let Some(written) = written else {
        return Value::Null;
    };
    let shown = written
        .parse::<Timestamp>()
        .map_or_else(|_| written.to_owned(), |at| at.strftime("%-d %B %Y").to_string());
    json!({ "iso": written, "text": shown })
}

fn text<'a>(record: &'a StoredRecord, name: &str) -> Option<&'a str> {
    record.payload.get(name).and_then(Value::as_str)
}
