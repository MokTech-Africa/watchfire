//! The first copy, and the repair for one that drifted: a full export,
//! checked part by part and reconciled with what the backup holds. Newer
//! versions replace older, and whatever the export lacks moves to the
//! archive under the guard.

use std::io::{BufRead, BufReader, Read};
use std::time::Duration;

use flate2::read::GzDecoder;
use laravel::db::{self, values};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use verification_export::{Export, ExportStatus, Head, Keys, Kind, Part, Record};

use super::apply::Applier;
use super::{Failure, failure_of, remember_key};
use crate::certigniter;
use crate::models::StoredRecord;

const POLLS: u32 = 720;

/// The most one part may unpack to: twice what Certigniter puts in one, so a
/// part made to swell can't fill this server's memory.
const PART_BYTES: u64 = 512 * 1024 * 1024;

pub async fn run(keys: &mut Keys, guard: &mut super::Guard) -> Result<(), Failure> {
    let export = ready(&certigniter::start_export().await?).await?;
    let manifest = export
        .manifest
        .ok_or_else(|| Failure::Certigniter("a finished export carried no manifest".to_owned()))?;
    let head = Head::open(&manifest.head, keys)?;

    db::transaction(async |_| {
        db::query!("DELETE FROM export_seen").update().await?;
        let mut applier = Applier::restart(guard);
        for part in &manifest.parts {
            for text in lines(part).await? {
                absorb(&text, keys, &mut applier).await?;
            }
        }
        withdraw_the_missing(&mut applier).await?;
        applier.recount().await?;
        applier.settle(&head, &manifest.head).await?;
        Ok(())
    })
    .await
    .map_err(failure_of)
}

pub(crate) async fn ready(location: &str) -> Result<Export, Failure> {
    for _ in 0..POLLS {
        let export = certigniter::export(location).await?;
        match export.status {
            ExportStatus::Ready => return Ok(export),
            ExportStatus::Failed => {
                return Err(Failure::Certigniter(
                    "Certigniter could not build the export".to_owned(),
                ));
            }
            ExportStatus::Pending => {
                let seconds = super::settings().export_poll_seconds;
                tokio::time::sleep(Duration::from_secs(seconds)).await;
            }
        }
    }
    Err(Failure::Certigniter("the export was not ready in time".to_owned()))
}

/// The records of one part, once the part is what its manifest says.
pub(crate) async fn lines(part: &Part) -> Result<Vec<String>, Failure> {
    let bytes = certigniter::part(&part.url).await?;
    if hex::encode(Sha256::digest(&bytes)) != part.sha256.to_ascii_lowercase() {
        return Err(Failure::Certigniter(
            "an export part does not match the hash its manifest gives".to_owned(),
        ));
    }
    let mut unpacked = GzDecoder::new(bytes.as_slice()).take(PART_BYTES + 1);
    let mut records = Vec::new();
    for line in BufReader::new(&mut unpacked).lines() {
        let line = line.map_err(|_| Failure::Certigniter("an export part is not gzipped text".to_owned()))?;
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str::<Value>(&line)
            .ok()
            .and_then(|line| line.get("record")?.as_str().map(str::to_owned))
            .ok_or_else(|| Failure::Certigniter("an export line holds no record".to_owned()))?;
        records.push(record);
    }
    if unpacked.limit() == 0 {
        return Err(Failure::Certigniter(
            "an export part unpacks to more than a part holds".to_owned(),
        ));
    }
    Ok(records)
}

async fn absorb(text: &str, keys: &mut Keys, applier: &mut Applier<'_>) -> laravel::Result<()> {
    let record = Record::open(text, keys).map_err(|error| laravel::Error::msg(error.to_string()))?;
    if let Some(jwk) = record.introduced_key().filter(|_| record.kind == Kind::Key) {
        remember_key(&jwk).await?;
        keys.insert(record.subject.clone(), jwk);
        return Ok(());
    }
    if record.kind == Kind::Certificate {
        db::table("export_seen")
            .insert_or_ignore([values! { subject: record.subject.as_str() }])
            .await?;
    }
    applier.record(&record, None, None).await
}

async fn withdraw_the_missing(applier: &mut Applier<'_>) -> laravel::Result<()> {
    let missing = db::query!(
        "SELECT subject FROM records WHERE kind = 'certificate'
         AND subject NOT IN (SELECT subject FROM export_seen)"
    )
    .select_as::<(String,)>()
    .await?;
    for (subject,) in missing {
        let Some(previous) = StoredRecord::certificate(&subject).await? else {
            continue;
        };
        applier.take_out(previous, None, "missing", None).await?;
    }
    Ok(())
}
