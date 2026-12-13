//! The archive: everything that left the served records, kept as it
//! arrived, still signed. Nothing leaves it except by a code emailed to
//! the organization's owners, so a mistake or a stranger with the command
//! line can't lose a certificate. Someone with full control of the machine
//! can still delete its files; the organization's server security covers that.

use laravel::db;
use laravel::mail::{self, Message};
use laravel::model::create;
use laravel::time::ToSpan;
use rand::Rng;
use sha2::{Digest as _, Sha256};

use crate::certigniter;
use crate::models::{ArchiveCode, ArchivedRecord};
use crate::sync::{Failure, settings};

/// How many times one code may be tried. Six digits and ten minutes leave a
/// guesser five chances in a million.
pub const TRIES: i32 = 5;

/// Why a code was not accepted.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not the code this server sent last, already used, older than ten
    /// minutes, or tried too often.
    Code,
    /// A code for another set of certificates than the one asked for.
    Scope,
}

/// Sends the newest archived record of `subject` to Certigniter, where an
/// Owner confirms it. It is served here again once Certigniter does, with
/// the same public id and serial, through the next sync.
pub async fn restore(subject: &str) -> Result<bool, Failure> {
    let archived = ArchivedRecord::query()
        .filter(ArchivedRecord::subject.eq(subject))
        .order_by(ArchivedRecord::version.desc())
        .first()
        .await?;
    let Some(archived) = archived else {
        return Ok(false);
    };
    certigniter::restore(&archived.jws).await?;
    Ok(true)
}

/// A new code for emptying `subjects` (or everything), emailed to the
/// archive's owners. Returns how many were written to.
pub async fn send_code(subjects: Option<&[String]>) -> laravel::Result<usize> {
    let settings = settings();
    let owners: Vec<String> = settings
        .archive_owners
        .iter()
        .flat_map(|owners| owners.split(','))
        .map(|owner| owner.trim().to_owned())
        .filter(|owner| !owner.is_empty())
        .collect();
    if owners.is_empty() {
        return Err(laravel::Error::msg(
            "WATCHFIRE_ARCHIVE_OWNERS names nobody to send the code to",
        ));
    }

    // One code works at a time, so asking again and again gives a guesser no more chances.
    let now = laravel::now().timestamp();
    db::query!("UPDATE archive_codes SET used_at = {now}, updated_at = {now} WHERE used_at IS NULL")
        .update()
        .await?;
    let code = format!("{:06}", rand::rng().random_range(0..1_000_000_u32));
    create!(ArchiveCode {
        code_hash: hash(&code),
        subjects: scope(subjects),
        expires_at: now + 10.minutes(),
        attempts: 0,
    })
    .await?;

    let what = subjects.map_or_else(
        || "everything in the archive".to_owned(),
        |subjects| format!("{} certificate(s): {}", subjects.len(), subjects.join(", ")),
    );
    for owner in &owners {
        mail::to(owner.as_str())
            .send(
                Message::new()
                    .subject(format!("Code to empty {}'s backup archive", settings.organization))
                    .text(format!(
                        "Someone asked to permanently delete {what} from the archive of {}'s backup.\n\n\
                         Code: {code}\n\nIt works once, for ten minutes. If this was not you or a colleague, \
                         ignore this email: nothing is deleted without it.",
                        settings.organization
                    )),
            )
            .await?;
    }
    Ok(owners.len())
}

/// Deletes from the archive what the code was sent for. The code is used
/// up, and the deletion is written to this server's log.
pub async fn empty(code: &str, subjects: Option<&[String]>) -> laravel::Result<Result<u64, Refused>> {
    let now = laravel::now().timestamp();
    let wanted = scope(subjects);
    let sent = ArchiveCode::query()
        .filter(ArchiveCode::used_at.is_null())
        .filter(ArchiveCode::expires_at.gt(now))
        .order_by(ArchiveCode::id.desc())
        .first()
        .await?;
    let Some(mut found) = sent else {
        return Ok(Err(Refused::Code));
    };
    // Counted before the code is looked at, so tries made at once can't outrun the count.
    let id = found.id;
    let counted = db::query!(
        "UPDATE archive_codes SET attempts = attempts + 1, updated_at = {now} WHERE id = {id} AND attempts < {TRIES}"
    )
    .update()
    .await?;
    if counted == 0 || found.code_hash != hash(code.trim()) {
        return Ok(Err(Refused::Code));
    }
    if found.subjects != wanted {
        return Ok(Err(Refused::Scope));
    }
    laravel::model::update!(found { used_at: Some(now) }).await?;

    let removed = match subjects {
        None => db::query!("DELETE FROM archived_records").update().await?,
        Some(subjects) => {
            let mut removed = 0;
            for subject in subjects {
                removed += db::query!("DELETE FROM archived_records WHERE subject = {subject}")
                    .update()
                    .await?;
            }
            removed
        }
    };
    tracing::warn!(removed, scope = ?subjects, "the archive was emptied with a code sent to its owners");
    Ok(Ok(removed))
}

fn scope(subjects: Option<&[String]>) -> Option<serde_json::Value> {
    subjects.map(|subjects| {
        let mut sorted = subjects.to_vec();
        sorted.sort();
        serde_json::json!(sorted)
    })
}

fn hash(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}
