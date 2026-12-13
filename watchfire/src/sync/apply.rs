//! What a backup does with a record that has been checked: serve it, or
//! take a certificate out of service into the archive, never dropping it,
//! and never removing more than the guard allows in one sync.

use std::collections::HashMap;

use laravel::db;
use laravel::model::{create, update};
use verification_export::{Change, Digest, Head, Kind, Record, Status};

use super::{Failure, SyncState, settings};
use crate::models::{ArchivedRecord, HeldRemoval, StoredRecord};

const CERTIFICATE: &str = "certificate";

/// How many certificates one sync may take out of service. A fault at
/// Certigniter that wipes records can't empty a backup: past this, removals
/// are held and everything else carries on.
pub struct Guard {
    allowed: u64,
    pub removed: u64,
}

impl Guard {
    /// The smaller of a share of the live certificates and a fixed number,
    /// and never less than one, so a small organization can still have a
    /// recipient's erasure applied.
    #[must_use]
    pub fn for_live(live: u64) -> Self {
        let settings = settings();
        let share = live.saturating_mul(settings.removal_percent) / 100;
        Self {
            allowed: share.min(settings.removal_limit).max(1),
            removed: 0,
        }
    }
}

/// A record that is a correction's, and who made the correction.
struct Correction<'a> {
    by: Option<&'a str>,
}

/// Applies records inside the caller's transaction, keeping the count and
/// digest of the live certificates as it goes.
pub struct Applier<'a> {
    guard: &'a mut Guard,
    count: i64,
    digest: Digest,
    /// Certificates corrected by an entry that came without its record,
    /// because a later change in the page replaced it, with who corrected
    /// them: the record they had before is still archived as corrected.
    corrected: HashMap<String, Option<String>>,
}

impl<'a> Applier<'a> {
    pub async fn resume(guard: &'a mut Guard) -> laravel::Result<Self> {
        let (count, digest) = match SyncState::current().await? {
            Some(state) => (state.count, Digest::from_hex(&state.digest).map_err(message)?),
            None => (0, Digest::default()),
        };
        Ok(Self {
            guard,
            count,
            digest,
            corrected: HashMap::new(),
        })
    }

    pub fn restart(guard: &'a mut Guard) -> Self {
        Self {
            guard,
            count: 0,
            digest: Digest::default(),
            corrected: HashMap::new(),
        }
    }

    pub async fn apply(&mut self, change: &Change) -> laravel::Result<()> {
        if let Some(record) = &change.record {
            return self
                .record(record, Some(&change.entry.change), change.entry.actor.as_deref())
                .await;
        }
        if change.entry.change == "corrected" {
            self.corrected
                .entry(change.entry.subject.clone())
                .or_insert_with(|| change.entry.actor.clone());
        }
        Ok(())
    }

    pub async fn record(&mut self, record: &Record, change: Option<&str>, actor: Option<&str>) -> laravel::Result<()> {
        match &record.kind {
            Kind::Certificate => self.certificate(record, change, actor).await,
            // A kind this server doesn't serve yet is kept all the same,
            // still signed, for a later version to serve.
            Kind::Document | Kind::Organization | Kind::Other(_) => document(record).await,
            Kind::Key => Ok(()),
        }
    }

    async fn certificate(&mut self, record: &Record, change: Option<&str>, actor: Option<&str>) -> laravel::Result<()> {
        let corrected_earlier = self.corrected.remove(&record.subject);
        let previous = StoredRecord::certificate(&record.subject).await?;
        if previous
            .as_ref()
            .is_some_and(|previous| previous.version >= version(record))
        {
            return Ok(());
        }
        if record.is_live() {
            let correction = match (change, &corrected_earlier) {
                (Some("corrected"), _) => Some(Correction { by: actor }),
                (_, Some(by)) => Some(Correction { by: by.as_deref() }),
                _ => None,
            };
            return self.serve(record, previous, correction).await;
        }
        let Some(previous) = previous else {
            return Ok(());
        };
        let cause = record.status.map_or("removed", Status::as_str);
        self.take_out(previous, Some(record), cause, actor).await
    }

    async fn serve(
        &mut self,
        record: &Record,
        previous: Option<StoredRecord>,
        correction: Option<Correction<'_>>,
    ) -> laravel::Result<()> {
        release(&record.subject).await?;
        match &previous {
            Some(previous) => self.digest.subtract(&previous.hash).map_err(message)?,
            None => self.count += 1,
        }
        if let (Some(previous), Some(correction)) = (&previous, correction) {
            archive(previous, "corrected", correction.by, None).await?;
        }
        self.digest.add(&record.hash).map_err(message)?;
        keep(record).await
    }

    /// A certificate Certigniter no longer serves: archived, or held back
    /// when this sync has already removed what the guard allows. Once held
    /// it waits for someone's decision, whatever room the guard has later.
    pub async fn take_out(
        &mut self,
        previous: StoredRecord,
        marker: Option<&Record>,
        cause: &str,
        actor: Option<&str>,
    ) -> laravel::Result<()> {
        let held = HeldRemoval::of(&previous.subject).await?.is_some();
        if !held && self.guard.removed < self.guard.allowed {
            self.guard.removed += 1;
            return self
                .remove(previous, marker.map(|marker| marker.jws.as_str()), cause, actor)
                .await;
        }
        match marker {
            Some(marker) => {
                hold(
                    &previous.subject,
                    version(marker),
                    &marker.hash,
                    &marker.jws,
                    cause,
                    actor,
                )
                .await
            }
            // An export only shows it is missing: a hold already says why.
            None if held => Ok(()),
            None => {
                hold(
                    &previous.subject,
                    previous.version,
                    &previous.hash,
                    &previous.jws,
                    cause,
                    actor,
                )
                .await
            }
        }
    }

    async fn remove(
        &mut self,
        previous: StoredRecord,
        removal_jws: Option<&str>,
        cause: &str,
        actor: Option<&str>,
    ) -> laravel::Result<()> {
        self.digest.subtract(&previous.hash).map_err(message)?;
        self.count -= 1;
        archive(&previous, cause, actor, removal_jws).await?;
        release(&previous.subject).await?;
        previous.delete().await?;
        Ok(())
    }

    /// Takes out of service the held removals of `subjects`, or every one
    /// still waiting for a decision. A rejected one goes only when named.
    pub async fn accept_held(mut self, subjects: Option<&[String]>) -> laravel::Result<u32> {
        let held = match subjects {
            Some(subjects) => {
                HeldRemoval::query()
                    .filter(HeldRemoval::subject.is_in(subjects))
                    .get()
                    .await?
            }
            None => HeldRemoval::query().filter(HeldRemoval::is_waiting()).get().await?,
        };
        let mut removed = 0;
        for held in held {
            match StoredRecord::certificate(&held.subject).await? {
                Some(previous) => {
                    self.remove(previous, Some(&held.jws), &held.cause, held.actor.as_deref())
                        .await?;
                    removed += 1;
                }
                None => held.delete().await?,
            }
        }
        if let Some(mut state) = SyncState::current().await? {
            let (count, digest) = (self.count, self.digest.hex());
            update!(state { count, digest }).await?;
        }
        Ok(removed)
    }

    /// The count and digest worked out from every certificate served, for
    /// after an export, whose changes have no log to follow.
    pub async fn recount(&mut self) -> laravel::Result<()> {
        self.count = 0;
        self.digest = Digest::default();
        let hashes = db::query!("SELECT hash FROM records WHERE kind = {CERTIFICATE}")
            .select_as::<(String,)>()
            .await?;
        for (hash,) in hashes {
            self.digest.add(&hash).map_err(message)?;
            self.count += 1;
        }
        Ok(())
    }

    /// Proves the copy matches the signed head, then saves where it stands.
    /// A removal held back is still served here and already gone in the
    /// head, so it is left out of the comparison.
    pub async fn settle(self, head: &Head, head_jws: &str) -> Result<(), Failure> {
        let (mut count, mut digest) = (self.count, self.digest);
        for held in HeldRemoval::query().get().await? {
            if let Some(served) = StoredRecord::certificate(&held.subject).await? {
                count -= 1;
                digest.subtract(&served.hash).map_err(message)?;
            }
        }
        if count != i64::try_from(head.count).unwrap_or(i64::MAX) || digest != head.digest {
            return Err(Failure::Drifted(format!(
                "it holds {count} certificates where Certigniter's signed head counts {}",
                head.count
            )));
        }
        SyncState::save(head, head_jws, self.count, &self.digest).await?;
        Ok(())
    }
}

pub(super) fn message(error: impl std::fmt::Display) -> laravel::Error {
    laravel::Error::msg(error.to_string())
}

fn version(record: &Record) -> i64 {
    i64::try_from(record.version).unwrap_or(i64::MAX)
}

async fn document(record: &Record) -> laravel::Result<()> {
    let kind = kind_name(&record.kind);
    let previous = StoredRecord::query()
        .filter(StoredRecord::kind.eq(kind))
        .filter(StoredRecord::subject.eq(&record.subject))
        .first()
        .await?;
    if previous.is_some_and(|previous| previous.version >= version(record)) {
        return Ok(());
    }
    keep(record).await
}

fn kind_name(kind: &Kind) -> &str {
    match kind {
        Kind::Certificate => CERTIFICATE,
        Kind::Document => "document",
        Kind::Organization => "organization",
        Kind::Key => "key",
        Kind::Other(name) => name,
    }
}

async fn keep(record: &Record) -> laravel::Result<()> {
    let text = |of: &str, name: &str| {
        record
            .payload
            .get(of)
            .and_then(|part| part.get(name))
            .and_then(serde_json::Value::as_str)
    };
    let file_sha256 = text("file", "sha256").map(str::to_ascii_lowercase);
    let anchor_transaction = text("anchor", "transaction").map(str::to_owned);
    let payload = serde_json::Value::Object(record.payload.clone());
    let (kind, subject, version, hash, jws) = (
        kind_name(&record.kind),
        &record.subject,
        version(record),
        &record.hash,
        &record.jws,
    );
    let status = record.status.map(Status::as_str);
    let kept = StoredRecord::query()
        .filter(StoredRecord::kind.eq(kind))
        .filter(StoredRecord::subject.eq(subject))
        .first()
        .await?;
    match kept {
        Some(mut kept) => {
            update!(kept {
                version,
                status,
                hash,
                jws,
                payload,
                file_sha256,
                anchor_transaction,
            })
            .await?;
        }
        None => {
            create!(StoredRecord {
                kind,
                subject,
                version,
                status,
                hash,
                jws,
                payload,
                file_sha256,
                anchor_transaction,
            })
            .await?;
        }
    }
    Ok(())
}

async fn archive(
    previous: &StoredRecord,
    cause: &str,
    actor: Option<&str>,
    removal_jws: Option<&str>,
) -> laravel::Result<()> {
    create!(ArchivedRecord {
        subject: &previous.subject,
        version: previous.version,
        cause,
        actor,
        hash: &previous.hash,
        jws: &previous.jws,
        removal_jws,
        archived_at: laravel::now(),
    })
    .await?;
    Ok(())
}

/// Holds a removal back. One Certigniter makes again, with a newer marker,
/// is a new question: an earlier rejection no longer answers it.
async fn hold(
    subject: &str,
    version: i64,
    hash: &str,
    jws: &str,
    cause: &str,
    actor: Option<&str>,
) -> laravel::Result<()> {
    let Some(mut held) = HeldRemoval::of(subject).await? else {
        create!(HeldRemoval {
            subject,
            version,
            cause,
            actor,
            hash,
            jws,
            held_at: laravel::now(),
        })
        .await?;
        return Ok(());
    };
    let asked_anew = version > held.version;
    let rejected_at = held.rejected_at.filter(|_| !asked_anew);
    let restoration_requested_at = held.restoration_requested_at.filter(|_| !asked_anew);
    update!(held {
        version,
        cause,
        actor,
        hash,
        jws,
        rejected_at,
        restoration_requested_at,
    })
    .await?;
    Ok(())
}

/// A certificate served again, or gone for good, is no longer held back.
async fn release(subject: &str) -> laravel::Result<()> {
    db::query!("DELETE FROM held_removals WHERE subject = {subject}")
        .update()
        .await?;
    Ok(())
}
