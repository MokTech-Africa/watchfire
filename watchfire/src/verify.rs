//! A backup's own check of itself: every record's signature, every
//! anchor's proof, and the count and digest worked out again from the
//! records themselves rather than trusted from where the sync left them.

use laravel::stream::TryStreamExt;
use ledger::merkle::{self, ProofStep};
use verification_export::{Digest, Record};

use crate::alerts::{self, Kind};
use crate::ledger_check;
use crate::models::{StoredRecord, SyncState};
use crate::sync::trusted_keys;

#[derive(Debug, Default)]
pub struct Report {
    pub checked: u64,
    pub problems: Vec<String>,
    /// Anchors the XRP Ledger confirmed when asked.
    pub anchors_confirmed: u32,
}

/// `ledger_sample`: also ask the XRP Ledger again about that many anchors
/// already checked, chosen at random, and about every one not checked yet.
///
/// Whoever gets alerts is told when it finds a problem, and again when a
/// later run finds none.
pub async fn run(ledger_sample: Option<i64>) -> laravel::Result<Report> {
    let report = check(ledger_sample).await?;
    let found = (!report.problems.is_empty()).then(|| {
        let listed: Vec<&str> = report.problems.iter().take(20).map(String::as_str).collect();
        format!(
            "`backup:verify` found {} problem(s) in {} records:\n\n{}\n\n\
             Run `backup:sync --repair` to take a fresh copy from Certigniter; if a problem remains, tell \
             Certigniter's support.",
            report.problems.len(),
            report.checked,
            listed.join("\n")
        )
    });
    alerts::set(Kind::VerifyFailed, found).await?;
    Ok(report)
}

async fn check(ledger_sample: Option<i64>) -> laravel::Result<Report> {
    let keys = trusted_keys().await?;
    let mut report = Report::default();
    let (mut count, mut digest) = (0_i64, Digest::default());

    let mut pages = StoredRecord::query().chunk_by_id(500);
    while let Some(records) = pages.try_next().await? {
        for stored in records {
            report.checked += 1;
            match Record::open(&stored.jws, &keys) {
                Ok(record) if record.hash == stored.hash => {}
                Ok(_) => report
                    .problems
                    .push(format!("{} was changed after it was stored", stored.subject)),
                Err(error) => report.problems.push(format!("{}: {error}", stored.subject)),
            }
            if stored.kind == "certificate" {
                count += 1;
                if digest.add(&stored.hash).is_err() {
                    report.problems.push(format!("{} has no usable hash", stored.subject));
                }
                if let Some(problem) = anchor_problem(&stored) {
                    report.problems.push(problem);
                }
            }
        }
    }

    report.problems.extend(ledger_check::mismatches().await?);
    if let Some(size) = ledger_sample {
        match ledger_check::sample(size).await? {
            Ok(sweep) => {
                // A mismatch found now is also stored, and so already listed above.
                for problem in sweep.problems {
                    if !report.problems.contains(&problem) {
                        report.problems.push(problem);
                    }
                }
                report.anchors_confirmed = sweep.confirmed;
            }
            Err(unreachable) => report.problems.push(unreachable.to_string()),
        }
    }

    match SyncState::current().await? {
        Some(state) if state.count != count || state.digest != digest.hex() => report.problems.push(format!(
            "the records hold {count} certificates where the last sync left {}: run `backup:sync --repair`",
            state.count
        )),
        None if count > 0 => report
            .problems
            .push("records exist but no sync has been recorded".to_owned()),
        _ => {}
    }
    Ok(report)
}

/// Whether the file's proof leads to the root the record names. That root
/// being on the XRP Ledger is `ledger_check`'s.
fn anchor_problem(stored: &StoredRecord) -> Option<String> {
    let anchor = stored.payload.get("anchor").filter(|anchor| !anchor.is_null())?;
    let root = anchor.get("root")?.as_str()?;
    let proof: Vec<ProofStep> = serde_json::from_value(anchor.get("proof")?.clone()).ok()?;
    let file = stored.file_sha256.as_deref()?;
    match merkle::verify(file, &proof, root) {
        Ok(true) => None,
        _ => Some(format!(
            "{}: its file does not lead to the anchored root",
            stored.subject
        )),
    }
}
