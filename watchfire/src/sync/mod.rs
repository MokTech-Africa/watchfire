//! Keeping in step with Certigniter: the feed read page by page, a full
//! export for the first copy and for repair, and every check in between.
//! Nothing is stored that hasn't been checked, and a page is applied whole
//! or not at all.

mod apply;
pub(crate) mod reconcile;

use laravel::db;
use laravel::model::{create, update};
use laravel::time::Timestamp;
use verification_export::{Digest, Head, Keys, Page};

use crate::certigniter;
use crate::checks;
use crate::config::Backup;
use crate::ledger_check;
use crate::models::{ExportKey, HeldRemoval, Sync, SyncState};
pub use apply::{Applier, Guard};

/// Why a sync stopped.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("{0} is not set")]
    NotConfigured(&'static str),
    #[error(
        "WATCHFIRE_CERTIGNITER_URL must start with https://, so nobody on the way can read the API key or swap the keys that sign the records"
    )]
    Insecure,
    #[error("Certigniter answered badly: {0}")]
    Certigniter(String),
    #[error("Certigniter could not be reached: {0}")]
    Unreachable(#[from] laravel::http::client::Error),
    #[error("not trusted: {0}")]
    Untrusted(#[from] verification_export::Error),
    #[error("this copy has drifted from Certigniter's: {0}. Run `backup:sync --repair`")]
    Drifted(String),
    #[error("{0}")]
    Other(laravel::Error),
}

impl From<laravel::Error> for Failure {
    fn from(error: laravel::Error) -> Self {
        Self::Other(error)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Take a new export and reconcile, even though a copy exists.
    pub repair: bool,
    /// Confirm every removal the guard held back that nobody rejected.
    pub accept_removals: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub mode: &'static str,
    pub entries: u32,
    pub removed: u32,
    pub held: u32,
    /// Anchors this sync found the XRP Ledger doesn't hold.
    pub anchor_problems: u32,
    /// Checks and scans passed on to Certigniter.
    pub checks_sent: u64,
}

/// How many anchor transactions one sync looks up on the XRP Ledger.
const ANCHORS_PER_SYNC: i64 = 25;

/// One sync, recorded for `status` whether it worked or not.
pub async fn run(options: Options) -> Result<Outcome, Failure> {
    let started = laravel::now().timestamp();
    let result = Box::pin(attempt(options)).await;
    log(started, &result).await?;
    result
}

async fn attempt(options: Options) -> Result<Outcome, Failure> {
    // Made at Certigniter the first time, so the log is on before it is read.
    certigniter::backup_id().await?;
    let mut keys = trusted_keys().await?;
    if keys.is_empty() {
        // Trusted on first use, over HTTPS to the address configured; after
        // this a key is only ever introduced by one already trusted.
        keys = certigniter::export_keys().await?;
        remember(&keys).await?;
    }

    let live = SyncState::current()
        .await?
        .map_or(0, |state| state.count.unsigned_abs());
    let mut guard = Guard::for_live(live);
    let mut outcome = Outcome {
        mode: "feed",
        ..Outcome::default()
    };

    if options.accept_removals {
        outcome.removed +=
            db::transaction(async |_| Applier::resume(&mut guard).await?.accept_held(None).await).await?;
    }
    if options.repair || SyncState::current().await?.is_none() {
        // A first copy and a repair take the same export; the history says which.
        outcome.mode = if options.repair { "repair" } else { "export" };
        reconcile::run(&mut keys, &mut guard).await?;
    }
    follow(&mut keys, &mut guard, &mut outcome).await?;

    outcome.removed += u32::try_from(guard.removed).unwrap_or(u32::MAX);
    let waiting = HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?;
    outcome.held = u32::try_from(waiting).unwrap_or(u32::MAX);
    if let Some(state) = SyncState::current().await? {
        // The dashboard shows how far behind this backup is; a failure to
        // say so is not a failure to sync.
        if let Err(error) = certigniter::report_position(state.cursor.unsigned_abs(), &state.chain).await {
            tracing::warn!(%error, "the position was not reported");
        }
    }
    // Certigniter answered, so it can take the checks answered meanwhile.
    match checks::send().await {
        Ok(sent) => outcome.checks_sent = sent,
        Err(error) => tracing::warn!(%error, "the check log was not sent; the next sync tries again"),
    }
    // New anchors are looked up on the XRP Ledger a few at a time; one that
    // doesn't match is kept as a problem for `verify` and the alerts.
    match ledger_check::sweep(ANCHORS_PER_SYNC).await {
        Ok(Ok(sweep)) => outcome.anchor_problems = u32::try_from(sweep.problems.len()).unwrap_or(u32::MAX),
        Ok(Err(unreachable)) => tracing::warn!(%unreachable, "anchors were not checked this time"),
        Err(error) => tracing::warn!(%error, "anchors were not checked this time"),
    }
    Ok(outcome)
}

/// Takes out of service the held removals of `subjects`, into the archive.
/// Certigniter already counts them gone, so nothing is synced for it.
pub async fn accept_held(subjects: &[String]) -> laravel::Result<u32> {
    let mut guard = Guard::for_live(0);
    db::transaction(async |_| Applier::resume(&mut guard).await?.accept_held(Some(subjects)).await).await
}

async fn follow(keys: &mut Keys, guard: &mut Guard, outcome: &mut Outcome) -> Result<(), Failure> {
    loop {
        let state = SyncState::current()
            .await?
            .ok_or_else(|| Failure::Drifted("no state".to_owned()))?;
        let page = certigniter::changes(state.cursor.unsigned_abs()).await?;
        let applied = Box::pin(page_in(&page, &state, keys, guard)).await?;
        outcome.entries += applied;
        if !page.meta.has_more || applied == 0 {
            return Ok(());
        }
    }
}

/// Opens a page against where this backup stands and applies all of it in
/// one transaction with the cursor, so a crash repeats work and never
/// skips it.
async fn page_in(page: &Page, state: &SyncState, keys: &mut Keys, guard: &mut Guard) -> Result<u32, Failure> {
    let opened = page.open(state.cursor.unsigned_abs(), &state.chain, keys)?;
    let entries = u32::try_from(opened.changes.len()).unwrap_or(u32::MAX);
    let head = &opened.head;
    let applied = db::transaction(async |_| {
        // Another sync (one a webhook started) may have applied this page
        // meanwhile. Applying it again would change nothing (records only
        // move to newer versions), so it isn't done twice.
        let now = SyncState::current().await?;
        if now.as_ref().map(|now| (now.cursor, &now.chain)) != Some((state.cursor, &state.chain)) {
            return Ok(false);
        }
        for jwk in &opened.introduced {
            remember_key(jwk).await?;
        }
        let mut applier = Applier::resume(guard).await?;
        for change in &opened.changes {
            applier.apply(change).await?;
        }
        applier.settle(head, &page.meta.head).await?;
        Ok(true)
    })
    .await
    .map_err(failure_of)?;
    if !applied {
        return Ok(0);
    }
    for jwk in &opened.introduced {
        if let Some(kid) = jwk.get("kid").and_then(serde_json::Value::as_str) {
            keys.insert(kid, jwk.clone());
        }
    }
    Ok(entries)
}

/// The failure a transaction's error carried out: a drift is named, and
/// anything else is the framework's.
pub(crate) fn failure_of(error: laravel::Error) -> Failure {
    match error.downcast_ref::<Failure>() {
        Some(Failure::Drifted(message)) => Failure::Drifted(message.clone()),
        _ => Failure::Other(error),
    }
}

pub(crate) async fn trusted_keys() -> laravel::Result<Keys> {
    let mut keys = Keys::default();
    for key in ExportKey::query().get().await? {
        keys.insert(key.kid, key.jwk);
    }
    Ok(keys)
}

async fn remember(keys: &Keys) -> laravel::Result<()> {
    for (_, jwk) in keys.iter() {
        remember_key(jwk).await?;
    }
    Ok(())
}

pub(crate) async fn remember_key(jwk: &serde_json::Value) -> laravel::Result<()> {
    let Some(kid) = jwk.get("kid").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    if ExportKey::query()
        .filter(ExportKey::kid.eq(kid))
        .first()
        .await?
        .is_none()
    {
        create!(ExportKey { kid, jwk: jwk.clone() }).await?;
    }
    Ok(())
}

async fn log(started: Timestamp, result: &Result<Outcome, Failure>) -> laravel::Result<()> {
    let (outcome, mode, entries, removed, held, error) = match result {
        Ok(done) => ("ok", done.mode, done.entries, done.removed, done.held, None),
        Err(failure) => ("failed", "feed", 0, 0, 0, Some(failure.to_string())),
    };
    create!(Sync {
        mode,
        outcome,
        entries: i32::try_from(entries).unwrap_or(i32::MAX),
        removed: i32::try_from(removed).unwrap_or(i32::MAX),
        held: i32::try_from(held).unwrap_or(i32::MAX),
        error,
        started_at: started,
        finished_at: Some(laravel::now()),
    })
    .await?;
    Ok(())
}

impl SyncState {
    pub async fn current() -> laravel::Result<Option<Self>> {
        Self::query().first().await
    }

    /// Where the backup stands after `head`, written with whatever the
    /// caller applied for it.
    pub(crate) async fn save(head: &Head, head_jws: &str, count: i64, digest: &Digest) -> laravel::Result<()> {
        let (cursor, chain, digest) = (
            i64::try_from(head.sequence).unwrap_or(i64::MAX),
            &head.chain,
            digest.hex(),
        );
        let now = laravel::now();
        match Self::current().await? {
            Some(mut state) => {
                update!(state {
                    cursor,
                    chain,
                    count,
                    digest,
                    head: head_jws,
                    synced_at: now
                })
                .await?;
            }
            None => {
                create!(SyncState {
                    cursor,
                    chain,
                    count,
                    digest,
                    head: head_jws,
                    synced_at: now
                })
                .await?;
            }
        }
        Ok(())
    }
}

/// The backup's own settings.
#[must_use]
pub fn settings() -> Backup {
    laravel::config().section::<Backup>().clone()
}

/// What a sync asked for from the panel or a command did, for the activity log.
#[must_use]
pub fn described(repair: bool, accept_removals: bool, ran: &Result<Outcome, Failure>) -> serde_json::Value {
    match ran {
        Ok(outcome) => serde_json::json!({
            "repair": repair,
            "accept_removals": accept_removals,
            "outcome": "ok",
            "mode": outcome.mode,
            "entries": outcome.entries,
            "removed": outcome.removed,
            "held": outcome.held,
        }),
        Err(failure) => serde_json::json!({
            "repair": repair,
            "accept_removals": accept_removals,
            "outcome": "failed",
            "error": failure.to_string(),
        }),
    }
}
