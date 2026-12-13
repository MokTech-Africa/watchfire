//! Telling the organization when its backup needs someone: by email to
//! `WATCHFIRE_ALERT_EMAILS` and as JSON to `WATCHFIRE_ALERT_WEBHOOK_URL`.
//!
//! Each problem is told when it starts, again once a day while it lasts,
//! and once more when it ends, so an inbox isn't flooded every minute and a
//! problem nobody fixed isn't forgotten.

use laravel::http::client;
use laravel::mail::{self, Message};
use laravel::model::{create, update};
use laravel::time::{Timestamp, ToSpan};
use serde_json::json;

use crate::models::{Alert, HeldRemoval, LedgerCheck, Sync, SyncState};
use crate::sync::settings;

/// How long without a sync before anyone is told.
const BEHIND_MINUTES: i64 = 60;

/// How often an open problem is told again.
const REMINDER_HOURS: i64 = 24;

/// What can need someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Certigniter has not answered for an hour: time to switch over.
    CertigniterDown,
    /// Syncs have failed for an hour for another reason.
    SyncFailing,
    /// The guard is holding back removals until someone decides.
    RemovalsHeld,
    /// `backup:verify` found a problem in the copy.
    VerifyFailed,
    /// The XRP Ledger doesn't hold an anchor a record names.
    AnchorMismatch,
}

impl Kind {
    pub const ALL: [Self; 5] = [
        Self::CertigniterDown,
        Self::SyncFailing,
        Self::RemovalsHeld,
        Self::VerifyFailed,
        Self::AnchorMismatch,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CertigniterDown => "certigniter_down",
            Self::SyncFailing => "sync_failing",
            Self::RemovalsHeld => "removals_held",
            Self::VerifyFailed => "verify_failed",
            Self::AnchorMismatch => "anchor_mismatch",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::CertigniterDown => "Certigniter is not answering",
            Self::SyncFailing => "The backup has not synced for an hour",
            Self::RemovalsHeld => "Removals are waiting for a decision",
            Self::VerifyFailed => "The backup found a problem in its copy",
            Self::AnchorMismatch => "An anchor does not match the XRP Ledger",
        }
    }
}

/// Looks at how the backup stands and tells whoever needs to know. Run by
/// the schedule every five minutes. `verify_failed` is left to `verify`.
pub async fn evaluate() -> laravel::Result<()> {
    let (down, failing) = behind().await?;
    set(Kind::CertigniterDown, down).await?;
    set(Kind::SyncFailing, failing).await?;
    set(Kind::RemovalsHeld, held().await?).await?;
    set(Kind::AnchorMismatch, mismatched().await?).await?;
    remind(Kind::VerifyFailed).await
}

/// Opens `kind` with `message`, or resolves it when there is none.
pub async fn set(kind: Kind, message: Option<String>) -> laravel::Result<()> {
    let open = open(kind).await?;
    let now = laravel::now().timestamp();
    match (open, message) {
        (None, Some(message)) => {
            create!(Alert {
                kind: kind.as_str(),
                message: message.as_str(),
                opened_at: now,
                told_at: now,
            })
            .await?;
            tell(kind, "opened", &message).await;
        }
        (Some(alert), Some(_)) => remind_one(kind, alert).await?,
        (Some(mut alert), None) => {
            update!(alert { resolved_at: now }).await?;
            tell(kind, "resolved", "This has been resolved. Nothing more is needed.").await;
        }
        (None, None) => {}
    }
    Ok(())
}

async fn remind(kind: Kind) -> laravel::Result<()> {
    match open(kind).await? {
        Some(alert) => remind_one(kind, alert).await,
        None => Ok(()),
    }
}

async fn remind_one(kind: Kind, mut alert: Alert) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    if alert.told_at + REMINDER_HOURS.hours() <= now {
        let message = alert.message.clone();
        update!(alert { told_at: now }).await?;
        tell(kind, "reminder", &message).await;
    }
    Ok(())
}

async fn open(kind: Kind) -> laravel::Result<Option<Alert>> {
    Alert::query()
        .filter(Alert::kind.eq(kind.as_str()))
        .filter(Alert::resolved_at.is_null())
        .first()
        .await
}

/// The problems open now, newest first, for the admin panel.
pub async fn current() -> laravel::Result<Vec<Alert>> {
    Alert::query()
        .filter(Alert::resolved_at.is_null())
        .order_by(Alert::opened_at.desc())
        .get()
        .await
}

/// Whether the last sync that worked is more than an hour old, and why:
/// Certigniter not answering, or another failure.
async fn behind() -> laravel::Result<(Option<String>, Option<String>)> {
    let Some(state) = SyncState::current().await? else {
        return Ok((None, None));
    };
    let last_ok: Option<Timestamp> = state.synced_at;
    let cutoff = laravel::now().timestamp() - BEHIND_MINUTES.minutes();
    if last_ok.is_some_and(|at| at > cutoff) {
        return Ok((None, None));
    }
    let last = Sync::query().order_by(Sync::id.desc()).first().await?;
    let Some(error) = last.and_then(|last| last.error) else {
        // Not failing: the scheduler isn't running syncs at all.
        return Ok((
            None,
            Some(
                "No sync has run for over an hour. Check that the scheduler is running \
                 (`schedule:work`, or `schedule:run` every minute)."
                    .to_owned(),
            ),
        ));
    };
    let since = state.synced_at.map_or_else(
        || "the first sync".to_owned(),
        |at| at.strftime("%-d %B %Y, %H:%M UTC").to_string(),
    );
    if is_down(&error) {
        Ok((Some(switch_over(&since, &error)), None))
    } else {
        Ok((
            None,
            Some(format!(
                "The backup has not synced since {since}. The last attempt said: {error}\n\n\
                 Revocations made at Certigniter since then are not served. Run `backup:status` and \
                 `backup:sync` on the server to see more."
            )),
        ))
    }
}

/// A failure that means Certigniter itself isn't there: no answer, or a
/// server error.
fn is_down(error: &str) -> bool {
    error.contains("could not be reached") || error.contains("answered 5")
}

fn switch_over(since: &str, error: &str) -> String {
    let standby = settings()
        .standby_url
        .unwrap_or_else(|| "this backup server's standby address".to_owned());
    format!(
        "Certigniter has not answered this backup since {since} ({error}).\n\n\
         If Certigniter is down, switch your verification domain to this backup so every certificate \
         still opens and verifies:\n\n\
         1. Check the backup at {standby}: open a certificate and check a PDF.\n\
         2. Point your verification domain's DNS record (the CNAME) at this server.\n\
         3. Once the change has spread (minutes, with a five-minute TTL), scan a certificate's QR code.\n\n\
         When Certigniter is back, point the domain back. This backup catches up by itself."
    )
}

async fn held() -> laravel::Result<Option<String>> {
    let waiting = HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?;
    Ok((waiting > 0).then(|| {
        format!(
            "{waiting} removal(s) are held back because one sync would have removed more certificates than \
             it should. They stay served until someone decides. Accept or reject them in the admin panel \
             (Held removals), or run `backup:sync --accept-removals` if they were meant."
        )
    }))
}

async fn mismatched() -> laravel::Result<Option<String>> {
    let count = LedgerCheck::query()
        .filter(LedgerCheck::outcome.eq("mismatch"))
        .count()
        .await?;
    Ok((count > 0).then(|| {
        format!(
            "The XRP Ledger does not hold what {count} anchor(s) in this backup say. Run `backup:verify` to \
             see which, and tell Certigniter's support."
        )
    }))
}

/// Sends to everyone configured. A failure to tell is logged, never fatal:
/// the alert stays open and is told again with the next reminder.
async fn tell(kind: Kind, state: &str, message: &str) {
    let settings = settings();
    let subject = match state {
        "resolved" => format!("Resolved: {}", kind.title()),
        _ => kind.title().to_owned(),
    };
    let subject = format!("{subject} ({}'s backup)", settings.organization);
    for email in settings
        .alert_emails
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|email| !email.is_empty())
    {
        let sent = mail::to(email)
            .send(Message::new().subject(subject.as_str()).text(message))
            .await;
        if let Err(error) = sent {
            tracing::warn!(%error, "an alert email was not sent");
        }
    }
    if let Some(url) = settings.alert_webhook_url.filter(|url| !url.trim().is_empty()) {
        let body = json!({
            "kind": kind.as_str(),
            "state": state,
            "title": kind.title(),
            "message": message,
            "organization": settings.organization,
            "server": settings.standby_url,
            "at": laravel::now(),
        });
        let sent = client::post(url).json(body).timeout(10.seconds()).await;
        if !sent.as_ref().is_ok_and(client::Response::successful) {
            tracing::warn!("an alert webhook was not delivered");
        }
    }
}
