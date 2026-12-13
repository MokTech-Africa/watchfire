//! The log of checks and scans this backup answered: kept here until
//! Certigniter has them (`POST /api/v1/verification-events`), then dropped,
//! so the organization's analytics have no hole for the time it was down.
//!
//! Counted as Certigniter counts them: link previews, crawlers and scripts
//! aren't visitors, and the same visitor reloading a page counts once.

use laravel::http::Request;
use laravel::model::create;
use laravel::time::ToSpan;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::certigniter;
use crate::models::Check;
use crate::sync::Failure;

/// The most checks one report carries, as the API takes them.
const PER_REPORT: u64 = 1000;

/// How long the same visitor's same look counts once.
const SAME_VISIT_MINUTES: i64 = 30;

const BOTS: [&str; 22] = [
    "bot",
    "crawl",
    "spider",
    "slurp",
    "preview",
    "facebookexternalhit",
    "embedly",
    "whatsapp",
    "telegram",
    "skype",
    "discord",
    "headless",
    "curl",
    "wget",
    "python-requests",
    "go-http-client",
    "okhttp",
    "java/",
    "httpclient",
    "axios",
    "node-fetch",
    "libwww",
];

/// What was looked at, how, and what the visitor was shown.
#[derive(Debug, Clone, Copy)]
pub struct Look<'a> {
    pub certificate: &'a str,
    /// `viewed` or `downloaded`.
    pub action: &'a str,
    /// `qr`, `link`, `page` or `file`.
    pub channel: &'a str,
    /// `valid`, `expired`, `revoked` or `replaced`.
    pub result: &'a str,
}

/// Keeps a look for Certigniter. A failure to keep one never fails the
/// page the visitor asked for.
pub async fn record(look: Look<'_>, request: &Request) {
    if let Err(error) = keep(look, request).await {
        tracing::warn!(%error, "a check was not logged");
    }
}

async fn keep(look: Look<'_>, request: &Request) -> laravel::Result<()> {
    let agent = request.header("user-agent").unwrap_or_default().to_ascii_lowercase();
    if agent.trim().is_empty() || BOTS.iter().any(|bot| agent.contains(bot)) {
        return Ok(());
    }
    let visitor = visitor(request);
    let now = laravel::now();
    // A scan's visit and the page it lands on are one visit.
    let visits = ["qr", "link", "page"];
    let kinds: Vec<&str> = if visits.contains(&look.channel) {
        visits.to_vec()
    } else {
        vec![look.channel]
    };
    let seen = Check::query()
        .filter(Check::certificate.eq(look.certificate))
        .filter(Check::action.eq(look.action))
        .filter(Check::channel.is_in(kinds))
        .filter(Check::visitor.eq(&visitor))
        .filter(Check::occurred_at.gt(now.timestamp() - SAME_VISIT_MINUTES.minutes()))
        .exists()
        .await?;
    if !seen {
        create!(Check {
            certificate: look.certificate,
            action: look.action,
            channel: look.channel,
            result: look.result,
            visitor,
            occurred_at: now,
        })
        .await?;
    }
    Ok(())
}

/// A keyed hash of the visitor's address: enough to tell a reload from a
/// new visitor, never the address itself.
fn visitor(request: &Request) -> String {
    let key = laravel::config().app.key.clone().unwrap_or_default();
    let digest = Sha256::digest(format!("backup-visitor|{key}|{}", request.ip()));
    hex::encode(&digest[..16])
}

/// Sends what Certigniter hasn't had yet, a report at a time, and drops
/// what it took. Each report's key is the hash of what it says, so a report
/// sent again after a lost answer isn't counted twice.
pub async fn send() -> Result<u64, Failure> {
    let mut sent = 0;
    loop {
        let checks = Check::query().order_by(Check::id.asc()).limit(PER_REPORT).get().await?;
        let (Some(first), Some(last)) = (checks.first(), checks.last()) else {
            return Ok(sent);
        };
        let events: Vec<_> = checks
            .iter()
            .map(|check| {
                json!({
                    "certificate": check.certificate,
                    "action": check.action,
                    "channel": check.channel,
                    "result": check.result,
                    "occurred_at": check.occurred_at,
                })
            })
            .collect();
        let key = hex::encode(Sha256::digest(serde_json::to_vec(&events).unwrap_or_default()));
        certigniter::send_checks(&events, &format!("backup-checks-{key}")).await?;
        let (from, to) = (first.id, last.id);
        Check::query()
            .filter(Check::id.ge(from))
            .filter(Check::id.le(to))
            .delete()
            .await?;
        sent += u64::try_from(checks.len()).unwrap_or(u64::MAX);
    }
}
