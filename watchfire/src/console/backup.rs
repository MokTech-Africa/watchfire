use laravel::console::{Console, command};
use laravel::http::client;
use laravel::time::ToSpan;

use crate::activity;
use crate::alerts;
use crate::conformance;
use crate::models::{ArchivedRecord, HeldRemoval, StoredRecord, Sync, SyncState};
use crate::sync::{self, Options};
use crate::verify;

/// Sync with Certigniter now.
#[command("backup:sync")]
pub async fn sync_now(
    /// Take a new export and reconcile, for a copy that has drifted or lost its database.
    #[arg(long)]
    repair: bool,
    /// Confirm the removals the guard held back that nobody rejected.
    #[arg(long)]
    accept_removals: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let ran = sync::run(Options {
        repair,
        accept_removals,
    })
    .await;
    // The schedule syncs every minute; what someone asks for is recorded...
    if repair || accept_removals {
        activity::record("sync.requested", None, sync::described(repair, accept_removals, &ran)).await?;
    }
    match ran {
        Ok(outcome) => {
            console.success(format!(
                "Synced from {}: {} change(s), {} removed, {} held back.",
                if outcome.mode == "feed" {
                    "the change feed"
                } else {
                    "a full export"
                },
                outcome.entries,
                outcome.removed,
                outcome.held
            ));
            if outcome.held > 0 {
                console.warn(format!(
                    "{} removal(s) are held back because they are more than one sync should make. \
                     If they were meant, run `backup:sync --accept-removals`.",
                    outcome.held
                ));
            }
            Ok(0)
        }
        Err(failure) => {
            console.error(failure.to_string());
            Ok(1)
        }
    }
}

/// Show how this backup stands.
#[command("backup:status")]
pub async fn show_status(console: &mut Console) -> laravel::Result<u8> {
    let Some(state) = SyncState::current().await? else {
        console.warn("This backup has not synced yet. Run `backup:sync`.");
        return Ok(1);
    };
    let last = Sync::query().order_by(Sync::id.desc()).first().await?;
    console.line(format!(
        "Last sync: {}",
        state.synced_at.map_or_else(|| "never".to_owned(), |at| at.to_string())
    ));
    if let Some(last) = last {
        console.line(format!(
            "Last attempt: {} ({}){}",
            last.outcome,
            last.mode,
            last.error.map_or_else(String::new, |error| format!(": {error}"))
        ));
    }
    console.line(format!("Change log position: {}", state.cursor));
    console.line(format!(
        "Certificates served: {}",
        StoredRecord::query()
            .filter(StoredRecord::kind.eq("certificate"))
            .count()
            .await?
    ));
    console.line(format!("Archived: {}", ArchivedRecord::query().count().await?));
    console.line(format!(
        "  waiting on a recipient's request to be emptied: {}",
        ArchivedRecord::query()
            .filter(ArchivedRecord::cause.eq("erased"))
            .count()
            .await?
    ));
    let held = HeldRemoval::query().filter(HeldRemoval::is_waiting()).count().await?;
    let rejected = HeldRemoval::query().filter(HeldRemoval::is_rejected()).count().await?;
    console.line(format!("Removals held back: {held}"));
    if rejected > 0 {
        console.line(format!("Removals rejected, still served: {rejected}"));
    }
    Ok(u8::from(held > 0))
}

/// Check every record's signature and anchor proof, and the copy's count and digest.
#[command("backup:verify")]
pub async fn verify_records(
    /// Also ask the XRP Ledger again about a sample of anchors.
    #[arg(long)]
    ledger: bool,
    /// How many anchors `--ledger` asks about.
    #[arg(long, default_value_t = 20)]
    sample: i64,
    console: &mut Console,
) -> laravel::Result<u8> {
    let report = verify::run(ledger.then_some(sample.clamp(1, 1000))).await?;
    if ledger && report.anchors_confirmed > 0 {
        console.line(format!(
            "The XRP Ledger confirmed {} anchor(s).",
            report.anchors_confirmed
        ));
    }
    for problem in report.problems.iter().take(50) {
        console.error(problem);
    }
    if report.problems.is_empty() {
        console.success(format!("{} records check out.", report.checked));
        Ok(0)
    } else {
        console.error(format!(
            "{} problem(s) in {} records.",
            report.problems.len(),
            report.checked
        ));
        Ok(1)
    }
}

/// Tell whoever needs to know about anything that needs someone.
#[command("backup:alerts")]
pub async fn send_alerts(console: &mut Console) -> laravel::Result<u8> {
    alerts::evaluate().await?;
    let open = alerts::current().await?;
    if open.is_empty() {
        console.success("Nothing needs attention.");
        return Ok(0);
    }
    for alert in &open {
        console.warn(format!("{} (since {})", alert.kind, alert.opened_at));
    }
    Ok(1)
}

/// Walk this server's standby hostname as a verifier would, against its own
/// copy: a rehearsal of the switch-over.
#[command("backup:drill")]
pub async fn drill(
    /// The address to walk; `WATCHFIRE_STANDBY_URL` when left out.
    #[arg(long)]
    url: Option<String>,
    /// How many certificates to walk.
    #[arg(long, default_value_t = 20)]
    sample: usize,
    console: &mut Console,
) -> laravel::Result<u8> {
    let Some(url) = url
        .or_else(|| sync::settings().standby_url)
        .filter(|url| !url.trim().is_empty())
    else {
        console.error("Give the address to walk with --url, or set WATCHFIRE_STANDBY_URL.");
        return Ok(1);
    };
    let expected = conformance::Expected::from_copy(sample.clamp(1, 1000)).await?;
    if expected.certificates.is_empty() {
        console.warn("This backup serves no certificates yet: sync first.");
        return Ok(1);
    }
    console.line(format!(
        "Walking {url} for {} certificate(s) and {} document(s)…",
        expected.certificates.len(),
        expected.documents.len()
    ));
    Ok(told(console, &conformance::walk(&url, &expected).await))
}

/// Check a backup server, ours or one built by anyone, against a fresh
/// export from Certigniter: every path a verifier reaches.
#[command("backup:conformance")]
pub async fn conformance_check(
    /// The server's address, such as `https://credentials.example.com`.
    #[arg(long)]
    server: String,
    /// How many certificates to walk.
    #[arg(long, default_value_t = 50)]
    sample: usize,
    console: &mut Console,
) -> laravel::Result<u8> {
    console.line("Taking a fresh export from Certigniter…");
    let expected = match conformance::Expected::from_certigniter(sample.clamp(1, 5000)).await {
        Ok(expected) => expected,
        Err(failure) => {
            console.error(failure.to_string());
            return Ok(1);
        }
    };
    console.line(format!(
        "Walking {server} for {} certificate(s) and {} document(s)…",
        expected.certificates.len(),
        expected.documents.len()
    ));
    Ok(told(console, &conformance::walk(&server, &expected).await))
}

/// Check that the server on this machine answers and its database opens,
/// for a container's health check.
///
/// It doesn't look at how the syncs are going: with Certigniter down they
/// fail, and that is when this server must keep serving, not be restarted.
#[command("backup:health")]
pub async fn health(
    /// The port the server listens on; `PORT`, else 8080, when left out.
    #[arg(long)]
    port: Option<u16>,
    console: &mut Console,
) -> laravel::Result<u8> {
    SyncState::current().await?;
    let port = port
        .or_else(|| std::env::var("PORT").ok()?.parse().ok())
        .unwrap_or(8080);
    let answer = client::get(format!("http://127.0.0.1:{port}/up"))
        .timeout(3.seconds())
        .await;
    match answer {
        Ok(answer) if answer.successful() => {
            console.success("The server answers.");
            Ok(0)
        }
        Ok(answer) => {
            console.error(format!("The server answered {}.", answer.status()));
            Ok(1)
        }
        Err(_) => {
            console.error(format!("Nothing answers on port {port}."));
            Ok(1)
        }
    }
}

fn told(console: &mut Console, report: &conformance::Report) -> u8 {
    for finding in report.findings.iter().take(100) {
        console.error(format!("{}: {}", finding.path, finding.problem));
    }
    if report.findings.is_empty() {
        console.success(format!("All {} answers are what they must be.", report.checked));
        0
    } else {
        console.error(format!(
            "{} of {} answers are not what they must be.",
            report.findings.len(),
            report.checked
        ));
        1
    }
}
