use laravel::console::{Console, command};

use serde_json::json;

use crate::activity;
use crate::archive::{self, Refused};
use crate::models::ArchivedRecord;

/// List what the archive holds.
#[command("archive:list")]
pub async fn list(console: &mut Console) -> laravel::Result<()> {
    let archived = ArchivedRecord::query().order_by(ArchivedRecord::id).get().await?;
    if archived.is_empty() {
        console.line("The archive is empty.");
    }
    for record in archived {
        let request = if record.cause == "erased" && record.actor.as_deref() == Some("recipient") {
            " (recipient's erasure request)"
        } else {
            ""
        };
        console.line(format!(
            "{}  version {}  {}{request}  {}",
            record.subject, record.version, record.cause, record.archived_at
        ));
    }
    Ok(())
}

/// Ask Certigniter to bring an archived certificate back.
#[command("archive:restore")]
pub async fn restore(
    /// The certificate's public id.
    certificate: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    let asked = archive::restore(&certificate).await;
    activity::record(
        "restoration.requested",
        Some(&certificate),
        json!({
            "from": "archive",
            "outcome": match &asked {
                Ok(true) => "sent".to_owned(),
                Ok(false) => "not_archived".to_owned(),
                Err(failure) => failure.to_string(),
            },
        }),
    )
    .await?;
    match asked {
        Ok(true) => {
            console
                .success("Sent to Certigniter. Once an Owner confirms it there, the next sync serves it here again.");
            Ok(0)
        }
        Ok(false) => {
            console.error("That certificate is not in the archive.");
            Ok(1)
        }
        Err(failure) => {
            console.error(failure.to_string());
            Ok(1)
        }
    }
}

/// Permanently delete archived certificates, with a code emailed to the archive's owners.
#[command("archive:empty")]
pub async fn empty(
    /// Only these certificates; without it, the whole archive.
    #[arg(long = "certificate")]
    certificates: Vec<String>,
    /// The code emailed to the owners. Without it, one is sent.
    #[arg(long)]
    code: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let subjects = (!certificates.is_empty()).then_some(certificates.as_slice());
    let Some(code) = code else {
        let sent = archive::send_code(subjects).await?;
        activity::record(
            "archive_code.requested",
            None,
            json!({ "certificates": subjects, "outcome": { "sent_to": sent } }),
        )
        .await?;
        console.info(format!(
            "A code was emailed to {sent} owner(s). Run this again with --code within ten minutes."
        ));
        return Ok(0);
    };
    let emptied = archive::empty(&code, subjects).await?;
    let (action, outcome) = match &emptied {
        Ok(removed) => ("archive.emptied", json!({ "removed": removed })),
        Err(Refused::Code) => ("archive.emptying_refused", json!({ "reason": "code" })),
        Err(Refused::Scope) => ("archive.emptying_refused", json!({ "reason": "scope" })),
    };
    activity::record(action, None, json!({ "certificates": subjects, "outcome": outcome })).await?;
    match emptied {
        Ok(removed) => {
            console.success(format!("{removed} archived record(s) deleted."));
            Ok(0)
        }
        Err(Refused::Code) => {
            console.error("That code is wrong, already used, older than ten minutes, or was tried five times. Run this again without --code for a new one.");
            Ok(1)
        }
        Err(Refused::Scope) => {
            console.error("That code was sent for other certificates than these.");
            Ok(1)
        }
    }
}
