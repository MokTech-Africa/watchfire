use laravel::prelude::*;
use serde_json::json;

use super::back;
use crate::{activity, held_removals};

const REJECTED: &str = "/admin/held-removals?status=rejected";

/// Asks Certigniter to restore a certificate whose removal was rejected.
/// An Owner confirms it there; the next sync after that releases the hold.
pub async fn store(Params((subject,)): Params<(String,)>) -> laravel::Result<Redirect> {
    let asked = held_removals::request_restoration(&subject).await;
    activity::record(
        "restoration.requested",
        Some(&subject),
        json!({
            "from": "held_removals",
            "outcome": match &asked {
                Ok(true) => "sent".to_owned(),
                Ok(false) => "not_rejected".to_owned(),
                Err(failure) => failure.to_string(),
            },
        }),
    )
    .await?;
    Ok(match asked {
        Ok(true) => back(
            REJECTED,
            "success",
            format!(
                "Asked Certigniter to restore {subject}. An Owner confirms it there; until then it stays served here."
            ),
        ),
        Ok(false) => back(REJECTED, "error", format!("{subject} has no rejected removal.")),
        Err(failure) => back(REJECTED, "error", format!("Certigniter was not asked: {failure}")),
    })
}
