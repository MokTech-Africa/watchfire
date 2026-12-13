use laravel::prelude::*;
use serde_json::json;

use super::archive::PENDING;
use super::back;
use crate::{activity, archive};

#[laravel::input]
#[validate(anyone)]
pub struct CodeRequest {
    /// The certificates to empty; none for the whole archive.
    #[validate(max_items(500), each(max_length(64)))]
    subjects: Option<Vec<String>>,
}

/// Emails a code to the archive's owners for emptying what was chosen, as
/// `archive:empty` does without `--code`. The page then asks for it.
pub async fn store(session: Session, Valid(form): Valid<CodeRequest>) -> laravel::Result<Redirect> {
    let subjects = form.subjects.filter(|subjects| !subjects.is_empty());
    let sent = archive::send_code(subjects.as_deref()).await;
    activity::record(
        "archive_code.requested",
        None,
        json!({
            "certificates": subjects,
            "outcome": match &sent {
                Ok(sent) => json!({ "sent_to": sent }),
                Err(error) => json!({ "error": error.to_string() }),
            },
        }),
    )
    .await?;
    match sent {
        Ok(sent) => {
            session.put(
                PENDING,
                json!({ "subjects": subjects, "count": subjects.as_ref().map(Vec::len) }),
            );
            Ok(back(
                "/admin/archive",
                "success",
                format!(
                    "A code is on its way to {sent} archive owner{}. It works once, for ten minutes.",
                    if sent == 1 { "" } else { "s" }
                ),
            ))
        }
        Err(error) => Ok(back("/admin/archive", "error", format!("No code was sent: {error}"))),
    }
}

/// Forgets the code the page was waiting for.
pub async fn destroy(session: Session) -> laravel::Result<Redirect> {
    if session.has(PENDING) {
        activity::record("archive_code.cancelled", None, json!({})).await?;
    }
    session.forget(PENDING);
    Ok(Redirect::to("/admin/archive"))
}
