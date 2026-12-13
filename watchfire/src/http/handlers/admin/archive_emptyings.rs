use laravel::prelude::*;
use laravel::validation::invalid;
use serde_json::{Value, json};

use super::archive::PENDING;
use super::back;
use crate::activity;
use crate::archive::{self, Refused};

#[laravel::input]
#[validate(anyone)]
pub struct Emptying {
    #[validate(required, regex(r"\A\s*\d{6}\s*\z").message("The code is the six digits in the email."))]
    code: String,
}

/// Deletes from the archive, for good, what the code was sent for.
pub async fn store(session: Session, Valid(form): Valid<Emptying>) -> laravel::Result<Redirect> {
    let Some(pending) = session.get::<Value>(PENDING) else {
        return Ok(back("/admin/archive", "error", "Ask for a code first."));
    };
    let subjects: Option<Vec<String>> = pending
        .get("subjects")
        .and_then(|subjects| serde_json::from_value(subjects.clone()).ok());
    let emptied = archive::empty(&form.code, subjects.as_deref()).await?;
    let (action, outcome) = match &emptied {
        Ok(removed) => ("archive.emptied", json!({ "removed": removed })),
        Err(Refused::Code) => ("archive.emptying_refused", json!({ "reason": "code" })),
        Err(Refused::Scope) => ("archive.emptying_refused", json!({ "reason": "scope" })),
    };
    activity::record(action, None, json!({ "certificates": subjects, "outcome": outcome })).await?;
    match emptied {
        Ok(removed) => {
            session.forget(PENDING);
            Ok(back(
                "/admin/archive",
                "success",
                format!(
                    "Deleted {removed} record{} from the archive, for good.",
                    if removed == 1 { "" } else { "s" }
                ),
            ))
        }
        Err(Refused::Code) => {
            invalid!(code => "That code isn't right, was used already, or is more than ten minutes old. A code stops working after five tries: ask for a new one.")
        }
        Err(Refused::Scope) => {
            invalid!(code => "That code was sent for another choice of certificates. Ask for a new one.")
        }
    }
}
