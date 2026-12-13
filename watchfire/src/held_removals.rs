//! Deciding on the removals the guard held back, one or many at a time.
//! Accepting moves a certificate to the archive. Rejecting keeps it served
//! here although Certigniter no longer serves it, so the two differ until
//! Certigniter restores it: this server can ask, and an Owner there decides.

use laravel::db;

use crate::certigniter;
use crate::models::{HeldRemoval, StoredRecord};
use crate::sync::{self, Failure};

/// Accepts the held removals of `subjects`: they stop being served and move
/// to the archive. Returns how many did.
pub async fn accept(subjects: &[String]) -> laravel::Result<u32> {
    let accepted = sync::accept_held(subjects).await?;
    tracing::info!(accepted, "held removals were accepted");
    Ok(accepted)
}

/// Rejects the held removals of `subjects`: they stay served and no longer
/// wait for a decision. Returns how many were waiting.
pub async fn reject(subjects: &[String]) -> laravel::Result<u64> {
    let now = laravel::now();
    let rejected = db::query!(
        "UPDATE held_removals SET rejected_at = {now}, updated_at = {now}
         WHERE rejected_at IS NULL AND subject IN ({...subjects})"
    )
    .update()
    .await?;
    tracing::info!(rejected, "held removals were rejected");
    Ok(rejected)
}

/// Sends the served record of a rejected removal to Certigniter, where an
/// Owner confirms restoring it. The next sync after that releases the hold.
pub async fn request_restoration(subject: &str) -> Result<bool, Failure> {
    let Some(mut held) = HeldRemoval::of(subject)
        .await?
        .filter(|held| held.rejected_at.is_some())
    else {
        return Ok(false);
    };
    let Some(served) = StoredRecord::certificate(subject).await? else {
        return Ok(false);
    };
    certigniter::restore(&served.jws).await?;
    laravel::model::update!(held {
        restoration_requested_at: Some(laravel::now().timestamp())
    })
    .await?;
    Ok(true)
}
