//! What someone decided about a removal the guard held back: rejected, so
//! the certificate stays served, and whether Certigniter was asked to
//! restore it.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("held_removals", |table| {
            table.timestamp("rejected_at").nullable();
            table.timestamp("restoration_requested_at").nullable();
        })
        .await
}
