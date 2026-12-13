//! What the backup learns while it runs:
//!
//! - the backup Certigniter made for it, when it registered itself;
//! - each anchor transaction it looked up on the XRP Ledger, so it is asked
//!   about once, and what the ledger said;
//! - each check and scan it answered, until Certigniter has them, so the
//!   organization's analytics have no hole;
//! - each alert it raised, so a problem is told once and again only as a
//!   reminder, and its end is told too.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("registrations", |table| {
            table.id();
            table.string("backup_id").unique();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("ledger_checks", |table| {
            table.id();
            table.string("transaction").unique();
            table.string("root").length(64);
            table.string("network").nullable();
            table.string("outcome");
            table.string("detail").nullable();
            table.timestamp("checked_at");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("checks", |table| {
            table.id();
            table.string("certificate");
            table.string("action");
            table.string("channel");
            table.string("result");
            table.string("visitor").length(32);
            table.timestamp("occurred_at").index();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("alerts", |table| {
            table.id();
            table.string("kind");
            table.text("message");
            table.timestamp("opened_at");
            table.timestamp("told_at");
            table.timestamp("resolved_at").nullable().index();
            table.timestamps();
        })
        .await
}
