//! MySQL and MariaDB compare text without regard to case unless told
//! otherwise, so `abc` would find the certificate `ABC`. A certificate's ID,
//! a document's path and a hash are each exactly what they are, as
//! PostgreSQL and SQLite already hold them. A table made after this one
//! sets `table.collation("utf8mb4_bin")` itself.

use laravel::db::{Driver, Transaction};

macro_rules! compared_exactly {
    ($($table:literal),* $(,)?) => {
        [$(concat!("ALTER TABLE `", $table, "` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_bin")),*]
    };
}

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    if !matches!(tx.driver(), Driver::MySql | Driver::MariaDb) {
        return Ok(());
    }
    for statement in compared_exactly![
        "admin_events",
        "admins",
        "alerts",
        "archive_codes",
        "archived_records",
        "checks",
        "export_keys",
        "export_seen",
        "held_removals",
        "ledger_checks",
        "panel_logos",
        "panel_settings",
        "records",
        "registrations",
        "sync_states",
        "syncs",
    ] {
        tx.query(statement).statement().await?;
    }
    Ok(())
}
