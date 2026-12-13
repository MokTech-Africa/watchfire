//! Whether the panel's navigation stays in view while the page scrolls.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("panel_settings", |table| {
            table.boolean("pinned").default(true);
        })
        .await
}
