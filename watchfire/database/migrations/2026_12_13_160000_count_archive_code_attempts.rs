//! How many times a code to empty the archive was tried, so that six digits
//! can't be guessed: after a few tries the code stops working.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("archive_codes", |table| {
            table.integer("attempts").default(0);
        })
        .await
}
