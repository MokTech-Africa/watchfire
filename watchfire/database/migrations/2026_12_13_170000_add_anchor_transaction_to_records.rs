//! The ledger transaction a certificate's anchor names, in a column of its
//! own with an index, so anchors are found without reading inside every
//! record, and the same way on every database.

use laravel::db::{Driver, Transaction};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("records", |table| {
            table.string("anchor_transaction").nullable().index();
        })
        .await?;

    // Records kept before this: MySQL was not served until now, so has none.
    let filled = match tx.driver() {
        Driver::Postgres => "UPDATE records SET anchor_transaction = payload -> 'anchor' ->> 'transaction'",
        Driver::Sqlite => "UPDATE records SET anchor_transaction = json_extract(payload, '$.anchor.transaction')",
        Driver::MySql | Driver::MariaDb => return Ok(()),
    };
    tx.query(filled).statement().await?;
    Ok(())
}
