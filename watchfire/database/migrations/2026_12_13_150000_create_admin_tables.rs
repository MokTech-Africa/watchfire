//! Who may use the admin panel, each with an account of their own, and what
//! they did there: an append-only log in which each event carries the hash
//! of the one before, so an edited or deleted event shows.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("admins", |table| {
            table.id();
            table.string("public_id").length(26).unique();
            table.string("name");
            table.string("email").unique();
            table.string("password");
            table.remember_token();
            table.timestamp("signed_in_at").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("admin_events", |table| {
            table.id();
            table.big_integer("admin_id").nullable().index();
            table.string("actor");
            table.string("action").index();
            table.string("subject").nullable();
            table.json("details");
            table.string("ip").nullable();
            table.string("user_agent").nullable();
            table.timestamp("occurred_at").index();
            // What the hash covers, as it was written.
            table.text("entry");
            table.string("previous").length(64).unique();
            table.string("hash").length(64);
            table.timestamps();
        })
        .await
}
