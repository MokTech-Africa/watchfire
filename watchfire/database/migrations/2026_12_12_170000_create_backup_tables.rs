//! What a backup keeps: the export keys it trusts, where it stands in
//! Certigniter's change log, the records it serves, and the archive of
//! whatever left them. Records only: no PDFs, no private keys.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("export_keys", |table| {
            table.id();
            table.string("kid").unique();
            table.json("jwk");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("sync_states", |table| {
            table.id();
            table.big_integer("cursor").default(0);
            table.string("chain").length(64);
            table.big_integer("count").default(0);
            table.string("digest").length(64);
            table.text("head").nullable();
            table.timestamp("synced_at").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("records", |table| {
            table.id();
            table.string("kind");
            table.string("subject");
            table.big_integer("version");
            table.string("status").nullable();
            table.string("hash").length(64);
            table.text("jws");
            table.json("payload");
            table.string("file_sha256").length(64).nullable();
            table.timestamps();

            table.unique(["kind", "subject"]);
            table.index("file_sha256");
        })
        .await?;

    tx.schema()
        .create("archived_records", |table| {
            table.id();
            table.string("subject").index();
            table.big_integer("version");
            // erased, deleted, corrected, or missing from a full export.
            table.string("cause");
            table.string("actor").nullable();
            table.string("hash").length(64);
            // The record as it was served: still signed, so it can be restored.
            table.text("jws");
            // The marker that removed it, holding no personal data.
            table.text("removal_jws").nullable();
            table.timestamp("archived_at");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("held_removals", |table| {
            table.id();
            table.string("subject").unique();
            table.big_integer("version");
            table.string("cause");
            table.string("actor").nullable();
            table.string("hash").length(64);
            table.text("jws");
            table.timestamp("held_at");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("export_seen", |table| {
            table.string("subject").primary();
        })
        .await?;

    tx.schema()
        .create("syncs", |table| {
            table.id();
            // feed or export.
            table.string("mode");
            table.string("outcome");
            table.integer("entries").default(0);
            table.integer("removed").default(0);
            table.integer("held").default(0);
            table.text("error").nullable();
            table.timestamp("started_at");
            table.timestamp("finished_at").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("archive_codes", |table| {
            table.id();
            table.string("code_hash").length(64);
            // The subjects it empties, as JSON; null empties the whole archive.
            table.json("subjects").nullable();
            table.timestamp("expires_at");
            table.timestamp("used_at").nullable();
            table.timestamps();
        })
        .await?;

    Ok(())
}
