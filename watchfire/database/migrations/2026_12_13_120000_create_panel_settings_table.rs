//! How the admin panel looks, as whoever runs this server set it: one row
//! of choices, and the logo they uploaded, if any.

use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("panel_settings", |table| {
            table.id();
            table.string("title").nullable();
            // mark (none of their own), organization (the logo Certigniter sent) or upload.
            table.string("logo").default("mark");
            // top or side.
            table.string("navigation").default("top");
            // light, dark or accent.
            table.string("bar").default("light");
            // light, dark, or system for whatever the device uses.
            table.string("mode").default("light");
            // A colour as #rrggbb; null for Certigniter's umber.
            table.string("accent").length(7).nullable();
            // The greys' tint: umber, neutral, blue or sage.
            table.string("tone").default("umber");
            // comfortable or compact.
            table.string("density").default("comfortable");
            table.integer("per_page").default(50);
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("panel_logos", |table| {
            table.id();
            table.string("content_type");
            // The image, base64.
            table.text("body");
            table.timestamps();
        })
        .await
}
