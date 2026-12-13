//! The panel's settings: how it looks, which is this organization's to
//! change, and how the server is set up, which is read from `.env`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::http::UploadedFile;
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde_json::json;

use super::{back, organization_logo, page};
use crate::activity;
use crate::models::{Panel, PanelLogo};
use crate::sync::settings;

const PATH: &str = "/admin/settings";

pub async fn edit() -> laravel::Result<View> {
    let settings = settings();
    page(
        "admin.settings",
        json!({
            "uploaded": PanelLogo::current().await?.is_some(),
            "server": {
                "certigniter_url": settings.certigniter_url,
                "backup_id": settings.id,
                "api_key_set": settings.api_key.is_some_and(|key| !key.trim().is_empty()),
                "webhook_set": settings.webhook_secret.is_some_and(|secret| !secret.trim().is_empty()),
                "removal_percent": settings.removal_percent,
                "removal_limit": settings.removal_limit,
                "archive_owners": settings
                    .archive_owners
                    .iter()
                    .flat_map(|owners| owners.split(','))
                    .map(str::trim)
                    .filter(|owner| !owner.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            },
        }),
    )
    .await
}

#[laravel::input]
#[validate(anyone)]
pub struct Appearance {
    #[validate(max_length(60))]
    title: Option<String>,
    #[validate(required, one_of("mark", "organization", "upload"))]
    logo: String,
    #[validate(mimes("image/png", "image/jpeg", "image/webp"), max_kilobytes(512))]
    logo_file: Option<UploadedFile>,
    #[validate(required, one_of("top", "side"))]
    navigation: String,
    #[validate(required, one_of("yes", "no"))]
    pinned: String,
    #[validate(required, one_of("light", "dark", "accent"))]
    bar: String,
    #[validate(required, one_of("light", "dark", "system"))]
    mode: String,
    /// Nothing for Certigniter's umber, `custom` for `accent_custom`, or a colour.
    #[validate(regex(r"\A(custom|#[0-9a-fA-F]{6})?\z"))]
    accent: Option<String>,
    #[validate(regex(r"\A#[0-9a-fA-F]{6}\z"))]
    accent_custom: Option<String>,
    #[validate(required, one_of("umber", "neutral", "blue", "sage"))]
    tone: String,
    #[validate(required, one_of("comfortable", "compact"))]
    density: String,
    #[validate(required, one_of("25", "50", "100"))]
    per_page: String,
}

pub async fn update(Valid(form): Valid<Appearance>) -> laravel::Result<Redirect> {
    let before = Panel::current().await?;
    let mut logo = form.logo;
    if let Some(file) = &form.logo_file {
        let content_type = file.content_type().unwrap_or("image/png").to_owned();
        PanelLogo::replace(&content_type, &STANDARD.encode(file.bytes().await?)).await?;
        // Whoever uploads a logo means it to be used.
        "upload".clone_into(&mut logo);
    }
    if logo == "upload" && PanelLogo::current().await?.is_none() {
        invalid!(logo_file => "Choose an image to upload: a PNG, JPEG or WebP of up to 512 KB.");
    }
    if logo == "organization" && organization_logo().await?.is_none() {
        invalid!(logo => "Certigniter has not sent a logo for this organization yet.");
    }
    let accent = match form.accent.as_deref() {
        Some("custom") => form.accent_custom,
        Some(colour) if !colour.is_empty() => Some(colour.to_owned()),
        _ => None,
    };

    let after = Panel {
        title: form.title.unwrap_or_default(),
        logo,
        navigation: form.navigation,
        pinned: form.pinned == "yes",
        bar: form.bar,
        mode: form.mode,
        accent: accent.map(|accent| accent.to_ascii_lowercase()),
        tone: form.tone,
        density: form.density,
        per_page: form.per_page.parse().unwrap_or(50),
        ..Panel::default()
    };
    after.save().await?;

    let mut changed = changes(&before, &after);
    if form.logo_file.is_some() {
        changed.push("logo_file");
    }
    if !changed.is_empty() {
        activity::record("settings.updated", None, json!({ "changed": changed })).await?;
    }
    Ok(back(PATH, "success", "Settings saved."))
}

/// The settings `after` changes, by name.
fn changes(before: &Panel, after: &Panel) -> Vec<&'static str> {
    let unnamed = Panel::default().title;
    let title = |panel: &Panel| match panel.title.trim() {
        "" => unnamed.clone(),
        title => title.to_owned(),
    };
    [
        ("title", title(before) != title(after)),
        ("logo", before.logo != after.logo),
        ("navigation", before.navigation != after.navigation),
        ("pinned", before.pinned != after.pinned),
        ("bar", before.bar != after.bar),
        ("mode", before.mode != after.mode),
        ("accent", before.accent != after.accent),
        ("tone", before.tone != after.tone),
        ("density", before.density != after.density),
        ("per_page", before.per_page != after.per_page),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}
