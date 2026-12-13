use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel::prelude::*;

use crate::http::security::DOCUMENT_POLICY;
use crate::models::PanelLogo;

/// The logo uploaded for the panel. The sign-in page shows it, so it needs
/// no session; its address changes whenever the settings are saved.
pub async fn show() -> laravel::Result<Response> {
    let Some(logo) = PanelLogo::current().await? else {
        laravel::abort!(404);
    };
    let Ok(bytes) = STANDARD.decode(&logo.body) else {
        laravel::abort!(404);
    };
    Ok(bytes
        .into_response()
        .with_header("content-type", logo.content_type)
        .with_header("x-content-type-options", "nosniff")
        .with_header("content-security-policy", DOCUMENT_POLICY)
        .with_header("cache-control", "public, max-age=31536000, immutable"))
}
