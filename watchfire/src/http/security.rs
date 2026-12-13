//! What every answer tells the browser about how far to trust it. The
//! pages load their own stylesheet and scripts and nothing from anywhere
//! else, so that is all a browser is allowed to run on them: text that
//! slipped into a page as markup stays text.

use laravel::http::{Next, middleware};
use laravel::prelude::*;
use laravel::view;

/// A document is served exactly as Certigniter signed it, whatever its
/// type: opened on its own it runs nothing and reaches nothing.
pub const DOCUMENT_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

#[middleware]
pub async fn harden(request: Request, next: Next) -> Response {
    let secure = request.is_secure();
    // The framework's own error pages carry it on their inline script.
    let nonce = laravel::str::random(32);
    view::use_csp_nonce(&nonce);

    let mut response = next.run(request).await;
    let policy = format!(
        "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; \
         frame-ancestors 'none'"
    );
    let mut sent = vec![
        ("content-security-policy", policy.as_str()),
        ("referrer-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), geolocation=(), microphone=(), payment=()",
        ),
        ("cross-origin-opener-policy", "same-origin"),
    ];
    if secure {
        sent.push(("strict-transport-security", "max-age=31536000"));
    }
    for (name, value) in sent {
        if !response.headers().contains_key(name) {
            response = response.with_header(name, value);
        }
    }
    response
}
