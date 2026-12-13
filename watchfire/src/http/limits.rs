//! Every route is rate limited, per address: the pages are public.

use laravel::http::middleware::Throttle;

#[must_use]
pub fn pages() -> Throttle {
    Throttle::per_minute(120).bucket("pages")
}

/// Certigniter's webhooks: a burst when many certificates change at once.
#[must_use]
pub fn webhooks() -> Throttle {
    Throttle::per_minute(120).bucket("webhooks")
}

/// Signing in to the admin panel, per address: a password is guessed at.
#[must_use]
pub fn sign_in() -> Throttle {
    Throttle::per_minute(5).bucket("admin-sign-in")
}

/// The admin panel, per signed-in session's address.
#[must_use]
pub fn admin() -> Throttle {
    Throttle::per_minute(120).bucket("admin")
}

#[must_use]
pub fn file_checks() -> Throttle {
    Throttle::per_minute(30).bucket("file-checks")
}
