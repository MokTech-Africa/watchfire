//! Everything a verifier can reach: the same paths a verification domain
//! answers at Certigniter, so a scanned QR code can't tell the difference.
//! No sessions and no sign-in: this server has nobody to sign in.

use laravel::prelude::*;

use crate::http::handlers::{
    badge_checks, certificate_badges, certificate_credentials, certificate_files, certificate_proofs, certificates,
    documents, file_checks, revocation_registries, verification, webhooks,
};
use crate::http::limits;

pub fn routes(route: &mut Router) {
    route
        .get("/verified-certificates/{certificate}", certificates::show)
        .middleware(limits::pages());
    route
        .get("/verified-certificates/{certificate}/pdf", certificate_files::show)
        .middleware(limits::pages());
    route
        .get("/verified-certificates/{certificate}/badge", certificate_badges::show)
        .middleware(limits::pages());
    route
        .get(
            "/verified-certificates/{certificate}/credential",
            certificate_credentials::show,
        )
        .middleware(limits::pages());
    route
        .get("/verified-certificates/{certificate}/proof", certificate_proofs::show)
        .middleware(limits::pages());
    route
        .get("/verification", verification::show)
        .middleware(limits::pages());
    route
        .post("/file-checks", file_checks::store)
        .middleware(limits::file_checks());
    route
        .post("/badge-checks", badge_checks::store)
        .middleware(limits::file_checks());
    route
        .get("/issuers/{issuer}/revocation-registry", revocation_registries::show)
        .middleware(limits::pages());
    route
        .post("/webhooks/certigniter", webhooks::store)
        .middleware(limits::webhooks());
    route.fallback(documents::show).middleware(limits::pages());
}
