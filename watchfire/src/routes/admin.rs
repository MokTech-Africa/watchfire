//! The admin panel: a session, a CSRF token on every form, and an account
//! for each admin. Off until `admin:create` makes the first.

use laravel::prelude::*;

use crate::http::admin_access::{require_admin, require_panel};
use crate::http::handlers::admin::{
    self, account_password, activity, admins, archive, archive_codes, archive_emptyings, archive_restorations,
    certificates, held_removal_restorations, held_removals, logo, removal_acceptances, removal_rejections, sessions,
    settings, syncs, verifications,
};
use crate::http::limits;

pub fn routes(route: &mut Router) {
    route.middleware(require_panel).group(|route| {
        route.get("/admin/login", sessions::create).middleware(limits::pages());
        route.get("/admin/logo", logo::show).middleware(limits::pages());
        route
            .post("/admin/login", sessions::store)
            .middleware(limits::sign_in());
    });

    route
        .middleware(require_admin)
        .middleware(limits::admin())
        .group(|route| {
            route.post("/admin/logout", sessions::destroy);
            route.get("/admin", admin::overview);
            route.get("/admin/syncs", syncs::index);
            route.post("/admin/syncs", syncs::store);
            route.get("/admin/activity", activity::index);
            route.get("/admin/admins", admins::index);
            route.post("/admin/admins", admins::store);
            route.delete("/admin/admins/{admin}", admins::destroy);
            route.put("/admin/account/password", account_password::update);
            route.get("/admin/settings", settings::edit);
            route.put("/admin/settings", settings::update);
            route.get("/admin/certificates", certificates::index);
            route.get("/admin/held-removals", held_removals::index);
            route.post(
                "/admin/held-removals/{held_removal}/restoration",
                held_removal_restorations::store,
            );
            route.post("/admin/removal-acceptances", removal_acceptances::store);
            route.post("/admin/removal-rejections", removal_rejections::store);
            route.post("/admin/verifications", verifications::store);
            route.get("/admin/archive", archive::index);
            route.post("/admin/archive/restorations", archive_restorations::store);
            route.post("/admin/archive/codes", archive_codes::store);
            route.delete("/admin/archive/codes", archive_codes::destroy);
            route.post("/admin/archive/emptyings", archive_emptyings::store);
        });
}
