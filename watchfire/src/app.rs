use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel::model;
use laravel::validation::PasswordRule;

use crate::config::Backup;
use crate::http::security;
use crate::models::Admin;
use crate::routes;

laravel::db::migrations!(fn migrations = "database/migrations");

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<Admin>>();
        })
        .with_services(|app| {
            // An admin can take the whole verification service down...
            app.instance(PasswordRule::min(crate::admins::MIN_PASSWORD));
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::admin::routes)
                .routes(routes::public::routes)
                .health("/up");
        })
        .with_middleware(|middleware, config| {
            // The verification domain is the organization's own, and the
            // standby hostname another: any host reaches the pages.
            middleware.trust_hosts(["*"]);
            let proxies = config.section::<Backup>().trusted_proxies.clone().unwrap_or_default();
            let proxies: Vec<&str> = proxies
                .split(',')
                .map(str::trim)
                .filter(|proxy| !proxy.is_empty())
                .collect();
            if !proxies.is_empty() {
                // A proxy mistyped would be a proxy not believed, or a stranger believed...
                middleware
                    .try_trust_proxies(proxies)
                    .expect("WATCHFIRE_TRUSTED_PROXIES must list IP addresses or networks, or be `*`");
            }
            middleware.append(security::harden);
        })
}

#[must_use]
pub fn create() -> Application {
    configure().create()
}
