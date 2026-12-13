use laravel::Application;
use laravel::foundation::ApplicationBuilder;

/// A fresh application for tests, on its own in-memory SQLite database (or
/// another database, see [`configure`]).
#[must_use]
pub fn create() -> Application {
    configure().create()
}

/// `WATCHFIRE_TEST_DATABASE_URL` runs the tests on PostgreSQL
/// (`postgres://…`) or MySQL (`mysql://…`) instead, each test thread in a
/// database of its own named after the one the address gives.
pub fn configure() -> ApplicationBuilder {
    let other = std::env::var("WATCHFIRE_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty());
    let (connection, url) = match other.as_deref() {
        Some(url) if url.starts_with("postgres") => ("postgres", url.to_owned()),
        Some(url) => ("mysql", url.to_owned()),
        None => ("sqlite", "sqlite::memory:".to_owned()),
    };
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", connection)
        .with_env("DATABASE_URL", url)
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            ("CACHE_STORE", "memory"),
            ("MAIL_MAILER", "log"),
            ("QUEUE_CONNECTION", "sync"),
            ("SESSION_DRIVER", "memory"),
        ])
        .refresh_database()
}
