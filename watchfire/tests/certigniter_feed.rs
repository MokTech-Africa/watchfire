//! Watchfire against what Certigniter really sends. Certigniter's own tests
//! record what its API answers through a certificate's life, into
//! `certigniter-feed.json` in Cargo's temporary folder, and this serves that
//! recording to the sync. Where there is none (outside the Certigniter
//! repository, or before its tests have run) this test says so and passes,
//! unless `WATCHFIRE_REQUIRE_RECORDING` is set, as Certigniter's CI sets it.

mod support;

use std::path::Path;

use app::models::{ArchivedRecord, StoredRecord, SyncState};
use app::sync::{self, Options};
use laravel::http::client::{self, HttpFake, Request};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use support::app;

fn recording() -> Option<Value> {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("certigniter-feed.json");
    match std::fs::read(&path) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes).expect("the recording is JSON")),
        Err(_) if std::env::var_os("WATCHFIRE_REQUIRE_RECORDING").is_none() => {
            eprintln!(
                "No recording at {}: Certigniter's tests make one (`cargo test --test backups`).",
                path.display()
            );
            None
        }
        Err(error) => panic!("no recording at {}: {error}", path.display()),
    }
}

/// Answers as Certigniter answered in one stage of the recording. Links are
/// moved to this backup's test address, as they name the host the
/// recording was made on.
fn serve(stage: &Value) -> HttpFake {
    let (jwks, pages) = (stage["jwks"].clone(), stage["pages"].clone());
    let mut export = stage["export"]["status"].clone();
    let parts: Vec<Vec<u8>> = stage["export"]["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|part| hex::decode(part.as_str().unwrap()).unwrap())
        .collect();
    if let Some(links) = export["manifest"]["parts"].as_array_mut() {
        for (index, part) in links.iter_mut().enumerate() {
            part["url"] = json!(format!("https://certigniter.test/recorded-parts/{index}"));
        }
    }
    client::fake()
        .with(
            "certigniter.test/.well-known/certigniter-export-keys",
            move |_: &Request| client::response().json(jwks.clone()),
        )
        .with(
            "certigniter.test/api/v1/verification-changes*",
            move |request: &Request| {
                let cursor = request
                    .url()
                    .split("cursor=")
                    .nth(1)
                    .and_then(|rest| rest.split('&').next())
                    .unwrap_or("0")
                    .to_owned();
                let page = pages
                    .get(&cursor)
                    .unwrap_or_else(|| panic!("Certigniter wasn't recorded answering cursor {cursor}"));
                client::response().json(page.clone())
            },
        )
        .with("certigniter.test/api/v1/verification-exports/*", move |_: &Request| {
            client::response().json(json!({ "data": export.clone() }))
        })
        .with(
            "certigniter.test/api/v1/verification-exports",
            client::response()
                .status(202)
                .header("Location", "/api/v1/verification-exports/recorded"),
        )
        .with("certigniter.test/recorded-parts/*", move |request: &Request| {
            let index: usize = request.url().rsplit('/').next().unwrap().parse().unwrap();
            client::response().body(parts[index].clone())
        })
        .with(
            "certigniter.test/api/v1/backups/*/position",
            client::response().status(204),
        )
}

async fn stored(subject: &str) -> Option<StoredRecord> {
    StoredRecord::query()
        .filter(StoredRecord::subject.eq(subject))
        .first()
        .await
        .unwrap()
}

#[laravel::test(app = app)]
async fn a_certificates_life_at_certigniter_is_kept_by_the_backup(app: Application) -> laravel::Result<()> {
    let Some(recording) = recording() else {
        return Ok(());
    };
    let id = |name: &str| recording["certificates"][name].as_str().unwrap().to_owned();
    let (ada, grace, alan, linus) = (id("ada"), id("grace"), id("alan"), id("linus"));

    // The first copy: the export, then the feed from where it was taken.
    {
        let _http = serve(&recording["first"]);
        let outcome = sync::run(Options::default()).await.expect("the first sync works");
        assert_eq!(outcome.mode, "export");
    }
    assert_eq!(stored(&ada).await.unwrap().status.as_deref(), Some("issued"));
    assert_eq!(stored(&grace).await.unwrap().status.as_deref(), Some("revoked"));
    assert!(
        stored(&alan).await.is_none(),
        "erased before the backup, so never copied"
    );

    // The next: a new certificate, a correction changed again before this
    // sync, and the program renamed.
    let second = {
        let mut stage = recording["second"].clone();
        stage["jwks"] = recording["first"]["jwks"].clone();
        stage
    };
    {
        let _http = serve(&second);
        let outcome = sync::run(Options::default()).await.expect("the second sync works");
        assert_eq!((outcome.mode, outcome.entries), ("feed", 6));
    }

    let kept = stored(&ada).await.unwrap();
    assert_eq!(kept.status.as_deref(), Some("revoked"));
    assert_eq!(kept.payload["name"], "Ada King");
    for subject in [&ada, &grace, &linus] {
        assert_eq!(stored(subject).await.unwrap().payload["program"], "Rust in Practice");
    }
    let archived = ArchivedRecord::query().get().await?;
    assert_eq!(archived.len(), 1);
    assert_eq!(
        (
            archived[0].subject.as_str(),
            archived[0].cause.as_str(),
            archived[0].version
        ),
        (ada.as_str(), "corrected", 1),
        "the record before the correction is kept"
    );
    assert_eq!(archived[0].actor.as_deref(), Some("organization"));
    assert_eq!(SyncState::current().await?.unwrap().count, 3);

    app.command("backup:verify").await.assert_successful();
    app.get(format!("/verified-certificates/{ada}"))
        .await
        .assert_ok()
        .assert_see("Ada King")
        .assert_see("Rust in Practice")
        .assert_see("Revoked on");
    app.get(format!("/verified-certificates/{linus}"))
        .await
        .assert_ok()
        .assert_see("Linus Torvalds")
        .assert_see("Valid");
    app.get(format!("/verified-certificates/{alan}"))
        .await
        .assert_not_found();
    Ok(())
}
