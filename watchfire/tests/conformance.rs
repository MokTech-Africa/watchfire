//! The drill and the conformance checker: a server is walked path by path
//! and each answer compared with what Certigniter signed. The server walked
//! here answers as this backup does, path for path, captured from the app.

mod support;

use std::collections::HashMap;
use std::sync::Arc;

use app::models::StoredRecord;
use app::sync::{self, Options};
use laravel::http::client::{self, HttpFake, Request};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use support::{Certigniter, app, file_sha256};

const STANDBY: &str = "https://backup.credentials.acme.test";

type Answers = HashMap<String, (u16, String, Vec<u8>)>;

/// What this backup answers on every path the walk visits, as a server at
/// [`STANDBY`] would.
async fn answers(app: &Application) -> laravel::Result<Answers> {
    let mut answers = Answers::new();
    let mut page = |path: String, status: u16, content_type: &str, body: Vec<u8>| {
        answers.insert(path, (status, content_type.to_owned(), body));
    };
    page(
        "/verification".to_owned(),
        200,
        "text/html",
        app.get("/verification").await.text().into_bytes(),
    );
    for record in StoredRecord::query().get().await? {
        match record.kind.as_str() {
            "certificate" => {
                let base = format!("/verified-certificates/{}", record.subject);
                page(base.clone(), 200, "text/html", app.get(&base).await.text().into_bytes());
                page(format!("{base}/pdf"), 503, "text/html", Vec::new());
                page(
                    format!("{base}/proof"),
                    200,
                    "application/json",
                    app.get(format!("{base}/proof")).await.text().into_bytes(),
                );
                if record.payload.get("credential_document").is_some() {
                    page(
                        format!("{base}/credential"),
                        200,
                        "application/vc",
                        app.get(format!("{base}/credential")).await.text().into_bytes(),
                    );
                }
                if let Some(png) = app::badges::baked(&record).await? {
                    page(format!("{base}/badge"), 200, "image/png", png);
                }
            }
            "document" => {
                let body = app.get(&record.subject).await;
                let content_type = record.payload["content_type"].as_str().unwrap().to_owned();
                let bytes = if content_type.starts_with("image/") {
                    support::badge_png()
                } else {
                    body.text().into_bytes()
                };
                page(record.subject.clone(), 200, &content_type, bytes);
            }
            _ => {}
        }
    }
    Ok(answers)
}

/// A server at [`STANDBY`] giving `answers`, and answering the checks as
/// this backup does, with `checked` saying where a file's certificate stands.
fn standby(fake: HttpFake, answers: Answers, checked: HashMap<String, Value>) -> HttpFake {
    let (answers, checked) = (Arc::new(answers), Arc::new(checked));
    fake.with("backup.credentials.acme.test/*", move |request: &Request| {
        let path = request.url().trim_start_matches(STANDBY).to_owned();
        if path == "/file-checks" || path == "/badge-checks" {
            let data = request.data();
            let key = data["sha256"]
                .as_str()
                .or_else(|| data["credential"].as_str())
                .unwrap_or_default();
            return client::response().json(checked.get(key).cloned().unwrap_or(json!({ "result": "not_found" })));
        }
        match answers.get(&path) {
            Some((status, content_type, body)) => {
                let response = client::response()
                    .status(*status)
                    .header("content-type", content_type.as_str())
                    .body(body.clone());
                if *status == 503 {
                    response.header("retry-after", "3600")
                } else {
                    response
                }
            }
            None => client::response().status(404),
        }
    })
}

/// What the checks answer at this backup, by file hash and credential.
async fn checks(app: &Application) -> laravel::Result<HashMap<String, Value>> {
    let mut checked = HashMap::new();
    for record in StoredRecord::query()
        .filter(StoredRecord::kind.eq("certificate"))
        .get()
        .await?
    {
        if let Some(sha256) = &record.file_sha256 {
            let answer = app.post("/file-checks").json(json!({ "sha256": sha256 })).await.json();
            checked.insert(sha256.clone(), answer);
        }
        if let Some(credential) = record.payload.get("credential").and_then(Value::as_str) {
            let answer = app
                .post("/badge-checks")
                .json(json!({ "credential": credential }))
                .await
                .json();
            checked.insert(credential.to_owned(), answer);
        }
    }
    Ok(checked)
}

fn certigniter() -> Certigniter {
    let certigniter = Certigniter::new();
    certigniter
        .issue_badge("c1", "Wanjiru Kamau")
        .issue("c2", "Otieno Odhiambo")
        .revoke("c2")
        .document(
            "/issuers/acme/did.json",
            "application/did+json",
            r#"{"id":"did:web:acme.test:issuers:acme"}"#,
        );
    certigniter
}

#[laravel::test(app = app)]
async fn a_drill_walks_the_standby_hostname_and_passes_a_server_that_answers_as_it_must(
    app: Application,
) -> laravel::Result<()> {
    let certigniter = certigniter();
    let http = certigniter.serve();
    sync::run(Options::default()).await.expect("the sync works");
    let (answers, checked) = (answers(&app).await?, checks(&app).await?);
    drop(http);
    let _standby = standby(client::fake(), answers, checked);

    app.command("backup:drill")
        .await
        .assert_successful()
        .assert_output_contains("Walking https://backup.credentials.acme.test for 2 certificate(s)")
        .assert_error_output_contains("answers are what they must be");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_drill_names_every_answer_that_is_wrong(app: Application) -> laravel::Result<()> {
    let certigniter = certigniter();
    let http = certigniter.serve();
    sync::run(Options::default()).await.expect("the sync works");
    let (mut answers, mut checked) = (answers(&app).await?, checks(&app).await?);
    drop(http);
    // A server that missed the revocation, altered a DID document and
    // serves the PDF path as a page.
    checked.insert(file_sha256("c2"), json!({ "result": "valid", "certificate": "c2" }));
    answers.get_mut("/issuers/acme/did.json").unwrap().2 = br#"{"id":"did:web:evil.test"}"#.to_vec();
    answers.get_mut("/verified-certificates/c1/pdf").unwrap().0 = 200;
    let _standby = standby(client::fake(), answers, checked);

    let command = app.command(&format!("backup:drill --url {STANDBY}")).await;

    command.assert_exit_code(1);
    command.assert_error_output_contains("/file-checks (c2): says \"valid\" where the certificate is revoked");
    command.assert_error_output_contains("/issuers/acme/did.json: not byte for byte what Certigniter signed");
    command.assert_error_output_contains("/verified-certificates/c1/pdf: answered 200, not 503");
    command.assert_error_output_contains("3 of ");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_drill_needs_an_address_and_a_copy(app: Application) {
    let _http = Certigniter::new().serve();
    app.command("backup:drill")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("sync first");
}

#[laravel::test(app = app)]
async fn the_conformance_checker_compares_any_server_with_a_fresh_export(app: Application) -> laravel::Result<()> {
    let certigniter = certigniter();
    let http = certigniter.serve();
    sync::run(Options::default()).await.expect("the sync works");
    let (answers, checked) = (answers(&app).await?, checks(&app).await?);
    drop(http);
    // Certigniter has issued one more since: a server that hasn't synced it
    // doesn't conform.
    certigniter.issue("c3", "Achieng Otieno");
    let _both = standby(certigniter.serve(), answers, checked);

    let command = app.command(&format!("backup:conformance --server {STANDBY}")).await;

    command.assert_exit_code(1);
    command.assert_output_contains("Walking https://backup.credentials.acme.test for 3 certificate(s)");
    command.assert_error_output_contains("/verified-certificates/c3: answered 404, not 200");
    Ok(())
}
