//! What a verifier sees while Certigniter is down: the same paths a
//! verification domain answers, from what the backup has checked and kept.

mod support;

use app::models::{Check, StoredRecord};
use app::sync::{self, Options};
use laravel::http::client::HttpFake;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use support::{Certigniter, app, file_sha256};

async fn synced(certigniter: &Certigniter) -> HttpFake {
    let http = certigniter.serve();
    sync::run(Options::default()).await.expect("the sync works");
    http
}

#[laravel::test(app = app)]
async fn a_certificate_page_shows_what_a_verifier_needs_and_how_fresh_it_is(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c1")
        .await
        .assert_ok()
        .assert_see("Wanjiru Kamau")
        .assert_see("Data Science")
        .assert_see("AC-c1")
        .assert_see("Valid")
        .assert_see("Served from Acme Academy")
        .assert_see("Last updated")
        .assert_header_contains("cache-control", "no-cache");
}

#[laravel::test(app = app)]
async fn a_revoked_certificate_says_so_with_its_reason(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau").revoke("c1");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c1")
        .await
        .assert_ok()
        .assert_see("Revoked on")
        .assert_see(r#"<time datetime="2026-12-05T09:00:00Z">5 December 2026</time>"#)
        .assert_see("Issued in error");
}

#[laravel::test(app = app)]
async fn expiry_is_read_from_this_servers_own_clock(app: Application) {
    let certigniter = Certigniter::new();
    certigniter
        .issue_until("old", "Expired Person", "2020-01-01T00:00:00Z")
        .issue_until("new", "Current Person", "2099-01-01T00:00:00Z");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/old")
        .await
        .assert_see("Expired on")
        .assert_see(r#"<time datetime="2020-01-01T00:00:00Z">1 January 2020</time>"#);
    app.get("/verified-certificates/new").await.assert_see("Valid");
}

#[laravel::test(app = app)]
async fn what_a_name_holds_is_never_run_as_markup(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "<script>alert(1)</script>");
    let _http = synced(&certigniter).await;

    let page = app.get("/verified-certificates/c1").await;

    page.assert_ok().assert_see("&lt;script&gt;alert(1)&lt;/script&gt;");
    assert!(!page.text().contains("<script>alert(1)"));
}

#[laravel::test(app = app)]
async fn a_certificate_this_backup_does_not_serve_is_not_found(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").erase("c2");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c2").await.assert_not_found();
    app.get("/verified-certificates/nobody").await.assert_not_found();
    app.get(format!("/verified-certificates/{}", "x".repeat(200)))
        .await
        .assert_not_found();
    app.get("/verified-certificates/c2/proof").await.assert_not_found();
}

#[laravel::test(app = app)]
async fn the_pdf_returns_with_certigniter_and_the_page_points_to_the_file_check(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c1/pdf")
        .await
        .assert_status(503)
        .assert_header_present("retry-after")
        .assert_see("returns with Certigniter")
        .assert_see("/verification");
}

#[laravel::test(app = app)]
async fn the_credential_and_the_proof_are_served_as_certigniter_gave_them(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue_badge("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;

    let credential = app.get("/verified-certificates/c1/credential").await;
    credential.assert_ok().assert_header("content-type", "application/vc");
    let document: Value = serde_json::from_str(&credential.text()).unwrap();
    assert_eq!(document["id"], "https://acme.test/verified-certificates/c1");
    assert_eq!(document["proof"]["cryptosuite"], "eddsa-rdfc-2022");

    app.get("/verified-certificates/c1/proof")
        .await
        .assert_ok()
        .assert_json(json!({
            "certificate": "c1",
            "algorithm": "certigniter-merkle-v1",
            "file": { "sha256": file_sha256("c1") },
            "anchor": { "ledger_index": 105 },
        }));
}

#[laravel::test(app = app)]
async fn the_badge_is_its_achievements_image_with_the_credential_baked_in(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue_badge("c1", "Wanjiru Kamau").issue("c2", "No Badge");
    let _http = synced(&certigniter).await;
    let jwt = StoredRecord::certificate("c1").await?.unwrap().payload["credential"]
        .as_str()
        .unwrap()
        .to_owned();

    let badge = app.get("/verified-certificates/c1/badge").await;
    badge.assert_ok().assert_header("content-type", "image/png");
    // Baked as an uncompressed text chunk, so the credential is there as written.
    assert!(badge.text().contains("openbadgecredential"));
    assert!(badge.text().contains(&jwt));
    app.get("/verified-certificates/c1")
        .await
        .assert_see("/verified-certificates/c1/badge");

    app.get("/verified-certificates/c2/badge").await.assert_not_found();
    app.get("/verified-certificates/c2/credential").await.assert_not_found();
    app.get("/verified-certificates/c2")
        .await
        .assert_dont_see("/verified-certificates/c2/badge");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_badge_is_checked_in_either_form_and_says_where_its_certificate_stands(
    app: Application,
) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue_badge("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;
    let record = StoredRecord::certificate("c1").await?.unwrap();
    let jwt = record.payload["credential"].as_str().unwrap().to_owned();
    let document = record.payload["credential_document"].to_string();

    for credential in [&jwt, &document] {
        app.post("/badge-checks")
            .json(json!({ "credential": credential }))
            .await
            .assert_ok()
            .assert_json(json!({ "result": "valid", "certificate": "c1", "page": "/verified-certificates/c1" }));
    }

    // Changed by a byte, or signed by someone else, it isn't the badge.
    let mut altered: Value = serde_json::from_str(&document).unwrap();
    altered["credentialSubject"]["achievement"]["name"] = json!("Brain Surgery");
    let tampered_jwt = format!("{jwt}x");
    for credential in [altered.to_string(), tampered_jwt, "not a badge".to_owned()] {
        app.post("/badge-checks")
            .json(json!({ "credential": credential }))
            .await
            .assert_ok()
            .assert_json(json!({ "result": "not_found" }));
    }

    app.post("/badge-checks").json(json!({})).await.assert_unprocessable();

    certigniter.revoke("c1");
    sync::run(Options::default()).await.expect("the sync works");
    app.post("/badge-checks")
        .json(json!({ "credential": jwt }))
        .await
        .assert_json(json!({ "result": "revoked" }));
    Ok(())
}

#[laravel::test(app = app)]
async fn a_replaced_certificate_points_to_the_one_that_took_its_place(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c2", "Wanjiru Kamau");
    certigniter.other(
        "certificate",
        "c1",
        json!({
            "status": "revoked",
            "name": "Wanjiru Kamau",
            "revoked_at": "2026-12-05T09:00:00Z",
            "replaced": true,
            "replaced_by": "c2",
            "file": { "sha256": file_sha256("c1") },
        }),
    );
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c1")
        .await
        .assert_ok()
        .assert_see("Replaced")
        .assert_see("href=\"/verified-certificates/c2\"");
    app.post("/file-checks")
        .json(json!({ "sha256": file_sha256("c1") }))
        .await
        .assert_json(json!({ "result": "replaced" }));
}

#[laravel::test(app = app)]
async fn scans_and_checks_are_logged_and_sent_to_certigniter_after_a_sync(app: Application) -> laravel::Result<()> {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").revoke("c2");
    let http = synced(&certigniter).await;
    let browser = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)";

    // Counted, then sent on to the page, which counts as the same visit,
    // as does a reload.
    app.get("/verified-certificates/c1?via=qr")
        .header("user-agent", browser)
        .await
        .assert_redirect_to("/verified-certificates/c1");
    app.get("/verified-certificates/c1")
        .header("user-agent", browser)
        .await
        .assert_ok();
    app.get("/verified-certificates/c1")
        .header("user-agent", browser)
        .await
        .assert_ok();
    app.post("/file-checks")
        .header("user-agent", browser)
        .json(json!({ "sha256": file_sha256("c2") }))
        .await
        .assert_ok();
    // A link preview isn't a visitor.
    app.get("/verified-certificates/c2")
        .header("user-agent", "WhatsApp/2.23")
        .await
        .assert_ok();

    let kept: Vec<(String, String, String)> = Check::query()
        .order_by(Check::id.asc())
        .get()
        .await?
        .into_iter()
        .map(|check| (check.certificate, check.channel, check.result))
        .collect();
    assert_eq!(
        kept,
        [
            ("c1".to_owned(), "qr".to_owned(), "valid".to_owned()),
            ("c2".to_owned(), "file".to_owned(), "revoked".to_owned()),
        ]
    );

    let outcome = sync::run(Options::default()).await.expect("the sync works");

    assert_eq!(outcome.checks_sent, 2);
    http.assert_sent(|request| {
        request.url().ends_with("/api/v1/verification-events")
            && request
                .header("idempotency-key")
                .is_some_and(|key| key.starts_with("backup-checks-"))
            && request.data()["events"][0]["certificate"] == "c1"
            && request.data()["events"][0]["action"] == "viewed"
            && request.data()["events"][0]["channel"] == "qr"
            && request.data()["events"][1]["result"] == "revoked"
    });
    assert_eq!(Check::query().count().await?, 0, "Certigniter has them now");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_file_is_checked_by_its_hash_and_says_where_its_certificate_stands(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "One").issue("c2", "Two").revoke("c2");
    let _http = synced(&certigniter).await;

    app.post("/file-checks")
        .json(json!({ "sha256": file_sha256("c1") }))
        .await
        .assert_ok()
        .assert_json(json!({ "result": "valid", "certificate": "c1", "page": "/verified-certificates/c1" }));
    app.post("/file-checks")
        .json(json!({ "sha256": file_sha256("c2").to_uppercase() }))
        .await
        .assert_json(json!({ "result": "revoked", "certificate": "c2" }));
    app.post("/file-checks")
        .json(json!({ "sha256": "ab".repeat(32) }))
        .await
        .assert_ok()
        .assert_json(json!({ "result": "not_found" }));
}

#[laravel::test(app = app)]
async fn a_file_check_refuses_what_is_not_a_hash(app: Application) {
    app.post("/file-checks")
        .json(json!({ "sha256": "not a hash" }))
        .await
        .assert_unprocessable();
    app.post("/file-checks").json(json!({})).await.assert_unprocessable();
}

#[laravel::test(app = app)]
async fn the_lookup_page_hashes_the_file_in_the_browser(app: Application) {
    app.get("/verification")
        .await
        .assert_ok()
        .assert_see("Drop the certificate PDF here")
        .assert_see("data-dropzone")
        .assert_see("is not sent anywhere")
        .assert_see(r#"<script src="/verification.js" defer></script>"#);
    // The script sends the file's hash, never the file.
    app.get("/verification.js")
        .await
        .assert_ok()
        .assert_see("crypto.subtle.digest")
        .assert_see("JSON.stringify({ sha256:");
}

#[laravel::test(app = app)]
async fn a_certificate_is_looked_up_by_its_id(app: Application) {
    let certigniter = Certigniter::new();
    certigniter
        .issue("c1", "Wanjiru Kamau")
        .issue("c2", "Otieno Odhiambo")
        .delete("c2");
    let _http = synced(&certigniter).await;

    app.get("/verification?certificate=c1")
        .await
        .assert_redirect_to("/verified-certificates/c1");
    app.get("/verification?certificate=%20c1%20")
        .await
        .assert_redirect_to("/verified-certificates/c1");
    // One that was never issued and one that is archived read the same.
    for id in ["nobody", "c2"] {
        app.get(format!("/verification?certificate={id}"))
            .await
            .assert_ok()
            .assert_see("No certificate with that ID is served here")
            .assert_see(&format!(r#"value="{id}""#));
    }
    app.get("/verification?certificate=%3Cscript%3E")
        .await
        .assert_ok()
        .assert_see("&lt;script&gt;")
        .assert_dont_see("<script>\"");
    // Longer than any ID: nothing is looked up.
    app.get(format!("/verification?certificate={}", "c".repeat(65)))
        .await
        .assert_ok()
        .assert_dont_see("No certificate with that ID");
}

#[laravel::test(app = app)]
async fn documents_are_served_exactly_as_signed(app: Application) {
    let certigniter = Certigniter::new();
    let did = "{\"id\": \"did:web:credentials.acme.test\",  \"verificationMethod\":[]}";
    certigniter.document("/.well-known/did.json", "application/did+json", did);
    let _http = synced(&certigniter).await;

    let response = app.get("/.well-known/did.json").await;

    response
        .assert_ok()
        .assert_header_contains("content-type", "application/did+json")
        .assert_header("access-control-allow-origin", "*")
        .assert_header_contains("content-security-policy", "sandbox")
        .assert_header("x-content-type-options", "nosniff");
    assert_eq!(response.text(), did);
    app.get("/.well-known/other.json").await.assert_not_found();
}

#[laravel::test(app = app)]
async fn a_did_is_found_however_its_path_is_encoded(app: Application) {
    let certigniter = Certigniter::new();
    let did = "{\"id\": \"did:web:acme.test%3A8443:issuers:01J\"}";
    certigniter.document(
        "/dids/did:web:acme.test%3A8443:issuers:01J",
        "application/did+ld+json",
        did,
    );
    let _http = synced(&certigniter).await;

    let encoded = app.get("/dids/did%3Aweb%3Aacme.test%253A8443%3Aissuers%3A01J").await;
    encoded.assert_ok();
    assert_eq!(encoded.text(), did);
}

#[laravel::test(app = app)]
async fn the_revocation_registry_is_served_from_its_entries_and_still_checks(app: Application) {
    use ledger::registry::{self, RegistryEntry, RegistryStatus};

    let certigniter = Certigniter::new();
    let path = "/issuers/01JREG/revocation-registry";
    certigniter.other(
        "registry",
        "registry",
        json!({
            "path": path, "type": registry::TYPE, "registry_version": 1, "algorithm": registry::ALGORITHM,
            "issuer": { "name": "Acme Academy" }, "registry": format!("https://certigniter.test{path}"),
            "per_page": 2, "how_to_verify": ["Recompute the chain."],
        }),
    );
    // Three entries, chained as Certigniter chains them.
    let mut previous = "0".repeat(64);
    for sequence in 1..=3_i64 {
        let key = registry::status_key(&file_sha256(&format!("file-{sequence}"))).unwrap();
        let at = "2026-12-05T09:00:00Z".parse().unwrap();
        let hash = registry::entry_hash(&previous, sequence, &key, RegistryStatus::Revoked, at).unwrap();
        certigniter.other(
            "registry_entry",
            &format!("registry_entry:{sequence:020}"),
            json!({ "sequence": sequence, "key": key, "status": "revoked", "at": "2026-12-05T09:00:00Z", "hash": hash }),
        );
        previous = hash;
    }
    certigniter.other(
        "checkpoint",
        &format!("checkpoint:{:020}", 2),
        json!({ "sequence": 2, "hash": "ab", "proof": [], "root": "cd", "transaction": "EF" }),
    );
    let _http = synced(&certigniter).await;

    let first = app.get(path).await;
    first.assert_ok().assert_header("access-control-allow-origin", "*");
    let first = first.json();
    assert_eq!(first["issuer"]["name"], "Acme Academy");
    assert_eq!(first["head"]["sequence"], 3);
    assert_eq!(first["head"]["hash"], json!(previous));
    assert_eq!(first["checkpoints"][0]["sequence"], 2);
    assert_eq!(first["data"].as_array().unwrap().len(), 2);
    assert_eq!(first["links"]["next"], format!("{path}?cursor=2"));
    let second = app.get(first["links"]["next"].as_str().unwrap()).await.json();
    assert_eq!(second["links"]["next"], serde_json::Value::Null);

    let entries: Vec<RegistryEntry> = first["data"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["data"].as_array().unwrap())
        .map(|entry| RegistryEntry {
            sequence: entry["sequence"].as_i64().unwrap(),
            key: entry["key"].as_str().unwrap().to_owned(),
            status: entry["status"].as_str().unwrap().parse().unwrap(),
            at: entry["at"].as_str().unwrap().parse().unwrap(),
            hash: entry["hash"].as_str().unwrap().to_owned(),
        })
        .collect();
    assert_eq!(entries.len(), 3);
    assert_eq!(registry::verify(&entries), Ok(()), "the chain a verifier checks holds");

    app.get("/issuers/SOMEONE-ELSE/revocation-registry")
        .await
        .assert_not_found();
}

#[laravel::test(app = app)]
async fn the_pages_show_the_organization_with_its_logo(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.other(
        "organization",
        "organization",
        json!({ "name": "Acme <Academy>", "logo": { "path": "/email-logos/ab12.png", "width": 240, "height": 60 } }),
    );
    certigniter.image("/email-logos/ab12.png", "iVBORwA=");
    let _http = synced(&certigniter).await;

    app.get("/verification")
        .await
        .assert_ok()
        .assert_see(r#"<img src="/email-logos/ab12.png" alt="Acme &lt;Academy&gt;" width="240" height="60""#)
        .assert_see("Served from Acme &lt;Academy&gt;\u{2019}s backup");
    app.get("/email-logos/ab12.png")
        .await
        .assert_ok()
        .assert_header("content-type", "image/png");
}

#[laravel::test(app = app)]
async fn an_image_is_served_as_its_bytes(app: Application) {
    let certigniter = Certigniter::new();
    // "PNG" and a zero byte: not text.
    certigniter.image("/achievements/01J/image", "iVBORwA=");
    let _http = synced(&certigniter).await;

    let response = app.get("/achievements/01J/image").await;

    // Five bytes, not the eight characters of the base64.
    response
        .assert_ok()
        .assert_header("content-type", "image/png")
        .assert_header("content-length", "5");
    assert_eq!(response.text(), String::from_utf8_lossy(&[0x89, b'P', b'N', b'G', 0]));
}

#[laravel::test(app = app)]
async fn the_home_page_leads_to_the_lookup(app: Application) {
    app.get("/").await.assert_redirect_to("/verification");
}

#[laravel::test(app = app)]
async fn a_revocation_shows_at_once_after_the_sync_that_brought_it(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;
    app.get("/verified-certificates/c1").await.assert_see("Valid");

    certigniter.revoke("c1");
    sync::run(Options::default()).await.unwrap();

    app.get("/verified-certificates/c1").await.assert_see("Revoked on");
}

#[laravel::test(app = app)]
async fn a_certificate_is_found_by_its_id_exactly(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;

    app.get("/verified-certificates/c1").await.assert_ok();
    // Whatever the database makes of letters' case...
    app.get("/verified-certificates/C1").await.assert_not_found();
    app.get("/verification?certificate=C1")
        .await
        .assert_ok()
        .assert_dont_see("Wanjiru Kamau");
}

#[laravel::test(app = app)]
async fn pages_let_a_browser_run_only_their_own_scripts(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("c1", "Wanjiru Kamau");
    let _http = synced(&certigniter).await;

    for path in [
        "/verified-certificates/c1",
        "/verification",
        "/verified-certificates/unknown",
    ] {
        app.get(path)
            .await
            .assert_header_contains("content-security-policy", "default-src 'none'; script-src 'self'")
            .assert_header_contains("content-security-policy", "frame-ancestors 'none'")
            .assert_header("referrer-policy", "same-origin")
            .assert_header("x-content-type-options", "nosniff");
    }
}

#[laravel::test(app = app)]
async fn every_route_is_rate_limited(app: Application) {
    for _ in 0..30 {
        app.post("/file-checks")
            .json(json!({ "sha256": "ab".repeat(32) }))
            .await
            .assert_ok();
    }

    app.post("/file-checks")
        .json(json!({ "sha256": "ab".repeat(32) }))
        .await
        .assert_too_many_requests();
}
