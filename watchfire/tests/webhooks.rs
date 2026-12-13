//! Certigniter's webhooks: a signed one starts a sync at once, anything
//! else is refused, and a sync a webhook starts beside the schedule's
//! leaves the copy as one sync would.

mod support;

use std::time::Duration;

use app::models::SyncState;
use app::sync::{self, Options};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::Sha256;
use support::{Certigniter, WEBHOOK_SECRET, app};

/// A delivery as Certigniter signs it, sent `age` seconds ago.
fn signed(body: &str, age: i64) -> (String, String, String) {
    let id = "msg_01JTEST".to_owned();
    let timestamp = (laravel::now().timestamp().as_second() - age).to_string();
    let key = STANDARD.decode(WEBHOOK_SECRET.trim_start_matches("whsec_")).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
    (
        id,
        timestamp,
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes())),
    )
}

async fn deliver(app: &Application, body: &str, (id, timestamp, signature): (String, String, String)) -> TestResponse {
    app.post("/webhooks/certigniter")
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", timestamp)
        .header("webhook-signature", signature)
        .body(body.to_owned())
        .await
}

#[laravel::test(app = app)]
async fn a_signed_webhook_starts_a_sync_at_once(app: Application) {
    let certigniter = Certigniter::new();
    certigniter.issue("AC-1", "Ada Lovelace");
    let _http = certigniter.serve();
    let body = json!({ "type": "certificate.issued", "data": { "certificate": "AC-1" } }).to_string();

    deliver(&app, &body, signed(&body, 0)).await.assert_status(202);

    // The sync runs beside the answer; give it a moment.
    let mut synced = None;
    for _ in 0..50 {
        synced = SyncState::current().await.unwrap();
        if synced.as_ref().is_some_and(|state| state.cursor == 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(synced.map(|state| state.cursor), Some(1));
}

#[laravel::test(app = app)]
async fn an_unsigned_or_stale_webhook_is_refused(app: Application) {
    let body = r#"{"type":"certificate.revoked"}"#;
    let (id, timestamp, _) = signed(body, 0);

    deliver(&app, body, (id.clone(), timestamp.clone(), "v1,Zm9yZ2Vk".to_owned()))
        .await
        .assert_unauthorized();
    deliver(&app, body, signed(body, 600)).await.assert_unauthorized();
    let (_, _, signature) = signed(body, 0);
    deliver(&app, r#"{"type":"something else"}"#, (id, timestamp, signature))
        .await
        .assert_unauthorized();
    assert!(SyncState::current().await.unwrap().is_none(), "nothing was synced");
}

#[laravel::test(app = app)]
async fn two_syncs_at_once_leave_the_copy_as_one_would(_app: Application) {
    let certigniter = Certigniter::new();
    for index in 1..=6 {
        certigniter.issue(&format!("AC-{index}"), "Ada Lovelace");
    }
    let _http = certigniter.serve();
    sync::run(Options::default()).await.unwrap();
    for index in 7..=12 {
        certigniter.issue(&format!("AC-{index}"), "Grace Hopper");
    }
    certigniter.page_size(2);

    let (first, second) = tokio::join!(sync::run(Options::default()), sync::run(Options::default()));
    assert!(first.is_ok() && second.is_ok(), "{first:?} {second:?}");
    sync::run(Options::default()).await.unwrap();

    let state = SyncState::current().await.unwrap().unwrap();
    assert_eq!((state.cursor, state.count), (12, 12));
    assert_eq!(u64::try_from(state.count).unwrap(), certigniter.live());
}
