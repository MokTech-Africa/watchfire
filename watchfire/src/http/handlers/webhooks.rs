//! Certigniter's webhooks, when an endpoint at Certigniter points here: a
//! change happened, so sync now rather than at the next minute. A webhook
//! says only that something changed; what changed is read from the feed,
//! with every check, as any sync reads it. So a forged or replayed webhook
//! can at worst start a sync, and the signature keeps even that to
//! Certigniter.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::prelude::*;
use sha2::Sha256;

use crate::sync::{self, Options, settings};

/// How far a delivery's timestamp may be from now, either way.
const TOLERANCE_SECONDS: i64 = 300;

/// The shortest signing key Standard Webhooks allows, in bytes. A shorter
/// one (a secret cut short, or only `whsec_`) is no secret at all.
const SHORTEST_KEY: usize = 24;

pub async fn store(request: Request) -> laravel::Result<Response> {
    let Some(secret) = settings().webhook_secret.filter(|secret| !secret.trim().is_empty()) else {
        laravel::abort!(404);
    };
    let header = |name: &str| request.header(name).unwrap_or_default().to_owned();
    let body = request.content().cloned().unwrap_or_default();
    let now = laravel::now().timestamp().as_second();
    if !signed(
        &secret,
        &header("webhook-id"),
        &header("webhook-timestamp"),
        &header("webhook-signature"),
        &body,
        now,
    ) {
        laravel::abort!(401, "The webhook's signature doesn't check out.");
    }
    laravel::task::spawn(async {
        if let Err(error) = sync::run(Options::default()).await {
            tracing::warn!(%error, "a sync a webhook started failed; the schedule's next one tries again");
        }
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

/// Whether one of `signatures` is Standard Webhooks' `v1` HMAC-SHA256 of
/// `{id}.{timestamp}.{body}` under the secret, sent within the tolerance.
fn signed(secret: &str, id: &str, timestamp: &str, signatures: &str, body: &[u8], now: i64) -> bool {
    let Ok(sent) = timestamp.trim().parse::<i64>() else {
        return false;
    };
    if id.is_empty() || (now - sent).abs() > TOLERANCE_SECONDS {
        return false;
    }
    let Ok(key) = STANDARD.decode(secret.trim().strip_prefix("whsec_").unwrap_or(secret.trim())) else {
        return false;
    };
    if key.len() < SHORTEST_KEY {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return false;
    };
    mac.update(format!("{id}.{sent}.").as_bytes());
    mac.update(body);
    signatures
        .split_whitespace()
        .filter_map(|signature| signature.strip_prefix("v1,"))
        .filter_map(|encoded| STANDARD.decode(encoded).ok())
        .any(|signature| mac.clone().verify_slice(&signature).is_ok())
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    use super::signed;

    fn signature(key: &[u8], id: &str, at: i64, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(format!("{id}.{at}.").as_bytes());
        mac.update(body);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn a_secret_too_short_to_be_one_signs_nothing() {
        let (id, at, body) = ("msg_1", 1_800_000_000, b"{}".as_slice());

        for key in [b"".as_slice(), b"short".as_slice()] {
            let secret = format!("whsec_{}", STANDARD.encode(key));
            let sent = signature(key, id, at, body);
            assert!(!signed(&secret, id, &at.to_string(), &sent, body, at));
        }

        let key = [7_u8; 24];
        let secret = format!("whsec_{}", STANDARD.encode(key));
        let sent = signature(&key, id, at, body);
        assert!(signed(&secret, id, &at.to_string(), &sent, body, at));
        assert!(!signed(&secret, id, &at.to_string(), &sent, b"{ }", at));
    }
}
