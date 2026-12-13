//! Certigniter's backup API as a backup server calls it: the public routes
//! under `/api/v1` with a `backups` key, and the export keys' JWKS. Nothing
//! else, so a server built by anyone else could do the same.

use laravel::http::client::{self, Response};
use laravel::model::create;
use serde::de::DeserializeOwned;
use serde_json::json;
use verification_export::{Export, Keys, Page};

use crate::config::Backup;
use crate::models::Registration;
use crate::sync::Failure;

fn settings() -> Backup {
    laravel::config().section::<Backup>().clone()
}

/// Certigniter's address. The API key travels to it and the first export
/// keys come from it, so it is HTTPS, or this machine itself for a
/// Certigniter under development.
fn base() -> Result<String, Failure> {
    let base = settings().certigniter_url.trim().trim_end_matches('/').to_owned();
    if base.starts_with("https://") || is_this_machine(&base) {
        Ok(base)
    } else {
        Err(Failure::Insecure)
    }
}

fn is_this_machine(address: &str) -> bool {
    address.strip_prefix("http://").is_some_and(|rest| {
        let host = rest.split('/').next().unwrap_or_default();
        let host = match host.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|digit| digit.is_ascii_digit()) => host,
            _ => host,
        };
        matches!(host, "localhost" | "127.0.0.1" | "[::1]")
    })
}

fn url(path: &str) -> Result<String, Failure> {
    Ok(format!("{}{path}", base()?))
}

/// `address` when it is at Certigniter itself. An answer that names another
/// host is refused: the API key is sent to no one else.
fn at_certigniter(address: &str) -> Result<String, Failure> {
    within(&base()?, address).ok_or_else(|| Failure::Certigniter("it named an address that is not its own".to_owned()))
}

/// `address` in full when it is a path, or already under `base`.
fn within(base: &str, address: &str) -> Option<String> {
    if address.starts_with('/') && !address.starts_with("//") {
        return Some(format!("{base}{address}"));
    }
    address
        .strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('/'))
        .then(|| address.to_owned())
}

fn key() -> Result<String, Failure> {
    settings()
        .api_key
        .filter(|key| !key.trim().is_empty())
        .ok_or_else(|| Failure::NotConfigured("WATCHFIRE_API_KEY"))
}

fn checked(response: Response, what: &str) -> Result<Response, Failure> {
    if response.successful() {
        Ok(response)
    } else {
        Err(Failure::Certigniter(format!("{what} answered {}", response.status())))
    }
}

fn read<T: DeserializeOwned>(response: &Response, what: &str) -> Result<T, Failure> {
    response
        .json()
        .map_err(|_| Failure::Certigniter(format!("{what} did not answer in the format this server reads")))
}

/// The keys Certigniter signs exports with, past and present.
pub async fn export_keys() -> Result<Keys, Failure> {
    let what = "the export keys";
    let response = checked(client::get(url("/.well-known/certigniter-export-keys")?).await?, what)?;
    Ok(Keys::from_jwks(&read::<serde_json::Value>(&response, what)?))
}

/// The changes after `cursor`, oldest first.
pub async fn changes(cursor: u64) -> Result<Page, Failure> {
    let what = "the change feed";
    let response = client::get(url("/api/v1/verification-changes")?)
        .token(key()?)
        .query([("cursor", cursor.to_string())])
        .await?;
    read(&checked(response, what)?, what)
}

/// Asks for a full export; the address to watch it at.
pub async fn start_export() -> Result<String, Failure> {
    let response = client::post(url("/api/v1/verification-exports")?).token(key()?).await?;
    if response.status().as_u16() == 409 {
        return Err(Failure::Certigniter(
            "Certigniter is still preparing this backup's records. The next sync tries again".to_owned(),
        ));
    }
    let response = checked(response, "the export request")?;
    let location = response
        .header("location")
        .ok_or_else(|| Failure::Certigniter("the export request named no address to watch".to_owned()))?;
    at_certigniter(location)
}

/// A single resource, as the API wraps it.
#[derive(serde::Deserialize)]
struct Data<T> {
    data: T,
}

pub async fn export(location: &str) -> Result<Export, Failure> {
    let response = client::get(at_certigniter(location)?).token(key()?).await?;
    Ok(read::<Data<Export>>(&checked(response, "the export")?, "the export")?.data)
}

/// A part of an export, from its signed link. The link is the credential,
/// so no key is sent with it; it may lead to storage elsewhere, over HTTPS.
pub async fn part(link: &str) -> Result<Vec<u8>, Failure> {
    if !link.starts_with("https://") {
        at_certigniter(link)?;
    }
    let response = checked(client::get(link).await?, "an export part")?;
    Ok(response.bytes().to_vec())
}

/// This server's backup at Certigniter: the one `WATCHFIRE_ID` names, else
/// the one it made the first time, else a new one, made now and kept.
pub async fn backup_id() -> Result<String, Failure> {
    if let Some(id) = settings().id.filter(|id| !id.trim().is_empty()) {
        return Ok(id);
    }
    if let Some(registration) = Registration::query().first().await? {
        return Ok(registration.backup_id);
    }
    let what = "making this backup";
    let response = client::post(url("/api/v1/backups")?)
        .token(key()?)
        .json(json!({ "name": settings().name }))
        .await?;
    let made: Data<serde_json::Value> = read(&checked(response, what)?, what)?;
    let id = made.data["id"]
        .as_str()
        .ok_or_else(|| Failure::Certigniter("the backup Certigniter made has no id".to_owned()))?
        .to_owned();
    create!(Registration { backup_id: id.as_str() }).await?;
    Ok(id)
}

/// Where this backup stands, for the Enterprise dashboard.
pub async fn report_position(cursor: u64, chain: &str) -> Result<(), Failure> {
    let id = backup_id().await?;
    let response = client::put(url(&format!("/api/v1/backups/{id}/position"))?)
        .token(key()?)
        .json(json!({ "sequence": cursor, "chain": chain }))
        .await?;
    checked(response, "the position report").map(drop)
}

/// A signed record this backup kept, for an Owner to confirm.
pub async fn restore(jws: &str) -> Result<(), Failure> {
    let response = client::post(url("/api/v1/certificate-restorations")?)
        .token(key()?)
        .json(json!({ "record": jws }))
        .await?;
    checked(response, "the restoration request").map(drop)
}

/// Checks and scans this backup answered, for the organization's analytics.
pub async fn send_checks(events: &[serde_json::Value], idempotency_key: &str) -> Result<(), Failure> {
    let response = client::post(url("/api/v1/verification-events")?)
        .token(key()?)
        .header("idempotency-key", idempotency_key)
        .json(json!({ "events": events }))
        .await?;
    checked(response, "the check log").map(drop)
}

#[cfg(test)]
mod tests {
    use super::{is_this_machine, within};

    #[test]
    fn only_this_machine_is_reached_without_https() {
        for address in [
            "http://localhost",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://[::1]:8000",
        ] {
            assert!(is_this_machine(address), "{address}");
        }
        for address in [
            "http://certigniter.com",
            "http://localhost.example.com",
            "http://localhost@example.com",
            "http://localhost:80@example.com",
            "https://localhost",
        ] {
            assert!(!is_this_machine(address), "{address}");
        }
    }

    #[test]
    fn an_address_elsewhere_is_not_certigniters() {
        let base = "https://certigniter.com";

        assert_eq!(
            within(base, "/api/v1/verification-exports/e1").as_deref(),
            Some("https://certigniter.com/api/v1/verification-exports/e1")
        );
        assert_eq!(
            within(base, "https://certigniter.com/api/v1/verification-exports/e1").as_deref(),
            Some("https://certigniter.com/api/v1/verification-exports/e1")
        );
        for elsewhere in [
            "https://example.com/api/v1/verification-exports/e1",
            "https://certigniter.com.example.com/e1",
            "https://certigniter.com@example.com/e1",
            "//example.com/e1",
            "http://certigniter.com/e1",
        ] {
            assert_eq!(within(base, elsewhere), None, "{elsewhere}");
        }
    }
}
