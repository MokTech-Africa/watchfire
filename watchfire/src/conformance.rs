//! Walking a backup server's verification paths and comparing every answer
//! with what Certigniter signed: the checks a server must pass to stand in
//! for Certigniter on the day (docs/backup-specification.md).
//!
//! Two uses, one walk:
//!
//! - `backup:conformance --server <url>`: any server, ours or one a team
//!   built, checked against a fresh export from Certigniter.
//! - `backup:drill`: this server's own standby hostname checked against
//!   its own copy, as a rehearsal of the switch-over.

use laravel::http::client::{self, Response};
use laravel::time::ToSpan;
use rand::seq::SliceRandom;
use serde_json::{Map, Value, json};
use verification_export::{Keys, Kind, Record};

use crate::certigniter;
use crate::models::StoredRecord;
use crate::pages::standing_of;
use crate::sync::Failure;
use crate::sync::reconcile;

/// A certificate as the walk expects a server to answer for it.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub id: String,
    /// `valid`, `revoked`, `replaced` or `expired`.
    pub standing: &'static str,
    pub serial: Option<String>,
    pub file_sha256: Option<String>,
    pub anchor: Option<Value>,
    pub credential: Option<String>,
    pub credential_document: Option<Value>,
}

impl Certificate {
    fn from(subject: &str, status: Option<&str>, payload: &Map<String, Value>) -> Self {
        let text = |name: &str| payload.get(name).and_then(Value::as_str).map(str::to_owned);
        Self {
            id: subject.to_owned(),
            standing: standing_of(status, payload).as_str(),
            serial: text("serial"),
            file_sha256: payload
                .get("file")
                .and_then(|file| file.get("sha256"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            anchor: payload.get("anchor").filter(|anchor| anchor.is_object()).cloned(),
            credential: text("credential"),
            credential_document: payload
                .get("credential_document")
                .filter(|doc| doc.is_object())
                .cloned(),
        }
    }
}

/// A document a server must serve byte for byte.
#[derive(Debug, Clone)]
pub struct Document {
    pub path: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

impl Document {
    fn from(subject: &str, payload: &Map<String, Value>) -> Option<Self> {
        let body = payload.get("body")?.as_str()?;
        let bytes = if payload.get("encoding").and_then(Value::as_str) == Some("base64") {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).ok()?
        } else {
            body.as_bytes().to_vec()
        };
        Some(Self {
            path: subject.to_owned(),
            content_type: payload.get("content_type")?.as_str()?.to_owned(),
            bytes,
        })
    }

    fn is_image(&self) -> bool {
        self.content_type.starts_with("image/")
    }
}

/// What the walk compares a server's answers with.
#[derive(Debug, Default)]
pub struct Expected {
    pub certificates: Vec<Certificate>,
    pub documents: Vec<Document>,
}

impl Expected {
    /// A sample of this server's own copy, for a drill.
    pub async fn from_copy(sample: usize) -> laravel::Result<Self> {
        let mut expected = Self::default();
        for record in StoredRecord::query().get().await? {
            let Value::Object(payload) = &record.payload else {
                continue;
            };
            match record.kind.as_str() {
                "certificate" => {
                    expected
                        .certificates
                        .push(Certificate::from(&record.subject, record.status.as_deref(), payload));
                }
                "document" => expected.documents.extend(Document::from(&record.subject, payload)),
                _ => {}
            }
        }
        Ok(expected.sampled(sample))
    }

    /// A sample of a fresh export from Certigniter, every record checked
    /// against Certigniter's signature: what any backup server must serve.
    pub async fn from_certigniter(sample: usize) -> Result<Self, Failure> {
        let mut keys: Keys = certigniter::export_keys().await?;
        let export = reconcile::ready(&certigniter::start_export().await?).await?;
        let manifest = export
            .manifest
            .ok_or_else(|| Failure::Certigniter("a finished export carried no manifest".to_owned()))?;
        let mut expected = Self::default();
        for part in &manifest.parts {
            for text in reconcile::lines(part).await? {
                let record = Record::open(&text, &keys)?;
                match record.kind {
                    Kind::Key => {
                        if let Some(jwk) = record.introduced_key() {
                            keys.insert(record.subject.clone(), jwk);
                        }
                    }
                    Kind::Certificate if record.status.is_some_and(verification_export::Status::is_live) => {
                        let status = record.status.map(verification_export::Status::as_str);
                        expected
                            .certificates
                            .push(Certificate::from(&record.subject, status, &record.payload));
                    }
                    Kind::Document => expected
                        .documents
                        .extend(Document::from(&record.subject, &record.payload)),
                    _ => {}
                }
            }
        }
        Ok(expected.sampled(sample))
    }

    /// `size` certificates at random, every document a verifier checks a
    /// signature on, and `size` images.
    fn sampled(mut self, size: usize) -> Self {
        let mut rng = rand::rng();
        self.certificates.shuffle(&mut rng);
        self.certificates.truncate(size);
        let (mut images, mut documents): (Vec<_>, Vec<_>) = self.documents.into_iter().partition(Document::is_image);
        images.shuffle(&mut rng);
        images.truncate(size);
        documents.extend(images);
        self.documents = documents;
        self
    }
}

/// One answer that wasn't what it must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    pub problem: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub checked: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    fn check(&mut self, path: &str, problem: Option<String>) {
        self.checked += 1;
        if let Some(problem) = problem {
            self.findings.push(Finding {
                path: path.to_owned(),
                problem,
            });
        }
    }
}

/// Walks `server` (its address, such as `https://credentials.example.com`).
pub async fn walk(server: &str, expected: &Expected) -> Report {
    let server = server.trim_end_matches('/');
    let mut report = Report::default();

    let path = "/verification";
    report.check(path, status_problem(get(server, path).await.as_ref(), 200));
    let path = "/verified-certificates/not-a-certificate-0000";
    report.check(path, status_problem(get(server, path).await.as_ref(), 404));

    for certificate in &expected.certificates {
        walk_certificate(server, certificate, &mut report).await;
    }
    for document in &expected.documents {
        let answer = get(server, &document.path).await;
        let problem = status_problem(answer.as_ref(), 200).or_else(|| {
            let answer = answer.as_ref()?;
            let served_type = answer.header("content-type").unwrap_or_default();
            if !served_type.starts_with(document.content_type.split(';').next().unwrap_or_default()) {
                return Some(format!("served as {served_type}, not {}", document.content_type));
            }
            (answer.bytes().as_ref() != document.bytes.as_slice())
                .then(|| "not byte for byte what Certigniter signed".to_owned())
        });
        report.check(&document.path, problem);
    }
    report
}

async fn walk_certificate(server: &str, certificate: &Certificate, report: &mut Report) {
    let base = format!("/verified-certificates/{}", segment(&certificate.id));

    let page = get(server, &base).await;
    let problem = status_problem(page.as_ref(), 200).or_else(|| {
        let text = String::from_utf8_lossy(page.as_ref()?.bytes().as_ref()).into_owned();
        let serial = certificate
            .serial
            .as_deref()
            .filter(|serial| !text.contains(&escaped(serial)));
        serial.map(|serial| format!("the page does not show its serial, {serial}"))
    });
    report.check(&base, problem);

    let path = format!("{base}/pdf");
    let pdf = get(server, &path).await;
    let problem = status_problem(pdf.as_ref(), 503).or_else(|| {
        pdf.as_ref()?
            .header("retry-after")
            .is_none()
            .then(|| "answers 503 without Retry-After".to_owned())
    });
    report.check(&path, problem);

    if let (Some(anchor), Some(sha256)) = (&certificate.anchor, &certificate.file_sha256) {
        let path = format!("{base}/proof");
        let proof = get(server, &path).await;
        let problem = status_problem(proof.as_ref(), 200).or_else(|| {
            let body: Value = proof.as_ref()?.json().ok()?;
            if body["anchor"]["root"] != anchor["root"] || body["anchor"]["transaction"] != anchor["transaction"] {
                Some("names another anchor".to_owned())
            } else if body["file"]["sha256"].as_str() != Some(sha256) {
                Some("names another file".to_owned())
            } else {
                None
            }
        });
        report.check(&path, problem);
    }

    if let Some(document) = &certificate.credential_document {
        let path = format!("{base}/credential");
        let answer = get(server, &path).await;
        let problem = status_problem(answer.as_ref(), 200).or_else(|| {
            let body: Value = answer.as_ref()?.json().ok()?;
            (body != *document).then(|| "not the credential Certigniter signed".to_owned())
        });
        report.check(&path, problem);
    }

    if let Some(credential) = &certificate.credential {
        let path = format!("{base}/badge");
        let badge = get(server, &path).await;
        // A badge is only one when its achievement has an image; without
        // one, Certigniter answers 404 too.
        if badge.as_ref().is_some_and(|badge| badge.status().as_u16() != 404) {
            let problem = status_problem(badge.as_ref(), 200).or_else(|| {
                let baked = trust::png::text(badge.as_ref()?.bytes().as_ref(), crate::badges::PNG_KEYWORD);
                (baked.as_deref() != Some(credential.as_str()))
                    .then(|| "the image does not carry the credential".to_owned())
            });
            report.check(&path, problem);
        }

        let path = "/badge-checks";
        let answer = post(server, path, &json!({ "credential": credential })).await;
        report.check(
            &format!("{path} ({})", certificate.id),
            result_problem(answer.as_ref(), certificate),
        );
    }

    if let Some(sha256) = &certificate.file_sha256 {
        let path = "/file-checks";
        let answer = post(server, path, &json!({ "sha256": sha256 })).await;
        report.check(
            &format!("{path} ({})", certificate.id),
            result_problem(answer.as_ref(), certificate),
        );
    }
}

/// A check's answer: the certificate, and where it stands.
fn result_problem(answer: Option<&Response>, certificate: &Certificate) -> Option<String> {
    status_problem(answer, 200).or_else(|| {
        let body: Value = answer?.json().ok()?;
        if body["certificate"].as_str() != Some(certificate.id.as_str()) {
            Some(format!("names {} rather than {}", body["certificate"], certificate.id))
        } else if body["result"].as_str() != Some(certificate.standing) {
            Some(format!(
                "says {} where the certificate is {}",
                body["result"], certificate.standing
            ))
        } else {
            None
        }
    })
}

fn status_problem(answer: Option<&Response>, expected: u16) -> Option<String> {
    match answer {
        None => Some("no answer".to_owned()),
        Some(answer) if answer.status().as_u16() != expected => {
            Some(format!("answered {}, not {expected}", answer.status().as_u16()))
        }
        Some(_) => None,
    }
}

async fn get(server: &str, path: &str) -> Option<Response> {
    client::get(format!("{server}{path}"))
        .header("user-agent", "certigniter-conformance")
        .timeout(15.seconds())
        .await
        .ok()
}

async fn post(server: &str, path: &str, body: &Value) -> Option<Response> {
    client::post(format!("{server}{path}"))
        .header("user-agent", "certigniter-conformance")
        .header("accept", "application/json")
        .json(body.clone())
        .timeout(15.seconds())
        .await
        .ok()
}

fn segment(id: &str) -> String {
    id.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Text as an HTML page writes it.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
