#![allow(dead_code, reason = "each test file uses its own part of this")]

//! A stand-in for Certigniter's backup API: a change log signed with the
//! same format crate a real one will use, served through the HTTP client's
//! fake. A test says what happened at Certigniter and syncs.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use app::models::Admin;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::GzEncoder;
use laravel::Application;
use laravel::http::client::{self, HttpFake, Request};
use laravel::model::create;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use verification_export::{
    Digest, Entry, Export, ExportStatus, GENESIS, Head, Keys, Manifest, Page, PageEntry, PageMeta, Part, Record,
    Signer, next_chain, sign,
};

pub const URL: &str = "https://certigniter.test";

/// The password of the admins tests make.
pub const ADMIN_PASSWORD: &str = "correct horse battery";

/// An admin of the panel, signing in with [`ADMIN_PASSWORD`].
pub async fn admin_named(name: &str, email: &str) -> Admin {
    create!(Admin {
        public_id: laravel::str::ulid().to_string(),
        name,
        email,
        password: ADMIN_PASSWORD,
    })
    .await
    .unwrap()
}

/// The admin most tests act as.
pub async fn admin() -> Admin {
    admin_named("Ada Registrar", "ada@acme.test").await
}

/// Where alerts are posted as JSON.
pub const ALERT_WEBHOOK: &str = "https://hooks.acme.test/alerts";

/// The webhook endpoint's secret at Certigniter, as Standard Webhooks writes one.
pub const WEBHOOK_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

/// The application, set up to sync from [`URL`] as a backup that was
/// given no id, so it makes its own.
pub fn unregistered_app() -> Application {
    app::testing::configure()
        .with_envs([
            ("WATCHFIRE_CERTIGNITER_URL", URL),
            ("WATCHFIRE_API_KEY", "cig_backups_test"),
            ("WATCHFIRE_NAME", "Registrar's server"),
            ("WATCHFIRE_EXPORT_POLL_SECONDS", "0"),
        ])
        .create()
}

/// The application, pointed at a Certigniter without HTTPS.
pub fn app_without_https() -> Application {
    app::testing::configure()
        .with_envs([
            ("WATCHFIRE_CERTIGNITER_URL", "http://certigniter.test"),
            ("WATCHFIRE_API_KEY", "cig_backups_test"),
            ("WATCHFIRE_ID", "backup-1"),
        ])
        .create()
}

/// The application, set up to sync from [`URL`].
pub fn app() -> Application {
    app::testing::configure()
        .with_envs([
            ("WATCHFIRE_CERTIGNITER_URL", URL),
            ("WATCHFIRE_API_KEY", "cig_backups_test"),
            ("WATCHFIRE_ID", "backup-1"),
            ("WATCHFIRE_ORGANIZATION", "Acme Academy"),
            ("WATCHFIRE_EXPORT_POLL_SECONDS", "0"),
            ("WATCHFIRE_ARCHIVE_OWNERS", "registrar@acme.test, dean@acme.test"),
            ("WATCHFIRE_WEBHOOK_SECRET", WEBHOOK_SECRET),
            ("WATCHFIRE_ALERT_EMAILS", "it@acme.test"),
            ("WATCHFIRE_ALERT_WEBHOOK_URL", ALERT_WEBHOOK),
            ("WATCHFIRE_STANDBY_URL", "https://backup.credentials.acme.test"),
        ])
        .create()
}

#[derive(Clone)]
pub struct Certigniter(Arc<Mutex<State>>);

struct State {
    signers: Vec<Signer>,
    keys: Keys,
    entries: Vec<PageEntry>,
    heads: Vec<Head>,
    live: BTreeMap<String, Record>,
    others: BTreeMap<String, String>,
    versions: BTreeMap<String, u64>,
    chain: String,
    count: u64,
    digest: Digest,
    page_size: usize,
    part_size: usize,
    exports: u32,
    forged: Vec<String>,
}

impl Certigniter {
    pub fn new() -> Self {
        let (signer, jwk) = Signer::generate("export-1").unwrap();
        let mut keys = Keys::default();
        keys.insert("export-1", jwk);
        Self(Arc::new(Mutex::new(State {
            signers: vec![signer],
            keys,
            entries: Vec::new(),
            heads: Vec::new(),
            live: BTreeMap::new(),
            others: BTreeMap::new(),
            versions: BTreeMap::new(),
            chain: GENESIS.to_owned(),
            count: 0,
            digest: Digest::default(),
            page_size: 1000,
            part_size: 1000,
            exports: 0,
            forged: Vec::new(),
        })))
    }

    /// The ledger holds another root in this certificate's anchor
    /// transaction than its record names.
    pub fn forge_anchor(&self, id: &str) -> &Self {
        self.0.lock().unwrap().forged.push(id.to_owned());
        self
    }

    /// What the XRP Ledger answers for `tx`: each live certificate's anchor.
    fn ledger_answer(&self, body: &Value) -> Value {
        let state = self.0.lock().unwrap();
        let transaction = body["params"][0]["transaction"].as_str().unwrap_or_default();
        let found = state.live.values().find(|record| {
            record
                .payload
                .get("anchor")
                .and_then(|anchor| anchor.get("transaction"))
                == Some(&json!(transaction))
        });
        let Some(record) = found else {
            return json!({ "result": { "status": "error", "error": "txnNotFound" } });
        };
        let root = if state.forged.contains(&record.subject) {
            "00".repeat(32)
        } else {
            record.payload.get("anchor").unwrap()["root"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        json!({
            "result": {
                "status": "success",
                "validated": true,
                "ledger_index": 105,
                "meta": { "TransactionResult": "tesSUCCESS" },
                "tx_json": {
                    "TransactionType": "DIDSet",
                    "Account": LEDGER_ACCOUNT,
                    "Data": ledger::anchor::data_hex(ledger::merkle::ALGORITHM, &root),
                },
            }
        })
    }

    pub fn page_size(&self, size: usize) -> &Self {
        self.0.lock().unwrap().page_size = size;
        self
    }

    pub fn part_size(&self, size: usize) -> &Self {
        self.0.lock().unwrap().part_size = size;
        self
    }

    /// A certificate issued, with its file hash and anchor.
    pub fn issue(&self, id: &str, name: &str) -> &Self {
        let version = self.next_version(id);
        self.write("issued", &certificate(id, name, "issued", version), None)
    }

    /// A certificate that expires on `expires_at`, an ISO 8601 moment.
    pub fn issue_until(&self, id: &str, name: &str, expires_at: &str) -> &Self {
        let version = self.next_version(id);
        let mut payload = certificate(id, name, "issued", version);
        payload["expires_at"] = json!(expires_at);
        self.write("issued", &payload, None)
    }

    pub fn revoke(&self, id: &str) -> &Self {
        self.change(id, "revoked", "revoked", Some("organization"))
    }

    pub fn reinstate(&self, id: &str) -> &Self {
        self.change(id, "reinstated", "issued", Some("organization"))
    }

    pub fn correct(&self, id: &str, name: &str) -> &Self {
        let version = self.next_version(id);
        self.write(
            "corrected",
            &certificate(id, name, "issued", version),
            Some("organization"),
        )
    }

    /// An erasure at the recipient's request: a marker holding no personal data.
    pub fn erase(&self, id: &str) -> &Self {
        self.marker(id, "erased", "recipient")
    }

    pub fn delete(&self, id: &str) -> &Self {
        self.marker(id, "deleted", "organization")
    }

    pub fn document(&self, path: &str, content_type: &str, body: &str) -> &Self {
        let version = self.next_version(path);
        self.write(
            "status_list_signed",
            &json!({
                "format": 1, "kind": "document", "subject": path, "version": version,
                "content_type": content_type, "body": body,
            }),
            None,
        )
    }

    /// A record of a kind this server keeps without a page of its own:
    /// the revocation registry's entries, checkpoints and fixed parts.
    pub fn other(&self, kind: &str, subject: &str, fields: Value) -> &Self {
        let version = self.next_version(subject);
        let mut payload = json!({ "format": 1, "kind": kind, "subject": subject, "version": version });
        if let Value::Object(fields) = fields {
            for (name, value) in fields {
                payload[name] = value;
            }
        }
        self.write("registry_entry_added", &payload, None)
    }

    /// A binary document, an achievement's image, as base64.
    pub fn image(&self, path: &str, base64: &str) -> &Self {
        let version = self.next_version(path);
        self.write(
            "document_changed",
            &json!({
                "format": 1, "kind": "document", "subject": path, "version": version,
                "content_type": "image/png", "encoding": "base64", "body": base64,
            }),
            None,
        )
    }

    pub fn organization(&self, name: &str) -> &Self {
        let version = self.next_version("organization");
        self.write(
            "page_look_changed",
            &json!({ "format": 1, "kind": "organization", "subject": "organization", "version": version, "name": name }),
            None,
        )
    }

    /// A new export key, introduced by the current one; later records are
    /// signed with it.
    pub fn rotate_key(&self, kid: &str) -> &Self {
        let (signer, jwk) = Signer::generate(kid).unwrap();
        self.write(
            "key_added",
            &json!({ "format": 1, "kind": "key", "subject": kid, "version": 1, "jwk": jwk }),
            None,
        );
        let mut state = self.0.lock().unwrap();
        state.keys.insert(kid, jwk);
        state.signers.push(signer);
        drop(state);
        self
    }

    /// Certigniter's own count of live certificates.
    pub fn live(&self) -> u64 {
        self.0.lock().unwrap().count
    }

    pub fn head_sequence(&self) -> u64 {
        self.0.lock().unwrap().entries.len() as u64
    }

    /// The keys, as published at `/.well-known/certigniter-export-keys`.
    pub fn jwks(&self) -> Value {
        let state = self.0.lock().unwrap();
        json!({ "keys": state.keys.iter().map(|(_, jwk)| jwk.clone()).collect::<Vec<_>>() })
    }

    /// A page as Certigniter serves it after `cursor`.
    pub fn page(&self, cursor: u64) -> Page {
        let state = self.0.lock().unwrap();
        let start = usize::try_from(cursor).unwrap();
        let end = (start + state.page_size).min(state.entries.len());
        let mut data = state.entries[start..end].to_vec();
        let last_of: BTreeMap<String, usize> = data
            .iter()
            .enumerate()
            .map(|(index, item)| (item.entry.subject.clone(), index))
            .collect();
        for (index, item) in data.iter_mut().enumerate() {
            if last_of[&item.entry.subject] != index {
                item.record = None;
            }
        }
        let head_at = if end == 0 {
            Head {
                sequence: 0,
                chain: GENESIS.to_owned(),
                count: 0,
                digest: Digest::default(),
            }
        } else {
            state.heads[end - 1].clone()
        };
        Page {
            data,
            meta: PageMeta {
                next_cursor: end as u64,
                has_more: end < state.entries.len(),
                head: head_at.sign(state.signers.last().unwrap()).unwrap(),
            },
        }
    }

    /// The fake HTTP client answering for Certigniter.
    pub fn serve(&self) -> HttpFake {
        self.serve_altered(|page| page, |part| part)
    }

    /// As [`serve`](Self::serve), with each feed page altered on the way,
    /// to see what a backup does with a feed that lies.
    pub fn serve_pages(&self, alter: impl Fn(Page) -> Page + Send + Sync + 'static) -> HttpFake {
        self.serve_altered(alter, |part| part)
    }

    /// As [`serve`](Self::serve), with each export part altered on the way.
    pub fn serve_parts(&self, alter: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static) -> HttpFake {
        self.serve_altered(|page| page, alter)
    }

    fn serve_altered(
        &self,
        alter: impl Fn(Page) -> Page + Send + Sync + 'static,
        alter_part: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
    ) -> HttpFake {
        let (feed, keys, start, status, part) = (self.clone(), self.clone(), self.clone(), self.clone(), self.clone());
        let xrpl = self.clone();
        client::fake()
            .with("s.altnet.rippletest.net*", move |request: &Request| {
                client::response().json(xrpl.ledger_answer(&request.data()))
            })
            .with(
                "certigniter.test/.well-known/certigniter-export-keys",
                move |_: &Request| client::response().json(keys.jwks()),
            )
            .with(
                "certigniter.test/api/v1/verification-changes*",
                move |request: &Request| {
                    let cursor = request
                        .url()
                        .split("cursor=")
                        .nth(1)
                        .and_then(|rest| rest.split('&').next())
                        .and_then(|cursor| cursor.parse().ok())
                        .unwrap_or(0);
                    client::response().json(alter(feed.page(cursor)))
                },
            )
            .with(
                "certigniter.test/api/v1/backups/*/position",
                client::response().status(204),
            )
            .with(
                "certigniter.test/api/v1/backups",
                client::response()
                    .status(201)
                    .json(json!({ "data": { "id": "01JBACKUPMADEBYTHESERVER0", "status": "ready" } })),
            )
            .with("certigniter.test/exports/*", move |request: &Request| {
                let index = request.url().rsplit("part-").next().unwrap().parse::<usize>().unwrap();
                client::response().body(alter_part(part.part(index)))
            })
            .with("certigniter.test/api/v1/verification-exports/*", move |_: &Request| {
                client::response().json(json!({ "data": status.export() }))
            })
            .with("certigniter.test/api/v1/verification-exports", move |_: &Request| {
                start.0.lock().unwrap().exports += 1;
                client::response()
                    .status(202)
                    .header("Location", "/api/v1/verification-exports/export-1")
            })
            .with(
                "certigniter.test/api/v1/certificate-restorations",
                client::response().status(202),
            )
            .with(
                "certigniter.test/api/v1/verification-events",
                client::response()
                    .status(201)
                    .json(json!({ "data": { "recorded": 0, "skipped": [] } })),
            )
    }

    /// Every record an export holds, keys first.
    fn export_lines(&self) -> Vec<String> {
        let state = self.0.lock().unwrap();
        let keys = state
            .entries
            .iter()
            .filter(|item| item.record.is_some())
            .filter_map(|item| {
                let record = Record::open(item.record.as_deref()?, &state.keys).ok()?;
                (record.kind == verification_export::Kind::Key).then_some(item.record.clone()?)
            });
        let others = state.others.values().cloned();
        let certificates = state.live.values().map(|record| record.jws.clone());
        keys.chain(others).chain(certificates).collect()
    }

    fn export(&self) -> Export {
        let lines = self.export_lines();
        let size = self.0.lock().unwrap().part_size;
        let parts = lines
            .chunks(size.max(1))
            .enumerate()
            .map(|(index, chunk)| {
                let bytes = gzip(chunk);
                Part {
                    url: format!("{URL}/exports/export-1/part-{index}"),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    size: bytes.len() as u64,
                }
            })
            .collect();
        let state = self.0.lock().unwrap();
        let head = state.heads.last().cloned().unwrap_or(Head {
            sequence: 0,
            chain: GENESIS.to_owned(),
            count: 0,
            digest: Digest::default(),
        });
        Export {
            id: "export-1".to_owned(),
            status: ExportStatus::Ready,
            manifest: Some(Manifest {
                head: head.sign(state.signers.last().unwrap()).unwrap(),
                parts,
            }),
        }
    }

    fn part(&self, index: usize) -> Vec<u8> {
        let size = self.0.lock().unwrap().part_size.max(1);
        let lines = self.export_lines();
        gzip(lines.chunks(size).nth(index).unwrap_or_default())
    }

    fn next_version(&self, subject: &str) -> u64 {
        let state = self.0.lock().unwrap();
        state.versions.get(subject).copied().unwrap_or(0) + 1
    }

    fn change(&self, id: &str, change: &str, status: &str, actor: Option<&str>) -> &Self {
        let version = self.next_version(id);
        let name = self.name_of(id);
        let mut payload = certificate(id, &name, status, version);
        // A badge stays a badge through a revocation or a reinstatement.
        if let Some(live) = self.0.lock().unwrap().live.get(id) {
            for field in ["credential", "credential_document"] {
                if let Some(value) = live.payload.get(field) {
                    payload[field] = value.clone();
                }
            }
        }
        self.write(change, &payload, actor)
    }

    /// A certificate with an Open Badge: its credential as a VC-JWT and as
    /// JSON with a Data Integrity proof by the issuer's Ed25519 key, whose
    /// DID document and the achievement's image are copied too.
    pub fn issue_badge(&self, id: &str, name: &str) -> &Self {
        let key = trust::keys::generate(trust::keys::Algorithm::EdDsa).unwrap();
        let method = format!("{ISSUER_DID}#key-1");
        let did_document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": ISSUER_DID,
            "verificationMethod": [{
                "id": method,
                "type": "Multikey",
                "controller": ISSUER_DID,
                "publicKeyMultibase": trust::keys::public_key_multibase(&key.public_jwk).unwrap(),
            }],
            "assertionMethod": [method],
        });
        self.document(
            "/.well-known/did.json",
            "application/did+json",
            &did_document.to_string(),
        );
        self.image(BADGE_IMAGE_PATH, &STANDARD.encode(badge_png()));

        let credential = badge_credential(id);
        let document = trust::data_integrity::sign::<trust::linked_data::Error>(
            credential.as_object().unwrap(),
            &method,
            |input| {
                Ok(trust::keys::sign(trust::keys::Algorithm::EdDsa, &key.private_key, input).expect("the key signs"))
            },
        )
        .unwrap();
        let jwt = trust::jws::encode::<std::convert::Infallible>(
            &json!({ "alg": "RS256", "typ": "JWT", "kid": format!("{ISSUER_DID}#key-2") }),
            &json!({
                "iss": ISSUER_DID,
                "jti": credential["id"],
                "sub": credential["credentialSubject"]["id"],
                "id": credential["id"],
                "issuer": credential["issuer"],
                "credentialSubject": credential["credentialSubject"],
            }),
            |_| Ok(vec![7; 256]),
        )
        .unwrap();

        let version = self.next_version(id);
        let mut payload = certificate(id, name, "issued", version);
        payload["credential"] = json!(jwt);
        payload["credential_document"] = Value::Object(document);
        self.write("issued", &payload, None)
    }

    fn marker(&self, id: &str, status: &str, actor: &str) -> &Self {
        let version = self.next_version(id);
        self.write(
            status,
            &json!({ "format": 1, "kind": "certificate", "subject": id, "version": version, "status": status }),
            Some(actor),
        )
    }

    fn name_of(&self, id: &str) -> String {
        let state = self.0.lock().unwrap();
        state
            .live
            .get(id)
            .and_then(|record| record.payload.get("name")?.as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    fn write(&self, change: &str, payload: &Value, actor: Option<&str>) -> &Self {
        let mut state = self.0.lock().unwrap();
        let text = sign(state.signers.last().unwrap(), payload).unwrap();
        let record = Record::open(&text, &state.keys).unwrap();
        let entry = Entry {
            sequence: state.entries.len() as u64 + 1,
            change: change.to_owned(),
            subject: record.subject.clone(),
            version: record.version,
            record_hash: record.hash.clone(),
            actor: actor.map(str::to_owned),
        };

        if record.kind == verification_export::Kind::Certificate {
            if let Some(old) = state.live.remove(&record.subject) {
                state.digest.subtract(&old.hash).unwrap();
                state.count -= 1;
            }
            if record.is_live() {
                state.digest.add(&record.hash).unwrap();
                state.count += 1;
                state.live.insert(record.subject.clone(), record.clone());
            }
        } else if record.kind != verification_export::Kind::Key {
            state.others.insert(record.subject.clone(), text.clone());
        }
        state.versions.insert(record.subject.clone(), record.version);

        state.chain = next_chain(&state.chain, &entry.hash());
        let head = Head {
            sequence: entry.sequence,
            chain: state.chain.clone(),
            count: state.count,
            digest: state.digest,
        };
        state.heads.push(head);
        state.entries.push(PageEntry {
            entry,
            record: Some(text),
        });
        drop(state);
        self
    }
}

/// The organization's DID, published on its verification domain.
pub const ISSUER_DID: &str = "did:web:acme.test";

/// Where the badge's achievement image is served.
pub const BADGE_IMAGE_PATH: &str = "/achievements/first-aid/image";

/// A 1×1 PNG, the achievement's image.
pub fn badge_png() -> Vec<u8> {
    STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")
        .unwrap()
}

/// An Open Badges 3.0 credential for the certificate `id`, unsigned.
pub fn badge_credential(id: &str) -> Value {
    json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
        ],
        "id": format!("https://acme.test/verified-certificates/{id}"),
        "type": ["VerifiableCredential", "OpenBadgeCredential"],
        "issuer": { "id": ISSUER_DID, "type": ["Profile"], "name": "Acme Academy" },
        "validFrom": "2026-12-01T09:00:00Z",
        "name": "First Aid",
        "credentialSubject": {
            "id": format!("urn:uuid:{}", "5".repeat(8) + "-5555-5555-8555-" + &"5".repeat(12)),
            "type": ["AchievementSubject"],
            "achievement": {
                "id": "https://acme.test/achievements/first-aid",
                "type": ["Achievement"],
                "name": "First Aid",
                "description": "Gives first aid.",
                "criteria": { "narrative": "Passed the course." },
                "image": { "id": format!("https://acme.test{BADGE_IMAGE_PATH}"), "type": "Image" },
            },
        },
    })
}

/// The account Certigniter anchors from, in the stand-in.
pub const LEDGER_ACCOUNT: &str = "rCertigniterAnchorsXXXXXXXXXXXXXX";

/// The anchor transaction of a certificate: each has its own round here.
pub fn transaction_of(id: &str) -> String {
    hex::encode_upper(Sha256::digest(format!("transaction of {id}")))
}

pub fn file_sha256(id: &str) -> String {
    hex::encode(Sha256::digest(format!("the PDF of {id}").as_bytes()))
}

fn certificate(id: &str, name: &str, status: &str, version: u64) -> Value {
    let file = file_sha256(id);
    let tree = ledger::merkle::build(&[&file]).unwrap();
    json!({
        "format": 1,
        "kind": "certificate",
        "subject": id,
        "version": version,
        "status": status,
        "serial": format!("AC-{id}"),
        "name": name,
        "program": "Data Science",
        "issued_at": "2026-12-01T09:00:00Z",
        "expires_at": null,
        "revoked_at": (status == "revoked").then_some("2026-12-05T09:00:00Z"),
        "revocation_reason": (status == "revoked").then_some("Issued in error"),
        "file": { "sha256": file, "renderer": "igniter-pdf 0.0.1" },
        "anchor": {
            "root": tree.root,
            "proof": tree.proofs[0],
            "transaction": transaction_of(id),
            "ledger_index": 105,
            "network": "testnet",
            "account": LEDGER_ACCOUNT,
        },
        "credential": null,
    })
}

fn gzip(lines: &[String]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    for line in lines {
        writeln!(encoder, "{}", json!({ "record": line })).unwrap();
    }
    encoder.finish().unwrap()
}
