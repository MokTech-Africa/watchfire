use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::record::{Kind, Record};
use crate::{Error, Head, Keys};

/// One change, as the log holds it: about 150 bytes, hashes only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub sequence: u64,
    /// `issued`, `revoked`, `reinstated`, `corrected`, `renewed`, `erased`,
    /// `deleted`, `anchored`, `program_renamed`, `key_added`,
    /// `status_list_signed`, `page_look_changed`: later versions add more.
    pub change: String,
    pub subject: String,
    pub version: u64,
    /// The SHA-256 of the record's compact text.
    pub record_hash: String,
    /// Who made the change: `organization`, `recipient` or `staff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

impl Entry {
    /// What the chain takes of this entry: its canonical JSON, hashed.
    #[must_use]
    pub fn hash(&self) -> String {
        let canonical = ledger::canonical_json::encode(&json!({
            "sequence": self.sequence,
            "change": self.change,
            "subject": self.subject,
            "version": self.version,
            "record_hash": self.record_hash,
            "actor": self.actor,
        }));
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// The chain after an entry: `SHA-256(previous chain ‖ entry hash)`, both
/// as their 32 bytes.
#[must_use]
pub fn next_chain(previous: &str, entry_hash: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [previous, entry_hash] {
        hasher.update(hex::decode(part).unwrap_or_default());
    }
    hex::encode(hasher.finalize())
}

/// An entry in a page, with its record when it is the certificate's
/// current one: an entry a later one in the page replaced travels as its
/// hash alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageEntry {
    #[serde(flatten)]
    pub entry: Entry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageMeta {
    pub next_cursor: u64,
    pub has_more: bool,
    /// The signed head after the page's last entry.
    pub head: String,
}

/// One page of `GET /api/v1/verification-changes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub data: Vec<PageEntry>,
    pub meta: PageMeta,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub entry: Entry,
    pub record: Option<Record>,
}

/// A page whose chain, records and head all checked out.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub changes: Vec<Change>,
    pub head: Head,
    /// Export keys the page introduced, signed by a key already trusted.
    pub introduced: Vec<serde_json::Value>,
}

impl Page {
    /// Checks the page against where the backup stands (`cursor`, the last
    /// entry it applied, and the `chain` after it): no gap, every record
    /// signed and the one its entry names, the chain recomputed to the
    /// signed head. Each subject's last entry in the page must bring its
    /// record: the chain only names records by hash, so one left out on
    /// the way would otherwise go unnoticed. Nothing is trusted until all
    /// of it holds.
    pub fn open(&self, cursor: u64, chain: &str, trusted: &Keys) -> Result<Opened, Error> {
        let mut trusted = trusted.clone();
        let mut chain = chain.to_owned();
        let mut previous = cursor;
        let mut changes = Vec::with_capacity(self.data.len());
        let mut introduced = Vec::new();
        let latest: BTreeMap<&str, u64> = self
            .data
            .iter()
            .map(|item| (item.entry.subject.as_str(), item.entry.sequence))
            .collect();

        for item in &self.data {
            let entry = &item.entry;
            if entry.sequence != previous + 1 {
                return Err(Error::Gap {
                    after: previous,
                    found: entry.sequence,
                });
            }
            previous = entry.sequence;

            let record = item
                .record
                .as_deref()
                .map(|text| Record::open(text, &trusted))
                .transpose()?;
            if record.is_none() && latest.get(entry.subject.as_str()) == Some(&entry.sequence) {
                return Err(Error::RecordMissing(entry.sequence));
            }
            if let Some(record) = &record {
                if record.hash != entry.record_hash
                    || record.subject != entry.subject
                    || record.version != entry.version
                {
                    return Err(Error::RecordMismatch(entry.sequence));
                }
                if let Some(jwk) = record.introduced_key().filter(|_| record.kind == Kind::Key) {
                    trusted.insert(record.subject.clone(), jwk.clone());
                    introduced.push(jwk);
                }
            }

            chain = next_chain(&chain, &entry.hash());
            changes.push(Change {
                entry: entry.clone(),
                record,
            });
        }

        let head = Head::open(&self.meta.head, &trusted)?;
        if head.sequence != previous {
            return Err(Error::HeadMismatch);
        }
        if head.chain != chain {
            return Err(Error::ChainBreak(previous));
        }
        Ok(Opened {
            changes,
            head,
            introduced,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportStatus {
    Pending,
    Ready,
    Failed,
}

/// A part of an export: gzipped JSON lines, each `{"record": "<compact JWS>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    /// A signed link, valid for a day.
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// The signed head the export was taken at.
    pub head: String,
    pub parts: Vec<Part>,
}

/// `GET /api/v1/verification-exports/{export}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub id: String,
    pub status: ExportStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Manifest>,
}
