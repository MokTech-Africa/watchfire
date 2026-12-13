//! The audit trails' hash chains: each organization's trail, and the staff
//! audit log, built by the same rules. Entry N stores the SHA-256 of its own
//! content plus entry N-1's hash, with gapless sequence numbers from 1, and a
//! chain head records the newest entry. Editing, deleting or reordering any
//! entry, or dropping the newest ones, breaks [`verify`].
//!
//! Appending (locking the head, numbering, saving) is the app's job: it
//! hashes the entry with [`ChainEntry::hash`] and moves the head to it.

use crate::{ChainBreak, canonical_json, hashed_time, sha256_hex};
use jiff::Timestamp;
use serde_json::{Map, Value, json};

/// The `previous_hash` of every chain's first entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Where a chain's head says it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    pub sequence: i64,
    pub hash: String,
}

/// An entry of a hash chain, by its hashed content.
pub trait ChainEntry {
    fn sequence(&self) -> i64;
    fn previous_hash(&self) -> &str;
    /// SHA-256 over everything the entry says, its previous hash included.
    fn hash(&self) -> String;
}

/// An organization audit trail entry's hashed fields. `actor_type` and
/// `action` are the app's enum values.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub organization_id: i64,
    pub sequence: i64,
    pub previous_hash: String,
    pub actor_type: String,
    pub actor_user_id: Option<i64>,
    pub actor_label: String,
    pub action: String,
    pub subject_type: Option<String>,
    pub subject_id: Option<i64>,
    pub subject_label: Option<String>,
    pub changes: Option<Value>,
    pub context: Option<Value>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: Timestamp,
}

impl ChainEntry for AuditEntry {
    fn sequence(&self) -> i64 {
        self.sequence
    }

    fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    fn hash(&self) -> String {
        content_hash(&json!({
            "organization_id": self.organization_id,
            "sequence": self.sequence,
            "previous_hash": self.previous_hash,
            "actor_type": self.actor_type,
            "actor_user_id": self.actor_user_id,
            "actor_label": self.actor_label,
            "action": self.action,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "subject_label": self.subject_label,
            "changes": self.changes,
            "context": self.context,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "created_at": hashed_time(self.created_at),
        }))
    }
}

/// A staff audit log entry's hashed fields. Its subject id is text, as a
/// subject may have no model (a failed job).
#[derive(Debug, Clone, PartialEq)]
pub struct StaffAuditEntry {
    pub sequence: i64,
    pub previous_hash: String,
    pub actor_user_id: Option<i64>,
    pub actor_label: String,
    pub action: String,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub subject_label: Option<String>,
    pub organization_id: Option<i64>,
    pub changes: Option<Value>,
    pub reason: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: Timestamp,
}

impl ChainEntry for StaffAuditEntry {
    fn sequence(&self) -> i64 {
        self.sequence
    }

    fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    fn hash(&self) -> String {
        content_hash(&json!({
            "sequence": self.sequence,
            "previous_hash": self.previous_hash,
            "actor_user_id": self.actor_user_id,
            "actor_label": self.actor_label,
            "action": self.action,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "subject_label": self.subject_label,
            "organization_id": self.organization_id,
            "changes": self.changes,
            "reason": self.reason,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "created_at": hashed_time(self.created_at),
        }))
    }
}

fn content_hash(content: &Value) -> String {
    sha256_hex(&[canonical_json::encode(content).as_bytes()])
}

/// Walks a chain one stored entry at a time, in sequence order, so a long
/// chain can be checked page by page. Stop at the first error.
#[derive(Debug, Clone)]
pub struct ChainWalk {
    expected_sequence: i64,
    previous_hash: String,
}

impl Default for ChainWalk {
    fn default() -> Self {
        Self {
            expected_sequence: 1,
            previous_hash: GENESIS_HASH.to_owned(),
        }
    }
}

impl ChainWalk {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks the next entry against its stored hash.
    pub fn step(&mut self, entry: &impl ChainEntry, stored_hash: &str) -> Result<(), ChainBreak> {
        if entry.sequence() != self.expected_sequence
            || entry.previous_hash() != self.previous_hash
            || entry.hash() != stored_hash
        {
            return Err(ChainBreak {
                sequence: self.expected_sequence,
            });
        }
        stored_hash.clone_into(&mut self.previous_hash);
        self.expected_sequence += 1;
        Ok(())
    }

    /// Checks the walked entries end where the head says, when there is a
    /// head: entries removed from the end leave it pointing past them.
    pub fn finish(self, head: Option<&ChainHead>) -> Result<(), ChainBreak> {
        let last_sequence = self.expected_sequence - 1;
        match head {
            Some(head) if head.sequence != last_sequence || head.hash != self.previous_hash => Err(ChainBreak {
                sequence: last_sequence + 1,
            }),
            _ => Ok(()),
        }
    }
}

/// Checks a whole chain: its entries with their stored hashes, in sequence
/// order, and its head.
pub fn verify<E: ChainEntry>(
    entries: impl IntoIterator<Item = (E, String)>,
    head: Option<&ChainHead>,
) -> Result<(), ChainBreak> {
    let mut walk = ChainWalk::new();
    for (entry, stored_hash) in entries {
        walk.step(&entry, &stored_hash)?;
    }
    walk.finish(head)
}

/// The fields of `after` that differ from `before`, as `{"from", "to"}`
/// pairs, for an entry's changes. Keys only in `after` count as changed
/// from null. Values are compared as the chain hashes them, so key order and
/// `1` against `1.0` are no change.
#[must_use]
pub fn diff(before: &Map<String, Value>, after: &Map<String, Value>) -> Map<String, Value> {
    after
        .iter()
        .filter_map(|(key, value)| {
            let previous = before.get(key).unwrap_or(&Value::Null);
            (canonical_json::encode(previous) != canonical_json::encode(value))
                .then(|| (key.clone(), json!({ "from": previous, "to": value })))
        })
        .collect()
}
