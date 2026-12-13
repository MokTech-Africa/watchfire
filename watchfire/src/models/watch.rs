use laravel::model::model;
use laravel::time::Timestamp;

/// The backup Certigniter made for this server when it first synced, when
/// `WATCHFIRE_ID` doesn't name one. One row.
#[model]
pub struct Registration {
    pub id: i64,
    pub backup_id: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// An anchor transaction looked up on the XRP Ledger, and what it said.
#[model]
pub struct LedgerCheck {
    pub id: i64,
    pub transaction: String,
    pub root: String,
    pub network: Option<String>,
    /// `confirmed`, or `mismatch` when the ledger doesn't hold that root.
    pub outcome: String,
    pub detail: Option<String>,
    pub checked_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A check or scan this backup answered, kept until Certigniter has it,
/// then dropped.
#[model]
pub struct Check {
    pub id: i64,
    pub certificate: String,
    /// `viewed` or `downloaded`, as Certigniter names them.
    pub action: String,
    /// `qr`, `link`, `page` or `file`.
    pub channel: String,
    /// What the visitor was shown: `valid`, `expired`, `revoked`…
    pub result: String,
    /// A keyed hash of the visitor's address, so a reload counts once.
    pub visitor: String,
    pub occurred_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A problem the organization was told about, open until it ends.
#[model]
pub struct Alert {
    pub id: i64,
    pub kind: String,
    pub message: String,
    pub opened_at: Timestamp,
    pub told_at: Timestamp,
    pub resolved_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
