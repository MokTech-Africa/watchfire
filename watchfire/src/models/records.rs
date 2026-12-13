use laravel::db::Condition;
use laravel::model::model;
use laravel::time::Timestamp;

/// An export key this backup has seen, and so trusts.
#[model]
pub struct ExportKey {
    pub id: i64,
    pub kid: String,
    pub jwk: serde_json::Value,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A record the backup serves, as it last arrived: still signed.
#[model(table = "records")]
pub struct StoredRecord {
    pub id: i64,
    pub kind: String,
    pub subject: String,
    pub version: i64,
    pub status: Option<String>,
    pub hash: String,
    pub jws: String,
    pub payload: serde_json::Value,
    pub file_sha256: Option<String>,
    /// The ledger transaction a certificate's anchor names, kept beside the
    /// record so anchors are found by an index.
    pub anchor_transaction: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl StoredRecord {
    /// The certificate with this public id, if it is served.
    pub async fn certificate(subject: &str) -> laravel::Result<Option<Self>> {
        Self::query()
            .filter(Self::kind.eq("certificate"))
            .filter(Self::subject.eq(subject))
            .first()
            .await
    }
}

/// A certificate that left the served records: kept as it was, never
/// served, until someone restores or empties it.
#[model]
pub struct ArchivedRecord {
    pub id: i64,
    pub subject: String,
    pub version: i64,
    pub cause: String,
    pub actor: Option<String>,
    pub hash: String,
    pub jws: String,
    pub removal_jws: Option<String>,
    pub archived_at: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A removal the guard holds back: the certificate stays served until
/// someone accepts it. One that was rejected stays served for good, unless
/// Certigniter removes it again or someone accepts it after all.
#[model]
pub struct HeldRemoval {
    pub id: i64,
    pub subject: String,
    pub version: i64,
    pub cause: String,
    pub actor: Option<String>,
    pub hash: String,
    pub jws: String,
    pub held_at: Timestamp,
    pub rejected_at: Option<Timestamp>,
    pub restoration_requested_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl HeldRemoval {
    /// Nobody has decided on it yet.
    #[must_use]
    pub fn is_waiting() -> Condition {
        Self::rejected_at.is_null()
    }

    /// Someone rejected it: still served here, gone at Certigniter.
    #[must_use]
    pub fn is_rejected() -> Condition {
        Self::rejected_at.is_not_null()
    }

    pub async fn of(subject: &str) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::subject.eq(subject)).first().await
    }
}
