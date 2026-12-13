use laravel::model::model;
use laravel::time::Timestamp;

/// Where the backup stands in Certigniter's change log. One row.
#[model]
pub struct SyncState {
    pub id: i64,
    pub cursor: i64,
    pub chain: String,
    pub count: i64,
    pub digest: String,
    pub head: Option<String>,
    pub synced_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One run of `backup:sync`, for `status`.
#[model(table = "syncs")]
pub struct Sync {
    pub id: i64,
    pub mode: String,
    pub outcome: String,
    pub entries: i32,
    pub removed: i32,
    pub held: i32,
    pub error: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A code emailed to the archive's owners to empty it: hashed, valid for
/// ten minutes, used once, and tried a few times at most.
#[model]
pub struct ArchiveCode {
    pub id: i64,
    pub code_hash: String,
    pub subjects: Option<serde_json::Value>,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
    pub attempts: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
