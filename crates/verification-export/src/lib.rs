//! The verification export: what Certigniter signs for an organization's
//! backup, and what a backup server checks before it keeps or serves any
//! of it (docs/backup-specification.md).
//!
//! - A **record** is one thing a verification page shows or a verifier
//!   fetches, as a compact JWS signed with an export key (Ed25519).
//! - The **change log** is a chain of entries, each naming the record it
//!   wrote by its hash. A page of the log ends with a signed **head**: the
//!   sequence, the chain, how many certificates are live and a digest of
//!   their records. Anything dropped or changed breaks the chain or the head.
//!
//! Every format here is a contract with servers other people write, so the
//! output stays byte for byte what it is and only ever grows.

mod digest;
mod head;
mod keys;
mod page;
mod record;

pub use digest::Digest;
pub use head::Head;
pub use keys::{Keys, Signed, Signer, open, sign};
pub use page::{Change, Entry, Export, ExportStatus, Manifest, Opened, Page, PageEntry, PageMeta, Part, next_chain};
pub use record::{Kind, Record, Status};

/// The newest format this crate reads and writes.
pub const FORMAT: u64 = 1;

/// The chain before its first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Why something in an export can't be trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not a signed export record")]
    Malformed,
    #[error("signed by `{0}`, a key this backup doesn't trust")]
    UnknownKey(String),
    #[error("the signature does not match")]
    BadSignature,
    #[error("format {0} is newer than this server reads")]
    UnknownFormat(u64),
    #[error("the log skips from entry {after} to {found}")]
    Gap { after: u64, found: u64 },
    #[error("the chain breaks at entry {0}")]
    ChainBreak(u64),
    #[error("the record sent with entry {0} is not the one it names")]
    RecordMismatch(u64),
    #[error("entry {0} is its subject's last in the page and came without its record")]
    RecordMissing(u64),
    #[error("the head does not match the page it ends")]
    HeadMismatch,
}
