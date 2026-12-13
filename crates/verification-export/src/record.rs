use serde_json::{Map, Value};

use crate::keys::{Keys, open};
use crate::{Error, FORMAT};

/// What a record is a record of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A certificate as its verification page shows it.
    Certificate,
    /// A file verifiers fetch, served exactly as written: a DID document,
    /// a status list, an achievement.
    Document,
    /// The organization's name and the look of its pages.
    Organization,
    /// An export key, introduced by a key already trusted.
    Key,
    /// A kind a later version adds: counted in the chain, otherwise left alone.
    Other(String),
}

/// Where a certificate stands. Erased and deleted ones are markers that
/// hold no personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Issued,
    Revoked,
    Erased,
    Deleted,
}

impl Status {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Revoked => "revoked",
            Self::Erased => "erased",
            Self::Deleted => "deleted",
        }
    }

    /// Whether the certificate is still served and counted.
    #[must_use]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Issued | Self::Revoked)
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::Issued, Self::Revoked, Self::Erased, Self::Deleted]
            .into_iter()
            .find(|status| status.as_str() == name)
    }
}

/// A signed record, opened.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub kind: Kind,
    /// The certificate's public id, a document's path, a key's `kid`.
    pub subject: String,
    /// Only goes up: a record with a lower or equal version changes nothing.
    pub version: u64,
    pub status: Option<Status>,
    pub payload: Map<String, Value>,
    pub hash: String,
    pub jws: String,
}

impl Record {
    pub fn open(text: &str, trusted: &Keys) -> Result<Self, Error> {
        let signed = open(text, trusted)?;
        let payload = signed.payload;
        let text_of = |name: &str| payload.get(name).and_then(Value::as_str);

        let format = payload.get("format").and_then(Value::as_u64).ok_or(Error::Malformed)?;
        if format > FORMAT {
            return Err(Error::UnknownFormat(format));
        }
        let kind = match text_of("kind").ok_or(Error::Malformed)? {
            "certificate" => Kind::Certificate,
            "document" => Kind::Document,
            "organization" => Kind::Organization,
            "key" => Kind::Key,
            other => Kind::Other(other.to_owned()),
        };
        let status = match (&kind, text_of("status")) {
            (Kind::Certificate, Some(name)) => Some(Status::from_name(name).ok_or(Error::Malformed)?),
            (Kind::Certificate, None) => return Err(Error::Malformed),
            _ => None,
        };
        Ok(Self {
            kind,
            subject: text_of("subject").ok_or(Error::Malformed)?.to_owned(),
            version: payload.get("version").and_then(Value::as_u64).ok_or(Error::Malformed)?,
            status,
            hash: signed.hash,
            jws: text.trim().to_owned(),
            payload,
        })
    }

    /// Whether this is a certificate still served and counted.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.status.is_some_and(Status::is_live)
    }

    /// The public key a `key` record introduces, with its `kid`.
    #[must_use]
    pub fn introduced_key(&self) -> Option<Value> {
        let mut jwk = self.payload.get("jwk")?.clone();
        jwk["kid"] = Value::String(self.subject.clone());
        (self.kind == Kind::Key).then_some(jwk)
    }
}
