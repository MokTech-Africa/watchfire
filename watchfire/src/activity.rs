//! What the admins did: every sign-in, failed sign-in and change made in
//! the admin panel or with a command, with who, when and from where.
//!
//! Events are only ever added. Each one keeps the JSON it was written as
//! (`entry`) and the hash of the event before it, and its own hash covers
//! both, so [`check`] finds an event that was changed or taken out of the
//! middle. Taking the newest events away leaves a shorter log that still
//! holds together, which is why `admin:activity --verify` prints the last
//! hash: kept somewhere else, it shows that too.

use laravel::context;
use laravel::db;
use laravel::model::create;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::models::{Admin, AdminEvent};

/// What the first event follows.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const ADMIN_ID: &str = "activity.admin_id";
const ACTOR: &str = "activity.actor";
const IP: &str = "activity.ip";
const USER_AGENT: &str = "activity.user_agent";

/// How many times a write tries again when another took its place in the chain.
const ATTEMPTS: u32 = 5;

/// Notes where the request came from, for the events it records.
pub fn from(request: &Request) {
    context::add_hidden(IP, request.ip().to_string());
    if let Some(agent) = request.header("user-agent") {
        context::add_hidden(USER_AGENT, agent.chars().take(255).collect::<String>());
    }
}

/// Notes who the events of this request are done by.
pub fn acting_as(admin: &Admin) {
    context::add_hidden(ADMIN_ID, admin.id);
    context::add_hidden(ACTOR, admin.named());
}

/// Records `action` as done by whoever is acting: the signed-in admin, or
/// the person at the console.
pub async fn record(action: &str, subject: Option<&str>, details: Value) -> laravel::Result<()> {
    let admin_id = context::get_hidden::<i64>(ADMIN_ID);
    let actor = context::get_hidden::<String>(ACTOR).unwrap_or_else(console);
    write(Entry {
        admin_id,
        actor,
        action: action.to_owned(),
        subject: subject.map(str::to_owned),
        details,
        ip: context::get_hidden(IP),
        user_agent: context::get_hidden(USER_AGENT),
        occurred_at: laravel::now().timestamp(),
    })
    .await
}

/// Records a sign-in that failed, under the email address it gave.
pub async fn record_failed_sign_in(email: &str, known: Option<&Admin>) -> laravel::Result<()> {
    write(Entry {
        admin_id: known.map(|admin| admin.id),
        actor: email.chars().take(255).collect(),
        action: "admin.sign_in_failed".to_owned(),
        subject: None,
        details: serde_json::json!({ "known": known.is_some() }),
        ip: context::get_hidden(IP),
        user_agent: context::get_hidden(USER_AGENT),
        occurred_at: laravel::now().timestamp(),
    })
    .await
}

/// Whoever runs a command, as the operating system names them.
fn console() -> String {
    match std::env::var("USER").or_else(|_| std::env::var("USERNAME")) {
        Ok(user) if !user.is_empty() => format!("console ({user})"),
        _ => "console".to_owned(),
    }
}

/// An event as its hash covers it.
#[derive(Serialize, Deserialize, PartialEq)]
struct Entry {
    admin_id: Option<i64>,
    actor: String,
    action: String,
    subject: Option<String>,
    details: Value,
    ip: Option<String>,
    user_agent: Option<String>,
    occurred_at: Timestamp,
}

async fn write(entry: Entry) -> laravel::Result<()> {
    let text = serde_json::to_string(&entry)?;
    let mut attempt = 1;
    loop {
        let previous = last_hash().await?;
        let hash = hash_of(&previous, &text);
        // `previous` is unique, so of two writes that read the same last
        // event, one fails and reads again...
        let written = create!(AdminEvent {
            admin_id: entry.admin_id,
            actor: &entry.actor,
            action: &entry.action,
            subject: entry.subject.as_deref(),
            details: &entry.details,
            ip: entry.ip.as_deref(),
            user_agent: entry.user_agent.as_deref(),
            occurred_at: entry.occurred_at,
            entry: &text,
            previous: &previous,
            hash: &hash,
        })
        .await;
        match written {
            Ok(_) => return Ok(()),
            Err(error) if attempt < ATTEMPTS && db::is_unique_violation(&error) => attempt += 1,
            Err(error) => return Err(error),
        }
    }
}

/// The hash of the newest event, or [`GENESIS`] before the first.
pub async fn last_hash() -> laravel::Result<String> {
    Ok(AdminEvent::query()
        .order_by(AdminEvent::id.desc())
        .first()
        .await?
        .map_or_else(|| GENESIS.to_owned(), |event| event.hash))
}

fn hash_of(previous: &str, entry: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(previous.as_bytes());
    hasher.update(b"\n");
    hasher.update(entry.as_bytes());
    hex::encode(hasher.finalize())
}

/// Where the log stops holding together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    /// The first event that is wrong.
    pub event: i64,
    pub reason: &'static str,
}

/// How the log stands: how many events hold together, and the first that
/// doesn't, if one doesn't.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub events: u64,
    pub last_hash: String,
    pub broken: Option<Break>,
}

/// Walks the whole log, oldest first, checking each event against the one
/// before it and against what it says it was.
pub async fn check() -> laravel::Result<Standing> {
    let events = AdminEvent::query().order_by(AdminEvent::id).get().await?;
    let mut expected = GENESIS.to_owned();
    let mut checked = 0;
    for event in &events {
        if let Some(reason) = fault(event, &expected) {
            return Ok(Standing {
                events: checked,
                last_hash: expected,
                broken: Some(Break {
                    event: event.id,
                    reason,
                }),
            });
        }
        expected.clone_from(&event.hash);
        checked += 1;
    }
    Ok(Standing {
        events: checked,
        last_hash: expected,
        broken: None,
    })
}

fn fault(event: &AdminEvent, expected: &str) -> Option<&'static str> {
    if event.previous != expected {
        return Some("It doesn't follow the event before it: an event was taken out or changed.");
    }
    if hash_of(&event.previous, &event.entry) != event.hash {
        return Some("Its hash doesn't match what it says: it was changed after it was written.");
    }
    let Ok(written) = serde_json::from_str::<Entry>(&event.entry) else {
        return Some("What was written can't be read: it was changed after it was written.");
    };
    let shown = Entry {
        admin_id: event.admin_id,
        actor: event.actor.clone(),
        action: event.action.clone(),
        subject: event.subject.clone(),
        details: event.details.clone(),
        ip: event.ip.clone(),
        user_agent: event.user_agent.clone(),
        occurred_at: written.occurred_at,
    };
    (written != shown).then_some("What it shows differs from what was written: it was changed after it was written.")
}
