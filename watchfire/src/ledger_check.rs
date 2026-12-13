//! Each anchor checked against the XRP Ledger itself: the transaction a
//! record names must be validated, sent from the account the record names,
//! and carry in its Data field the root the file's proof leads to. Only
//! then does an anchor prove anything without Certigniter.
//!
//! A transaction is looked up once and its answer kept: the ledger can't
//! change a validated transaction. `backup:verify --ledger` asks again for
//! a sample, to catch a copy whose stored answers were tampered with.

use laravel::db::{self, col};
use laravel::http::client;
use laravel::model::create;
use laravel::time::ToSpan;
use ledger::merkle::ALGORITHM;
use serde_json::{Value, json};

use crate::models::{LedgerCheck, StoredRecord};
use crate::sync::settings;

/// The ledger couldn't be asked: no answer, or not one this server reads.
/// Not a problem with the records, so nothing is stored.
#[derive(Debug, thiserror::Error)]
#[error("the XRP Ledger server could not be asked: {0}")]
pub struct Unreachable(String);

/// An anchor as a certificate's record names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub transaction: String,
    pub root: String,
    pub network: Option<String>,
    pub account: Option<String>,
    pub ledger_index: Option<i64>,
}

/// What the ledger said about an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Confirmed,
    /// The ledger doesn't hold what the record says, and why.
    Mismatch(String),
    /// Not in a validated ledger yet: asked again later.
    NotYet,
}

/// What a sweep did.
#[derive(Debug, Default)]
pub struct Sweep {
    pub confirmed: u32,
    pub problems: Vec<String>,
}

/// Looks up the anchors not checked yet, at most `limit` transactions.
pub async fn sweep(limit: i64) -> laravel::Result<Result<Sweep, Unreachable>> {
    let mut done = Sweep::default();
    for anchor in unchecked(limit).await? {
        let outcome = match check(&anchor).await {
            Ok(outcome) => outcome,
            Err(unreachable) => return Ok(Err(unreachable)),
        };
        match &outcome {
            Outcome::Confirmed => done.confirmed += 1,
            Outcome::Mismatch(detail) => done.problems.push(problem(&anchor.transaction, detail)),
            Outcome::NotYet => continue,
        }
        remember(&anchor, &outcome).await?;
    }
    Ok(Ok(done))
}

/// Asks the ledger again about `size` anchors already checked, chosen at
/// random, and about any not checked yet.
pub async fn sample(size: i64) -> laravel::Result<Result<Sweep, Unreachable>> {
    let mut done = match sweep(size).await? {
        Ok(done) => done,
        Err(unreachable) => return Ok(Err(unreachable)),
    };
    for anchor in checked_sample(size).await? {
        match check(&anchor).await {
            Ok(Outcome::Confirmed) => done.confirmed += 1,
            Ok(Outcome::Mismatch(detail)) => done.problems.push(problem(&anchor.transaction, &detail)),
            Ok(Outcome::NotYet) => {}
            Err(unreachable) => return Ok(Err(unreachable)),
        }
    }
    Ok(Ok(done))
}

/// The anchors the ledger contradicted, as problems.
pub async fn mismatches() -> laravel::Result<Vec<String>> {
    Ok(LedgerCheck::query()
        .filter(LedgerCheck::outcome.eq("mismatch"))
        .get()
        .await?
        .into_iter()
        .map(|check| problem(&check.transaction, check.detail.as_deref().unwrap_or("does not match")))
        .collect())
}

fn problem(transaction: &str, detail: &str) -> String {
    format!("anchor {transaction} on the XRP Ledger: {detail}")
}

/// What the ledger holds for `anchor`.
pub async fn check(anchor: &Anchor) -> Result<Outcome, Unreachable> {
    let Some(result) = transaction(anchor).await? else {
        return Ok(Outcome::Mismatch("the ledger has no such transaction".to_owned()));
    };
    if result["validated"].as_bool() != Some(true) {
        return Ok(Outcome::NotYet);
    }
    // API v2 nests the transaction in tx_json; v1 puts its fields at the top.
    let tx = if result["tx_json"].is_object() {
        &result["tx_json"]
    } else {
        &result
    };
    let mismatch = |detail: &str| Ok(Outcome::Mismatch(detail.to_owned()));
    if result["meta"]["TransactionResult"].as_str() != Some("tesSUCCESS") {
        return mismatch("the transaction did not succeed");
    }
    if anchor.account.is_some() && tx["Account"].as_str() != anchor.account.as_deref() {
        return mismatch("it was sent from another account");
    }
    if anchor.ledger_index.is_some() && result["ledger_index"].as_i64() != anchor.ledger_index {
        return mismatch("it is in another ledger");
    }
    match ledger::anchor::root_in_data(tx["Data"].as_str(), ALGORITHM) {
        Some(root) if root == anchor.root => Ok(Outcome::Confirmed),
        Some(_) => mismatch("it carries another root"),
        None => mismatch("it carries no root"),
    }
}

async fn transaction(anchor: &Anchor) -> Result<Option<Value>, Unreachable> {
    let request = json!({
        "method": "tx",
        "params": [{ "transaction": anchor.transaction, "binary": false }],
    });
    let response = client::post(node(anchor.network.as_deref()))
        .json(request)
        .header("accept", "application/json")
        .timeout(10.seconds())
        .await
        .map_err(|_| Unreachable("no answer".to_owned()))?;
    if !response.successful() {
        return Err(Unreachable(format!("HTTP {}", response.status().as_u16())));
    }
    let body: Value = response
        .json()
        .map_err(|_| Unreachable("an unreadable answer".to_owned()))?;
    let result = &body["result"];
    match result["status"].as_str() {
        Some("error") if result["error"] == "txnNotFound" => Ok(None),
        Some("error") => Err(Unreachable(format!(
            "it answered {}",
            result["error"].as_str().unwrap_or("an error")
        ))),
        _ if result.is_object() => Ok(Some(result.clone())),
        _ => Err(Unreachable("an unreadable answer".to_owned())),
    }
}

/// The configured server, or the public one of the anchor's network.
fn node(network: Option<&str>) -> String {
    if let Some(url) = settings().xrpl_url.filter(|url| !url.trim().is_empty()) {
        return url;
    }
    match network {
        Some("testnet") => "https://s.altnet.rippletest.net:51234",
        Some("devnet") => "https://s.devnet.rippletest.net:51234",
        _ => "https://xrplcluster.com",
    }
    .to_owned()
}

/// One anchor per transaction not looked up yet: every certificate in a
/// round names the same transaction and root.
async fn unchecked(limit: i64) -> laravel::Result<Vec<Anchor>> {
    let transactions = db::table("records")
        .select(["anchor_transaction"])
        .distinct()
        .filter(col("kind").eq("certificate"))
        .filter(col("anchor_transaction").is_not_null())
        .filter(col("anchor_transaction").is_not_in(db::table("ledger_checks").select(["transaction"])))
        .limit(limit.unsigned_abs())
        .pluck::<String>("anchor_transaction")
        .await?;
    anchors(transactions).await
}

/// Anchors already looked up, chosen at random.
async fn checked_sample(limit: i64) -> laravel::Result<Vec<Anchor>> {
    let transactions = db::table("ledger_checks")
        .order_by(db::random())
        .limit(limit.unsigned_abs())
        .pluck::<String>("transaction")
        .await?;
    anchors(transactions).await
}

/// Each transaction's anchor, as a certificate still served names it.
async fn anchors(transactions: Vec<String>) -> laravel::Result<Vec<Anchor>> {
    let mut anchors = Vec::with_capacity(transactions.len());
    for transaction in transactions {
        let record = StoredRecord::query()
            .filter(StoredRecord::kind.eq("certificate"))
            .filter(StoredRecord::anchor_transaction.eq(&transaction))
            .first()
            .await?;
        let Some(anchor) = record.as_ref().and_then(|record| record.payload.get("anchor")) else {
            continue;
        };
        let text = |name: &str| anchor.get(name).and_then(Value::as_str).map(str::to_owned);
        let Some(root) = text("root") else {
            continue;
        };
        anchors.push(Anchor {
            transaction,
            root,
            network: text("network"),
            account: text("account"),
            ledger_index: anchor.get("ledger_index").and_then(Value::as_i64),
        });
    }
    Ok(anchors)
}

/// Kept once: two syncs at once may both have asked.
async fn remember(anchor: &Anchor, outcome: &Outcome) -> laravel::Result<()> {
    let (outcome, detail) = match outcome {
        Outcome::Confirmed => ("confirmed", None),
        Outcome::Mismatch(detail) => ("mismatch", Some(detail.as_str())),
        Outcome::NotYet => return Ok(()),
    };
    LedgerCheck::first_or_create(
        LedgerCheck::transaction.eq(&anchor.transaction),
        create!(LedgerCheck {
            transaction: &anchor.transaction,
            root: &anchor.root,
            network: anchor.network.as_deref(),
            outcome,
            detail,
            checked_at: laravel::now(),
        }),
    )
    .await?;
    Ok(())
}
