//! The audit chains' links, tamper evidence and `diff`. The chains in
//! `vectors.json` are fixed rows, as the database hands them back, with
//! their hashes.

use jiff::Timestamp;
use ledger::ChainBreak;
use ledger::audit::{self, AuditEntry, ChainEntry, ChainHead, ChainWalk, GENESIS_HASH, StaffAuditEntry};
use serde_json::{Map, Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}

fn text(row: &Value, field: &str) -> Option<String> {
    row[field].as_str().map(str::to_owned)
}

/// A jsonb column as read back: JSON text, or null.
fn jsonb(row: &Value, field: &str) -> Option<Value> {
    row[field].as_str().map(|json| serde_json::from_str(json).unwrap())
}

fn created_at(row: &Value) -> Timestamp {
    format!("{}Z", row["created_at"].as_str().unwrap().replace(' ', "T"))
        .parse()
        .unwrap()
}

fn audit_chain() -> Vec<(AuditEntry, String)> {
    vectors()["audit_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let entry = AuditEntry {
                organization_id: row["organization_id"].as_i64().unwrap(),
                sequence: row["sequence"].as_i64().unwrap(),
                previous_hash: text(row, "previous_hash").unwrap(),
                actor_type: text(row, "actor_type").unwrap(),
                actor_user_id: row["actor_user_id"].as_i64(),
                actor_label: text(row, "actor_label").unwrap(),
                action: text(row, "action").unwrap(),
                subject_type: text(row, "subject_type"),
                subject_id: row["subject_id"].as_i64(),
                subject_label: text(row, "subject_label"),
                changes: jsonb(row, "changes"),
                context: jsonb(row, "context"),
                ip_address: text(row, "ip_address"),
                user_agent: text(row, "user_agent"),
                created_at: created_at(row),
            };
            (entry, text(row, "hash").unwrap())
        })
        .collect()
}

fn staff_chain() -> Vec<(StaffAuditEntry, String)> {
    vectors()["staff_audit_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let entry = StaffAuditEntry {
                sequence: row["sequence"].as_i64().unwrap(),
                previous_hash: text(row, "previous_hash").unwrap(),
                actor_user_id: row["actor_user_id"].as_i64(),
                actor_label: text(row, "actor_label").unwrap(),
                action: text(row, "action").unwrap(),
                subject_type: text(row, "subject_type"),
                subject_id: text(row, "subject_id"),
                subject_label: text(row, "subject_label"),
                organization_id: row["organization_id"].as_i64(),
                changes: jsonb(row, "changes"),
                reason: text(row, "reason"),
                ip_address: text(row, "ip_address"),
                user_agent: text(row, "user_agent"),
                created_at: created_at(row),
            };
            (entry, text(row, "hash").unwrap())
        })
        .collect()
}

fn head_of<E>(chain: &[(E, String)]) -> ChainHead {
    ChainHead {
        sequence: i64::try_from(chain.len()).unwrap(),
        hash: chain
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |(_, hash)| hash.clone()),
    }
}

fn broken_at(chain: Vec<(AuditEntry, String)>, head: &ChainHead) -> i64 {
    audit::verify(chain, Some(head)).unwrap_err().sequence
}

#[test]
fn entries_hash_to_their_fixed_hashes() {
    for (entry, hash) in audit_chain() {
        assert_eq!(entry.hash(), hash, "audit entry {}", entry.sequence);
    }
    for (entry, hash) in staff_chain() {
        assert_eq!(entry.hash(), hash, "staff entry {}", entry.sequence);
    }
}

#[test]
fn each_entry_links_to_the_one_before_it_starting_from_the_genesis_hash() {
    let chain = audit_chain();

    assert_eq!(chain[0].0.previous_hash, GENESIS_HASH);
    for pair in chain.windows(2) {
        assert_eq!(pair[1].0.previous_hash, pair[0].1);
    }
    let head = head_of(&chain);
    assert_eq!(audit::verify(chain, Some(&head)), Ok(()));

    let staff = staff_chain();
    let head = head_of(&staff);
    assert_eq!(audit::verify(staff, Some(&head)), Ok(()));
}

#[test]
fn an_empty_chain_is_intact_until_its_head_says_otherwise() {
    let none = Vec::<(AuditEntry, String)>::new();

    assert_eq!(audit::verify(none.clone(), None), Ok(()));
    assert_eq!(audit::verify(none.clone(), Some(&head_of(&none))), Ok(()));
    assert_eq!(
        audit::verify(none, Some(&head_of(&audit_chain()))),
        Err(ChainBreak { sequence: 1 })
    );
}

#[test]
fn an_edited_entry_is_found() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain[1].0.actor_label = "Someone else".to_owned();

    assert_eq!(broken_at(chain, &head), 2);
}

#[test]
fn any_hashed_field_counts() {
    let original = audit_chain().remove(1).0;
    let edits: [fn(&mut AuditEntry); 12] = [
        |e| e.organization_id += 1,
        |e| e.actor_type = "user".to_owned(),
        |e| e.actor_user_id = Some(1),
        |e| e.action = "certificate.reinstated".to_owned(),
        |e| e.subject_type = None,
        |e| e.subject_id = Some(902),
        |e| e.subject_label = None,
        |e| e.changes = Some(json!({})),
        |e| e.context.as_mut().unwrap()["count"] = json!(3.5),
        |e| e.ip_address = Some("203.0.113.8".to_owned()),
        |e| e.user_agent = Some(String::new()),
        |e| e.created_at += jiff::SignedDuration::from_secs(1),
    ];
    for (index, edit) in edits.iter().enumerate() {
        let mut entry = original.clone();
        edit(&mut entry);
        assert_ne!(entry.hash(), original.hash(), "edit {index}");
    }

    // Key order and sub-second precision are not part of what an entry says.
    let mut reordered = original.clone();
    let context = reordered.context.take().unwrap();
    let reversed: Map<String, Value> = context.as_object().unwrap().clone().into_iter().rev().collect();
    reordered.context = Some(Value::Object(reversed));
    reordered.created_at += jiff::SignedDuration::from_millis(999);
    assert_eq!(reordered.hash(), original.hash());
}

#[test]
fn an_edited_entry_whose_hash_was_recomputed_still_breaks_the_next_link() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain[1].0.subject_label = Some("Forged".to_owned());
    chain[1].1 = "a".repeat(64);

    assert_eq!(broken_at(chain, &head), 2);
}

#[test]
fn a_forged_entry_whose_hash_was_recomputed_and_relinked_by_its_successor_is_still_found() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain[1].0.subject_label = Some("Forged".to_owned());
    chain[1].1 = chain[1].0.hash();
    chain[2].0.previous_hash = chain[1].1.clone();

    assert_eq!(broken_at(chain, &head), 3);
}

#[test]
fn a_deleted_entry_in_the_middle_is_found() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain.remove(1);

    assert_eq!(broken_at(chain, &head), 2);
}

#[test]
fn deleted_newest_entries_are_found_through_the_head() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain.truncate(1);

    assert_eq!(broken_at(chain.clone(), &head), 2);
    // Without a head there is nothing to tell a shortened chain from a short one.
    assert_eq!(audit::verify(chain, None), Ok(()));
}

#[test]
fn a_head_that_disagrees_with_the_last_entry_is_found() {
    let chain = audit_chain();
    let mut head = head_of(&chain);
    head.hash = "f".repeat(64);

    assert_eq!(broken_at(chain, &head), 4);
}

#[test]
fn reordered_entries_are_found() {
    let mut chain = audit_chain();
    let head = head_of(&chain);
    chain.swap(1, 2);

    assert_eq!(broken_at(chain, &head), 2);
}

#[test]
fn a_walk_checks_a_chain_page_by_page() {
    let chain = staff_chain();
    let head = head_of(&chain);
    let mut walk = ChainWalk::new();

    for (entry, hash) in &chain {
        walk.step(entry, hash).unwrap();
    }
    assert_eq!(walk.clone().finish(Some(&head)), Ok(()));
    assert_eq!(walk.step(&chain[0].0, &chain[0].1), Err(ChainBreak { sequence: 3 }));
}

#[test]
fn diff_lists_only_what_changed_as_from_and_to() {
    let before = json!({"name": "A", "email": "a@x.test", "count": 1});
    let after = json!({"name": "B", "email": "a@x.test", "website": "https://x.test", "count": 1.0, "gone": null});
    let before_reordered = json!({"tags": {"b": 2, "a": 1}});
    let after_reordered = json!({"tags": {"a": 1, "b": 2}});

    let changes = audit::diff(before.as_object().unwrap(), after.as_object().unwrap());

    assert_eq!(
        Value::Object(changes),
        json!({
            "name": {"from": "A", "to": "B"},
            "website": {"from": null, "to": "https://x.test"},
        })
    );
    assert!(
        audit::diff(
            before_reordered.as_object().unwrap(),
            after_reordered.as_object().unwrap()
        )
        .is_empty()
    );
}
