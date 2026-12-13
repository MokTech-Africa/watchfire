use serde_json::{Value, json};
use verification_export::{
    Digest, Entry, Error, GENESIS, Head, Keys, Page, PageEntry, PageMeta, Record, Signer, next_chain, sign,
};

struct Log {
    signer: Signer,
    keys: Keys,
    entries: Vec<PageEntry>,
    chain: String,
}

impl Log {
    fn new() -> Self {
        let (signer, jwk) = Signer::generate("export-1").unwrap();
        let mut keys = Keys::default();
        keys.insert("export-1", jwk);
        Self {
            signer,
            keys,
            entries: Vec::new(),
            chain: GENESIS.to_owned(),
        }
    }

    fn append(&mut self, change: &str, payload: &Value, with_record: bool) -> String {
        let text = sign(&self.signer, payload).unwrap();
        let record = Record::open(&text, &self.keys).unwrap();
        let entry = Entry {
            sequence: self.entries.len() as u64 + 1,
            change: change.to_owned(),
            subject: record.subject.clone(),
            version: record.version,
            record_hash: record.hash.clone(),
            actor: Some("organization".to_owned()),
        };
        self.chain = next_chain(&self.chain, &entry.hash());
        self.entries.push(PageEntry {
            entry,
            record: with_record.then(|| text.clone()),
        });
        text
    }

    fn page(&self) -> Page {
        let head = Head {
            sequence: self.entries.len() as u64,
            chain: self.chain.clone(),
            count: 0,
            digest: Digest::default(),
        };
        Page {
            data: self.entries.clone(),
            meta: PageMeta {
                next_cursor: head.sequence,
                has_more: false,
                head: head.sign(&self.signer).unwrap(),
            },
        }
    }
}

fn certificate(id: &str, version: u64, status: &str) -> Value {
    json!({ "format": 1, "kind": "certificate", "subject": id, "version": version, "status": status })
}

#[test]
fn a_page_whose_chain_and_head_agree_opens() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), false);
    log.append("revoked", &certificate("a", 2, "revoked"), true);
    log.append("issued", &certificate("b", 1, "issued"), true);

    let opened = log.page().open(0, GENESIS, &log.keys).unwrap();

    assert_eq!(opened.changes.len(), 3);
    assert!(opened.changes[0].record.is_none());
    assert!(opened.changes[1].record.as_ref().unwrap().is_live());
    assert_eq!(opened.head.sequence, 3);
    assert_eq!(opened.head.chain, log.chain);
}

#[test]
fn a_page_continues_from_where_the_backup_stopped() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), true);
    let after_first = log.chain.clone();
    log.append("issued", &certificate("b", 1, "issued"), true);
    let mut page = log.page();
    page.data.remove(0);

    assert!(page.open(1, &after_first, &log.keys).is_ok());
    assert_eq!(page.open(1, GENESIS, &log.keys), Err(Error::ChainBreak(2)));
}

#[test]
fn an_entry_taken_out_of_a_page_is_a_gap() {
    let mut log = Log::new();
    for id in ["a", "b", "c"] {
        log.append("issued", &certificate(id, 1, "issued"), true);
    }
    let mut page = log.page();
    page.data.remove(1);

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::Gap { after: 1, found: 3 }));
}

#[test]
fn a_changed_entry_breaks_the_chain() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), true);
    log.append("revoked", &certificate("a", 2, "revoked"), true);
    let mut page = log.page();
    page.data[1].entry.actor = Some("staff".to_owned());

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::ChainBreak(2)));
}

#[test]
fn a_record_left_out_of_a_page_is_refused() {
    let mut log = Log::new();
    // An entry a later one replaced travels without its record...
    log.append("issued", &certificate("a", 1, "issued"), false);
    log.append("revoked", &certificate("a", 2, "revoked"), true);
    let mut page = log.page();
    assert!(page.open(0, GENESIS, &log.keys).is_ok());
    page.data[1].record = None;

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::RecordMissing(2)));
}

#[test]
fn a_record_that_is_not_the_one_its_entry_names_is_refused() {
    let mut log = Log::new();
    let first = log.append("issued", &certificate("a", 1, "issued"), true);
    log.append("issued", &certificate("b", 1, "issued"), true);
    let mut page = log.page();
    page.data[1].record = Some(first);

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::RecordMismatch(2)));
}

#[test]
fn a_record_signed_by_another_key_is_refused() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), true);
    let mut page = log.page();
    let (forger, _) = Signer::generate("export-1").unwrap();
    page.data[0].record = Some(sign(&forger, &certificate("a", 1, "issued")).unwrap());

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::BadSignature));
}

#[test]
fn a_key_nobody_introduced_is_not_trusted() {
    let log = Log::new();
    let (stranger, _) = Signer::generate("export-9").unwrap();
    let text = sign(&stranger, &certificate("a", 1, "issued")).unwrap();

    assert_eq!(
        Record::open(&text, &log.keys),
        Err(Error::UnknownKey("export-9".to_owned()))
    );
}

#[test]
fn a_key_introduced_by_a_trusted_one_signs_what_follows_it() {
    let mut log = Log::new();
    let (next, jwk) = Signer::generate("export-2").unwrap();
    log.append(
        "key_added",
        &json!({ "format": 1, "kind": "key", "subject": "export-2", "version": 1, "jwk": jwk }),
        true,
    );
    let mut keys = log.keys.clone();
    keys.insert("export-2", jwk);
    let text = sign(&next, &certificate("a", 1, "issued")).unwrap();
    let record = Record::open(&text, &keys).unwrap();
    log.entries.push(PageEntry {
        entry: Entry {
            sequence: 2,
            change: "issued".to_owned(),
            subject: "a".to_owned(),
            version: 1,
            record_hash: record.hash,
            actor: None,
        },
        record: Some(text),
    });
    log.chain = next_chain(&log.chain, &log.entries[1].entry.hash());
    log.signer = next;

    let opened = log.page().open(0, GENESIS, &log.keys).unwrap();

    assert_eq!(opened.introduced.len(), 1);
    assert_eq!(opened.introduced[0]["kid"], "export-2");
}

#[test]
fn a_head_that_stops_short_of_the_page_is_refused() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), true);
    let short = log.page();
    log.append("issued", &certificate("b", 1, "issued"), true);
    let mut page = log.page();
    page.meta.head = short.meta.head;

    assert_eq!(page.open(0, GENESIS, &log.keys), Err(Error::HeadMismatch));
}

#[test]
fn an_empty_page_leaves_the_backup_where_it_is() {
    let mut log = Log::new();
    log.append("issued", &certificate("a", 1, "issued"), true);
    let page = Page {
        data: Vec::new(),
        ..log.page()
    };

    assert!(page.open(1, &log.chain, &log.keys).is_ok());
}

#[test]
fn a_format_from_the_future_is_named_not_guessed() {
    let log = Log::new();
    let text = sign(
        &log.signer,
        &json!({ "format": 2, "kind": "certificate", "subject": "a", "version": 1, "status": "issued" }),
    )
    .unwrap();

    assert_eq!(Record::open(&text, &log.keys), Err(Error::UnknownFormat(2)));
}

#[test]
fn the_digest_keeps_up_with_records_and_forgets_the_order() {
    let (a, b) = ("11".repeat(32), "ff".repeat(32));
    let mut forward = Digest::default();
    forward.add(&a).unwrap();
    forward.add(&b).unwrap();
    let mut backward = Digest::default();
    backward.add(&b).unwrap();
    backward.add(&a).unwrap();
    assert_eq!(forward, backward);

    forward.subtract(&a).unwrap();
    let mut only_b = Digest::default();
    only_b.add(&b).unwrap();
    assert_eq!(forward, only_b);
}

#[test]
fn the_digest_carries_and_wraps_like_a_256_bit_number() {
    let mut digest = Digest::default();
    digest.add(&format!("{}01", "00".repeat(31))).unwrap();
    digest.add(&format!("{}ff", "00".repeat(31))).unwrap();
    assert_eq!(digest.hex(), format!("{}0100", "00".repeat(30)));

    let mut wrapped = Digest::default();
    wrapped.subtract(&format!("{}01", "00".repeat(31))).unwrap();
    assert_eq!(wrapped.hex(), "ff".repeat(32));
}
