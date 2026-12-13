//! The revocation registry's chain. The fixed vector is shared with the
//! browser's checker; the chain in `vectors.json` is fixed, with its hashes.

use jiff::Timestamp;
use ledger::registry::{self, RegistryEntry, RegistryStatus};
use ledger::{ChainBreak, Error, hashed_time};
use serde_json::Value;

const DOCUMENT: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"; // sha256("a")
const KEY: &str = "e793cb9d280d065c56a7d08389cb9dc170015d6b68430e114d4eac04b083ba60";
const REVOKED: &str = "286a5df921e35569f40d9a0ea93277077fa92611ca63ce569c5a4b8dc841d5a0"; // 1|key|revoked|2026-11-06T09:00:00Z
const VALID: &str = "90e7800b0541268984d7b279eb2d95a927099f59ac55d828515998d8f86fe40d"; // 2|key|valid|2026-11-06T09:05:00Z

fn at(moment: &str) -> Timestamp {
    moment.parse().unwrap()
}

fn fixed_chain() -> Vec<RegistryEntry> {
    let vectors: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    vectors["registry_chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| RegistryEntry {
            sequence: entry["sequence"].as_i64().unwrap(),
            key: entry["key"].as_str().unwrap().to_owned(),
            status: entry["status"].as_str().unwrap().parse().unwrap(),
            at: at(entry["moment"].as_str().unwrap()),
            hash: entry["hash"].as_str().unwrap().to_owned(),
        })
        .collect()
}

#[test]
fn a_file_is_keyed_by_a_hash_of_its_hash_never_by_its_hash() {
    assert_eq!(registry::status_key(DOCUMENT).unwrap(), KEY);
    assert_ne!(KEY, DOCUMENT);
}

#[test]
fn entries_chain_from_32_zero_bytes_each_over_the_one_before() {
    let genesis = "0".repeat(64);
    let first = registry::entry_hash(&genesis, 1, KEY, RegistryStatus::Revoked, at("2026-11-06T09:00:00Z")).unwrap();
    let second = |previous: &str, moment: &str| {
        registry::entry_hash(previous, 2, KEY, RegistryStatus::Valid, at(moment)).unwrap()
    };

    assert_eq!(first, REVOKED);
    assert_eq!(second(&first, "2026-11-06T09:05:00Z"), VALID);
    // Any change to an entry, or to the one before, changes the hash.
    assert_ne!(second(&first, "2026-11-06T09:05:01Z"), VALID);
    assert_ne!(second(VALID, "2026-11-06T09:05:00Z"), VALID);
}

#[test]
fn times_are_hashed_as_utc_to_the_second_whatever_zone_they_come_in() {
    assert_eq!(hashed_time(at("2026-11-06T12:00:00.750+03:00")), "2026-11-06T09:00:00Z");
    assert_eq!(hashed_time(at("1969-12-31T23:59:59.900Z")), "1969-12-31T23:59:59Z");
}

#[test]
fn it_matches_the_fixed_chain() {
    let vectors: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let mut previous = "0".repeat(64);

    for vector in vectors["registry_chain"].as_array().unwrap() {
        let key = registry::status_key(vector["document"].as_str().unwrap()).unwrap();
        let moment = at(vector["moment"].as_str().unwrap());
        let status = vector["status"].as_str().unwrap().parse().unwrap();
        previous = registry::entry_hash(&previous, vector["sequence"].as_i64().unwrap(), &key, status, moment).unwrap();

        assert_eq!(key, vector["key"].as_str().unwrap());
        assert_eq!(hashed_time(moment), vector["at"].as_str().unwrap());
        assert_eq!(previous, vector["hash"].as_str().unwrap());
    }
    assert_eq!(registry::verify(&fixed_chain()), Ok(()));
}

#[test]
fn verifying_finds_the_first_entry_out_of_place_or_altered() {
    let chain = fixed_chain();
    let broken_at = |chain: &[RegistryEntry]| registry::verify(chain).unwrap_err().sequence;

    let mut altered = chain.clone();
    altered[2].status = RegistryStatus::Revoked;
    assert_eq!(broken_at(&altered), 3);

    let mut backdated = chain.clone();
    backdated[1].at = at("2026-11-06T08:59:59Z");
    assert_eq!(broken_at(&backdated), 2);

    let mut missing = chain.clone();
    missing.remove(1);
    assert_eq!(broken_at(&missing), 2);

    let mut swapped = chain.clone();
    swapped.swap(0, 1);
    assert_eq!(registry::verify(&swapped), Err(ChainBreak { sequence: 1 }));

    // An entry rehashed after a change still breaks the one after it.
    let mut rehashed = chain.clone();
    rehashed[0].status = RegistryStatus::Deleted;
    rehashed[0].hash =
        registry::entry_hash(&"0".repeat(64), 1, &rehashed[0].key, rehashed[0].status, rehashed[0].at).unwrap();
    assert_eq!(broken_at(&rehashed), 2);

    // Dropping the newest entries leaves a valid prefix: the anchored
    // checkpoint, not the chain, shows those are missing.
    assert_eq!(registry::verify(&chain[..3]), Ok(()));
}

#[test]
fn only_a_sha256_has_a_key() {
    assert_eq!(registry::status_key("nope"), Err(Error::InvalidHash));
    assert_eq!(
        registry::entry_hash("nope", 1, KEY, RegistryStatus::Valid, at("2026-11-06T09:00:00Z")),
        Err(Error::InvalidHash)
    );
}

#[test]
fn statuses_keep_their_published_names() {
    for name in ["revoked", "replaced", "deleted", "superseded", "valid"] {
        assert_eq!(name.parse::<RegistryStatus>().unwrap().as_str(), name);
    }
    assert!("Revoked".parse::<RegistryStatus>().is_err());
}

#[test]
fn a_checkpoint_is_hashed_apart_from_files_keys_and_nodes() {
    // The browser's checker computes the same (anchorProof.test.js).
    let head = VALID;
    let checkpoint = registry::checkpoint(head).unwrap();
    assert_eq!(
        checkpoint,
        "b719db0f2f8460c9061d0fde39899959d91474584d5939ed679944e51474c901"
    );
    assert_ne!(checkpoint, ledger::merkle::leaf(head).unwrap());
    assert_ne!(checkpoint, registry::status_key(head).unwrap());
    assert!(registry::checkpoint("not a hash").is_err());
}
