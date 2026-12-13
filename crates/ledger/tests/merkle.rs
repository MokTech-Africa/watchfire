//! Merkle trees and their proofs. The fixed vector is shared with the
//! browser's checker (resources/js/tests/utils/anchorProof.test.js); the
//! trees in `vectors.json` are fixed, with their roots and proofs.

use ledger::Error;
use ledger::merkle::{self, ProofStep, Side};
use serde_json::Value;
use sha2::{Digest, Sha256};

const DOCS: [&str; 3] = [
    "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb", // sha256("a")
    "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d", // sha256("b")
    "2e7d2c03a9507ae265ecf5b5356885a53393a2029d241394997265a1a25aefc6", // sha256("c")
];
const LEAF0: &str = "a23bd5b06da9048238a65b3f1d9d0b9e15fae3dde262688e6489aa4c763d1820";
const NODE01: &str = "ad5ca6cddc0b27c6a83e332bf28011769236e6c6a1f786ebf7b5267b37a5bd22";
const ROOT: &str = "cac3d448d4e20a2ad5eae1f500e63c2a7f9217cd14572ba7fd22e26dc1ec2648";

fn sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn files(size: usize) -> Vec<String> {
    (1..=size).map(|index| sha256(&format!("file-{index}"))).collect()
}

#[test]
fn it_builds_the_documented_tree() {
    let tree = merkle::build(&DOCS).unwrap();

    assert_eq!(merkle::leaf(DOCS[0]).unwrap(), LEAF0);
    assert_eq!(merkle::node(LEAF0, &merkle::leaf(DOCS[1]).unwrap()).unwrap(), NODE01);
    assert_eq!(tree.root, ROOT);
    // The third leaf has no partner at the bottom, so its one step is the pair above it.
    assert_eq!(
        tree.proofs[2],
        [ProofStep {
            side: Side::Left,
            hash: NODE01.to_owned()
        }]
    );
}

#[test]
fn a_single_file_is_its_own_root_with_an_empty_proof() {
    let tree = merkle::build(&DOCS[..1]).unwrap();

    assert_eq!(tree.root, LEAF0);
    assert_eq!(tree.proofs, [Vec::<ProofStep>::new()]);
}

#[test]
fn it_matches_the_fixed_trees_and_their_proofs() {
    let vectors: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();

    for vector in vectors["merkle_trees"].as_array().unwrap() {
        let documents: Vec<String> = serde_json::from_value(vector["documents"].clone()).unwrap();
        let proofs: Vec<Vec<ProofStep>> = serde_json::from_value(vector["proofs"].clone()).unwrap();
        let tree = merkle::build(&documents).unwrap();

        assert_eq!(tree.root, vector["root"].as_str().unwrap(), "{} files", documents.len());
        assert_eq!(tree.proofs, proofs, "{} files", documents.len());
        assert_eq!(serde_json::to_value(&tree.proofs).unwrap(), vector["proofs"]);
    }
}

#[test]
fn every_file_of_every_size_of_tree_proves_its_way_to_the_root_and_nothing_else_does() {
    for size in [1, 2, 3, 4, 5, 7, 8, 9, 16, 33] {
        let docs = files(size);
        let tree = merkle::build(&docs).unwrap();
        let most_steps = (size.max(2) - 1).bit_width();

        for (index, doc) in docs.iter().enumerate() {
            let proof = &tree.proofs[index];
            assert!(merkle::verify(doc, proof, &tree.root).unwrap());
            assert!(proof.len() <= most_steps as usize);

            // Another file with this proof, or this file with another's proof, fails.
            assert!(!merkle::verify(&sha256("forged"), proof, &tree.root).unwrap());
            if size > 1 {
                assert!(!merkle::verify(doc, &tree.proofs[(index + 1) % size], &tree.root).unwrap());
            }
        }
    }
}

#[test]
fn a_file_never_shares_a_root_with_a_different_list_of_files() {
    let docs = files(3);
    let duplicated = [&docs[..], &docs[2..]].concat();

    // Duplicating the odd last leaf (the naive scheme) would make these two collide.
    assert_ne!(
        merkle::build(&docs).unwrap().root,
        merkle::build(&duplicated).unwrap().root
    );
    // An inner node can't pass for a leaf: the prefixes differ.
    assert_ne!(merkle::leaf(NODE01).unwrap(), NODE01);
}

#[test]
fn it_refuses_what_isnt_a_hash_or_a_proof() {
    assert_eq!(merkle::build::<&str>(&[]), Err(Error::EmptyTree));
    assert_eq!(merkle::leaf("not-a-hash"), Err(Error::InvalidHash));
    assert_eq!(merkle::leaf(&format!("{}\n", DOCS[0])), Err(Error::InvalidHash));
    assert_eq!(merkle::node(DOCS[0], &DOCS[1][1..]), Err(Error::InvalidHash));
    assert_eq!(merkle::build(&[DOCS[0], "zz"]), Err(Error::InvalidHash));

    let bad_step = [ProofStep {
        side: Side::Right,
        hash: "nope".to_owned(),
    }];
    assert_eq!(merkle::root_from(DOCS[0], &bad_step), Err(Error::InvalidHash));
    assert!(serde_json::from_str::<ProofStep>(&format!(r#"{{"side":"up","hash":"{NODE01}"}}"#)).is_err());
}

#[test]
fn hex_is_read_in_either_case_and_written_in_lowercase() {
    let tree = merkle::build(&DOCS).unwrap();
    let vectors: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let upper = &vectors["merkle_uppercase"];
    let document = upper["document"].as_str().unwrap();

    // Ledgers print hex in capitals.
    assert!(merkle::verify(DOCS[0], &tree.proofs[0], &ROOT.to_uppercase()).unwrap());
    assert_eq!(merkle::leaf(document).unwrap(), upper["leaf"].as_str().unwrap());
    assert_eq!(
        merkle::node(document, document).unwrap(),
        upper["node"].as_str().unwrap()
    );
}

#[test]
fn trees_join_under_one_root_and_a_file_proves_its_way_through_both() {
    let anchors: Vec<_> = [3, 1, 6, 2, 9]
        .iter()
        .map(|&size| merkle::build(&files(size)).unwrap())
        .collect();
    let roots: Vec<&str> = anchors.iter().map(|anchor| anchor.root.as_str()).collect();
    let joined = merkle::combine(&roots).unwrap();

    for (anchor, up) in anchors.iter().zip(&joined.proofs) {
        assert_eq!(merkle::climb(&anchor.root, up).unwrap(), joined.root);
        for (file, proof) in files(anchor.proofs.len()).iter().zip(&anchor.proofs) {
            let whole: Vec<ProofStep> = proof.iter().chain(up).cloned().collect();
            assert!(merkle::verify(file, &whole, &joined.root).unwrap());
        }
    }
    // One anchor alone is its own root; a root is never taken for a file.
    let alone = merkle::combine(&roots[..1]).unwrap();
    assert_eq!((alone.root.as_str(), alone.proofs[0].len()), (roots[0], 0));
    assert!(!merkle::verify(roots[0], &joined.proofs[0], &joined.root).unwrap());
    assert_eq!(merkle::combine::<&str>(&[]), Err(Error::EmptyTree));
}
