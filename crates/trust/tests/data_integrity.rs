//! A credential the reference implementation (Digital Bazaar's
//! eddsa-rdfc-2022 cryptosuite) signed with a fixed Ed25519 key: a proof we
//! make is the proof any eddsa-rdfc-2022 verifier expects, to the byte.

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Map, Value, json};
use trust::{data_integrity, keys, linked_data};

fn vector() -> Value {
    serde_json::from_str(include_str!("fixtures/data-integrity-vector.json")).unwrap()
}

fn key() -> SigningKey {
    let seed: [u8; 32] = hex::decode(vector()["seedHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    SigningKey::from_bytes(&seed)
}

fn signed() -> Map<String, Value> {
    let vector = vector();
    let mut credential = vector["credential"].as_object().unwrap().clone();
    let mut proof = vector["proofOptions"].as_object().unwrap().clone();
    proof.insert("proofValue".to_owned(), vector["proofValue"].clone());
    credential.insert("proof".to_owned(), Value::Object(proof));
    credential
}

fn public_key() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

#[test]
fn it_signs_the_credential_exactly_as_the_reference_implementation_does() {
    let vector = vector();
    let credential = vector["credential"].as_object().unwrap();
    let method = vector["proofOptions"]["verificationMethod"].as_str().unwrap();
    let signed =
        data_integrity::sign::<linked_data::Error>(credential, method, |data| Ok(key().sign(data).to_bytes().to_vec()))
            .unwrap();

    let mut expected = vector["proofOptions"].as_object().unwrap().clone();
    expected.insert("proofValue".to_owned(), vector["proofValue"].clone());
    assert_eq!(signed["proof"], Value::Object(expected));
}

#[test]
fn it_verifies_the_reference_implementations_proof_with_its_published_key() {
    let published = keys::ed25519_from_multibase(vector()["publicKeyMultibase"].as_str().unwrap()).unwrap();
    assert_eq!(published, public_key());
    assert!(data_integrity::verify(&signed(), &published));
}

#[test]
fn it_refuses_a_proof_that_does_not_match() {
    type Tamper = fn(&mut Map<String, Value>);
    let cases: [(&str, Tamper); 10] = [
        ("a changed name", |c| c["name"] = json!("Something else")),
        ("another recipient", |c| {
            c["credentialSubject"]["id"] = json!("urn:uuid:00000000-0000-5000-8000-000000000000");
        }),
        ("an undefined property added", |c| {
            c.insert("extra".to_owned(), json!("x"));
        }),
        ("another verification method", |c| {
            let method = format!("{}X", c["proof"]["verificationMethod"].as_str().unwrap());
            c["proof"]["verificationMethod"] = json!(method);
        }),
        ("another purpose", |c| {
            c["proof"]["proofPurpose"] = json!("authentication");
        }),
        ("another cryptosuite", |c| {
            c["proof"]["cryptosuite"] = json!("eddsa-jcs-2022");
        }),
        ("a proof with another context", |c| {
            c["proof"]["@context"] = json!(["https://www.w3.org/ns/credentials/v2"]);
        }),
        ("a cut signature", |c| {
            let value = c["proof"]["proofValue"].as_str().unwrap();
            c["proof"]["proofValue"] = json!(value[..value.len() - 4]);
        }),
        ("no multibase prefix", |c| {
            let value = c["proof"]["proofValue"].as_str().unwrap();
            c["proof"]["proofValue"] = json!(value[1..]);
        }),
        ("two proofs", |c| {
            let proof = c["proof"].clone();
            c["proof"] = json!([proof.clone(), proof]);
        }),
    ];
    for (case, tamper) in cases {
        let mut credential = signed();
        tamper(&mut credential);
        assert!(!data_integrity::verify(&credential, &public_key()), "{case}");
    }
}

#[test]
fn it_refuses_to_sign_what_a_verifier_in_safe_mode_would_refuse() {
    let mut credential = vector()["credential"].as_object().unwrap().clone();
    credential.insert("extra".to_owned(), json!("x"));
    let error = data_integrity::sign::<linked_data::Error>(&credential, "did:web:x.test#k", |data| Ok(data.to_vec()))
        .unwrap_err();
    assert_eq!(error.to_string(), "safe mode: invalid property extra");
}

#[test]
fn it_refuses_another_key() {
    let other = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    assert!(!data_integrity::verify(&signed(), &other));
}

#[test]
fn base58btc_round_trips_bytes_leading_zeros_as_ones() {
    for bytes in [&[0, 0, 1][..], &[7; 34], &[0xff], &[]] {
        assert_eq!(trust::base58::decode(&trust::base58::encode(bytes)).unwrap(), bytes);
    }
    assert_eq!(trust::base58::encode(&[0, 0, 0, 1]), "1112");
    assert!(trust::base58::decode("0OIl").is_none());
    let multibase = vector()["publicKeyMultibase"].as_str().unwrap().to_owned();
    assert!(keys::ed25519_from_multibase(&multibase[1..]).is_none());
}
