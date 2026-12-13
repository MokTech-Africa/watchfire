//! Canonical N-Quads from the reference implementation (jsonld.js in safe
//! mode, rdf-canonize RDFC-1.0): the same vectors the browser holds to,
//! so every credential canonicalizes to the bytes every other verifier gets.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use trust::linked_data::{CONTEXTS, canonical};

fn vectors() -> Vec<Value> {
    let file: Value = serde_json::from_str(include_str!("fixtures/canonicalization-vectors.json")).unwrap();
    file["cases"].as_array().unwrap().clone()
}

#[test]
fn it_canonicalizes_each_document_as_the_reference_implementation_does() {
    let mut checked = 0;
    for vector in vectors()
        .iter()
        .filter(|vector| vector.get("error") != Some(&Value::Bool(true)))
    {
        let name = vector["name"].as_str().unwrap();
        let got = canonical(&vector["document"]).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(got, vector["nquads"].as_str().unwrap(), "{name}");
        checked += 1;
    }
    assert!(checked > 5);
}

#[test]
fn it_refuses_what_the_reference_implementation_refuses() {
    for vector in vectors()
        .iter()
        .filter(|vector| vector.get("error") == Some(&Value::Bool(true)))
    {
        assert!(canonical(&vector["document"]).is_err(), "{}", vector["name"]);
    }
}

#[test]
fn the_same_document_gives_the_same_bytes_whatever_order_its_keys_come_in() {
    fn reverse(value: &Value) -> Value {
        match value {
            Value::Array(items) => Value::Array(items.iter().map(reverse).collect()),
            Value::Object(map) => Value::Object(
                map.iter()
                    .rev()
                    .map(|(key, value)| (key.clone(), reverse(value)))
                    .collect::<Map<_, _>>(),
            ),
            other => other.clone(),
        }
    }
    let vector = &vectors()[0];
    assert_eq!(
        canonical(&reverse(&vector["document"])).unwrap(),
        vector["nquads"].as_str().unwrap()
    );
}

#[test]
fn the_vendored_contexts_are_byte_for_byte_the_published_ones() {
    for context in CONTEXTS {
        assert_eq!(
            hex::encode(Sha256::digest(context.json.as_bytes())),
            context.sha256,
            "{}",
            context.url
        );
    }
}

#[test]
fn it_never_fetches_a_context_it_has_no_copy_of() {
    let document = serde_json::json!({ "@context": "https://example.com/context.json", "name": "x" });
    assert_eq!(
        canonical(&document).unwrap_err().to_string(),
        "loading remote context failed"
    );
}

#[test]
fn it_refuses_features_our_credentials_never_use_rather_than_guessing_at_them() {
    let deep = format!(
        "{}1{}",
        r#"{"@context":{"@vocab":"https://ex.test/"},"p":"#.repeat(40),
        "}".repeat(40)
    );
    for (case, json) in [
        (
            "a reverse property",
            r#"{"@context":{"@vocab":"https://ex.test/","x":{"@reverse":"https://ex.test/y"}},"@id":"https://ex.test/a","x":{"@id":"https://ex.test/b"}}"#,
        ),
        (
            "a language map",
            r#"{"@context":{"@vocab":"https://ex.test/","x":{"@id":"https://ex.test/x","@container":"@language"}},"@id":"https://ex.test/a","x":{"en":"y"}}"#,
        ),
        (
            "a JSON literal",
            r#"{"@context":{"@vocab":"https://ex.test/","x":{"@id":"https://ex.test/x","@type":"@json"}},"@id":"https://ex.test/a","x":{"y":1}}"#,
        ),
        (
            "a base direction",
            r#"{"@context":{"@vocab":"https://ex.test/"},"@id":"https://ex.test/a","p":{"@value":"y","@direction":"rtl"}}"#,
        ),
        (
            "an imported context",
            r#"{"@context":{"@import":"https://ex.test/c"},"@id":"https://ex.test/a"}"#,
        ),
        (
            "a relative @id",
            r#"{"@context":{"@vocab":"https://ex.test/"},"@id":"relative","p":"x"}"#,
        ),
        (
            "a free-floating value",
            r#"{"@context":{"@vocab":"https://ex.test/"},"@graph":["x"]}"#,
        ),
        (
            "an integer JavaScript reads differently",
            r#"{"@context":{"@vocab":"https://ex.test/"},"@id":"https://ex.test/a","p":9007199254740993}"#,
        ),
        ("nesting deeper than a credential ever does", deep.as_str()),
    ] {
        let document: Value = serde_json::from_str(json).unwrap();
        assert!(canonical(&document).is_err(), "{case}");
    }
}

#[test]
fn it_refuses_a_protected_term_redefined() {
    let document: Value = serde_json::from_str(
        r#"{"@context":["https://www.w3.org/ns/credentials/v2",{"name":"https://ex.test/name"}],"id":"https://ex.test/a","type":"VerifiableCredential","name":"x"}"#,
    )
    .unwrap();
    assert_eq!(
        canonical(&document).unwrap_err().to_string(),
        "protected term redefinition"
    );
}
