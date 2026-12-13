//! Baking text into a PNG, the compact JWS a VC-JWT travels in, and the
//! signing keys.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use sha2::{Digest, Sha256};
use trust::keys::{self, Algorithm};
use trust::{jws, png};

// The shared vector: the bytes the browser's checker reads.
const BARE_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=";
const BAKED_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAQmlUWHRvcGVuYmFkZ2VjcmVkZW50aWFsAAAAAABleUpoYkdjaU9pSlNVekkxTmlKOS5leUo2SWpvaVdtX0RxeUo5LmMybG5g7RJUAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=";
const KEYWORD: &str = "openbadgecredential";
const TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJ6IjoiWm_DqyJ9.c2ln";

fn bare() -> Vec<u8> {
    STANDARD.decode(BARE_PNG).unwrap()
}

/// The bare PNG with a tEXt chunk of its own after the header.
fn with_comment() -> Vec<u8> {
    let png = bare();
    let data = b"Comment\0kept";
    let mut chunk = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    chunk.extend_from_slice(b"tEXt");
    chunk.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(b"tEXt");
    hasher.update(data);
    chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
    [&png[..33], &chunk, &png[33..]].concat()
}

#[test]
fn a_badge_is_baked_into_exactly_the_bytes_the_browser_check_reads() {
    let baked = png::with_text(&bare(), KEYWORD, TOKEN).unwrap();
    assert_eq!(STANDARD.encode(&baked), BAKED_PNG);
    assert_eq!(
        png::text(&STANDARD.decode(BAKED_PNG).unwrap(), KEYWORD).as_deref(),
        Some(TOKEN)
    );
}

#[test]
fn text_is_read_back_after_the_header_and_other_chunks_are_kept() {
    let baked = png::with_text(&with_comment(), KEYWORD, "eyJ.héllo.sig").unwrap();
    assert_eq!(png::text(&baked, KEYWORD).as_deref(), Some("eyJ.héllo.sig"));
    assert_eq!(&baked[37..41], b"iTXt");
    assert!(baked.windows(12).any(|window| window == b"Comment\0kept"));
}

#[test]
fn writing_again_replaces_the_earlier_text() {
    let once = png::with_text(&with_comment(), KEYWORD, "first").unwrap();
    let twice = png::with_text(&once, KEYWORD, "second").unwrap();
    assert_eq!(png::text(&twice, KEYWORD).as_deref(), Some("second"));
    assert_eq!(
        twice
            .windows(KEYWORD.len())
            .filter(|window| *window == KEYWORD.as_bytes())
            .count(),
        1
    );
}

#[test]
fn another_keyword_a_missing_chunk_or_a_broken_png_reads_as_nothing() {
    let baked = png::with_text(&with_comment(), KEYWORD, "text").unwrap();
    let idat = baked.windows(4).position(|window| window == b"IDAT").unwrap();
    let mut corrupt = baked.clone();
    corrupt[idat - 9] = b'X';

    assert!(png::text(&baked, "other").is_none());
    assert!(png::text(&with_comment(), KEYWORD).is_none());
    assert!(png::text(&corrupt, KEYWORD).is_none());
    assert!(png::text(&baked[..60], KEYWORD).is_none());
    assert!(png::text(b"GIF89a", KEYWORD).is_none());
}

#[test]
fn only_a_png_takes_text_under_a_valid_keyword() {
    assert_eq!(png::with_text(b"not a png", KEYWORD, "x"), Err(png::Error::NotPng));
    for keyword in ["", " lead", "trail ", "two  spaces", &"k".repeat(80), "nul\0"] {
        assert_eq!(
            png::with_text(&bare(), keyword, "x"),
            Err(png::Error::InvalidKeyword),
            "{keyword:?}"
        );
    }
    let spaced = png::with_text(&bare(), "a b", "x").unwrap();
    assert_eq!(png::text(&spaced, "a b").as_deref(), Some("x"));
}

#[test]
fn a_compact_jws_round_trips_and_anything_else_decodes_as_nothing() {
    let sign = |input: &[u8]| Ok::<_, ()>(Sha256::digest(input).to_vec());
    let token = jws::encode(
        &json!({ "alg": "RS256" }),
        &json!({ "url": "https://a.test/x", "name": "Zoë" }),
        sign,
    )
    .unwrap();
    let decoded = jws::decode(&token).unwrap();

    assert!(!token.contains(['=', '+', '/']));
    assert_eq!(decoded.header["alg"], "RS256");
    assert_eq!(decoded.payload["name"], "Zoë");
    assert_eq!(decoded.signature, Sha256::digest(decoded.input.as_bytes()).to_vec());
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(
        parts[1],
        jws::base64url_encode(r#"{"url":"https://a.test/x","name":"Zoë"}"#.as_bytes())
    );

    let (header, payload) = (parts[0], parts[1]);
    for broken in [
        "a.b".to_owned(),
        format!("{header}.{payload}"),
        format!("{header}.{payload}."),
        format!("{header}.{payload}.a+b"),
        format!("{}.{payload}.c2ln", jws::base64url_encode(b"[1]")),
        format!("{header}.{}.c2ln", jws::base64url_encode(b"nope")),
        format!("{header}.{payload}.c2ln.extra"),
        format!("{header}.{payload}.A"),
    ] {
        assert!(jws::decode(&broken).is_none(), "{broken}");
    }
}

#[test]
fn each_kind_of_key_signs_and_verifies_and_publishes_only_its_public_half() {
    for algorithm in [Algorithm::EdDsa, Algorithm::Rs256] {
        let key = keys::generate(algorithm).unwrap();
        let signature = keys::sign(algorithm, &key.private_key, b"input").unwrap();
        assert!(keys::verify(algorithm, &key.public_jwk, b"input", &signature));
        assert!(!keys::verify(algorithm, &key.public_jwk, b"other", &signature));
        assert_eq!(
            keys::sign(algorithm, &key.private_key, b"input").unwrap(),
            signature,
            "deterministic"
        );
        assert!(keys::sign(algorithm, "not a key", b"input").is_err());
        let published = keys::public_jwk(algorithm, &key.public_jwk);
        assert!(!published.to_string().contains("private"));
    }

    let ed25519 = keys::generate(Algorithm::EdDsa).unwrap();
    let multibase = keys::public_key_multibase(&ed25519.public_jwk).unwrap();
    assert!(multibase.starts_with("z6Mk"));
    let x = jws::base64url_decode(ed25519.public_jwk["x"].as_str().unwrap()).unwrap();
    assert_eq!(keys::ed25519_from_multibase(&multibase).unwrap().to_vec(), x);

    let rsa = keys::generate(Algorithm::Rs256).unwrap();
    assert!(rsa.private_key.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(rsa.public_jwk["e"], "AQAB");
}
