//! The examples of RFC 8785, the JSON Canonicalization Scheme.

use ledger::canonical_json;
use serde_json::{Value, json};

fn encode(json: &str) -> String {
    canonical_json::encode(&serde_json::from_str::<Value>(json).unwrap())
}

#[test]
fn it_encodes_the_rfc_example() {
    let input = r#"{
        "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
        "literals": [null, true, false]
    }"#;

    assert_eq!(
        encode(input),
        r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#
    );
}

#[test]
fn keys_sort_by_their_utf16_code_units() {
    let input = r#"{
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\ud83d\ude00": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis"
    }"#;
    let encoded = encode(input);
    let order: Vec<usize> = [
        "Carriage Return",
        "One",
        "Control",
        "Latin Small Letter O With Diaeresis",
        "Euro Sign",
        "Emoji: Grinning Face",
        "Hebrew Letter Dalet With Dagesh",
    ]
    .iter()
    .map(|name| encoded.find(name).unwrap())
    .collect();

    assert!(order.is_sorted(), "{encoded}");
}

#[test]
fn numbers_print_as_ecmascript_prints_them() {
    let cases: &[(u64, &str)] = &[
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"),
        (0x0000_0000_0000_0001, "5e-324"),
        (0x8000_0000_0000_0001, "-5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0xc340_0000_0000_0000, "-9007199254740992"),
        (0x4430_0000_0000_0000, "295147905179352830000"),
        (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
        (0x44b5_2d02_c7e1_4af6, "1e+23"),
        (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
        (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
        (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x41b3_de43_5555_5553, "333333333.3333332"),
        (0x41b3_de43_5555_5554, "333333333.33333325"),
        (0x41b3_de43_5555_5555, "333333333.3333333"),
        (0x41b3_de43_5555_5556, "333333333.3333334"),
        (0x41b3_de43_5555_5557, "333333333.33333343"),
        (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
        (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
    ];

    for &(bits, printed) in cases {
        assert_eq!(
            canonical_json::encode(&json!(f64::from_bits(bits))),
            printed,
            "bits {bits:#x}"
        );
    }
}

#[test]
fn integers_are_numbers_like_any_other() {
    assert_eq!(canonical_json::encode(&json!(1)), "1");
    assert_eq!(canonical_json::encode(&json!(1.0)), "1");
    assert_eq!(canonical_json::encode(&json!(-100)), "-100");
    assert_eq!(canonical_json::encode(&json!(u64::MAX)), "18446744073709552000");
}

#[test]
fn key_order_never_changes_the_encoding_but_list_order_does() {
    let one = json!({"b": {"y": 1, "x": [2, 1]}, "a": null});
    let other = json!({"a": null, "b": {"x": [2, 1], "y": 1}});

    assert_eq!(canonical_json::encode(&one), canonical_json::encode(&other));
    assert_eq!(canonical_json::encode(&one), r#"{"a":null,"b":{"x":[2,1],"y":1}}"#);
    assert_ne!(
        canonical_json::encode(&json!([1, 2])),
        canonical_json::encode(&json!([2, 1]))
    );
}

#[test]
fn empty_objects_and_lists_stay_apart() {
    assert_eq!(canonical_json::encode(&json!({})), "{}");
    assert_eq!(canonical_json::encode(&json!([])), "[]");
    assert_eq!(
        canonical_json::encode(&json!({"0": "a", "1": "b"})),
        r#"{"0":"a","1":"b"}"#
    );
}

/// Random doubles as Node's `JSON.stringify` printed them.
#[test]
fn numbers_print_as_node_prints_them() {
    let cases: Vec<(String, String)> = serde_json::from_str(include_str!("ecmascript_numbers.json")).unwrap();
    assert!(cases.len() > 2000);

    for (bits, printed) in cases {
        let value = f64::from_bits(u64::from_str_radix(&bits, 16).unwrap());
        assert_eq!(canonical_json::encode(&json!(value)), printed, "bits {bits}");
    }
}
