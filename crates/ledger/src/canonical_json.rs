//! One JSON encoding per value, whatever order its object keys arrived in, so
//! a hash of it is stable across Postgres jsonb (which reorders keys) and
//! re-reads. The single definition behind template snapshot hashes and the
//! audit chains; changing it changes every stored hash.
//!
//! It is the JSON Canonicalization Scheme, RFC 8785, so anyone can recompute
//! a hash with an off-the-shelf implementation:
//!
//! - object keys are sorted by their UTF-16 code units at every depth; list
//!   order is kept;
//! - numbers are IEEE 754 doubles printed as ECMAScript prints them (`100`,
//!   `1e+21`, `5e-7`);
//! - strings escape only `"`, `\` and control characters.

use serde_json::{Map, Number, Value};
use std::fmt::Write;

/// The canonical encoding of `value`.
#[must_use]
pub fn encode(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => write_number(out, number),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => write_object(out, map),
    }
}

fn write_object(out: &mut String, map: &Map<String, Value>) {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

    out.push('{');
    for (index, (key, value)) in entries.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_string(out, key);
        out.push(':');
        write_value(out, value);
    }
    out.push('}');
}

/// ECMAScript's `Number.prototype.toString` of the number as a double: the
/// shortest digits that round-trip, positional when the decimal point falls
/// within 21 digits to the left or 6 to the right of them.
fn write_number(out: &mut String, number: &Number) {
    let value = number.as_f64().expect("a JSON number is finite");
    if value == 0.0 {
        out.push('0');
        return;
    }
    if value.is_sign_negative() {
        out.push('-');
    }

    let (digits, exponent) = shortest_digits(value.abs());
    let length = i32::try_from(digits.len()).expect("at most 17 digits");
    let point = exponent + 1;

    if (length..=21).contains(&point) {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (point - length).unsigned_abs() as usize));
    } else if (1..=21).contains(&point) {
        let (whole, fraction) = digits.split_at(point.unsigned_abs() as usize);
        write!(out, "{whole}.{fraction}").expect("writing to a String");
    } else if (-5..=0).contains(&point) {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', point.unsigned_abs() as usize));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            write!(out, ".{rest}").expect("writing to a String");
        }
        let exponent = point - 1;
        let sign = if exponent < 0 { '-' } else { '+' };
        write!(out, "e{sign}{}", exponent.unsigned_abs()).expect("writing to a String");
    }
}

/// The shortest digits that read back as `value`, and the decimal exponent
/// of the first. When two candidates are equally close, ECMAScript takes the
/// even one where Rust rounds the halfway digit up.
fn shortest_digits(value: f64) -> (String, i32) {
    let (mut digits, exponent) = split_scientific(&format!("{value:e}"));
    let last = digits.pop().expect("at least one digit");
    let lower = char::from_digit(last.to_digit(10).expect("a decimal digit").wrapping_sub(1), 10);

    if let Some(lower) = lower.filter(|_| last.to_digit(10).is_some_and(|digit| digit % 2 == 1)) {
        let (exact, exact_exponent) = split_scientific(&format!("{value:.800e}"));
        let halfway = format!("{digits}{lower}5");
        let candidate = format!("{digits}{lower}");
        if exact_exponent == exponent
            && exact.trim_end_matches('0') == halfway
            && format!(
                "{}e{}",
                candidate,
                exponent - i32::try_from(digits.len()).expect("at most 17 digits")
            )
            .parse::<f64>()
                == Ok(value)
        {
            return (candidate, exponent);
        }
    }
    digits.push(last);
    (digits, exponent)
}

fn split_scientific(scientific: &str) -> (String, i32) {
    let (mantissa, exponent) = scientific.split_once('e').expect("LowerExp always has an exponent");
    (mantissa.replace('.', ""), exponent.parse().expect("a decimal exponent"))
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0}'..='\u{1f}' => {
                write!(out, "\\u{:04x}", u32::from(character)).expect("writing to a String");
            }
            _ => out.push(character),
        }
    }
    out.push('"');
}
