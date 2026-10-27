//! Canonical JSON, SHA-256 helpers and the argument digest (`docs/PROTOCOL.md` 15.4, 10.2).
//!
//! The canonical form is: object keys sorted ascending by Unicode code point at every level, no
//! insignificant whitespace, UTF-8 output, integers in shortest decimal form, strings with the
//! minimal escaping of RFC 8259. It is what the audit hash chain (15.4) and the ledger's
//! `arg_digest` (10.2) are computed over, so it is written here explicitly rather than delegated
//! to a serializer whose key order depends on the map type in use. The output equals Python's
//! `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, which is what
//! `schema/validate_examples.py` uses to reproduce the spec's hashes.

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

/// Canonical JSON bytes of `v` (15.4).
///
/// Keys are sorted by their UTF-8 bytes, which orders them exactly as Unicode code points do.
/// WRAP carries no floats (7.5 rule 3); a non-integer number is written in `serde_json`'s shortest
/// round-trip form so the function is still total.
pub fn canonical_json(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, v);
    out
}

fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => write_number(out, n),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item);
            }
            out.push(b']');
        }
        Value::Object(map) => write_object(out, map),
    }
}

fn write_object(out: &mut Vec<u8>, map: &Map<String, Value>) {
    let mut entries: Vec<(&String, &Value)> = map.iter().collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.push(b'{');
    for (i, (key, value)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_string(out, key);
        out.push(b':');
        write_value(out, value);
    }
    out.push(b'}');
}

/// Integers in shortest form (15.4); anything else in `serde_json`'s shortest round-trip form.
fn write_number(out: &mut Vec<u8>, n: &Number) {
    let text = if let Some(i) = n.as_i64() {
        i.to_string()
    } else if let Some(u) = n.as_u64() {
        u.to_string()
    } else {
        n.to_string()
    };
    out.extend_from_slice(text.as_bytes());
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// RFC 8259 minimal escaping (15.4, 7.5 rule 5): only `"`, `\` and the C0 controls are escaped;
/// `\b \f \n \r \t` use their short forms, other controls `\u00xx`; everything else, including
/// non-ASCII and DEL, is emitted as raw UTF-8.
fn write_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x00..=0x07 | 0x0b | 0x0e..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_DIGITS[usize::from(b >> 4)]);
                out.push(HEX_DIGITS[usize::from(b & 0x0f)]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// Lowercase hex SHA-256 of `bytes` (5.4 fingerprints, 10.2 payload hash, 11.6 output hashes,
/// 15.4 record hashes).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Returns `v` with every `null`-valued object member removed, at every nesting level (10.2:
/// "null/absent omitted"). Array elements are kept as they are.
pub fn strip_nulls(v: &Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| (key.clone(), strip_nulls(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(strip_nulls).collect()),
        other => other.clone(),
    }
}

/// The ledger argument digest of a request (10.2).
///
/// The body's `null` and absent members are removed, then two synthetic members are added:
/// `__op` (the verb) and `__pay` (the SHA-256 of the payload; of the empty string when there is
/// none). The result is canonicalised (15.4) and hashed; the digest is lowercase hex SHA-256.
/// Envelope fields (`seq`, `ts`, `sid`) take no part. A body that is not a JSON object (a framing
/// error upstream, 7.1) is treated as an empty object.
pub fn arg_digest(op: &str, body: &Value, payload: &[u8]) -> String {
    let mut map = match strip_nulls(body) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    map.insert("__op".to_owned(), Value::String(op.to_owned()));
    map.insert("__pay".to_owned(), Value::String(sha256_hex(payload)));
    sha256_hex(&canonical_json(&Value::Object(map)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(v: &Value) -> String {
        String::from_utf8(canonical_json(v)).unwrap()
    }

    #[test]
    fn scalars() {
        assert_eq!(canon(&json!(null)), "null");
        assert_eq!(canon(&json!(true)), "true");
        assert_eq!(canon(&json!(false)), "false");
        assert_eq!(canon(&json!(0)), "0");
        assert_eq!(canon(&json!(-7)), "-7");
        assert_eq!(
            canon(&json!(134_028_288_015_000_000_u64)),
            "134028288015000000"
        );
        assert_eq!(canon(&json!(u64::MAX)), "18446744073709551615");
        assert_eq!(canon(&json!(i64::MIN)), "-9223372036854775808");
        assert_eq!(canon(&json!("")), "\"\"");
    }

    #[test]
    fn keys_sorted_by_code_point_at_every_level() {
        let v = json!({"b": {"z": 1, "a": [ {"y": 2, "x": 3} ]}, "a": 0, "B": 5, "_": 6, "aa": 7});
        assert_eq!(
            canon(&v),
            r#"{"B":5,"_":6,"a":0,"aa":7,"b":{"a":[{"x":3,"y":2}],"z":1}}"#
        );
        // Non-ASCII keys sort by code point (UTF-8 byte order), after ASCII.
        let v = json!({"é": 1, "z": 2, "ä": 3});
        assert_eq!(canon(&v), r#"{"z":2,"ä":3,"é":1}"#);
    }

    #[test]
    fn independent_of_insertion_order() {
        let a: Value = serde_json::from_str(r#"{"x":1,"a":{"q":1,"b":2}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"b":2,"q":1},"x":1}"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
    }

    #[test]
    fn string_escaping_is_rfc_8259_minimal() {
        let s = "a\"b\\c\nd\re\tf\u{8}g\u{c}h\u{1}i\u{1f}j/k\u{7f}lé€\u{1F600}";
        assert_eq!(
            canon(&json!(s)),
            "\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0001i\\u001fj/k\u{7f}lé€\u{1F600}\""
        );
        // Matches serde_json's own compact writer for the same content.
        assert_eq!(canon(&json!(s)), serde_json::to_string(&json!(s)).unwrap());
    }

    #[test]
    fn matches_serde_json_compact_for_already_sorted_input() {
        // For input whose keys are already in canonical order, serde_json's compact writer and the
        // explicit canonical writer must agree byte for byte whatever map type serde_json uses.
        let text = r#"{"nested":{"a":"\u0000","b":[1,2,{"c":null}]},"prev":"x","seq":2,"ts":1,"type":"seal"}"#;
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(canonical_json(&v), text.as_bytes());
        assert_eq!(canonical_json(&v), serde_json::to_vec(&v).unwrap());
    }

    #[test]
    fn spec_15_6_canonical_bytes_of_the_seal_record() {
        let on_disk: Value = serde_json::from_str(
            r#"{"ts":1792944050000,"seq":4,"prev":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","type":"seal","host_uri":"wrap://host/build-07","cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","count":3,"first_seq":1,"last_seq":3}"#,
        )
        .unwrap();
        let expected = r#"{"count":3,"cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","first_seq":1,"host_uri":"wrap://host/build-07","last_seq":3,"prev":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","seq":4,"ts":1792944050000,"type":"seal"}"#;
        assert_eq!(canon(&on_disk), expected);
        assert_eq!(
            sha256_hex(&canonical_json(&on_disk)),
            "e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634"
        );
    }

    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // 9.2 example: `hello\r\n` on stdout.
        assert_eq!(
            sha256_hex(b"hello\r\n"),
            "cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676"
        );
    }

    #[test]
    fn strip_nulls_removes_members_at_every_level_but_not_array_items() {
        let v = json!({"a": null, "b": {"c": null, "d": 1}, "e": [null, {"f": null}]});
        assert_eq!(strip_nulls(&v), json!({"b": {"d": 1}, "e": [null, {}]}));
    }

    #[test]
    fn arg_digest_is_key_order_and_null_insensitive() {
        let a: Value = serde_json::from_str(
            r#"{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","close":true,"x":{"q":1,"p":2}}"#,
        )
        .unwrap();
        let b: Value = serde_json::from_str(
            r#"{"x":{"p":2,"q":1},"close":true,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f"}"#,
        )
        .unwrap();
        assert_eq!(
            arg_digest("write_stdin", &a, b""),
            arg_digest("write_stdin", &b, b"")
        );

        let absent = json!({"pid": 5012, "tree": true});
        let with_null = json!({"pid": 5012, "job_id": null, "start_ft": null, "tree": true});
        assert_eq!(
            arg_digest("kill_process", &absent, b""),
            arg_digest("kill_process", &with_null, b"")
        );
        let nested_absent = json!({"a": {"b": 1}});
        let nested_null = json!({"a": {"b": 1, "c": null}});
        assert_eq!(
            arg_digest("x", &nested_absent, b""),
            arg_digest("x", &nested_null, b"")
        );
    }

    #[test]
    fn arg_digest_depends_on_op_payload_and_values() {
        let body = json!({"job_id": "01a173ca51dc7c1d9e2f3a4b5c6d7e8f"});
        let d1 = arg_digest("write_stdin", &body, b"");
        assert_ne!(
            d1,
            arg_digest("kill_process", &body, b""),
            "10.2: __op separates verbs"
        );
        assert_ne!(
            d1,
            arg_digest("write_stdin", &body, b"x"),
            "10.2: __pay covers the payload"
        );
        assert_ne!(d1, arg_digest("write_stdin", &json!({"job_id": "0"}), b""));
        assert_eq!(d1, arg_digest("write_stdin", &body, b""));
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn arg_digest_is_exactly_the_documented_construction() {
        let body = json!({"b": 2, "a": null});
        let expected_input = format!(
            r#"{{"__op":"op","__pay":"{}","b":2}}"#,
            sha256_hex(b"payload")
        );
        assert_eq!(
            arg_digest("op", &body, b"payload"),
            sha256_hex(expected_input.as_bytes())
        );
        // A non-object body contributes nothing but the synthetic members.
        assert_eq!(
            arg_digest("op", &json!(5), b""),
            arg_digest("op", &json!({}), b"")
        );
    }

    #[test]
    fn arg_digest_with_no_payload_hashes_the_empty_string_as_pay() {
        // 10.2: __pay is SHA-256("") when there is no payload.
        let expected_input = r#"{"__op":"heartbeat","__pay":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#;
        assert_eq!(
            arg_digest("heartbeat", &json!({}), b""),
            sha256_hex(expected_input.as_bytes())
        );
        let body = json!({"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","tree":true});
        let expected_input = r#"{"__op":"kill_process","__pay":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","tree":true}"#;
        assert_eq!(
            arg_digest("kill_process", &body, b""),
            sha256_hex(expected_input.as_bytes())
        );
    }
}
