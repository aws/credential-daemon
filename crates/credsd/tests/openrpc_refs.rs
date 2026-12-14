//! `docs/api/openrpc.json` parses, and every `$ref` in it points at something in the same file.
//! The OpenRPC meta-schema checks shape only; a ref to a removed component still passes it.

use std::path::Path;

use serde_json::Value;

fn refs<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                match (key.as_str(), v) {
                    ("$ref", Value::String(r)) => out.push(r),
                    _ => refs(v, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|v| refs(v, out)),
        _ => {}
    }
}

#[test]
fn every_openrpc_ref_resolves() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openrpc.json");
    let text = std::fs::read_to_string(&path).expect("read docs/api/openrpc.json");
    let doc: Value = serde_json::from_str(&text).expect("docs/api/openrpc.json is valid JSON");

    let mut all = Vec::new();
    refs(&doc, &mut all);
    let mut broken: Vec<&str> = all
        .into_iter()
        .filter(|r| r.strip_prefix('#').and_then(|p| doc.pointer(p)).is_none())
        .collect();
    broken.sort_unstable();
    broken.dedup();
    assert!(broken.is_empty(), "unresolved $ref: {}", broken.join(", "));
}
