//! IAM policy documents as the daemon accepts them: parsed from the text a caller sent, checked,
//! and reduced to one normal form (`scoped-credentials` Requirement 1).
//!
//! The normal form is written here, key by key, rather than taken from `serde_json::Value`'s
//! serialization. `Value` sorts its keys only while `serde_json` is built without
//! `preserve_order`, and any crate in the graph can turn that feature on. The normal form is
//! digested, stored, and compared for drift, so it must not move with a dependency's features.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// The longest normal form STS accepts for one scope layer (Requirement 1.2).
pub const MAX_NORMAL_FORM_BYTES: usize = 2048;

/// One policy document in normal form: compact JSON with keys in sorted order.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDocument {
    normal: String,
}

/// A policy can name sensitive resources, so it is never rendered whole (Requirement 9.2).
impl fmt::Debug for PolicyDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyDocument({})", self.digest())
    }
}

/// Why the daemon refused a document. Each is a `VALIDATION_ERROR`, told apart by
/// [`Refusal::reason`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The text is not JSON. The detail is the parser's, and names a line and column.
    NotJson(String),
    NotAnObject,
    DuplicateKey {
        path: String,
        key: String,
    },
    InvalidCharacter {
        path: String,
    },
    TooLarge {
        bytes: usize,
    },
}

impl Refusal {
    /// The wire `reason` (Requirement 6.2).
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotJson(_) => "not_json",
            Self::NotAnObject => "not_an_object",
            Self::DuplicateKey { .. } => "duplicate_key",
            Self::InvalidCharacter { .. } => "invalid_character",
            Self::TooLarge { .. } => "too_large",
        }
    }

    pub fn remediation(&self) -> &'static str {
        match self {
            Self::NotJson(_) => "correct the JSON",
            Self::NotAnObject => "give one JSON object",
            Self::DuplicateKey { .. } => "a policy may name each key once",
            Self::InvalidCharacter { .. } => {
                "use only characters U+0020 to U+00FF, tab, line feed, or carriage return"
            }
            Self::TooLarge { .. } => {
                "shorten it: whitespace is not counted, but every key and value is"
            }
        }
    }
}

/// States the defect without quoting the document. A key name is quoted, escaped, because it is
/// the only way to say which key repeats.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson(detail) => write!(f, "is not valid JSON: {detail}"),
            Self::NotAnObject => f.write_str("is not a JSON object"),
            Self::DuplicateKey { path, key } => {
                write!(f, "repeats the key \"{}\"", key.escape_debug())?;
                if !path.is_empty() {
                    write!(f, " in {path}")?;
                }
                Ok(())
            }
            Self::InvalidCharacter { path } => {
                f.write_str("contains a character outside U+0020 to U+00FF")?;
                if !path.is_empty() {
                    write!(f, " in {path}")?;
                }
                Ok(())
            }
            Self::TooLarge { bytes } => write!(
                f,
                "is {bytes} bytes in normal form; the limit is {MAX_NORMAL_FORM_BYTES}"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

impl PolicyDocument {
    /// Parses `text` and applies every check of Requirement 1.2, in the order a reader would fix
    /// them: JSON, then shape, then characters, then size.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let duplicate = RefCell::new(None);
        let mut de = serde_json::Deserializer::from_str(text);
        let parsed = NodeSeed {
            path: String::new(),
            duplicate: &duplicate,
        }
        .deserialize(&mut de)
        .and_then(|node| de.end().map(|()| node));
        let node = match parsed {
            Ok(node) => node,
            Err(e) => {
                return Err(duplicate
                    .into_inner()
                    .unwrap_or_else(|| Refusal::NotJson(e.to_string())))
            }
        };
        if !matches!(node, Node::Object(_)) {
            return Err(Refusal::NotAnObject);
        }
        if let Some(path) = node.first_invalid_character(&mut String::new()) {
            return Err(Refusal::InvalidCharacter { path });
        }
        let mut normal = String::new();
        node.write_normal(&mut normal);
        if normal.len() > MAX_NORMAL_FORM_BYTES {
            return Err(Refusal::TooLarge {
                bytes: normal.len(),
            });
        }
        Ok(Self { normal })
    }

    /// What the daemon sends to STS, stores, and digests (Requirement 1.5).
    pub fn normal_form(&self) -> &str {
        &self.normal
    }

    /// The document indented for a person to read, as `credentials.toml` stores it and
    /// `boundary/get` returns it. Never digested or sent: only [`Self::normal_form`] is.
    pub fn pretty(&self) -> String {
        serde_json::from_str::<serde_json::Value>(&self.normal)
            .and_then(|v| serde_json::to_string_pretty(&v))
            .unwrap_or_else(|_| self.normal.clone())
    }

    /// The first 16 hex digits of the digest, as a layer description carries it
    /// (`scoped-credentials` Requirement 7.1).
    pub fn short_digest(&self) -> String {
        crate::presence::sha256(self.normal.as_bytes())
            .iter()
            .take(8)
            .fold(String::with_capacity(16), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// `sha256:` and the lowercase hex SHA-256 of the normal form.
    pub fn digest(&self) -> String {
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        for byte in crate::presence::sha256(self.normal.as_bytes()) {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

/// A JSON value whose objects were built refusing a repeated key.
enum Node {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Node>),
    Object(BTreeMap<String, Node>),
}

fn allowed(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{ff}')
}

fn child_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

impl Node {
    /// Keys are strings too, so a key is checked as its value is.
    fn first_invalid_character(&self, path: &mut String) -> Option<String> {
        match self {
            Self::String(s) if !s.chars().all(allowed) => Some(path.clone()),
            Self::Array(items) => items
                .iter()
                .enumerate()
                .find_map(|(i, item)| item.first_invalid_character(&mut format!("{path}[{i}]"))),
            Self::Object(map) => map.iter().find_map(|(key, value)| {
                let mut at = child_path(path, key);
                if key.chars().all(allowed) {
                    value.first_invalid_character(&mut at)
                } else {
                    Some(path.clone())
                }
            }),
            _ => None,
        }
    }

    fn write_normal(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => {
                let _ = write!(out, "{n}");
            }
            Self::String(s) => write_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_normal(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (key, value)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write_normal(out);
                }
                out.push('}');
            }
        }
    }
}

/// JSON string escaping: `"`, `\`, and control characters. Every other character passes as is,
/// so the normal form of an accepted document never depends on an escaping choice.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Builds a [`Node`], recording the first repeated key in `duplicate` so the caller can tell it
/// from a syntax error.
struct NodeSeed<'a> {
    path: String,
    duplicate: &'a RefCell<Option<Refusal>>,
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NodeSeed<'_> {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Node, E> {
        Ok(Node::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Node, E> {
        Ok(Node::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Node, E> {
        Ok(Node::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Node, E> {
        serde_json::Number::from_f64(v)
            .map(Node::Number)
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Node, E> {
        Ok(Node::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Node, E> {
        Ok(Node::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(NodeSeed {
            path: format!("{}[{}]", self.path, items.len()),
            duplicate: self.duplicate,
        })? {
            items.push(item);
        }
        Ok(Node::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                let path = self.path.clone();
                *self.duplicate.borrow_mut() = Some(Refusal::DuplicateKey { path, key });
                return Err(de::Error::custom("duplicate key"));
            }
            let value = map.next_value_seed(NodeSeed {
                path: child_path(&self.path, &key),
                duplicate: self.duplicate,
            })?;
            entries.insert(key, value);
        }
        Ok(Node::Object(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn refusal(text: &str) -> Refusal {
        match PolicyDocument::parse(text) {
            Err(r) => r,
            Ok(doc) => panic!("accepted: {}", doc.normal_form()),
        }
    }

    /// Pins the normal form and its digest to fixed bytes, so a change in how a dependency is
    /// built, or in this serializer, fails here rather than putting every stored boundary in
    /// drift.
    #[test]
    fn normal_form_and_digest_are_pinned() {
        let doc = PolicyDocument::parse(
            r#"{
              "Version": "2012-10-17",
              "Statement": [{ "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                              "Resource": "arn:aws:s3:::build-artifacts/*" }]
            }"#,
        )
        .expect("valid");
        assert_eq!(
            doc.normal_form(),
            r#"{"Statement":[{"Action":["s3:GetObject","s3:ListBucket"],"Effect":"Allow","Resource":"arn:aws:s3:::build-artifacts/*"}],"Version":"2012-10-17"}"#
        );
        assert_eq!(
            doc.digest(),
            "sha256:76ed461fb7500c381d7fc430e5e62e7892ac17eed48fe56b3b250e34a5cadaca"
        );
    }

    #[test]
    fn a_repeated_key_is_refused_with_where_it_repeats() {
        let r = refusal(r#"{"Statement":[{"Effect":"Deny","Effect":"Allow"}]}"#);
        assert_eq!(
            r,
            Refusal::DuplicateKey {
                path: "Statement[0]".into(),
                key: "Effect".into()
            }
        );
        assert_eq!(r.reason(), "duplicate_key");
        assert_eq!(r.to_string(), "repeats the key \"Effect\" in Statement[0]");
    }

    #[test]
    fn a_repeated_top_level_key_names_no_path() {
        let r = refusal(r#"{"Version":"a","Version":"b"}"#);
        assert_eq!(r.to_string(), "repeats the key \"Version\"");
    }

    #[test]
    fn text_that_is_not_json_is_refused_with_the_parser_detail() {
        let r = refusal("{\"Version\": }");
        assert_eq!(r.reason(), "not_json");
        assert!(r.to_string().contains("line 1 column"), "{r}");
    }

    #[test]
    fn trailing_text_after_the_object_is_not_json() {
        assert_eq!(refusal("{} {}").reason(), "not_json");
    }

    #[test]
    fn json_that_is_not_an_object_is_refused() {
        for text in ["[]", "\"policy\"", "1", "null", "true"] {
            assert_eq!(refusal(text), Refusal::NotAnObject, "{text}");
        }
    }

    #[test]
    fn a_character_outside_the_sts_range_is_refused_in_a_value_or_a_key() {
        let in_value = refusal(r#"{"Statement":[{"Resource":"arn:aws:s3:::café-☕"}]}"#);
        assert_eq!(
            in_value,
            Refusal::InvalidCharacter {
                path: "Statement[0].Resource".into()
            }
        );
        let in_key = refusal(r#"{"Condition":{"☕":"x"}}"#);
        assert_eq!(in_key.reason(), "invalid_character");
    }

    #[test]
    fn latin_1_and_the_three_whitespace_controls_are_accepted() {
        PolicyDocument::parse("{\"Sid\":\"caf\u{e9}\\t\\n\\r\u{ff}\"}").expect("valid");
    }

    #[test]
    fn the_size_limit_applies_to_the_normal_form_not_the_text() {
        let value = "a".repeat(MAX_NORMAL_FORM_BYTES - 8);
        let exact = format!("{{\"k\":\"{value}\"}}");
        assert_eq!(exact.len(), MAX_NORMAL_FORM_BYTES);
        let padded = format!("{{\n    \"k\"   :   \"{value}\"\n}}\n");
        assert!(padded.len() > MAX_NORMAL_FORM_BYTES);
        PolicyDocument::parse(&padded).expect("whitespace is not counted");

        let over = format!("{{\"k\":\"{value}a\"}}");
        assert_eq!(
            refusal(&over),
            Refusal::TooLarge {
                bytes: MAX_NORMAL_FORM_BYTES + 1
            }
        );
    }

    #[test]
    fn debug_shows_the_digest_and_not_the_document() {
        let doc =
            PolicyDocument::parse(r#"{"Resource":"arn:aws:s3:::secret-bucket"}"#).expect("valid");
        let rendered = format!("{doc:?}");
        assert!(!rendered.contains("secret-bucket"), "{rendered}");
        assert!(rendered.contains(&doc.digest()), "{rendered}");
    }

    fn json_value() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::Bool),
            any::<i64>().prop_map(serde_json::Value::from),
            "[ -~\u{a1}-\u{ff}]{0,12}".prop_map(serde_json::Value::String),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
                prop::collection::btree_map("[A-Za-z:]{1,8}", inner, 0..4)
                    .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// Whitespace and key order never decide a policy's normal form (Requirement 1.3), and
        /// the normal form is a fixed point.
        #[test]
        fn normal_form_ignores_formatting_and_is_a_fixed_point(
            map in prop::collection::btree_map("[A-Za-z]{1,8}", json_value(), 0..5)
        ) {
            let object = serde_json::Value::Object(map.into_iter().collect());
            let compact = serde_json::to_string(&object).expect("serialize");
            let pretty = serde_json::to_string_pretty(&object).expect("serialize");
            let a = PolicyDocument::parse(&compact).expect("valid");
            let b = PolicyDocument::parse(&pretty).expect("valid");
            prop_assert_eq!(a.normal_form(), b.normal_form());
            let again = PolicyDocument::parse(a.normal_form()).expect("valid");
            prop_assert_eq!(again.normal_form(), a.normal_form());
            let reparsed: serde_json::Value =
                serde_json::from_str(a.normal_form()).expect("normal form is JSON");
            prop_assert_eq!(reparsed, object);
        }
    }
}
