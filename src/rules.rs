//! Call-ID rules: how a B2BUA derives a new Call-ID from an old one.
//!
//! A rule names a regular expression that picks the original id out of a
//! Call-ID (the group named `id`) and a recipe (`derive`) that rebuilds the
//! Call-ID the B2BUA would generate from it. The user writes the rules in
//! `call_id_rules.json`, next to `settings.json` in the data folder. legwork
//! only reads that file; it never writes or deletes it.
//!
//! Any problem in the file rejects the whole file, so no rule is ever applied
//! from a file that is partly wrong.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use data_encoding::{
    Encoding as Codec, BASE32, BASE32HEX, BASE32HEX_NOPAD, BASE32_NOPAD, BASE64, BASE64URL,
    BASE64URL_NOPAD, BASE64_NOPAD, HEXLOWER,
};
use md5::Md5;
use regex::Regex;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::model::{from_tag, to_tag, Message, Payload};

/// Names a rule may not use, because they label other link sources.
const RESERVED_NAMES: [&str; 3] = ["icid", "sid", "session"];
/// Longest accepted rule name, in characters.
const MAX_NAME_CHARS: usize = 32;
/// Name of the capture group that holds the original id.
const ID_GROUP: &str = "id";

/// Errors from loading or validating the rules file.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("cannot read: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A rule is unusable. `rule` is its name, or `#<position>` when unnamed.
    #[error("rule {rule}: {problem}")]
    Rule { rule: String, problem: String },
}

/// The validated rules of one rules file, in file order.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

/// One compiled rule.
#[derive(Debug, Clone)]
struct Rule {
    name: String,
    pattern: Regex,
    derive: Derive,
}

/// The recipe that rebuilds a Call-ID.
#[derive(Debug, Clone, PartialEq)]
struct Derive {
    parts: Vec<Part>,
    separator: String,
    hash: Hash,
    bytes: Option<usize>,
    encoding: Option<Encoding>,
    padding: bool,
    lowercase: bool,
}

/// One piece of the text that is joined, then hashed and encoded.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    CallId,
    FromTag,
    ToTag,
    Text(String),
}

/// Hash applied to the joined parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    None,
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl Hash {
    /// Length of the digest in bytes; 0 for no hash.
    fn digest_len(self) -> usize {
        match self {
            Hash::None => 0,
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }

    /// The name used in the rules file.
    fn name(self) -> &'static str {
        match self {
            Hash::None => "none",
            Hash::Md5 => "md5",
            Hash::Sha1 => "sha1",
            Hash::Sha256 => "sha256",
            Hash::Sha512 => "sha512",
        }
    }
}

/// Text encoding of the digest bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Hex,
    Base32,
    Base32Hex,
    Base64,
    Base64Url,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: String,
    #[serde(rename = "match")]
    pattern: String,
    derive: RawDerive,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDerive {
    parts: Vec<RawPart>,
    #[serde(default)]
    separator: String,
    hash: RawHash,
    bytes: Option<usize>,
    encoding: Option<RawEncoding>,
    #[serde(default)]
    padding: bool,
    #[serde(default)]
    lowercase: bool,
}

/// A part as written in the rules file: a name or a `{"text": ...}` map.
struct RawPart(Part);

impl<'de> Deserialize<'de> for RawPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PartVisitor)
    }
}

/// Reads one part, naming the valid forms when the input is none of them.
struct PartVisitor;

impl<'de> Visitor<'de> for PartVisitor {
    type Value = RawPart;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(PART_FORMS)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<RawPart, E> {
        match value {
            "call_id" => Ok(RawPart(Part::CallId)),
            "from_tag" => Ok(RawPart(Part::FromTag)),
            "to_tag" => Ok(RawPart(Part::ToTag)),
            other => Err(E::custom(format!(
                "unknown part \"{other}\", expected {PART_FORMS}"
            ))),
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RawPart, A::Error> {
        let key: Option<String> = map.next_key()?;
        match key.as_deref() {
            Some("text") => {}
            Some(_) => {
                return Err(de::Error::custom(format!(
                    "bad part, expected {PART_FORMS}"
                )))
            }
            None => return Err(de::Error::missing_field("text")),
        }
        let text: String = map.next_value()?;
        if map.next_key::<String>()?.is_some() {
            return Err(de::Error::custom(format!(
                "bad part, expected {PART_FORMS}"
            )));
        }
        Ok(RawPart(Part::Text(text)))
    }
}

/// The accepted part forms, as shown in error messages.
const PART_FORMS: &str = "call_id, from_tag, to_tag or {\"text\": ...}";

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawHash {
    None,
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawEncoding {
    Hex,
    Base32,
    Base32hex,
    Base64,
    Base64url,
}

impl From<RawPart> for Part {
    fn from(raw: RawPart) -> Self {
        raw.0
    }
}

impl From<RawHash> for Hash {
    fn from(raw: RawHash) -> Self {
        match raw {
            RawHash::None => Hash::None,
            RawHash::Md5 => Hash::Md5,
            RawHash::Sha1 => Hash::Sha1,
            RawHash::Sha256 => Hash::Sha256,
            RawHash::Sha512 => Hash::Sha512,
        }
    }
}

impl From<RawEncoding> for Encoding {
    fn from(raw: RawEncoding) -> Self {
        match raw {
            RawEncoding::Hex => Encoding::Hex,
            RawEncoding::Base32 => Encoding::Base32,
            RawEncoding::Base32hex => Encoding::Base32Hex,
            RawEncoding::Base64 => Encoding::Base64,
            RawEncoding::Base64url => Encoding::Base64Url,
        }
    }
}

impl RuleSet {
    /// Loads the rules from `path`. A missing file yields no rules.
    pub fn load(path: &Path) -> Result<RuleSet, RulesError> {
        match std::fs::read(path) {
            Ok(bytes) => Self::parse(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Parses and validates the contents of a rules file. The first problem,
    /// in file order, rejects the whole file.
    pub fn parse(bytes: &[u8]) -> Result<RuleSet, RulesError> {
        let raw: RawFile = serde_json::from_slice(bytes)?;
        let mut seen = BTreeSet::new();
        let mut rules = Vec::with_capacity(raw.rules.len());
        for (index, raw_rule) in raw.rules.into_iter().enumerate() {
            let label = if raw_rule.name.is_empty() {
                format!("#{}", index + 1)
            } else {
                raw_rule.name.clone()
            };
            let rule = compile_rule(raw_rule, &seen).map_err(|problem| RulesError::Rule {
                rule: label,
                problem,
            })?;
            seen.insert(rule.name.clone());
            rules.push(rule);
        }
        Ok(RuleSet { rules })
    }

    /// Whether there are no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rule names, in file order.
    pub fn names(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.name.as_str()).collect()
    }

    /// The ids the rules give a SIP message, as `<name>:<value>`, in file
    /// order. For each rule the id carried in the Call-ID comes first, then
    /// the derived one. A value already listed is skipped. Other protocols
    /// get no ids.
    pub fn ids(&self, m: &Message) -> Vec<String> {
        let Payload::Sip(sip) = &m.payload else {
            return Vec::new();
        };
        let Some(call_id) = sip.call_id() else {
            return Vec::new();
        };
        let mut ids: Vec<String> = Vec::new();
        for rule in &self.rules {
            let found = [rule.carried_id(call_id), rule.derive.apply(call_id, m)];
            for value in found.into_iter().flatten() {
                let id = format!("{}:{value}", rule.name);
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids
    }
}

impl Rule {
    /// The `id` group of the pattern in `call_id`, when it matches and the
    /// group is not empty.
    fn carried_id(&self, call_id: &str) -> Option<String> {
        let id = self.pattern.captures(call_id)?.name(ID_GROUP)?.as_str();
        (!id.is_empty()).then(|| id.to_string())
    }
}

impl Derive {
    /// Joins the parts, then hashes and encodes the text. `None` when a
    /// part is missing from the message. Values are used byte for byte
    /// (RFC 3261 section 8.1.1.4).
    fn apply(&self, call_id: &str, m: &Message) -> Option<String> {
        let values: Option<Vec<String>> = self
            .parts
            .iter()
            .map(|part| part.value(call_id, m))
            .collect();
        let joined = values?.join(&self.separator);
        let Some(encoding) = self.encoding.filter(|_| self.hash != Hash::None) else {
            return Some(joined);
        };
        let digest = self.hash.digest(joined.as_bytes());
        let kept = &digest[..self.bytes.map_or(digest.len(), |n| n.min(digest.len()))];
        let text = encoding.codec(self.padding).encode(kept);
        Some(if self.lowercase {
            text.to_lowercase()
        } else {
            text
        })
    }
}

impl Part {
    /// The text of this part for the message, `None` when it is absent.
    fn value(&self, call_id: &str, m: &Message) -> Option<String> {
        match self {
            Part::CallId => Some(call_id.to_string()),
            Part::FromTag => from_tag(m),
            Part::ToTag => to_tag(m),
            Part::Text(text) => Some(text.clone()),
        }
    }
}

impl Hash {
    /// The digest of `data`; the data itself for no hash.
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::None => data.to_vec(),
            Hash::Md5 => Md5::digest(data).to_vec(),
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

impl Encoding {
    /// The matching `data-encoding` codec; `padding` selects the padded
    /// form of the base32 and base64 families.
    fn codec(self, padding: bool) -> Codec {
        match (self, padding) {
            (Encoding::Hex, _) => HEXLOWER,
            (Encoding::Base32, true) => BASE32,
            (Encoding::Base32, false) => BASE32_NOPAD,
            (Encoding::Base32Hex, true) => BASE32HEX,
            (Encoding::Base32Hex, false) => BASE32HEX_NOPAD,
            (Encoding::Base64, true) => BASE64,
            (Encoding::Base64, false) => BASE64_NOPAD,
            (Encoding::Base64Url, true) => BASE64URL,
            (Encoding::Base64Url, false) => BASE64URL_NOPAD,
        }
    }
}

/// Validates `raw` and compiles it. `earlier` holds the names already taken.
/// The error is the problem text.
fn compile_rule(raw: RawRule, earlier: &BTreeSet<String>) -> Result<Rule, String> {
    check_name(&raw.name, earlier)?;
    let pattern = Regex::new(&raw.pattern)
        .map_err(|e| format!("match is not a valid regex: {}", one_line(&e.to_string())))?;
    if !pattern.capture_names().flatten().any(|n| n == ID_GROUP) {
        return Err(format!("match has no group named {ID_GROUP}"));
    }
    let derive = compile_derive(raw.derive)?;
    Ok(Rule {
        name: raw.name,
        pattern,
        derive,
    })
}

/// Checks the rule name: charset, length, reserved words and uniqueness.
fn check_name(name: &str, earlier: &BTreeSet<String>) -> Result<(), String> {
    let chars = name.chars().count();
    let charset_ok = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if chars == 0 || chars > MAX_NAME_CHARS || !charset_ok {
        return Err(format!(
            "name must be 1 to {MAX_NAME_CHARS} characters from A-Z a-z 0-9 _ -"
        ));
    }
    if RESERVED_NAMES.contains(&name) {
        return Err("name is reserved".into());
    }
    if earlier.contains(name) {
        return Err("name is used by an earlier rule".into());
    }
    Ok(())
}

/// Validates the `derive` block and converts it to its compiled form.
fn compile_derive(raw: RawDerive) -> Result<Derive, String> {
    if raw.parts.is_empty() {
        return Err("derive.parts is empty".into());
    }
    let hash = Hash::from(raw.hash);
    if hash == Hash::None {
        if raw.bytes.is_some() || raw.encoding.is_some() {
            return Err("derive.bytes and derive.encoding are not allowed with hash none".into());
        }
        if raw.padding || raw.lowercase {
            return Err(
                "derive.padding and derive.lowercase are not allowed with hash none".into(),
            );
        }
    } else {
        let Some(encoding) = &raw.encoding else {
            return Err("derive.encoding is required with a hash".into());
        };
        if raw.padding && matches!(encoding, RawEncoding::Hex) {
            return Err("derive.padding is not allowed with hex encoding".into());
        }
        let max = hash.digest_len();
        if let Some(bytes) = raw.bytes {
            if bytes == 0 || bytes > max {
                return Err(format!(
                    "derive.bytes must be 1 to {max} for {}",
                    hash.name()
                ));
            }
        }
    }
    Ok(Derive {
        parts: raw.parts.into_iter().map(Part::from).collect(),
        separator: raw.separator,
        hash,
        bytes: raw.bytes,
        encoding: raw.encoding.map(Encoding::from),
        padding: raw.padding,
        lowercase: raw.lowercase,
    })
}

/// Collapses all whitespace runs, including newlines, to single spaces.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_json(name: &str, pattern: &str, derive: &str) -> String {
        serde_json::json!({
            "rules": [{
                "name": name,
                "match": pattern,
                "derive": serde_json::from_str::<serde_json::Value>(derive).unwrap(),
            }]
        })
        .to_string()
    }

    const PLAIN: &str = r#"{"parts": ["call_id"], "hash": "none"}"#;
    const PAT: &str = "^(?P<id>.+)$";

    fn err_of(json: &str) -> String {
        RuleSet::parse(json.as_bytes()).unwrap_err().to_string()
    }

    fn only_rule(json: &str) -> RuleSet {
        RuleSet::parse(json.as_bytes()).unwrap()
    }

    #[test]
    fn missing_file_loads_no_rules() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(RuleSet::load(&tmp.path().join("nope.json"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn load_reads_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("call_id_rules.json");
        std::fs::write(&path, rule_json("b2b", PAT, PLAIN)).unwrap();
        assert_eq!(RuleSet::load(&path).unwrap().names(), ["b2b"]);
    }

    #[test]
    fn load_reports_unreadable_path() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(RuleSet::load(tmp.path()), Err(RulesError::Io(_))));
    }

    #[test]
    fn valid_file_loads_rules_in_order() {
        let json = r#"{"rules": [
            {"name": "b2b", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}},
            {"name": "b2b-ood", "match": "(?P<id>.+)", "derive": {"parts": ["from_tag"], "hash": "none"}}
        ]}"#;
        let set = RuleSet::parse(json.as_bytes()).unwrap();
        assert_eq!(set.names(), ["b2b", "b2b-ood"]);
        assert!(!set.is_empty());
    }

    #[test]
    fn nul_separator_round_trips() {
        let derive = r#"{"parts": ["call_id", "from_tag"], "hash": "none", "separator": "\u0000"}"#;
        let set = only_rule(&rule_json("b2b", PAT, derive));
        assert_eq!(set.rules[0].derive.separator, "\0");
    }

    #[test]
    fn text_part_parses() {
        let derive = r#"{"parts": ["call_id", {"text": "B2B"}], "hash": "none"}"#;
        let set = only_rule(&rule_json("b2b", PAT, derive));
        assert_eq!(
            set.rules[0].derive.parts,
            [Part::CallId, Part::Text("B2B".into())]
        );
    }

    #[test]
    fn all_derive_fields_compile() {
        let derive = r#"{"parts": ["to_tag"], "hash": "sha256", "bytes": 10,
            "encoding": "base32hex", "padding": true, "lowercase": true}"#;
        let set = only_rule(&rule_json("b2b", PAT, derive));
        let d = &set.rules[0].derive;
        assert_eq!(d.parts, [Part::ToTag]);
        assert_eq!(d.hash, Hash::Sha256);
        assert_eq!(d.bytes, Some(10));
        assert_eq!(d.encoding, Some(Encoding::Base32Hex));
        assert!(d.padding && d.lowercase);
        assert!(set.rules[0].pattern.is_match("abc"));
        assert_eq!(set.rules[0].name, "b2b");
    }

    #[test]
    fn every_hash_and_encoding_name_parses() {
        let hashes = [
            ("md5", Hash::Md5, 16),
            ("sha1", Hash::Sha1, 20),
            ("sha256", Hash::Sha256, 32),
            ("sha512", Hash::Sha512, 64),
        ];
        for (name, hash, len) in hashes {
            let derive =
                format!(r#"{{"parts": ["call_id"], "hash": "{name}", "encoding": "hex"}}"#);
            let set = only_rule(&rule_json("b2b", PAT, &derive));
            assert_eq!(set.rules[0].derive.hash, hash);
            assert_eq!(hash.digest_len(), len);
        }
        assert_eq!(Hash::None.digest_len(), 0);
        let encodings = [
            ("hex", Encoding::Hex),
            ("base32", Encoding::Base32),
            ("base32hex", Encoding::Base32Hex),
            ("base64", Encoding::Base64),
            ("base64url", Encoding::Base64Url),
        ];
        for (name, encoding) in encodings {
            let derive =
                format!(r#"{{"parts": ["call_id"], "hash": "md5", "encoding": "{name}"}}"#);
            let set = only_rule(&rule_json("b2b", PAT, &derive));
            assert_eq!(set.rules[0].derive.encoding, Some(encoding));
        }
    }

    #[test]
    fn unknown_field_is_rejected() {
        let derive = r#"{"parts": ["call_id"], "hash": "none", "byte": 10}"#;
        let json = rule_json("b2b", PAT, derive);
        assert!(matches!(
            RuleSet::parse(json.as_bytes()),
            Err(RulesError::Json(_))
        ));
        let json = r#"{"rules": [{"name": "b2b", "match": "(?P<id>.)",
            "derive": {"parts": ["call_id"], "hash": "none"}, "extra": 1}]}"#;
        assert!(matches!(
            RuleSet::parse(json.as_bytes()),
            Err(RulesError::Json(_))
        ));
        assert!(matches!(
            RuleSet::parse(br#"{"rules": [], "extra": 1}"#),
            Err(RulesError::Json(_))
        ));
    }

    #[test]
    fn invalid_json_is_rejected() {
        assert!(matches!(RuleSet::parse(b"{"), Err(RulesError::Json(_))));
    }

    #[test]
    fn bad_name_is_rejected() {
        assert_eq!(
            err_of(&rule_json("", PAT, PLAIN)),
            "rule #1: name must be 1 to 32 characters from A-Z a-z 0-9 _ -"
        );
        let long = "a".repeat(33);
        assert_eq!(
            err_of(&rule_json(&long, PAT, PLAIN)),
            format!("rule {long}: name must be 1 to 32 characters from A-Z a-z 0-9 _ -")
        );
        assert_eq!(
            err_of(&rule_json("a b", PAT, PLAIN)),
            "rule a b: name must be 1 to 32 characters from A-Z a-z 0-9 _ -"
        );
        assert!(RuleSet::parse(rule_json(&"a".repeat(32), PAT, PLAIN).as_bytes()).is_ok());
    }

    #[test]
    fn reserved_names_are_rejected() {
        for name in ["icid", "sid", "session"] {
            assert_eq!(
                err_of(&rule_json(name, PAT, PLAIN)),
                format!("rule {name}: name is reserved")
            );
        }
    }

    #[test]
    fn repeated_name_is_rejected() {
        let json = r#"{"rules": [
            {"name": "b2b", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}},
            {"name": "b2b", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}}
        ]}"#;
        assert_eq!(err_of(json), "rule b2b: name is used by an earlier rule");
    }

    #[test]
    fn bad_regex_is_rejected_on_one_line() {
        let msg = err_of(&rule_json("b2b", "(?P<id>", PLAIN));
        assert!(
            msg.starts_with("rule b2b: match is not a valid regex: "),
            "{msg}"
        );
        assert!(!msg.contains('\n'), "{msg:?}");
    }

    #[test]
    fn regex_without_id_group_is_rejected() {
        assert_eq!(
            err_of(&rule_json("b2b", "(.+)", PLAIN)),
            "rule b2b: match has no group named id"
        );
    }

    #[test]
    fn empty_parts_are_rejected() {
        assert_eq!(
            err_of(&rule_json("b2b", PAT, r#"{"parts": [], "hash": "none"}"#)),
            "rule b2b: derive.parts is empty"
        );
    }

    #[test]
    fn hash_none_forbids_bytes_and_encoding() {
        let problem = "rule b2b: derive.bytes and derive.encoding are not allowed with hash none";
        for derive in [
            r#"{"parts": ["call_id"], "hash": "none", "bytes": 4}"#,
            r#"{"parts": ["call_id"], "hash": "none", "encoding": "hex"}"#,
        ] {
            assert_eq!(err_of(&rule_json("b2b", PAT, derive)), problem);
        }
    }

    #[test]
    fn a_hash_needs_an_encoding() {
        let derive = r#"{"parts": ["call_id"], "hash": "sha1"}"#;
        assert_eq!(
            err_of(&rule_json("b2b", PAT, derive)),
            "rule b2b: derive.encoding is required with a hash"
        );
    }

    #[test]
    fn missing_hash_is_rejected() {
        let json = rule_json("b2b", PAT, r#"{"parts": ["call_id"]}"#);
        assert!(matches!(
            RuleSet::parse(json.as_bytes()),
            Err(RulesError::Json(_))
        ));
    }

    #[test]
    fn unknown_part_names_the_valid_parts() {
        let json = rule_json("b2b", PAT, r#"{"parts": ["call-id"], "hash": "none"}"#);
        let err = RuleSet::parse(json.as_bytes()).unwrap_err().to_string();
        assert!(
            err.starts_with(
                "invalid JSON: unknown part \"call-id\", expected call_id, from_tag, to_tag or {\"text\": ...}"
            ),
            "{err}"
        );
    }

    #[test]
    fn hash_none_forbids_padding_and_lowercase() {
        let problem =
            "rule b2b: derive.padding and derive.lowercase are not allowed with hash none";
        for derive in [
            r#"{"parts": ["call_id"], "hash": "none", "padding": true}"#,
            r#"{"parts": ["call_id"], "hash": "none", "lowercase": true}"#,
        ] {
            assert_eq!(err_of(&rule_json("b2b", PAT, derive)), problem);
        }
    }

    #[test]
    fn hex_forbids_padding() {
        let derive = r#"{"parts": ["call_id"], "hash": "md5", "encoding": "hex", "padding": true}"#;
        assert_eq!(
            err_of(&rule_json("b2b", PAT, derive)),
            "rule b2b: derive.padding is not allowed with hex encoding"
        );
    }

    #[test]
    fn bytes_must_fit_the_digest() {
        for (bytes, hash, max) in [(33, "sha256", 32), (0, "md5", 16), (21, "sha1", 20)] {
            let derive = format!(
                r#"{{"parts": ["call_id"], "hash": "{hash}", "encoding": "hex", "bytes": {bytes}}}"#
            );
            assert_eq!(
                err_of(&rule_json("b2b", PAT, &derive)),
                format!("rule b2b: derive.bytes must be 1 to {max} for {hash}")
            );
        }
        let ok = r#"{"parts": ["call_id"], "hash": "sha256", "encoding": "hex", "bytes": 32}"#;
        assert!(RuleSet::parse(rule_json("b2b", PAT, ok).as_bytes()).is_ok());
    }

    #[test]
    fn first_failing_rule_in_file_order_wins() {
        let json = r#"{"rules": [
            {"name": "ok", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}},
            {"name": "bad", "match": "(.+)", "derive": {"parts": [], "hash": "none"}},
            {"name": "icid", "match": "(.+)", "derive": {"parts": ["call_id"], "hash": "none"}}
        ]}"#;
        assert_eq!(err_of(json), "rule bad: match has no group named id");
    }

    use crate::model::{Message, Payload};
    use crate::net::Transport;

    fn message_with(payload: Payload, raw: Vec<u8>) -> Message {
        Message {
            id: 0,
            ts: 0.0,
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload,
            raw,
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
        }
    }

    fn sip(text: &str) -> Message {
        let payload = Payload::Sip(crate::sip::parse(text.as_bytes()).unwrap());
        message_with(payload, text.as_bytes().to_vec())
    }

    fn invite(headers: &str) -> Message {
        sip(&format!(
            "INVITE sip:x@y SIP/2.0\r\n{headers}Content-Length: 0\r\n\r\n"
        ))
    }

    /// The ACME example of docs/call-id-rules.md, as written there: the
    /// incoming leg derives the id the outgoing leg carries.
    #[test]
    fn the_documented_example_ties_both_legs() {
        let json = r#"{
          "rules": [
            {
              "name": "acme",
              "match": "^ACME-(?P<id>[A-Z2-7]{16})-[a-z0-9]+$",
              "derive": {
                "parts": ["call_id", "from_tag"],
                "separator": "\u0000",
                "hash": "sha256",
                "bytes": 10,
                "encoding": "base32"
              }
            }
          ]
        }"#;
        let set = RuleSet::parse(json.as_bytes()).unwrap();
        let incoming = invite("Call-ID: call1@ue\r\nFrom: <sip:x@y>;tag=t1\r\n");
        let outgoing = invite("Call-ID: ACME-YFBD4HMB4JSXHWMD-x7k2\r\nFrom: <sip:x@y>;tag=r9\r\n");
        let id = "acme:YFBD4HMB4JSXHWMD".to_string();
        assert!(set.ids(&incoming).contains(&id), "{:?}", set.ids(&incoming));
        assert!(set.ids(&outgoing).contains(&id), "{:?}", set.ids(&outgoing));
    }

    fn standard() -> Message {
        invite("Call-ID: a\r\nFrom: <sip:x@y>;tag=b\r\nTo: <sip:z@y>;tag=c\r\n")
    }

    const B2B_MATCH: &str = r"^B2B\.[01]-(?P<id>[A-Z2-7]{16})-[a-z2-7]+$";

    /// Ids of `m` under a single rule named `b2b`.
    fn ids_with(pattern: &str, derive: &str, m: &Message) -> Vec<String> {
        only_rule(&rule_json("b2b", pattern, derive)).ids(m)
    }

    fn base32_derive(extra: &str) -> String {
        format!(
            r#"{{"parts": ["call_id", "from_tag"], "separator": "\u0000",
            "hash": "sha256", "bytes": 10, "encoding": "base32"{extra}}}"#
        )
    }

    #[test]
    fn sha256_base32_ten_bytes() {
        let ids = ids_with(B2B_MATCH, &base32_derive(""), &standard());
        assert_eq!(ids, ["b2b:LGZHDLQ3XSY5GHKB"]);
    }

    #[test]
    fn lowercase_option() {
        let derive = base32_derive(r#", "lowercase": true"#);
        let ids = ids_with(B2B_MATCH, &derive, &standard());
        assert_eq!(ids, ["b2b:lgzhdlq3xsy5ghkb"]);
    }

    #[test]
    fn full_digest_hex() {
        let derive = r#"{"parts": ["call_id", "from_tag"], "separator": "\u0000",
            "hash": "sha256", "encoding": "hex"}"#;
        assert_eq!(
            ids_with(B2B_MATCH, derive, &standard()),
            ["b2b:59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138"]
        );
    }

    #[test]
    fn each_encoding_with_four_bytes() {
        let cases = [
            ("hex", false, "59b271ae"),
            ("base32", false, "LGZHDLQ"),
            ("base32", true, "LGZHDLQ="),
            ("base32hex", false, "B6P73BG"),
            ("base64", false, "WbJxrg"),
            ("base64", true, "WbJxrg=="),
        ];
        for (encoding, padding, expected) in cases {
            let derive = format!(
                r#"{{"parts": ["call_id", "from_tag"], "separator": "\u0000",
                "hash": "sha256", "bytes": 4, "encoding": "{encoding}", "padding": {padding}}}"#
            );
            assert_eq!(
                ids_with(B2B_MATCH, &derive, &standard()),
                [format!("b2b:{expected}")],
                "{encoding} padding={padding}"
            );
        }
    }

    #[test]
    fn base64_and_base64url_differ() {
        let m = invite("Call-ID: c1\r\nFrom: <sip:x@y>;tag=t\r\n");
        for (encoding, expected) in [("base64", "dvR0V/QV"), ("base64url", "dvR0V_QV")] {
            let derive = format!(
                r#"{{"parts": ["call_id", "from_tag"], "separator": "\u0000",
                "hash": "sha256", "bytes": 6, "encoding": "{encoding}"}}"#
            );
            assert_eq!(
                ids_with(B2B_MATCH, &derive, &m),
                [format!("b2b:{expected}")]
            );
        }
    }

    #[test]
    fn other_hashes_hex() {
        for (hash, bytes, expected) in [
            ("md5", "", "70350f6027bce3713f6b76473084309b"),
            ("sha1", "", "4a3dec2d1f8245280855c42db0ee4239f917fdb8"),
            ("sha512", r#""bytes": 8,"#, "48dd66f05b49586e"),
        ] {
            let derive = format!(
                r#"{{"parts": ["call_id", "from_tag"], "separator": "\u0000",
                "hash": "{hash}", {bytes} "encoding": "hex"}}"#
            );
            assert_eq!(
                ids_with(B2B_MATCH, &derive, &standard()),
                [format!("b2b:{expected}")],
                "{hash}"
            );
        }
    }

    #[test]
    fn hash_none_joins_parts() {
        let m = invite("Call-ID: abc@ue\r\nFrom: <sip:x@y>;tag=x1\r\n");
        let derive = r#"{"parts": ["call_id", "from_tag"], "hash": "none", "separator": "|"}"#;
        assert_eq!(ids_with(B2B_MATCH, derive, &m), ["b2b:abc@ue|x1"]);
    }

    #[test]
    fn text_part() {
        let m = invite("Call-ID: abc@ue\r\nFrom: <sip:x@y>;tag=x1\r\n");
        let derive = r#"{"parts": ["call_id", {"text": "B2B"}], "separator": "\u0000",
            "hash": "sha256", "bytes": 10, "encoding": "base32"}"#;
        assert_eq!(ids_with(B2B_MATCH, derive, &m), ["b2b:TJAPS5BIGPXO6BJ3"]);
    }

    #[test]
    fn to_tag_part() {
        let derive = r#"{"parts": ["to_tag"], "hash": "none"}"#;
        assert_eq!(ids_with(B2B_MATCH, derive, &standard()), ["b2b:c"]);
    }

    #[test]
    fn carried_id_from_call_id() {
        let m =
            invite("Call-ID: B2B.0-3HT3JQ35S5HFOG4D-leguidaa\r\nFrom: <sip:x@y>;tag=leguidaa\r\n");
        assert_eq!(
            ids_with(B2B_MATCH, &base32_derive(""), &m),
            ["b2b:3HT3JQ35S5HFOG4D", "b2b:VHE2JXURBQMKRNR7"]
        );
    }

    #[test]
    fn missing_from_tag_derives_nothing() {
        let m = invite("Call-ID: a\r\nFrom: <sip:x@y>\r\n");
        assert!(ids_with(B2B_MATCH, &base32_derive(""), &m).is_empty());
        let m = invite("Call-ID: B2B.0-3HT3JQ35S5HFOG4D-leguidaa\r\nFrom: <sip:x@y>\r\n");
        assert_eq!(
            ids_with(B2B_MATCH, &base32_derive(""), &m),
            ["b2b:3HT3JQ35S5HFOG4D"]
        );
    }

    #[test]
    fn compact_headers_give_the_same_ids() {
        let m = invite("i: a\r\nf: <sip:x@y>;tag=b\r\n");
        assert_eq!(
            ids_with(B2B_MATCH, &base32_derive(""), &m),
            ["b2b:LGZHDLQ3XSY5GHKB"]
        );
    }

    #[test]
    fn empty_id_group_gives_no_id() {
        let m = invite("Call-ID: B2B\r\n");
        let derive = r#"{"parts": ["to_tag"], "hash": "none"}"#;
        assert!(ids_with("^(?P<id>.*)B2B$", derive, &m).is_empty());
    }

    #[test]
    fn repeated_value_is_listed_once() {
        let m = invite("Call-ID: same\r\n");
        let json = r#"{"rules": [
            {"name": "b2b", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}},
            {"name": "b2b2", "match": "(?P<id>.+)", "derive": {"parts": ["call_id"], "hash": "none"}}
        ]}"#;
        let ids = only_rule(json).ids(&m);
        assert_eq!(ids, ["b2b:same", "b2b2:same"]);
        let json = rule_json("b2b", "(?P<id>.+)", PLAIN);
        assert_eq!(only_rule(&json).ids(&m), ["b2b:same"]);
    }

    /// A Diameter request with no AVPs.
    fn diameter_message() -> Message {
        let mut bytes = vec![1, 0, 0, 20, 0x80];
        bytes.extend_from_slice(&265u32.to_be_bytes()[1..]);
        bytes.extend_from_slice(&16777236u32.to_be_bytes());
        bytes.extend_from_slice(&[0; 8]);
        let payload = Payload::Diameter(crate::diameter::parse(&bytes).unwrap());
        message_with(payload, bytes)
    }

    fn dns_message() -> Message {
        let payload = Payload::Dns(crate::dns::DnsSummary {
            id: 1,
            response: false,
            rcode: 0,
            questions: vec![("ims.example.org".into(), "A".into())],
            answers: vec![],
        });
        message_with(payload, Vec::new())
    }

    #[test]
    fn non_sip_messages_get_no_ids() {
        let set = only_rule(&rule_json("b2b", ".*(?P<id>.*)", PLAIN));
        assert!(set.ids(&diameter_message()).is_empty());
        assert!(set.ids(&dns_message()).is_empty());
    }
}
