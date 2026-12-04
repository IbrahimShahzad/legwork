//! A small XML flattener for body comparison: one `(path, value)` pair per
//! attribute, per element text and per empty element, without any external
//! dependency.

use std::collections::{HashMap, HashSet};

/// Deepest element nesting accepted; deeper documents are errors so that
/// recursion over the tree stays bounded.
const MAX_DEPTH: usize = 64;
/// Value of the row that records an element with no attributes and no text.
const PRESENT: &str = "(present)";

/// Why a document could not be flattened.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct XmlError;

/// Flattened entries in document order: field path and value.
pub(super) type Flat = Vec<(String, String)>;

/// One parsed element.
struct Node {
    /// Element name as written, including any namespace prefix.
    name: String,
    /// Attributes in document order, duplicates kept.
    attrs: Vec<(String, String)>,
    /// Trimmed, non-empty text segments directly inside the element.
    text: Vec<String>,
    /// Child elements in document order.
    children: Vec<Node>,
}

impl Node {
    fn new(name: String, attrs: Vec<(String, String)>) -> Self {
        Node {
            name,
            attrs,
            text: Vec::new(),
            children: Vec::new(),
        }
    }

    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The stable key of an element that identifies itself: a
    /// `registration` by its `aor` (RFC 3680), falling back to its `id`;
    /// any other element by its `id` attribute.
    fn identity(&self) -> Option<String> {
        if self.name == "registration" {
            if let Some(aor) = self.attr("aor") {
                return Some(format!("registration[aor={aor}]"));
            }
        }
        self.attr("id").map(|id| format!("{}[id={id}]", self.name))
    }
}

/// Flattens up to two documents so that their keys line up. Elements with
/// an identity are keyed by it (`contact[id=0x1]`); any other name that has
/// repeated siblings in either document is indexed (`item[2]`) in both.
/// A side given as `None` flattens to nothing.
pub(super) fn flatten_pair(a: Option<&str>, b: Option<&str>) -> Result<(Flat, Flat), XmlError> {
    let trees: [Option<Node>; 2] = [a, b].map(|d| d.map(parse).transpose().ok().flatten());
    if (a.is_some() && trees[0].is_none()) || (b.is_some() && trees[1].is_none()) {
        return Err(XmlError);
    }
    let mut repeated = HashSet::new();
    for tree in trees.iter().flatten() {
        collect_repeated(tree, &mut repeated);
    }
    let flat = |tree: &Option<Node>| {
        let mut out = Vec::new();
        if let Some(root) = tree {
            emit(root, &root.name, &repeated, &mut out);
        }
        out
    };
    Ok((flat(&trees[0]), flat(&trees[1])))
}

/// Collects the names that have more than one sibling without an identity
/// under some parent.
fn collect_repeated(node: &Node, repeated: &mut HashSet<String>) {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for child in node.children.iter().filter(|c| c.identity().is_none()) {
        *counts.entry(child.name.as_str()).or_default() += 1;
    }
    repeated.extend(
        counts
            .into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(name, _)| name.to_string()),
    );
    for child in &node.children {
        collect_repeated(child, repeated);
    }
}

/// Appends the entries of `node` at `path`, then of its children. Siblings
/// are counted once per node. Repeated attribute names and repeated keys
/// get a `#n` suffix from the second one on.
fn emit(node: &Node, path: &str, repeated: &HashSet<String>, out: &mut Flat) {
    let mut seen_attrs: HashMap<&str, usize> = HashMap::new();
    for (name, value) in &node.attrs {
        let n = seen_attrs.entry(name.as_str()).or_default();
        *n += 1;
        let suffix = if *n > 1 {
            format!("#{n}")
        } else {
            String::new()
        };
        out.push((format!("{path}@{name}{suffix}"), value.clone()));
    }
    if !node.text.is_empty() {
        out.push((path.to_string(), node.text.join(" ")));
    } else if node.attrs.is_empty() {
        out.push((path.to_string(), PRESENT.to_string()));
    }
    let mut indexes: HashMap<&str, usize> = HashMap::new();
    let mut used: HashMap<String, usize> = HashMap::new();
    for child in &node.children {
        let segment = match child.identity() {
            Some(key) => key,
            None if repeated.contains(&child.name) => {
                let n = indexes.entry(child.name.as_str()).or_default();
                *n += 1;
                format!("{}[{n}]", child.name)
            }
            None => child.name.clone(),
        };
        let count = used.entry(segment.clone()).or_default();
        *count += 1;
        let suffix = if *count > 1 {
            format!("#{count}")
        } else {
            String::new()
        };
        emit(child, &format!("{path}/{segment}{suffix}"), repeated, out);
    }
}

/// Parses a document into its root element, at most `MAX_DEPTH` deep.
fn parse(doc: &str) -> Result<Node, XmlError> {
    let mut rest = doc;
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("<!--") {
            rest = skip_past(after, "-->")?;
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let (text, tail) = after.split_once("]]>").ok_or(XmlError)?;
            add_text(&mut stack, text)?;
            rest = tail;
        } else if let Some(after) = rest.strip_prefix("<?") {
            rest = skip_past(after, "?>")?;
        } else if let Some(after) = rest.strip_prefix("<!") {
            rest = skip_past(after, ">")?;
        } else if let Some(after) = rest.strip_prefix("</") {
            let (name, tail) = after.split_once('>').ok_or(XmlError)?;
            let node = stack.pop().ok_or(XmlError)?;
            if node.name != name.trim() {
                return Err(XmlError);
            }
            rest = tail;
            close(node, &mut stack, &mut root)?;
        } else if let Some(after) = rest.strip_prefix('<') {
            let (node, self_closing, tail) = open_tag(after)?;
            rest = tail;
            if self_closing {
                close(node, &mut stack, &mut root)?;
            } else if stack.len() >= MAX_DEPTH {
                return Err(XmlError);
            } else {
                stack.push(node);
            }
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            add_text(&mut stack, &unescape(&rest[..end]))?;
            rest = &rest[end..];
        }
    }
    if !stack.is_empty() {
        return Err(XmlError);
    }
    root.ok_or(XmlError)
}

/// The text after the first `end`, or an error when `end` is missing.
fn skip_past<'a>(text: &'a str, end: &str) -> Result<&'a str, XmlError> {
    text.split_once(end).map(|(_, tail)| tail).ok_or(XmlError)
}

/// Adds trimmed text to the open element; text outside the root must be
/// blank.
fn add_text(stack: &mut [Node], text: &str) -> Result<(), XmlError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let node = stack.last_mut().ok_or(XmlError)?;
    node.text.push(trimmed.to_string());
    Ok(())
}

/// Attaches a finished element to its parent, or makes it the root.
fn close(node: Node, stack: &mut [Node], root: &mut Option<Node>) -> Result<(), XmlError> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None if root.is_none() => *root = Some(node),
        None => return Err(XmlError),
    }
    Ok(())
}

/// Parses a start tag after its `<`; returns the node, whether the tag is
/// self closing and the text after the `>`.
fn open_tag(text: &str) -> Result<(Node, bool, &str), XmlError> {
    let name_end = text
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .ok_or(XmlError)?;
    let name = &text[..name_end];
    if name.is_empty() {
        return Err(XmlError);
    }
    let mut rest = &text[name_end..];
    let mut attrs = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(tail) = rest.strip_prefix("/>") {
            return Ok((Node::new(name.to_string(), attrs), true, tail));
        }
        if let Some(tail) = rest.strip_prefix('>') {
            return Ok((Node::new(name.to_string(), attrs), false, tail));
        }
        let (attr, tail) = attribute(rest)?;
        attrs.push(attr);
        rest = tail;
    }
}

/// Parses one `name="value"` attribute (either quote); returns it and the
/// text after the closing quote.
fn attribute(text: &str) -> Result<((String, String), &str), XmlError> {
    let (name, after) = text.split_once('=').ok_or(XmlError)?;
    let name = name.trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return Err(XmlError);
    }
    let after = after.trim_start();
    let quote = after
        .chars()
        .next()
        .filter(|c| *c == '"' || *c == '\'')
        .ok_or(XmlError)?;
    let body = &after[1..];
    let (value, tail) = body.split_once(quote).ok_or(XmlError)?;
    Ok(((name.to_string(), unescape(value)), tail))
}

/// Longest entity body (between `&` and `;`) that is decoded.
const MAX_ENTITY_LEN: usize = 10;

/// Decodes the predefined entities and numeric character references
/// (`&#65;`, `&#x41;`) in one pass; anything else is kept as written.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let decoded = after
            .find(';')
            .filter(|&end| end <= MAX_ENTITY_LEN)
            .and_then(|end| decode_entity(&after[..end]).map(|c| (c, end)));
        match decoded {
            Some((c, end)) => {
                out.push(c);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The character named by an entity body such as `amp` or `#x41`.
fn decode_entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "amp" => Some('&'),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(doc: &str) -> Vec<(String, String)> {
        flatten_pair(Some(doc), None).unwrap().0
    }

    fn p(path: &str, value: &str) -> (String, String) {
        (path.to_string(), value.to_string())
    }

    #[test]
    fn attributes_and_text_get_paths() {
        let doc = "<?xml version=\"1.0\"?><!-- c --><a x=\"1\" y='2'><b>hi &amp; bye</b><c/></a>";
        assert_eq!(
            pairs(doc),
            [
                p("a@x", "1"),
                p("a@y", "2"),
                p("a/b", "hi & bye"),
                p("a/c", PRESENT)
            ]
        );
    }

    #[test]
    fn repeated_siblings_are_indexed() {
        let doc = "<r><reg><c s=\"a\"/></reg><reg><c s=\"b\"/></reg><other/></r>";
        assert_eq!(
            pairs(doc),
            [
                p("r", PRESENT),
                p("r/reg[1]", PRESENT),
                p("r/reg[1]/c@s", "a"),
                p("r/reg[2]", PRESENT),
                p("r/reg[2]/c@s", "b"),
                p("r/other", PRESENT),
            ]
        );
    }

    #[test]
    fn cdata_is_text() {
        assert_eq!(pairs("<a><![CDATA[1 < 2]]></a>"), [p("a", "1 < 2")]);
    }

    #[test]
    fn malformed_documents_are_errors() {
        for doc in [
            "",
            "plain text",
            "<a><b></a>",
            "<a>",
            "<a x=1/>",
            "<a/><b/>",
            "</a>",
            "<a x=\"1/>",
        ] {
            assert_eq!(flatten_pair(Some(doc), None), Err(XmlError), "{doc}");
        }
    }

    #[test]
    fn nesting_beyond_the_cap_is_an_error() {
        let deep = format!("{}{}", "<a>".repeat(10_000), "</a>".repeat(10_000));
        assert_eq!(flatten_pair(Some(&deep), None), Err(XmlError));
        let ok = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        assert!(flatten_pair(Some(&ok), None).is_ok());
    }

    #[test]
    fn identities_key_elements_and_references_decode() {
        let doc = "<r><registration aor=\"sip:a\"><c id=\"7\" s=\"&#x41;\"/></registration></r>";
        assert_eq!(
            pairs(doc),
            [
                p("r", PRESENT),
                p("r/registration[aor=sip:a]@aor", "sip:a"),
                p("r/registration[aor=sip:a]/c[id=7]@id", "7"),
                p("r/registration[aor=sip:a]/c[id=7]@s", "A"),
            ]
        );
    }
}
