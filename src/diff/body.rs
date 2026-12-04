//! Comparison of SIP bodies: multipart splitting, then SDP, embedded SIP,
//! XML, plain text or opaque bytes per part.

use std::collections::{HashMap, HashSet};

use super::sip::{header_rows, start_line_text, SECTION_HEADERS, SECTION_START};
use super::{row, xml, DiffRow, Scope};
use crate::sdp;
use crate::sip::{self, SipMessage, StartLine};

/// Media type of an SDP body (RFC 4566 section 8.2).
const TYPE_SDP: &str = "application/sdp";
/// Media type of an embedded SIP message (RFC 3261 section 27.5).
const TYPE_SIP: &str = "message/sip";
/// Media type of a plain text body, compared line by line.
const TYPE_TEXT: &str = "text/plain";
/// Deepest nesting of multipart and message/sip bodies that is parsed; the
/// text beyond it is compared as plain lines.
const MAX_NESTING: usize = 8;
/// Prefix shared by every multipart media type (RFC 2046 section 5.1).
const TYPE_MULTIPART_PREFIX: &str = "multipart/";
/// Stands in for a non-zero m= port.
const MASK_PORT: &str = "\u{2039}port\u{203a}";
/// Stands in for the o= session id when pairing lines across captures.
const MASK_SESSION_ID: &str = "\u{2039}id\u{203a}";
/// Stands in for the o= session version when pairing lines across captures.
const MASK_SESSION_VERSION: &str = "\u{2039}version\u{203a}";
/// Stands in for an o= or c= address when pairing lines across captures.
const MASK_ADDRESS: &str = "\u{2039}addr\u{203a}";
/// Token positions in `o=<user> <sess-id> <sess-version> <nettype>
/// <addrtype> <address>` (RFC 4566 section 5.2) that differ per run.
const ORIGIN_PER_RUN: [(usize, &str); 3] = [
    (1, MASK_SESSION_ID),
    (2, MASK_SESSION_VERSION),
    (5, MASK_ADDRESS),
];
/// Token position of the address in `c=<nettype> <addrtype> <address>`
/// (RFC 4566 section 5.7).
const CONNECTION_ADDRESS: usize = 2;
/// Joins a part section to the name of the part or field inside it.
const SECTION_SEPARATOR: &str = " \u{203a} ";
/// Field name of a body that is compared as opaque bytes.
const BINARY_FIELD: &str = "body";
/// Field name prefix of a plain text line, followed by its line number.
const LINE_FIELD: &str = "line";
/// Key shared by the SDP direction attributes, so a change of direction
/// is one changed row.
const DIRECTION_KEY: &str = "direction";
/// SDP media direction attributes (RFC 4566 section 6).
const DIRECTION_ATTRIBUTES: [&str; 4] = ["sendrecv", "sendonly", "recvonly", "inactive"];
/// Above this many line pairs the line diff pairs lines by position only.
const MAX_LCS_CELLS: usize = 4_000_000;
/// Offset basis of the 32 bit FNV-1a hash.
const FNV_OFFSET: u32 = 0x811c_9dc5;
/// Prime of the 32 bit FNV-1a hash.
const FNV_PRIME: u32 = 0x0100_0193;

/// One body or one part of a multipart body.
struct Part {
    /// Lowercase media type without parameters.
    ctype: String,
    /// The part body, without its MIME headers.
    data: Vec<u8>,
}

/// Two parts of the same type and occurrence; either side may be missing.
struct Pair {
    /// Media type shared by both sides.
    ctype: String,
    /// Zero-based occurrence of this type among the parts.
    nth: usize,
    /// The part from message A, if it has one.
    a: Option<Part>,
    /// The part from message B, if it has one.
    b: Option<Part>,
}

/// How a part is compared.
enum Kind {
    /// `application/sdp`, compared by section and attribute.
    Sdp,
    /// `message/sip`, compared as an embedded SIP message.
    Sip,
    /// XML, compared by element path.
    Xml,
    /// Anything else that is text, compared by line.
    Text,
}

/// Rows for every body of the two messages; `scope` decides which SDP
/// values are masked as differing per run.
pub(super) fn body_rows(a: &SipMessage, b: &SipMessage, scope: Scope) -> Vec<DiffRow> {
    body_rows_in(None, a, b, 0, scope)
}

/// Body rows of a pair of messages. `prefix` is the section of the embedded
/// message these bodies belong to, or `None` at the top level. `depth` is
/// the nesting level reached so far.
fn body_rows_in(
    prefix: Option<&str>,
    a: &SipMessage,
    b: &SipMessage,
    depth: usize,
    scope: Scope,
) -> Vec<DiffRow> {
    let pairs = pair_parts(message_parts(a, depth), message_parts(b, depth));
    let same_kind = same_kind(a, b);
    // A lone SDP body keeps the plain `session` / `m=audio` section names.
    let plain_sdp = prefix.is_none() && pairs.len() == 1 && pairs[0].ctype == TYPE_SDP;
    let mut rows = Vec::new();
    for pair in &pairs {
        let mut section = format!("Body: {}", pair.ctype);
        if pair.nth > 0 {
            section.push_str(&format!(" #{}", pair.nth + 1));
        }
        if let Some(p) = prefix {
            section = format!("{p}{SECTION_SEPARATOR}{section}");
        }
        rows.extend(pair_rows(
            &section, plain_sdp, same_kind, depth, scope, pair,
        ));
    }
    rows
}

/// True when both messages are requests of one method or responses with
/// one status code.
fn same_kind(a: &SipMessage, b: &SipMessage) -> bool {
    match (&a.start, &b.start) {
        (StartLine::Request { method: x, .. }, StartLine::Request { method: y, .. }) => x == y,
        (StartLine::Response { code: x, .. }, StartLine::Response { code: y, .. }) => x == y,
        _ => false,
    }
}

/// The parts of a message body: none when empty, else one per multipart
/// part or the whole body.
fn message_parts(m: &SipMessage, depth: usize) -> Vec<Part> {
    if m.body.is_empty() {
        return Vec::new();
    }
    split_body(m.header("Content-Type"), &m.body, depth)
}

/// The media type (lowercase, no parameters) and the boundary parameter of
/// a Content-Type value.
fn parse_content_type(value: &str) -> (String, Option<String>) {
    let mut fields = value.split(';');
    let essence = fields.next().unwrap_or("").trim().to_ascii_lowercase();
    let boundary = fields.find_map(|f| {
        let (name, val) = f.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| val.trim().trim_matches('"').to_string())
    });
    (essence, boundary)
}

/// Splits one body into its parts; multipart bodies are flattened up to
/// `MAX_NESTING` levels, deeper ones stay whole.
fn split_body(content_type: Option<&str>, data: &[u8], depth: usize) -> Vec<Part> {
    let (mut ctype, boundary) = parse_content_type(content_type.unwrap_or(""));
    if depth < MAX_NESTING && ctype.starts_with(TYPE_MULTIPART_PREFIX) {
        if let Some(boundary) = boundary.filter(|b| !b.is_empty()) {
            let parts = multipart_parts(&boundary, data, depth);
            if !parts.is_empty() {
                return parts;
            }
        }
    }
    if ctype.is_empty() {
        ctype = if has_media(&String::from_utf8_lossy(data)) {
            TYPE_SDP
        } else {
            TYPE_TEXT
        }
        .to_string();
    }
    vec![Part {
        ctype,
        data: data.to_vec(),
    }]
}

/// True when the text has an SDP media section.
fn has_media(body: &str) -> bool {
    sdp::sections(body).iter().any(|s| s.name.starts_with("m="))
}

/// The line without its trailing LF or CRLF.
fn trim_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// The raw bytes between boundary lines, without the boundary lines.
fn raw_multipart(boundary: &str, data: &[u8]) -> Vec<Vec<u8>> {
    let delimiter = format!("--{boundary}");
    let close = format!("{delimiter}--");
    let mut raw = Vec::new();
    let mut start: Option<usize> = None;
    let mut pos = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        let line_start = pos;
        pos += line.len();
        let text = trim_eol(line).trim_ascii_end();
        let is_close = text == close.as_bytes();
        let is_delimiter = text == delimiter.as_bytes();
        if !is_close && !is_delimiter {
            continue;
        }
        if let Some(s) = start {
            raw.push(trim_eol(&data[s..line_start]).to_vec());
        }
        start = is_delimiter.then_some(pos);
        if is_close {
            return raw;
        }
    }
    if let Some(s) = start {
        raw.push(trim_eol(&data[s..]).to_vec());
    }
    raw
}

/// Splits a multipart body on its boundary and parses each part's headers.
fn multipart_parts(boundary: &str, data: &[u8], depth: usize) -> Vec<Part> {
    raw_multipart(boundary, data)
        .iter()
        .flat_map(|raw| {
            let (headers, body) = split_part(raw);
            split_body(content_type_of(headers).as_deref(), body, depth + 1)
        })
        .collect()
}

/// A part's header block (possibly empty) and its body.
fn split_part(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(body) = raw
        .strip_prefix(b"\r\n")
        .or_else(|| raw.strip_prefix(b"\n"))
    {
        return (&[], body);
    }
    for sep in [&b"\r\n\r\n"[..], &b"\n\n"[..]] {
        if let Some(i) = raw.windows(sep.len()).position(|w| w == sep) {
            return (&raw[..i], &raw[i + sep.len()..]);
        }
    }
    (&[], raw)
}

/// The Content-Type value (or compact `c`) in a part's header block.
fn content_type_of(headers: &[u8]) -> Option<String> {
    String::from_utf8_lossy(headers).lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        (name.eq_ignore_ascii_case("Content-Type") || name.eq_ignore_ascii_case("c"))
            .then(|| value.trim().to_string())
    })
}

/// Pairs parts by type, then by occurrence of that type; parts only in B
/// follow in B's order.
fn pair_parts(a: Vec<Part>, b: Vec<Part>) -> Vec<Pair> {
    let mut b: Vec<Option<Part>> = b.into_iter().map(Some).collect();
    let occurrence = |parts: &[Option<Part>], i: usize| {
        parts[..i]
            .iter()
            .flatten()
            .filter(|p| Some(&p.ctype) == parts[i].as_ref().map(|q| &q.ctype))
            .count()
    };
    let b_nth: Vec<usize> = (0..b.len())
        .map(|i| {
            b[..i]
                .iter()
                .flatten()
                .filter(|p| Some(&p.ctype) == b[i].as_ref().map(|q| &q.ctype))
                .count()
        })
        .collect();
    let a: Vec<Option<Part>> = a.into_iter().map(Some).collect();
    let mut pairs = Vec::new();
    for i in 0..a.len() {
        let nth = occurrence(&a, i);
        let ctype = a[i].as_ref().map(|p| p.ctype.clone()).unwrap_or_default();
        let slot = (0..b.len())
            .find(|&j| b_nth[j] == nth && b[j].as_ref().is_some_and(|p| p.ctype == ctype));
        let partner = slot.and_then(|j| b[j].take());
        pairs.push(Pair {
            ctype,
            nth,
            a: a[i].as_ref().map(|p| Part {
                ctype: p.ctype.clone(),
                data: p.data.clone(),
            }),
            b: partner,
        });
    }
    for (j, part) in b.into_iter().enumerate() {
        if let Some(part) = part {
            pairs.push(Pair {
                ctype: part.ctype.clone(),
                nth: b_nth[j],
                a: None,
                b: Some(part),
            });
        }
    }
    pairs
}

/// How parts of this media type are compared.
fn kind_of(ctype: &str) -> Kind {
    if ctype == TYPE_SDP {
        Kind::Sdp
    } else if ctype == TYPE_SIP {
        Kind::Sip
    } else if ctype.ends_with("+xml") || ctype == "application/xml" || ctype == "text/xml" {
        Kind::Xml
    } else {
        Kind::Text
    }
}

/// True when the bytes are not UTF-8 text or contain NUL.
fn is_binary(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_err() || data.contains(&0)
}

/// The part as text, `None` when missing or not UTF-8.
fn text_of(part: Option<&Part>) -> Option<&str> {
    part.and_then(|p| std::str::from_utf8(&p.data).ok())
}

/// Rows for one pair of parts, by the kind of the part. `plain_sdp` keeps
/// the plain SDP section names and `same_kind` allows masking media ports.
fn pair_rows(
    section: &str,
    plain_sdp: bool,
    same_kind: bool,
    depth: usize,
    scope: Scope,
    pair: &Pair,
) -> Vec<DiffRow> {
    let (a, b) = (pair.a.as_ref(), pair.b.as_ref());
    let binary = [a, b].into_iter().flatten().any(|p| is_binary(&p.data));
    if binary {
        return vec![binary_row(section, a, b)];
    }
    let (ta, tb) = (text_of(a).unwrap_or(""), text_of(b).unwrap_or(""));
    match kind_of(&pair.ctype) {
        Kind::Sdp => {
            let names = (!plain_sdp).then_some(section);
            let mask = SdpMask {
                ports: same_kind && a.is_some() && b.is_some(),
                per_run: scope == Scope::AcrossCaptures,
            };
            sdp_rows(names, ta, tb, mask)
        }
        Kind::Sip => embedded_rows(section, depth, scope, a, b)
            .unwrap_or_else(|| line_rows(section, ta, tb, false)),
        Kind::Xml => xml_rows(section, ta, tb, a.is_some(), b.is_some()),
        Kind::Text => line_rows(section, ta, tb, false),
    }
}

/// One row comparing length and a content hash of opaque bytes.
fn binary_row(section: &str, a: Option<&Part>, b: Option<&Part>) -> DiffRow {
    let describe = |p: &Part| format!("{} bytes #{:08x}", p.data.len(), fnv1a(&p.data));
    row(
        section,
        BINARY_FIELD,
        a.map(describe),
        b.map(describe),
        false,
    )
}

/// 32 bit FNV-1a hash, stable across runs and platforms.
fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(FNV_OFFSET, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(FNV_PRIME)
    })
}

/// Compares two embedded SIP messages, or the one that is present against
/// nothing. `None` when a present side does not parse as SIP or the
/// nesting limit is reached.
fn embedded_rows(
    section: &str,
    depth: usize,
    scope: Scope,
    a: Option<&Part>,
    b: Option<&Part>,
) -> Option<Vec<DiffRow>> {
    if depth >= MAX_NESTING {
        return None;
    }
    let parse = |p: Option<&Part>| p.map(|p| sip::parse(&p.data)).transpose().ok();
    let (ma, mb) = (parse(a)?, parse(b)?);
    let blank = SipMessage {
        start: StartLine::Response {
            code: 0,
            reason: String::new(),
        },
        headers: Vec::new(),
        body: Vec::new(),
    };
    let (xa, xb) = (ma.as_ref().unwrap_or(&blank), mb.as_ref().unwrap_or(&blank));
    let name = |part: &str| format!("{section}{SECTION_SEPARATOR}{part}");
    let field = ma.as_ref().or(mb.as_ref()).map(|m| start_line_text(m).0)?;
    let text = |m: &Option<SipMessage>| m.as_ref().map(|m| start_line_text(m).1);
    let mut rows = vec![row(
        &name(SECTION_START),
        field,
        text(&ma),
        text(&mb),
        false,
    )];
    rows.extend(header_rows(&name(SECTION_HEADERS), xa, xb));
    rows.extend(body_rows_in(Some(section), xa, xb, depth + 1, scope));
    Some(rows)
}

/// XML compared by element path; a malformed document falls back to a
/// trimmed line diff.
fn xml_rows(section: &str, ta: &str, tb: &str, has_a: bool, has_b: bool) -> Vec<DiffRow> {
    match xml::flatten_pair(has_a.then_some(ta), has_b.then_some(tb)) {
        Ok((fa, fb)) => keyed_rows(section, &fa, &fb),
        Err(_) => line_rows(section, ta, tb, true),
    }
}

/// Rows keyed by field: A's order, then keys only in B.
fn keyed_rows(section: &str, a: &[(String, String)], b: &[(String, String)]) -> Vec<DiffRow> {
    let lookup = |list: &[(String, String)]| -> HashMap<String, String> {
        let mut map = HashMap::new();
        for (k, v) in list {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        map
    };
    let (map_a, map_b) = (lookup(a), lookup(b));
    let mut seen = HashSet::new();
    let keys = a.iter().chain(b).map(|(k, _)| k);
    keys.filter(|k| seen.insert(k.as_str()))
        .map(|k| {
            row(
                section,
                k,
                map_a.get(k).cloned(),
                map_b.get(k).cloned(),
                false,
            )
        })
        .collect()
}

/// One step of a line alignment between text A and text B.
enum LineOp {
    /// Line `i` of A equals line `j` of B.
    Equal(usize, usize),
    /// Line `i` of A has no counterpart.
    Delete(usize),
    /// Line `j` of B has no counterpart.
    Insert(usize),
}

/// The lines of a text; `trim` strips each line and drops blank ones.
fn lines_of(text: &str, trim: bool) -> Vec<&str> {
    text.lines()
        .map(|l| if trim { l.trim() } else { l })
        .filter(|l| !trim || !l.is_empty())
        .collect()
}

/// Line alignment from the longest common subsequence.
fn align(a: &[&str], b: &[&str]) -> Vec<LineOp> {
    if a.len().saturating_mul(b.len()) > MAX_LCS_CELLS {
        return (0..a.len().max(b.len()))
            .flat_map(|i| match (i < a.len(), i < b.len()) {
                (true, true) if a[i] == b[i] => vec![LineOp::Equal(i, i)],
                (true, true) => vec![LineOp::Delete(i), LineOp::Insert(i)],
                (true, false) => vec![LineOp::Delete(i)],
                _ => vec![LineOp::Insert(i)],
            })
            .collect();
    }
    let width = b.len() + 1;
    let mut lcs = vec![0u32; (a.len() + 1) * width];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i * width + j] = if a[i] == b[j] {
                lcs[(i + 1) * width + j + 1] + 1
            } else {
                lcs[(i + 1) * width + j].max(lcs[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut ops = Vec::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            ops.push(LineOp::Equal(i, j));
            i += 1;
            j += 1;
        } else if j < b.len()
            && (i == a.len() || lcs[i * width + j + 1] >= lcs[(i + 1) * width + j])
        {
            ops.push(LineOp::Insert(j));
            j += 1;
        } else {
            ops.push(LineOp::Delete(i));
            i += 1;
        }
    }
    ops
}

/// A line diff: equal lines are `Same`, runs of differing lines are paired
/// by position as `Changed` and the rest are dropped or added.
fn line_rows(section: &str, ta: &str, tb: &str, trim: bool) -> Vec<DiffRow> {
    let (a, b) = (lines_of(ta, trim), lines_of(tb, trim));
    let mut rows = Vec::new();
    let (mut dels, mut inss): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
    let flush = |dels: &mut Vec<usize>, inss: &mut Vec<usize>, rows: &mut Vec<DiffRow>| {
        let paired = dels.len().max(inss.len());
        for k in 0..paired {
            let (x, y) = (dels.get(k), inss.get(k));
            let n = x.or(y).map_or(0, |n| n + 1);
            rows.push(row(
                section,
                &format!("{LINE_FIELD} {n}"),
                x.map(|&i| a[i].to_string()),
                y.map(|&j| b[j].to_string()),
                false,
            ));
        }
        dels.clear();
        inss.clear();
    };
    for op in align(&a, &b) {
        match op {
            LineOp::Delete(i) => dels.push(i),
            LineOp::Insert(j) => inss.push(j),
            LineOp::Equal(i, j) => {
                flush(&mut dels, &mut inss, &mut rows);
                rows.push(row(
                    section,
                    &format!("{LINE_FIELD} {}", i + 1),
                    Some(a[i].to_string()),
                    Some(b[j].to_string()),
                    false,
                ));
            }
        }
    }
    flush(&mut dels, &mut inss, &mut rows);
    rows
}

/// SDP sections by name, in order; sections sharing a name are merged.
fn named_sections(body: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for s in sdp::sections(body) {
        match out.iter_mut().find(|(n, _)| *n == s.name) {
            Some((_, lines)) => lines.extend(s.lines),
            None => out.push((s.name, s.lines)),
        }
    }
    out
}

/// How the lines of an SDP body are compared.
#[derive(Clone, Copy)]
struct SdpMask {
    /// Non-zero media ports are masked, because they differ between an
    /// offer and its answer.
    ports: bool,
    /// The o=, c= and m= lines are marked as per-run, because their
    /// session id, version, addresses and ports differ per test run. They
    /// are compared as they are; only the pairing of lines ignores them.
    per_run: bool,
}

/// One SDP line: the text shown and compared, and the form that pairs it
/// with a line of the other side.
struct SdpLine {
    /// The line with the values `SdpMask::ports` names masked.
    shown: String,
    /// The line with the per-run values masked too.
    paired: String,
}

/// Keys of the SDP lines marked as per-run: o=, c= and m=.
const PER_RUN_SDP_KEYS: [&str; 3] = ["o", "c", "m"];

/// SDP rows. `prefix` is the section name to put before each SDP section
/// name, or `None` for the plain names. `mask` says which values are
/// masked.
fn sdp_rows(prefix: Option<&str>, ta: &str, tb: &str, mask: SdpMask) -> Vec<DiffRow> {
    let secs_a = named_sections(ta);
    let secs_b = named_sections(tb);
    let has = |secs: &[(String, Vec<String>)], name: &str| {
        secs.iter().any(|(n, l)| n == name && !l.is_empty())
    };
    let only_b = secs_b
        .iter()
        .filter(|(n, _)| !secs_a.iter().any(|(m, _)| m == n));
    let lines_of = |secs: &[(String, Vec<String>)], name: &str| -> Vec<String> {
        secs.iter()
            .find(|(n, _)| n == name)
            .map(|(_, l)| l.clone())
            .unwrap_or_default()
    };
    let mut rows = Vec::new();
    for (name, _) in secs_a.iter().chain(only_b) {
        if !has(&secs_a, name) && !has(&secs_b, name) {
            continue;
        }
        let section = match prefix {
            Some(p) => format!("{p}{SECTION_SEPARATOR}{name}"),
            None => name.clone(),
        };
        rows.extend(sdp_section_rows(
            &section,
            &lines_of(&secs_a, name),
            &lines_of(&secs_b, name),
            mask,
        ));
    }
    rows
}

/// Attribute key of an SDP line: all direction attributes share one key,
/// preconditions are keyed by kind and side (`curr:qos local`), other `a=`
/// lines by name up to the first space, and the rest by their type letter.
fn sdp_key(line: &str) -> String {
    let Some(attr) = line.strip_prefix("a=") else {
        return line.chars().next().map(String::from).unwrap_or_default();
    };
    let name = attr.split_whitespace().next().unwrap_or(attr);
    if DIRECTION_ATTRIBUTES
        .iter()
        .any(|d| d.eq_ignore_ascii_case(name))
    {
        return DIRECTION_KEY.to_string();
    }
    if let Some(key) = qos_key(attr) {
        return key;
    }
    line.split_whitespace().next().unwrap_or(line).to_string()
}

/// `curr:qos local` style key of a precondition attribute (RFC 3312).
fn qos_key(attr: &str) -> Option<String> {
    let mut tokens = attr.split_whitespace();
    let kind = tokens.next().filter(|k| k.ends_with(":qos"))?;
    let side = tokens.find(|t| *t == "local" || *t == "remote")?;
    Some(format!("{kind} {side}"))
}

/// `line` with the tokens at the given positions replaced.
fn replace_tokens(line: &str, masks: &[(usize, &str)]) -> String {
    let mut tokens: Vec<&str> = line.split_whitespace().collect();
    for &(at, with) in masks {
        if let Some(token) = tokens.get_mut(at) {
            *token = with;
        }
    }
    tokens.join(" ")
}

/// The tokens of an `m=` line that are masked: its port, unless the stream
/// is rejected with port 0, which is never masked.
fn port_masks(line: &str) -> &'static [(usize, &'static str)] {
    match line.split_whitespace().nth(1) {
        Some(port) if port != "0" => &[(1, MASK_PORT)],
        _ => &[],
    }
}

/// An SDP line with the port of an `m=` line masked when `mask` says so.
/// Port 0 (a rejected stream) is never masked.
fn mask_sdp_line(line: &str, mask: SdpMask) -> String {
    if line.starts_with("m=") && mask.ports {
        return replace_tokens(line, port_masks(line));
    }
    line.to_string()
}

/// An SDP line as it pairs with the other side: the shown line with the
/// per-run parts of `o=`, `c=` and `m=` lines masked when `mask` says so.
fn pairing_form(line: &str, mask: SdpMask) -> String {
    let shown = mask_sdp_line(line, mask);
    if !mask.per_run {
        return shown;
    }
    let masks: &[(usize, &str)] = if line.starts_with("m=") {
        port_masks(line)
    } else if line.starts_with("o=") {
        &ORIGIN_PER_RUN
    } else if line.starts_with("c=") {
        &[(CONNECTION_ADDRESS, MASK_ADDRESS)]
    } else {
        &[]
    };
    replace_tokens(&shown, masks)
}

/// SDP lines grouped by key (first-seen order and a map).
fn group_by_key(lines: &[String], mask: SdpMask) -> (Vec<String>, HashMap<String, Vec<SdpLine>>) {
    let mut order = Vec::new();
    let mut map: HashMap<String, Vec<SdpLine>> = HashMap::new();
    for line in lines {
        let key = sdp_key(line);
        if !map.contains_key(&key) {
            order.push(key.clone());
        }
        map.entry(key).or_default().push(SdpLine {
            shown: mask_sdp_line(line, mask),
            paired: pairing_form(line, mask),
        });
    }
    (order, map)
}

/// Rows of one SDP section, one group per attribute key. The o=, c= and
/// m= rows are marked as per-run when `mask` says so.
fn sdp_section_rows(
    section: &str,
    lines_a: &[String],
    lines_b: &[String],
    mask: SdpMask,
) -> Vec<DiffRow> {
    let (order_a, map_a) = group_by_key(lines_a, mask);
    let (order_b, map_b) = group_by_key(lines_b, mask);
    let only_b = order_b.iter().filter(|k| !map_a.contains_key(*k));
    let mut rows = Vec::new();
    for key in order_a.iter().chain(only_b) {
        let va = map_a.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let vb = map_b.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let per_run = mask.per_run && PER_RUN_SDP_KEYS.contains(&key.as_str());
        rows.extend(multiset_rows(section, key, va, vb, per_run));
    }
    rows
}

/// Pairs lines with the same pairing form first, then leftovers by
/// position. The rows compare the shown lines.
fn multiset_rows(
    section: &str,
    key: &str,
    va: &[SdpLine],
    vb: &[SdpLine],
    per_run: bool,
) -> Vec<DiffRow> {
    let mut free_b: Vec<Option<&SdpLine>> = vb.iter().map(Some).collect();
    let exact: Vec<Option<&SdpLine>> = va
        .iter()
        .map(|l| {
            let slot = free_b
                .iter_mut()
                .find(|s| s.is_some_and(|x| x.paired == l.paired))?;
            slot.take()
        })
        .collect();
    let mut leftovers = free_b.into_iter().flatten();
    let mut rows = Vec::new();
    for (line, found) in va.iter().zip(exact) {
        let partner = found.or_else(|| leftovers.next());
        rows.push(row(
            section,
            key,
            Some(line.shown.clone()),
            partner.map(|p| p.shown.clone()),
            per_run,
        ));
    }
    rows.extend(leftovers.map(|l| row(section, key, None, Some(l.shown.clone()), per_run)));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Status;
    use std::time::{Duration, Instant};

    fn message(headers: &[&str], body: &[u8]) -> SipMessage {
        let mut text = b"INVITE sip:b@example.com SIP/2.0\r\n".to_vec();
        for h in headers {
            text.extend(h.bytes());
            text.extend(b"\r\n");
        }
        text.extend(format!("Content-Length: {}\r\n\r\n", body.len()).bytes());
        text.extend(body);
        sip::parse(&text).unwrap()
    }

    fn xml_message(body: &str) -> SipMessage {
        message(&["Content-Type: application/reginfo+xml"], body.as_bytes())
    }

    fn xml_rows_of(a: &str, b: &str) -> Vec<DiffRow> {
        body_rows(&xml_message(a), &xml_message(b), Scope::SameCapture)
    }

    const XML_SECTION: &str = "Body: application/reginfo+xml";

    fn field<'a>(rows: &'a [DiffRow], field: &str) -> &'a DiffRow {
        rows.iter()
            .find(|r| r.field == field)
            .unwrap_or_else(|| panic!("no row {field} in {rows:?}"))
    }

    fn with_status(rows: &[DiffRow], status: Status) -> Vec<&DiffRow> {
        rows.iter().filter(|r| r.status == status).collect()
    }

    #[test]
    fn message_sip_nested_5000_deep_does_not_overflow() {
        let mut body = String::from("REGISTER sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n");
        for _ in 0..5000 {
            body = format!(
                "REGISTER sip:x SIP/2.0\r\nContent-Type: message/sip\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
        let m = message(&["Content-Type: message/sip"], body.as_bytes());
        let rows = body_rows(&m, &m, Scope::SameCapture);
        assert!(!rows.is_empty());
    }

    #[test]
    fn xml_nested_10000_deep_falls_back_to_lines() {
        let doc = format!("{}{}", "<a>".repeat(10_000), "</a>".repeat(10_000));
        let rows = xml_rows_of(&doc, &doc);
        assert!(rows.iter().any(|r| r.field.starts_with("line ")));
    }

    #[test]
    fn multipart_nested_3000_deep_does_not_overflow() {
        let mut body = String::from("--o0\r\nContent-Type: text/plain\r\n\r\nhi\r\n--o0--\r\n");
        for i in 1..3000 {
            body = format!(
                "--o{i}\r\nContent-Type: multipart/mixed;boundary=o{}\r\n\r\n{body}\r\n--o{i}--\r\n",
                i - 1
            );
        }
        let m = message(
            &["Content-Type: multipart/mixed;boundary=o2999"],
            body.as_bytes(),
        );
        let rows = body_rows(&m, &m, Scope::SameCapture);
        assert!(!rows.is_empty());
    }

    fn reginfo(registrations: &str) -> String {
        format!(
            "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"1\" state=\"full\">{registrations}</reginfo>"
        )
    }

    #[test]
    fn terminated_notify_pairs_the_real_contact_and_adds_the_placeholder() {
        let aor = "sip:a@x";
        let registered = reginfo(&format!(
            "<registration aor=\"{aor}\" id=\"r1\" state=\"active\"><contact id=\"0xabc\" state=\"active\" event=\"registered\"><uri>sip:a@1.1.1.1</uri></contact></registration>"
        ));
        let terminated = reginfo(&format!(
            "<registration aor=\"{aor}\" id=\"r1\" state=\"active\"><contact id=\"0x1\" state=\"terminated\" event=\"deactivated\"><uri>sip:placeholder</uri></contact><contact id=\"0xabc\" state=\"terminated\" event=\"unregistered\"><uri>sip:a@1.1.1.1</uri></contact></registration>"
        ));
        let rows = xml_rows_of(&registered, &terminated);
        let real = "reginfo/registration[aor=sip:a@x]/contact[id=0xabc]".to_string();
        let state = field(&rows, &format!("{real}@state"));
        assert_eq!(state.status, Status::Changed);
        assert_eq!(state.a.as_deref(), Some("active"));
        assert_eq!(state.b.as_deref(), Some("terminated"));
        let event = field(&rows, &format!("{real}@event"));
        assert_eq!(event.status, Status::Changed);
        assert_eq!(event.b.as_deref(), Some("unregistered"));
        assert_eq!(with_status(&rows, Status::Changed).len(), 2, "{rows:?}");
        let placeholder = "reginfo/registration[aor=sip:a@x]/contact[id=0x1]";
        let added: Vec<&DiffRow> = rows
            .iter()
            .filter(|r| r.field.starts_with(placeholder))
            .collect();
        assert!(added.len() >= 3, "{rows:?}");
        assert!(added
            .iter()
            .all(|r| r.status == Status::Added && r.a.is_none()));
        assert_eq!(with_status(&rows, Status::Added).len(), added.len());
        assert!(rows.iter().all(|r| r.section == XML_SECTION));
    }

    #[test]
    fn reordered_registrations_pair_by_aor() {
        let reg =
            |aor: &str, state: &str| format!("<registration aor=\"{aor}\" state=\"{state}\"/>");
        let a = reginfo(&format!(
            "{}{}",
            reg("sip:x@x", "active"),
            reg("sip:y@x", "active")
        ));
        let b = reginfo(&format!(
            "{}{}",
            reg("sip:y@x", "terminated"),
            reg("sip:x@x", "active")
        ));
        let rows = xml_rows_of(&a, &b);
        let changed = with_status(&rows, Status::Changed);
        assert_eq!(changed.len(), 1, "{rows:?}");
        assert_eq!(changed[0].field, "reginfo/registration[aor=sip:y@x]@state");
        assert!(with_status(&rows, Status::Added).is_empty());
        assert!(with_status(&rows, Status::Dropped).is_empty());
    }

    #[test]
    fn registrations_with_the_same_aor_pair_despite_different_ids() {
        let reg = |id: &str, state: &str| {
            format!("<registration aor=\"sip:a@x\" id=\"{id}\" state=\"{state}\"/>")
        };
        let rows = xml_rows_of(
            &reginfo(&reg("1", "active")),
            &reginfo(&reg("2", "terminated")),
        );
        let state = field(&rows, "reginfo/registration[aor=sip:a@x]@state");
        assert_eq!(state.status, Status::Changed);
        let id = field(&rows, "reginfo/registration[aor=sip:a@x]@id");
        assert_eq!(id.status, Status::Changed);
        assert!(with_status(&rows, Status::Added).is_empty());
        assert!(with_status(&rows, Status::Dropped).is_empty());
    }

    #[test]
    fn repeated_names_are_indexed_when_either_document_repeats_them() {
        let one = "<r><item v=\"1\"/></r>";
        let two = "<r><item v=\"1\"/><item v=\"2\"/></r>";
        let rows = xml_rows_of(one, two);
        assert_eq!(field(&rows, "r/item[1]@v").status, Status::Same);
        assert_eq!(field(&rows, "r/item[2]@v").status, Status::Added);
    }

    #[test]
    fn empty_elements_have_presence_rows() {
        let rows = xml_rows_of("<a/>", "<a><b/></a>");
        assert!(rows
            .iter()
            .any(|r| r.field == "a" && r.status == Status::Same));
        assert!(rows
            .iter()
            .any(|r| r.field == "a/b" && r.status == Status::Added));
        let rows = xml_rows_of("<a><b/></a>", "<a/>");
        assert!(rows
            .iter()
            .any(|r| r.field == "a/b" && r.status == Status::Dropped));
    }

    #[test]
    fn many_siblings_are_flattened_in_linear_time() {
        let doc = |extra: &str| {
            let items: String = (0..20_000).map(|i| format!("<i n=\"{i}\"/>")).collect();
            format!("<r>{items}{extra}</r>")
        };
        let (a, b) = (doc(""), doc("<i n=\"x\"/>"));
        let start = Instant::now();
        let rows = xml_rows_of(&a, &b);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(with_status(&rows, Status::Added).len(), 1);
    }

    #[test]
    fn character_references_are_decoded() {
        let rows = xml_rows_of(
            "<a b=\"&#65;&#x42;\">&#x43;&amp;lt;</a>",
            "<a b=\"AB\">C&amp;lt;</a>",
        );
        assert!(rows.iter().all(|r| r.status == Status::Same), "{rows:?}");
        assert_eq!(field(&rows, "a@b").a.as_deref(), Some("AB"));
        assert_eq!(field(&rows, "a").a.as_deref(), Some("C&lt;"));
    }

    #[test]
    fn duplicate_attributes_keep_both_values() {
        let rows = xml_rows_of("<a b=\"1\" b=\"2\"/>", "<a b=\"1\" b=\"3\"/>");
        assert_eq!(field(&rows, "a@b").status, Status::Same);
        assert_eq!(field(&rows, "a@b#2").status, Status::Changed);
    }

    #[test]
    fn unterminated_multipart_trims_the_last_line_ending() {
        let part = |tail: &[u8]| {
            let mut body =
                b"--b1\r\nContent-Type: application/octet-stream\r\n\r\n\xff\x01".to_vec();
            body.extend(tail);
            message(&["Content-Type: multipart/mixed;boundary=b1"], &body)
        };
        let rows = body_rows(&part(b"\r\n"), &part(b"\r\n--b1--\r\n"), Scope::SameCapture);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::Same, "{rows:?}");
    }
}
