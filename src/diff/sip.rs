//! SIP comparison: start line, headers, then every body.

use std::collections::BTreeSet;

use super::{body, row, DiffRow, Scope, Status};
use crate::sip::{SipMessage, StartLine};

pub(super) const SECTION_START: &str = "Start line";
pub(super) const SECTION_HEADERS: &str = "Headers";

/// Headers marked as per-run: they differ on every leg or every test run
/// (Call-ID, Via branch, received and rport, Record-Route, Contact,
/// Max-Forwards, Content-Length, the From and To tags, the CSeq number,
/// the P-Charging-Vector icid, the RFC 3261 Date and Timestamp and the
/// RFC 7989 Session-ID). They are diffed like any other header and only
/// carry the mark, so the Diff screen can hide them with `z`.
const PER_RUN_HEADERS: [&str; 13] = [
    "Call-ID",
    "Via",
    "Record-Route",
    "Contact",
    "Max-Forwards",
    "Content-Length",
    "From",
    "To",
    "CSeq",
    "P-Charging-Vector",
    "Date",
    "Timestamp",
    "Session-ID",
];

/// Joins the values of a repeated header in one row.
const VALUE_JOIN: &str = ", ";

/// Repeated headers whose order matters (RFC 3261 sections 16.6, 20.30, 20.34, 20.42).
const ORDERED_HEADERS: [&str; 3] = ["Via", "Route", "Record-Route"];

/// Headers holding comma separated token lists.
const TOKEN_LIST_HEADERS: [&str; 5] = ["Supported", "Allow", "Require", "Proxy-Require", "Accept"];

/// How the values of one header name are compared.
#[derive(Clone, Copy)]
enum Compare {
    Ordered,
    TokenSet,
    ValueSet,
}

fn is_one_of(name: &str, list: &[&str]) -> bool {
    list.iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn compare_kind(name: &str) -> Compare {
    if is_one_of(name, &ORDERED_HEADERS) {
        Compare::Ordered
    } else if is_one_of(name, &TOKEN_LIST_HEADERS) {
        Compare::TokenSet
    } else {
        Compare::ValueSet
    }
}

/// Compares two SIP messages: start line, headers, then every body.
///
/// `scope` decides which SDP values are marked as differing per run.
pub(super) fn diff(a: &SipMessage, b: &SipMessage, scope: Scope) -> Vec<DiffRow> {
    let mut rows = vec![start_line_row(SECTION_START, a, b)];
    rows.extend(header_rows(SECTION_HEADERS, a, b));
    rows.extend(body::body_rows(a, b, scope));
    rows
}

/// Start line field name and text of a message.
pub(super) fn start_line_text(m: &SipMessage) -> (&'static str, String) {
    match &m.start {
        StartLine::Request { method, uri } => ("Request", format!("{method} {uri}")),
        StartLine::Response { code, reason } => {
            ("Status", format!("{code} {reason}").trim().to_string())
        }
    }
}

/// The start line row of a pair, in the given section.
pub(super) fn start_line_row(section: &str, a: &SipMessage, b: &SipMessage) -> DiffRow {
    let (field, va) = start_line_text(a);
    let (_, vb) = start_line_text(b);
    row(section, field, Some(va), Some(vb), false)
}

/// Unique header names, ignoring case, in first-seen order.
fn names_in_order(m: &SipMessage) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    for h in &m.headers {
        if !seen.iter().any(|n| n.eq_ignore_ascii_case(&h.name)) {
            seen.push(&h.name);
        }
    }
    seen
}

/// One row per header name of the pair, in the given section.
pub(super) fn header_rows(section: &str, a: &SipMessage, b: &SipMessage) -> Vec<DiffRow> {
    let names_a = names_in_order(a);
    let names_b = names_in_order(b);
    let only_b = names_b
        .iter()
        .filter(|n| !names_a.iter().any(|m| m.eq_ignore_ascii_case(n)));
    names_a
        .iter()
        .chain(only_b)
        .map(|name| header_row(section, name, a, b))
        .collect()
}

/// The values of every header called `name`, in message order; `None`
/// when the message has none.
fn header_values(m: &SipMessage, name: &str) -> Option<Vec<String>> {
    let values: Vec<String> = m
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.trim().to_string())
        .collect();
    (!values.is_empty()).then_some(values)
}

fn header_row(section: &str, name: &str, a: &SipMessage, b: &SipMessage) -> DiffRow {
    let va = header_values(a, name);
    let vb = header_values(b, name);
    let per_run = is_one_of(name, &PER_RUN_HEADERS);
    let kind = compare_kind(name);
    let shown_a = va.as_ref().map(|v| v.join(VALUE_JOIN));
    let shown_b = vb.as_ref().map(|v| v.join(VALUE_JOIN));
    let mut r = row(section, name, shown_a, shown_b, per_run);
    // Set semantics can call differently ordered values equal.
    if let (Some(x), Some(y)) = (&va, &vb) {
        if !matches!(kind, Compare::Ordered) {
            r.status = if key_set(kind, x) == key_set(kind, y) {
                Status::Same
            } else {
                Status::Changed
            };
        }
    }
    r
}

fn key_set(kind: Compare, values: &[String]) -> BTreeSet<String> {
    match kind {
        Compare::TokenSet => values
            .iter()
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect(),
        _ => values.iter().map(|v| v.trim().to_string()).collect(),
    }
}
