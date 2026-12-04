//! Plain texts the copy menu puts on the clipboard: parts of a message
//! line, a message, its packet, a hex dump, keys, a Call List row and a
//! Diff row.

use std::net::SocketAddr;

use chrono::DateTime;

use crate::app::{CallRow, Shares};
use crate::diff::inline::{compare, Segment};
use crate::diff::{DiffRow, Status};
use crate::model::{Message, Payload};
use crate::net::Transport;

/// Bytes on one line of a hex dump.
const HEX_BYTES_PER_LINE: usize = 16;
/// Cells the hex column of a full hex dump line takes: two digits per
/// byte and a space between bytes.
const HEX_COLUMN_WIDTH: usize = HEX_BYTES_PER_LINE * 3 - 1;
/// Stands in for a byte that is not printable ASCII in a hex dump.
const UNPRINTABLE: char = '.';
/// Stands in for a value a Diff side does not have.
const NO_VALUE: &str = "-";
/// Separates the A and B values of a copied Diff row.
const SIDE_SEPARATOR: &str = " | ";
/// Separates the columns of a copied Call List row.
const COLUMN_SEPARATOR: &str = "  ";
/// Arrow between the two ends of a hop.
const ARROW: &str = "\u{2192}";

/// A message line split the way the copy menu offers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineParts {
    /// `Name: value` for a SIP header or Diameter AVP, the line as it is
    /// otherwise.
    pub header: String,
    /// The SIP header name, SDP key or Diameter AVP name; `None` for a line
    /// without one (start line, folded line, body text).
    pub name: Option<String>,
    /// What follows the name, or the whole line when it has no name.
    pub value: String,
}

/// Splits one line of a message's display text into its name and value:
/// a SIP header (`Name: value`), an SDP line (`v=0`) or a Diameter AVP line
/// (`  Name [M] = value`, `  Name [M]:` for a grouped AVP).
pub fn line_parts(line: &str) -> LineParts {
    let trimmed = line.trim();
    let whole = || LineParts {
        header: trimmed.to_string(),
        name: None,
        value: trimmed.to_string(),
    };
    let indented = line.len() != line.trim_start().len();
    if indented {
        return avp_parts(trimmed).unwrap_or_else(whole);
    }
    if let Some(parts) = sdp_parts(trimmed) {
        return parts;
    }
    header_parts(trimmed).unwrap_or_else(whole)
}

/// A Diameter AVP line without its indent: `Name [flags] = value` or
/// `Name [flags]:`.
fn avp_parts(line: &str) -> Option<LineParts> {
    let at = line.find(" [")?;
    let close = at + line[at..].find(']')?;
    let name = line[..at].to_string();
    let rest = &line[close + 1..];
    let value = rest
        .strip_prefix(" = ")
        .unwrap_or_else(|| rest.trim_start_matches(':').trim())
        .to_string();
    Some(LineParts {
        header: format!("{name}: {value}").trim_end().to_string(),
        name: Some(name),
        value,
    })
}

/// An SDP line, `k=value` with a lowercase one-letter key.
fn sdp_parts(line: &str) -> Option<LineParts> {
    let bytes = line.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_lowercase() || bytes[1] != b'=' {
        return None;
    }
    Some(LineParts {
        header: line.to_string(),
        name: Some(line[..1].to_string()),
        value: line[2..].to_string(),
    })
}

/// A SIP header line, `Name: value` with a token name (RFC 3261 section
/// 25.1).
fn header_parts(line: &str) -> Option<LineParts> {
    let colon = line.find(':')?;
    let token = |c: char| c.is_ascii_alphanumeric() || "-_.!%*+`'~".contains(c);
    let name = &line[..colon];
    if name.is_empty() || !name.chars().all(token) {
        return None;
    }
    let value = line[colon + 1..].trim().to_string();
    Some(LineParts {
        header: format!("{name}: {value}").trim_end().to_string(),
        name: Some(name.to_string()),
        value,
    })
}

/// The message as text, one line per message line, line ends as `\n`.
pub fn message_text(m: &Message) -> String {
    m.display_text().lines().collect::<Vec<_>>().join("\n")
}

/// The packet as text: frame, link, network, transport and payload
/// summary lines, a blank line, then the message text.
pub fn packet_text(m: &Message) -> String {
    let mut lines = vec![frame_line(m)];
    if let Some(mac) = m.src_mac {
        lines.push(format!("Ethernet: source {}", mac_text(&mac)));
    }
    lines.push(network_line(m));
    lines.push(format!(
        "{}: port {} {ARROW} {}",
        transport_name(m.transport),
        m.src.port(),
        m.dst.port()
    ));
    lines.push(format!(
        "{}: {}, {} bytes",
        protocol_name(&m.payload),
        m.label(),
        m.raw.len()
    ));
    format!("{}\n\n{}", lines.join("\n"), message_text(m))
}

/// `Frame: <UTC time>, capture <n>, interface <i>`; captures count from 1.
pub fn frame_line(m: &Message) -> String {
    format!(
        "Frame: {}, capture {}, interface {}",
        utc_time(m.ts),
        usize::from(m.source) + 1,
        m.interface
    )
}

/// `YYYY-MM-DD HH:MM:SS.ffffff UTC` for a timestamp in epoch seconds.
fn utc_time(ts: f64) -> String {
    let secs = ts.floor();
    let nanos = ((ts - secs) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
    DateTime::from_timestamp(secs as i64, nanos)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S%.6f UTC").to_string())
        .unwrap_or_else(|| format!("{ts:.6}"))
}

/// A MAC address as six colon-separated lowercase hex pairs.
fn mac_text(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// `IPv4: src → dst, TTL n` or `IPv6: src → dst, hop limit n`.
fn network_line(m: &Message) -> String {
    let (family, limit) = match m.src {
        SocketAddr::V4(_) => ("IPv4", "TTL"),
        SocketAddr::V6(_) => ("IPv6", "hop limit"),
    };
    let mut line = format!("{family}: {} {ARROW} {}", m.src.ip(), m.dst.ip());
    if let Some(ttl) = m.ttl {
        line.push_str(&format!(", {limit} {ttl}"));
    }
    line
}

/// Name of a transport protocol.
fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "UDP",
        Transport::Tcp => "TCP",
        Transport::Sctp => "SCTP",
    }
}

/// Name of the payload's protocol.
fn protocol_name(payload: &Payload) -> &'static str {
    match payload {
        Payload::Sip(_) => "SIP",
        Payload::Diameter(_) => "Diameter",
        Payload::Dns(_) => "DNS",
    }
}

/// A hex dump: per 16 bytes, the offset, the bytes in hex and the bytes as
/// ASCII (`0000  49 4e 56 …  INV…`), lines joined with `\n`.
pub fn hex_dump(bytes: &[u8]) -> String {
    bytes
        .chunks(HEX_BYTES_PER_LINE)
        .enumerate()
        .map(|(i, chunk)| hex_line(i * HEX_BYTES_PER_LINE, chunk))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One hex dump line, the hex column padded so the ASCII column lines up.
fn hex_line(offset: usize, chunk: &[u8]) -> String {
    let hex = chunk
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = chunk
        .iter()
        .map(|&b| match b {
            0x20..=0x7e => char::from(b),
            _ => UNPRINTABLE,
        })
        .collect();
    format!("{offset:04x}  {hex:<HEX_COLUMN_WIDTH$}  {ascii}")
}

/// The Call-ID or Session-Id of a key, without its `sip:` or `dia:` prefix.
pub fn key_value(key: &str) -> &str {
    key.split_once(':').map_or(key, |(_, value)| value)
}

/// Every key's Call-ID or Session-Id, one per line.
pub fn keys_text(keys: &[String]) -> String {
    keys.iter()
        .map(|k| key_value(k))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The Shares column text of a Call List row.
fn shares_text(shares: &Shares) -> String {
    match shares {
        Shares::None => String::new(),
        Shares::Linked(id) => format!("= {id}"),
        Shares::Manual => "= manual".to_string(),
        Shares::Suggested(id) => format!("\u{2248} {id}"),
    }
}

/// A Call List row as text: its columns in screen order, empty ones left
/// out, separated by two spaces.
pub fn call_row_text(row: &CallRow) -> String {
    let msgs = format!("{} msgs", row.msgs);
    let columns = [
        row.time.clone(),
        key_value(&row.key).to_string(),
        row.from_tag.clone(),
        row.kind.clone(),
        row.route.clone(),
        msgs,
        shares_text(&row.shares),
        row.state.clone(),
    ];
    columns
        .into_iter()
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join(COLUMN_SEPARATOR)
}

/// A Diff row as `field: A | B`, a missing side as `-`. A Diameter group
/// row has no values and is only `Name:`.
pub fn diff_row_text(row: &DiffRow) -> String {
    if row.group {
        return format!("{}:", row.field);
    }
    let side = |v: &Option<String>| v.clone().unwrap_or_else(|| NO_VALUE.to_string());
    format!(
        "{}: {}{SIDE_SEPARATOR}{}",
        row.field,
        side(&row.a),
        side(&row.b)
    )
}

/// One side of a Diff row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The first marked message.
    A,
    /// The message compared against A.
    B,
}

/// The part of side `side`'s value that differs from the other side: the
/// changed word runs joined with a space, or the whole value when the other
/// side has none. `None` when this side has no value or nothing differs.
pub fn changed_part(row: &DiffRow, side: Side) -> Option<String> {
    let (this, other) = match side {
        Side::A => (row.a.as_deref()?, row.b.as_deref()),
        Side::B => (row.b.as_deref()?, row.a.as_deref()),
    };
    let Some(other) = other else {
        return (!this.is_empty()).then(|| this.to_string());
    };
    if this == other || row.status == Status::Same {
        return None;
    }
    let (segments, _) = compare(this, other);
    let runs = changed_runs(&segments);
    (!runs.is_empty()).then(|| runs.join(" "))
}

/// Consecutive changed segments joined into runs, in order.
fn changed_runs(segments: &[Segment]) -> Vec<String> {
    let mut runs = Vec::new();
    let mut run = String::new();
    for segment in segments {
        if segment.changed {
            run.push_str(&segment.text);
            continue;
        }
        if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
    }
    if !run.is_empty() {
        runs.push(run);
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::CallPos;
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use crate::model::load_capture;
    use crate::settings::DecodeSettings;

    const LINKTYPE_ETHERNET: u32 = 1;

    const INVITE: &str = "INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: a1@host\r\n\
                          CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

    /// The INVITE above, sent over UDP at 1.5 s after the epoch.
    fn invite() -> Message {
        let packet = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", INVITE.as_bytes());
        let data = pcap_bytes(LINKTYPE_ETHERNET, &[(1.5, packet)]);
        let decoded = load_capture(&data, &DecodeSettings::default()).unwrap();
        decoded.messages.into_iter().next().unwrap()
    }

    fn parts(header: &str, name: Option<&str>, value: &str) -> LineParts {
        LineParts {
            header: header.to_string(),
            name: name.map(str::to_string),
            value: value.to_string(),
        }
    }

    #[test]
    fn sip_header_line_splits_into_name_and_value() {
        assert_eq!(
            line_parts("Call-ID:  a1@host"),
            parts("Call-ID: a1@host", Some("Call-ID"), "a1@host")
        );
    }

    #[test]
    fn start_line_has_no_name() {
        let line = "INVITE sip:bob@b.example.com SIP/2.0";
        assert_eq!(line_parts(line), parts(line, None, line));
    }

    #[test]
    fn sdp_line_keeps_its_form() {
        assert_eq!(
            line_parts("c=IN IP4 10.0.0.1"),
            parts("c=IN IP4 10.0.0.1", Some("c"), "IN IP4 10.0.0.1")
        );
    }

    #[test]
    fn diameter_avp_line_drops_indent_and_flags() {
        assert_eq!(
            line_parts("    Session-Id [M] = s1;1"),
            parts("Session-Id: s1;1", Some("Session-Id"), "s1;1")
        );
        assert_eq!(
            line_parts("  Subscription-Id [M]:"),
            parts("Subscription-Id:", Some("Subscription-Id"), "")
        );
        assert_eq!(
            line_parts("    Service-Information [VM]:"),
            parts("Service-Information:", Some("Service-Information"), "")
        );
    }

    #[test]
    fn folded_header_line_is_taken_whole() {
        assert_eq!(line_parts("   ;tag=1"), parts(";tag=1", None, ";tag=1"));
    }

    #[test]
    fn message_text_uses_newlines_and_keeps_the_blank_line() {
        assert_eq!(
            message_text(&invite()),
            "INVITE sip:bob@b.example.com SIP/2.0\nCall-ID: a1@host\nCSeq: 1 INVITE\nContent-Length: 0\n"
        );
    }

    #[test]
    fn packet_text_lists_frame_link_network_transport_and_payload() {
        let m = invite();
        let expected = format!(
            "Frame: 1970-01-01 00:00:01.500000 UTC, capture 1, interface 0\n\
             Ethernet: source 02:00:00:00:00:01\n\
             IPv4: 10.0.0.1 \u{2192} 10.0.0.2, TTL 64\n\
             UDP: port 5060 \u{2192} 5060\n\
             SIP: INVITE, {} bytes\n\n{}",
            INVITE.len(),
            message_text(&m)
        );
        assert_eq!(packet_text(&m), expected);
    }

    #[test]
    fn hex_dump_pads_the_last_line_so_ascii_lines_up() {
        let bytes = b"INVITE sip:bob@b.example.com\r\n";
        assert_eq!(
            hex_dump(bytes),
            "0000  49 4e 56 49 54 45 20 73 69 70 3a 62 6f 62 40 62  INVITE sip:bob@b\n\
             0010  2e 65 78 61 6d 70 6c 65 2e 63 6f 6d 0d 0a        .example.com.."
        );
        assert_eq!(hex_dump(&[]), "");
    }

    #[test]
    fn keys_text_lists_values_without_prefixes() {
        let keys = ["sip:a1@host".to_string(), "dia:s1;2".to_string()];
        assert_eq!(keys_text(&keys), "a1@host\ns1;2");
    }

    fn call_row(shares: Shares, state: &str) -> CallRow {
        CallRow {
            idx: 0,
            call: 0,
            linked: false,
            msgs: 3,
            source: "10.0.0.1:5060".into(),
            destination: "10.0.0.2:5060".into(),
            key: "sip:a1@host".into(),
            time: "12:00:01.500".into(),
            kind: "INVITE".into(),
            route: "10.0.0.1 \u{2192} 10.0.0.2".into(),
            from_tag: "1".into(),
            state: state.into(),
            failed: false,
            cluster: 0,
            leg: 0,
            call_pos: CallPos::Only,
            cluster_pos: CallPos::Only,
            shares,
            parties: String::new(),
        }
    }

    #[test]
    fn call_row_text_has_the_screen_columns() {
        assert_eq!(
            call_row_text(&call_row(Shares::Linked("icid ic1".into()), "200 OK")),
            "12:00:01.500  a1@host  1  INVITE  10.0.0.1 \u{2192} 10.0.0.2  3 msgs  \
             = icid ic1  200 OK"
        );
        assert_eq!(
            call_row_text(&call_row(Shares::None, "")),
            "12:00:01.500  a1@host  1  INVITE  10.0.0.1 \u{2192} 10.0.0.2  3 msgs"
        );
    }

    fn diff_row(a: Option<&str>, b: Option<&str>, status: Status) -> DiffRow {
        DiffRow {
            section: "Headers".into(),
            field: "From".into(),
            a: a.map(str::to_string),
            b: b.map(str::to_string),
            status,
            depth: 0,
            code: None,
            group: false,
            per_run: false,
        }
    }

    #[test]
    fn diff_row_text_shows_both_sides_and_dashes() {
        let changed = diff_row(
            Some("<sip:a@x>;tag=1"),
            Some("<sip:a@x>;tag=2"),
            Status::Changed,
        );
        assert_eq!(
            diff_row_text(&changed),
            "From: <sip:a@x>;tag=1 | <sip:a@x>;tag=2"
        );
        let added = diff_row(None, Some("x"), Status::Added);
        assert_eq!(diff_row_text(&added), "From: - | x");
    }

    #[test]
    fn diff_row_text_of_a_group_row_is_only_the_name() {
        let mut group = diff_row(None, None, Status::Same);
        group.field = "Subscription-Id".to_string();
        group.group = true;
        assert_eq!(diff_row_text(&group), "Subscription-Id:");
    }

    #[test]
    fn changed_part_keeps_only_the_differing_words() {
        let row = diff_row(
            Some("<sip:alice@a.example.com>;tag=1"),
            Some("<sip:alice@b.example.com>;tag=22"),
            Status::Changed,
        );
        assert_eq!(
            changed_part(&row, Side::A).as_deref(),
            Some("a.example.com 1")
        );
        assert_eq!(
            changed_part(&row, Side::B).as_deref(),
            Some("b.example.com 22")
        );
    }

    #[test]
    fn changed_part_of_a_one_sided_row_is_the_whole_value() {
        let row = diff_row(Some("x y"), None, Status::Dropped);
        assert_eq!(changed_part(&row, Side::A).as_deref(), Some("x y"));
        assert_eq!(changed_part(&row, Side::B), None);
    }

    #[test]
    fn same_row_has_no_changed_part() {
        let row = diff_row(Some("x"), Some("x"), Status::Same);
        assert_eq!(changed_part(&row, Side::A), None);
        assert_eq!(changed_part(&row, Side::B), None);
    }
}
