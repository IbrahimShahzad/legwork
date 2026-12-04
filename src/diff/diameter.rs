//! Diameter comparison: the header, then the AVPs as a tree.
//!
//! AVPs of the same code and vendor pair by position within their parent.
//! A grouped AVP becomes a row with empty values followed by its children
//! one level deeper.

use super::{row, DiffRow, Status};
use crate::diameter::dict;
use crate::diameter::{Avp, AvpValue, DiameterMessage};

const SECTION_HEADER: &str = "Header";
const SECTION_AVPS: &str = "AVPs";
const NO_FLAGS: &str = "-";
/// Command name used when the dictionary does not know the code.
const UNKNOWN_COMMAND: &str = "Command";

/// Header flag bits (RFC 6733 section 3): R, P, E, T.
const HEADER_FLAGS: [(u8, char); 4] = [(0x80, 'R'), (0x40, 'P'), (0x20, 'E'), (0x10, 'T')];

/// AVPs marked as per-run: they differ on every message or every test run
/// (the Session-Id, Event-Timestamp, Origin-State-Id, the icid of 3GPP TS
/// 32.299 IMS-Charging-Identifier and the SIP timestamps). They are diffed
/// like any other AVP and only carry the mark; the children of a per-run
/// group carry it too.
const PER_RUN_AVPS: [&str; 6] = [
    "Session-Id",
    "Event-Timestamp",
    "Origin-State-Id",
    "IMS-Charging-Identifier",
    "SIP-Request-Timestamp",
    "SIP-Response-Timestamp",
];

/// Compares two Diameter messages: the header, then the AVP tree.
pub(super) fn diff(a: &DiameterMessage, b: &DiameterMessage) -> Vec<DiffRow> {
    let mut rows = header_rows(a, b);
    tree_rows(&a.avps, &b.avps, 0, false, &mut rows);
    rows
}

/// Header flags as letters separated by spaces, `-` when none is set.
fn flag_letters(flags: u8) -> String {
    let letters: Vec<String> = HEADER_FLAGS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, c)| c.to_string())
        .collect();
    if letters.is_empty() {
        NO_FLAGS.to_string()
    } else {
        letters.join(" ")
    }
}

/// The command as `Credit-Control Request (272) · R P`.
fn command_text(m: &DiameterMessage) -> String {
    let name = dict::command_name(m.command_code).unwrap_or(UNKNOWN_COMMAND);
    let kind = if m.is_request() { "Request" } else { "Answer" };
    format!(
        "{name} {kind} ({}) \u{b7} {}",
        m.command_code,
        flag_letters(m.flags)
    )
}

/// The application id followed by its name when known.
fn application_text(m: &DiameterMessage) -> String {
    match dict::application_name(m.application_id) {
        Some(name) => format!("{} {name}", m.application_id),
        None => m.application_id.to_string(),
    }
}

fn header_rows(a: &DiameterMessage, b: &DiameterMessage) -> Vec<DiffRow> {
    let pair = |field: &str, f: &dyn Fn(&DiameterMessage) -> String, per_run: bool| {
        row(SECTION_HEADER, field, Some(f(a)), Some(f(b)), per_run)
    };
    vec![
        pair("Command", &command_text, false),
        pair("Application-Id", &application_text, false),
        pair("Hop-by-Hop", &|m| m.hop_by_hop.to_string(), true),
        pair("End-to-End", &|m| m.end_to_end.to_string(), true),
    ]
}

/// The V and M flags of an AVP, `-` when neither is set.
fn flag_marks(avp: &Avp) -> String {
    let mut marks = String::new();
    if avp.vendor_bit() {
        marks.push('V');
    }
    if avp.mandatory() {
        marks.push('M');
    }
    if marks.is_empty() {
        marks.push_str(NO_FLAGS);
    }
    marks
}

/// Two AVPs of the same kind: same code and vendor.
fn same_kind(x: &Avp, y: &Avp) -> bool {
    x.code == y.code && x.vendor_id == y.vendor_id
}

/// How many AVPs of the same kind come before `avps[i]`.
fn occurrence(avps: &[Avp], i: usize) -> usize {
    avps[..i].iter().filter(|x| same_kind(x, &avps[i])).count()
}

/// Index of the `n`th AVP of the kind of `avp` in `avps`.
fn nth_of_kind(avps: &[Avp], avp: &Avp, n: usize) -> Option<usize> {
    avps.iter()
        .enumerate()
        .filter(|(_, x)| same_kind(x, avp))
        .nth(n)
        .map(|(i, _)| i)
}

/// Indexes into A and B of the AVPs of one parent, paired by kind and
/// position. Order is A's; an AVP only in B follows the B AVP before it and
/// any A-only AVPs after that.
fn pair_indexes(a: &[Avp], b: &[Avp]) -> Vec<(Option<usize>, Option<usize>)> {
    let mut pairs: Vec<(Option<usize>, Option<usize>)> = (0..a.len())
        .map(|i| (Some(i), nth_of_kind(b, &a[i], occurrence(a, i))))
        .collect();
    for j in 0..b.len() {
        if pairs.iter().any(|p| p.1 == Some(j)) {
            continue;
        }
        let after_previous = j
            .checked_sub(1)
            .and_then(|prev| pairs.iter().position(|p| p.1 == Some(prev)))
            .map_or(0, |pos| pos + 1);
        let at = (after_previous..pairs.len())
            .find(|&k| pairs[k].1.is_some())
            .unwrap_or(pairs.len());
        pairs.insert(at, (None, Some(j)));
    }
    pairs
}

/// The children of a grouped AVP.
fn children(avp: &Avp) -> Option<&[Avp]> {
    match &avp.value {
        AvpValue::Grouped(children) => Some(children),
        _ => None,
    }
}

/// Appends rows for the paired AVPs of one parent and returns whether any
/// row among them differs. `per_run` marks every row as per-run, as the
/// children of a per-run group are.
fn tree_rows(a: &[Avp], b: &[Avp], depth: u8, per_run: bool, out: &mut Vec<DiffRow>) -> bool {
    let mut differs = false;
    for (i, j) in pair_indexes(a, b) {
        let status = pair_rows(i.map(|i| &a[i]), j.map(|j| &b[j]), depth, per_run, out);
        differs |= matches!(status, Status::Changed | Status::Added | Status::Dropped);
    }
    differs
}

/// Appends the rows of one AVP pair (with children for a group) and returns
/// the pair's status. At least one side is present.
fn pair_rows(
    a: Option<&Avp>,
    b: Option<&Avp>,
    depth: u8,
    inherited_per_run: bool,
    out: &mut Vec<DiffRow>,
) -> Status {
    let Some(any) = a.or(b) else {
        return Status::Same;
    };
    let name = any.name();
    let per_run = inherited_per_run || PER_RUN_AVPS.contains(&name.as_str());
    let groups = (a.map(children), b.map(children));
    let (ga, gb) = match groups {
        (Some(None), _) | (_, Some(None)) => {
            out.push(leaf_row(a, b, any, depth, per_run));
            return out.last().map_or(Status::Same, |r| r.status);
        }
        (x, y) => (x.flatten(), y.flatten()),
    };
    let at = out.len();
    let mut group = avp_row(row(SECTION_AVPS, &name, None, None, per_run), any, depth);
    group.group = true;
    out.push(group);
    let differs = tree_rows(
        ga.unwrap_or_default(),
        gb.unwrap_or_default(),
        depth.saturating_add(1),
        per_run,
        out,
    );
    let status = group_status(a.is_some(), b.is_some(), differs);
    out[at].status = status;
    status
}

/// A group is Changed when any child differs, Added or Dropped when only one
/// side has it.
fn group_status(in_a: bool, in_b: bool, differs: bool) -> Status {
    match (in_a, in_b) {
        (true, false) => Status::Dropped,
        (false, true) => Status::Added,
        _ if differs => Status::Changed,
        _ => Status::Same,
    }
}

/// A leaf AVP row. Values are decoded; when both values match but the flags
/// differ, both values carry their flags so the change is visible.
fn leaf_row(a: Option<&Avp>, b: Option<&Avp>, any: &Avp, depth: u8, per_run: bool) -> DiffRow {
    let mut va = a.map(Avp::decoded_value);
    let mut vb = b.map(Avp::decoded_value);
    if let (Some(x), Some(y)) = (a, b) {
        if va == vb && x.flags != y.flags {
            va = va.map(|v| format!("{v} [{}]", flag_marks(x)));
            vb = vb.map(|v| format!("{v} [{}]", flag_marks(y)));
        }
    }
    avp_row(row(SECTION_AVPS, &any.name(), va, vb, per_run), any, depth)
}

/// Sets the tree fields of an AVP row.
fn avp_row(mut r: DiffRow, avp: &Avp, depth: u8) -> DiffRow {
    r.depth = depth;
    r.code = Some(avp.code);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Status;
    use std::net::IpAddr;

    const TGPP: Option<u32> = Some(dict::VENDOR_3GPP);
    /// 2026-11-01 10:00:00 UTC as NTP seconds.
    const NTP_2026_11_01_10H: u32 = 4_002_516_000;

    fn avp(code: u32, vendor: Option<u32>, value: AvpValue) -> Avp {
        let flags = if vendor.is_some() { 0xc0 } else { 0x40 };
        Avp {
            code,
            flags,
            vendor_id: vendor,
            value,
            inferred: false,
        }
    }

    fn text(code: u32, value: &str) -> Avp {
        avp(code, None, AvpValue::Text(value.to_string()))
    }

    fn unsigned(code: u32, value: u64) -> Avp {
        avp(code, None, AvpValue::Unsigned(value))
    }

    fn group(code: u32, vendor: Option<u32>, children: Vec<Avp>) -> Avp {
        avp(code, vendor, AvpValue::Grouped(children))
    }

    fn message(hop: u32, avps: Vec<Avp>) -> DiameterMessage {
        DiameterMessage {
            version: 1,
            flags: 0xc0,
            command_code: 272,
            application_id: 4,
            hop_by_hop: hop,
            end_to_end: hop,
            avps,
        }
    }

    fn ims_information() -> Avp {
        group(
            873,
            TGPP,
            vec![group(
                876,
                TGPP,
                vec![
                    avp(829, TGPP, AvpValue::Integer(0)),
                    avp(841, TGPP, AvpValue::Text("icid-1".into())),
                ],
            )],
        )
    }

    /// CCR-I and CCR-U of one Ro session, as on the canvas board.
    fn ccr_pair() -> (DiameterMessage, DiameterMessage) {
        let common = |kind: i64, number: u64, stamp: u32, state: u64, mscc: Vec<Avp>| {
            vec![
                text(263, "relay.ims;1;abc"),
                text(264, "relay.ims"),
                text(296, "ims"),
                text(283, "billing"),
                unsigned(258, 4),
                text(461, "32260@3gpp.org"),
                avp(416, None, AvpValue::Integer(kind)),
                unsigned(415, number),
                avp(55, None, AvpValue::Time(stamp)),
                unsigned(278, state),
                group(456, None, mscc),
                ims_information(),
            ]
        };
        let a = common(
            1,
            0,
            NTP_2026_11_01_10H,
            1,
            vec![unsigned(432, 100), group(437, None, vec![])],
        );
        let b = common(
            2,
            1,
            NTP_2026_11_01_10H + 120,
            2,
            vec![
                unsigned(432, 100),
                group(446, None, vec![unsigned(420, 120)]),
                avp(872, TGPP, AvpValue::Integer(4)),
            ],
        );
        (message(1, a), message(2, b))
    }

    /// (section, field, depth, a, b, status) of every row.
    type Summary<'a> = (
        &'a str,
        &'a str,
        u8,
        Option<&'a str>,
        Option<&'a str>,
        Status,
    );

    fn summary(rows: &[DiffRow]) -> Vec<Summary<'_>> {
        rows.iter()
            .map(|r| {
                (
                    r.section.as_str(),
                    r.field.as_str(),
                    r.depth,
                    r.a.as_deref(),
                    r.b.as_deref(),
                    r.status,
                )
            })
            .collect()
    }

    #[test]
    fn ccr_initial_vs_update_tree() {
        let (a, b) = ccr_pair();
        let rows = diff(&a, &b);
        let command = "Credit-Control Request (272) \u{b7} R P";
        let app = "4 Diameter Credit Control";
        let same = |field, depth, v| ("AVPs", field, depth, Some(v), Some(v), Status::Same);
        let group = |field, depth, status| ("AVPs", field, depth, None, None, status);
        let expected: Vec<Summary> = vec![
            (
                "Header",
                "Command",
                0,
                Some(command),
                Some(command),
                Status::Same,
            ),
            (
                "Header",
                "Application-Id",
                0,
                Some(app),
                Some(app),
                Status::Same,
            ),
            (
                "Header",
                "Hop-by-Hop",
                0,
                Some("1"),
                Some("2"),
                Status::Changed,
            ),
            (
                "Header",
                "End-to-End",
                0,
                Some("1"),
                Some("2"),
                Status::Changed,
            ),
            same("Session-Id", 0, "relay.ims;1;abc"),
            same("Origin-Host", 0, "relay.ims"),
            same("Origin-Realm", 0, "ims"),
            same("Destination-Realm", 0, "billing"),
            same("Auth-Application-Id", 0, "4"),
            same("Service-Context-Id", 0, "32260@3gpp.org"),
            (
                "AVPs",
                "CC-Request-Type",
                0,
                Some("INITIAL_REQUEST (1)"),
                Some("UPDATE_REQUEST (2)"),
                Status::Changed,
            ),
            (
                "AVPs",
                "CC-Request-Number",
                0,
                Some("0"),
                Some("1"),
                Status::Changed,
            ),
            (
                "AVPs",
                "Event-Timestamp",
                0,
                Some("2026-11-01 10:00:00 UTC"),
                Some("2026-11-01 10:02:00 UTC"),
                Status::Changed,
            ),
            (
                "AVPs",
                "Origin-State-Id",
                0,
                Some("1"),
                Some("2"),
                Status::Changed,
            ),
            group("Multiple-Services-Credit-Control", 0, Status::Changed),
            same("Rating-Group", 1, "100"),
            group("Requested-Service-Unit", 1, Status::Dropped),
            group("Used-Service-Unit", 1, Status::Added),
            ("AVPs", "CC-Time", 2, None, Some("120"), Status::Added),
            (
                "AVPs",
                "Reporting-Reason",
                1,
                None,
                Some("VALIDITY_TIME (4)"),
                Status::Added,
            ),
            group("Service-Information", 0, Status::Same),
            group("IMS-Information", 1, Status::Same),
            same("Role-Of-Node", 2, "ORIGINATING_ROLE (0)"),
            same("IMS-Charging-Identifier", 2, "icid-1"),
        ];
        assert_eq!(summary(&rows), expected);
    }

    #[test]
    fn avp_rows_carry_codes_and_group_marks() {
        let (a, b) = ccr_pair();
        let rows = diff(&a, &b);
        let find = |field: &str| rows.iter().find(|r| r.field == field).unwrap();
        assert_eq!(find("Command").code, None);
        assert_eq!(find("CC-Request-Type").code, Some(416));
        assert!(!find("CC-Request-Type").group);
        let mscc = find("Multiple-Services-Credit-Control");
        assert_eq!(mscc.code, Some(456));
        assert!(mscc.group);
        assert_eq!(find("Role-Of-Node").code, Some(829));
    }

    #[test]
    fn repeated_mscc_pair_by_position() {
        let mscc = |rg: u64, time: u64| {
            group(
                456,
                None,
                vec![
                    unsigned(432, rg),
                    group(446, None, vec![unsigned(420, time)]),
                ],
            )
        };
        let a = message(1, vec![mscc(100, 10), mscc(200, 20)]);
        let b = message(1, vec![mscc(100, 10), mscc(200, 25), mscc(300, 30)]);
        let rows: Vec<DiffRow> = diff(&a, &b)
            .into_iter()
            .filter(|r| r.section == SECTION_AVPS)
            .collect();
        let expected: Vec<Summary> = vec![
            (
                "AVPs",
                "Multiple-Services-Credit-Control",
                0,
                None,
                None,
                Status::Same,
            ),
            (
                "AVPs",
                "Rating-Group",
                1,
                Some("100"),
                Some("100"),
                Status::Same,
            ),
            ("AVPs", "Used-Service-Unit", 1, None, None, Status::Same),
            ("AVPs", "CC-Time", 2, Some("10"), Some("10"), Status::Same),
            (
                "AVPs",
                "Multiple-Services-Credit-Control",
                0,
                None,
                None,
                Status::Changed,
            ),
            (
                "AVPs",
                "Rating-Group",
                1,
                Some("200"),
                Some("200"),
                Status::Same,
            ),
            ("AVPs", "Used-Service-Unit", 1, None, None, Status::Changed),
            (
                "AVPs",
                "CC-Time",
                2,
                Some("20"),
                Some("25"),
                Status::Changed,
            ),
            (
                "AVPs",
                "Multiple-Services-Credit-Control",
                0,
                None,
                None,
                Status::Added,
            ),
            ("AVPs", "Rating-Group", 1, None, Some("300"), Status::Added),
            ("AVPs", "Used-Service-Unit", 1, None, None, Status::Added),
            ("AVPs", "CC-Time", 2, None, Some("30"), Status::Added),
        ];
        assert_eq!(summary(&rows), expected);
    }

    #[test]
    fn values_are_decoded() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let avps = vec![
            avp(257, None, AvpValue::Address(ip)),
            avp(55, None, AvpValue::Time(NTP_2026_11_01_10H)),
            text(264, "ingress.ims"),
            avp(25, None, AvpValue::Bytes(b"class-a".to_vec())),
            avp(460, None, AvpValue::Bytes(vec![0x01, 0xab, 0x00])),
            avp(416, None, AvpValue::Integer(3)),
            avp(416, None, AvpValue::Integer(99)),
            avp(9999, None, AvpValue::Bytes(vec![0xff])),
        ];
        let m = message(1, avps);
        let rows = diff(&m, &m);
        let values: Vec<(&str, &str)> = rows
            .iter()
            .filter(|r| r.section == SECTION_AVPS)
            .map(|r| (r.field.as_str(), r.a.as_deref().unwrap()))
            .collect();
        assert_eq!(
            values,
            vec![
                ("Host-IP-Address", "10.0.0.1"),
                ("Event-Timestamp", "2026-11-01 10:00:00 UTC"),
                ("Origin-Host", "ingress.ims"),
                ("Class", "class-a"),
                ("User-Equipment-Info-Value", "01ab00"),
                ("CC-Request-Type", "TERMINATION_REQUEST (3)"),
                ("CC-Request-Type", "99"),
                ("AVP 9999", "ff"),
            ]
        );
    }

    #[test]
    fn per_run_rows_are_marked_and_session_id_is_compared() {
        let (a, b) = ccr_pair();
        let rows = diff(&a, &b);
        let per_run: Vec<&str> = rows
            .iter()
            .filter(|r| r.per_run)
            .map(|r| r.field.as_str())
            .collect();
        assert_eq!(
            per_run,
            [
                "Hop-by-Hop",
                "End-to-End",
                "Session-Id",
                "Event-Timestamp",
                "Origin-State-Id",
                "IMS-Charging-Identifier"
            ]
        );
        assert!(rows
            .iter()
            .all(|r| r.status != Status::Dropped || !r.per_run));
        let mut c = b.clone();
        c.avps[0] = text(263, "relay.ims;1;other");
        let rows = diff(&a, &c);
        let session = rows.iter().find(|r| r.field == "Session-Id").unwrap();
        assert_eq!(session.status, Status::Changed);
        assert!(session.per_run);
    }

    #[test]
    fn answer_command_and_unknown_application() {
        let mut a = message(1, vec![]);
        a.flags = 0x00;
        a.command_code = 9999;
        a.application_id = 77;
        let rows = diff(&a, &a);
        assert_eq!(rows[0].a.as_deref(), Some("Command Answer (9999) \u{b7} -"));
        assert_eq!(rows[1].a.as_deref(), Some("77"));
        a.command_code = 301;
        a.application_id = 16_777_216;
        let rows = diff(&a, &a);
        assert_eq!(
            rows[0].a.as_deref(),
            Some("Server-Assignment Answer (301) \u{b7} -")
        );
        assert_eq!(rows[1].a.as_deref(), Some("16777216 3GPP Cx"));
    }

    #[test]
    fn flag_change_with_equal_value_is_shown() {
        let a = message(1, vec![text(444, "x")]);
        let mut b = a.clone();
        b.avps[0].flags = 0x00;
        let rows = diff(&a, &b);
        let r = rows
            .iter()
            .find(|r| r.field == "Subscription-Id-Data")
            .unwrap();
        assert_eq!(r.status, Status::Changed);
        assert_eq!(r.a.as_deref(), Some("x [M]"));
        assert_eq!(r.b.as_deref(), Some("x [-]"));
    }

    #[test]
    fn vendor_specific_avps_are_distinct() {
        let a = message(1, vec![avp(601, TGPP, AvpValue::Text("x".into()))]);
        let b = message(1, vec![avp(601, Some(13019), AvpValue::Text("x".into()))]);
        let rows = diff(&a, &b);
        let find = |field: &str| rows.iter().find(|r| r.field == field).unwrap();
        assert_eq!(find("Public-Identity").status, Status::Dropped);
        assert_eq!(find("AVP 601/13019").status, Status::Added);
    }

    #[test]
    fn a_changed_per_run_child_makes_its_group_changed() {
        let grouped = |session: &str| {
            message(
                1,
                vec![group(437, None, vec![text(263, session)]), unsigned(432, 1)],
            )
        };
        let rows = diff(&grouped("s;1"), &grouped("s;2"));
        let group_row = rows.iter().find(|r| r.group).unwrap();
        assert_eq!(group_row.status, Status::Changed);
        let session = rows.iter().find(|r| r.field == "Session-Id").unwrap();
        assert_eq!(session.status, Status::Changed);
        assert!(session.per_run);
        assert!(!group_row.per_run);
    }
}
