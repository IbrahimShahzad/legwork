//! Field-by-field comparison of two messages of the same protocol.

mod body;
mod diameter;
pub mod inline;
mod sip;
mod xml;

use serde::Serialize;

use crate::model::{Message, Payload};

/// Outcome of comparing one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Same,
    Changed,
    /// Present only in B.
    Added,
    /// Present only in A.
    Dropped,
}

/// One compared field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiffRow {
    pub section: String,
    pub field: String,
    pub a: Option<String>,
    pub b: Option<String>,
    pub status: Status,
    /// Nesting level in a Diameter AVP tree; 0 for top-level and non-tree rows.
    pub depth: u8,
    /// The AVP code of a Diameter AVP row.
    pub code: Option<u32>,
    /// A grouped AVP: its values are empty and its children follow it.
    pub group: bool,
    /// A field that differs on every test run (Call-ID, tags, branch, icid,
    /// Session-Id and the like); `z` hides these rows while they are equal.
    pub per_run: bool,
}

impl DiffRow {
    /// Whether the hide-per-run toggle leaves this row out: only per-run rows
    /// equal on both sides are hidden, so a per-run field that differs (a
    /// dropped Contact parameter, say) always shows with its change marked.
    pub fn hidden_as_per_run(&self, hide_per_run: bool) -> bool {
        hide_per_run && self.per_run && self.status == Status::Same
    }
}

/// Errors from diffing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiffError {
    #[error("cannot compare messages of different protocols, or DNS messages")]
    ProtocolMismatch,
}

/// Where the two compared messages come from, which decides whether the
/// SDP values that differ per run are marked as per-run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    /// Both come from one capture: the SDP o=, c= and m= values are plain
    /// fields.
    #[default]
    SameCapture,
    /// They come from different captures, such as an old and a new test
    /// run: the SDP o=, c= and m= values are marked as per-run.
    AcrossCaptures,
}

/// Compares two messages of the same protocol from one capture.
///
/// Rows are ordered by section, then in A's order followed by fields only in B.
pub fn diff(a: &Message, b: &Message) -> Result<Vec<DiffRow>, DiffError> {
    diff_in(a, b, Scope::SameCapture)
}

/// Compares two messages of the same protocol, marking as per-run what
/// `scope` expects to differ. Rows are ordered as [`diff`] orders them.
pub fn diff_in(a: &Message, b: &Message, scope: Scope) -> Result<Vec<DiffRow>, DiffError> {
    match (&a.payload, &b.payload) {
        (Payload::Sip(x), Payload::Sip(y)) => Ok(sip::diff(x, y, scope)),
        (Payload::Diameter(x), Payload::Diameter(y)) => Ok(diameter::diff(x, y)),
        _ => Err(DiffError::ProtocolMismatch),
    }
}

/// Builds a row whose status follows its values; `per_run` marks a field
/// that differs on every test run.
pub(crate) fn row(
    section: &str,
    field: &str,
    a: Option<String>,
    b: Option<String>,
    per_run: bool,
) -> DiffRow {
    let status = match (&a, &b) {
        (Some(x), Some(y)) if x == y => Status::Same,
        (Some(_), Some(_)) => Status::Changed,
        (Some(_), None) => Status::Dropped,
        (None, _) => Status::Added,
    };
    DiffRow {
        section: section.to_string(),
        field: field.to_string(),
        a,
        b,
        status,
        depth: 0,
        code: None,
        group: false,
        per_run,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter::{Avp, AvpValue, DiameterMessage};
    use crate::net::Transport;
    use crate::sip;

    fn msg(payload: Payload) -> Message {
        let addr = "127.0.0.1:5060".parse().unwrap();
        Message {
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
            id: 0,
            ts: 0.0,
            src: addr,
            dst: addr,
            transport: Transport::Udp,
            payload,
            raw: Vec::new(),
        }
    }

    fn sip_msg(headers: &[&str], body: &str) -> Message {
        let mut text = String::from("INVITE sip:b@example.com SIP/2.0\r\n");
        for h in headers {
            text.push_str(h);
            text.push_str("\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        msg(Payload::Sip(sip::parse(text.as_bytes()).unwrap()))
    }

    fn find<'a>(rows: &'a [DiffRow], section: &str, field: &str) -> &'a DiffRow {
        rows.iter()
            .find(|r| r.section == section && r.field == field)
            .unwrap_or_else(|| panic!("no row {section}/{field} in {rows:?}"))
    }

    #[test]
    fn sip_per_leg_fields_are_compared_and_marked() {
        let a = sip_msg(&["Call-ID: one", "Via: SIP/2.0/UDP a;branch=z9hG4bK1"], "");
        let b = sip_msg(&["Call-ID: two", "Via: SIP/2.0/UDP b;branch=z9hG4bK2"], "");
        let rows = diff(&a, &b).unwrap();
        for field in ["Call-ID", "Via"] {
            let r = find(&rows, "Headers", field);
            assert_eq!(r.status, Status::Changed, "{field}");
            assert!(r.per_run, "{field}");
        }
        let length = find(&rows, "Headers", "Content-Length");
        assert_eq!(length.status, Status::Same);
        assert!(length.per_run);
    }

    #[test]
    fn sip_tag_and_cseq_number_are_compared() {
        let a = sip_msg(&["From: <sip:a@x>;tag=111", "CSeq: 1 INVITE"], "");
        let b = sip_msg(&["From: <sip:a@x>;tag=222", "CSeq: 7 INVITE"], "");
        let rows = diff(&a, &b).unwrap();
        let from = find(&rows, "Headers", "From");
        assert_eq!(from.status, Status::Changed);
        assert_eq!(from.a.as_deref(), Some("<sip:a@x>;tag=111"));
        let cseq = find(&rows, "Headers", "CSeq");
        assert_eq!(cseq.status, Status::Changed);
        assert_eq!(cseq.b.as_deref(), Some("7 INVITE"));
        let rows = diff(&a, &a).unwrap();
        assert_eq!(find(&rows, "Headers", "From").status, Status::Same);
    }

    #[test]
    fn sip_token_lists_compare_as_sets() {
        let a = sip_msg(&["Supported: 100rel, timer", "Allow: INVITE, ACK"], "");
        let b = sip_msg(&["Supported: timer, 100REL", "Allow: ack,invite"], "");
        let rows = diff(&a, &b).unwrap();
        assert_eq!(find(&rows, "Headers", "Supported").status, Status::Same);
        assert_eq!(find(&rows, "Headers", "Allow").status, Status::Same);
        let c = sip_msg(&["Supported: timer"], "");
        let rows = diff(&a, &c).unwrap();
        assert_eq!(find(&rows, "Headers", "Supported").status, Status::Changed);
    }

    #[test]
    fn sip_dropped_and_added() {
        let a = sip_msg(&["Privacy: id"], "");
        let b = sip_msg(&["History-Info: <sip:x@y>;index=1"], "");
        let rows = diff(&a, &b).unwrap();
        assert_eq!(find(&rows, "Headers", "Privacy").status, Status::Dropped);
        assert_eq!(find(&rows, "Headers", "History-Info").status, Status::Added);
        let privacy = rows.iter().position(|r| r.field == "Privacy").unwrap();
        let history = rows.iter().position(|r| r.field == "History-Info").unwrap();
        assert!(privacy < history);
    }

    #[test]
    fn sip_repeated_headers_order_and_set() {
        let a = sip_msg(
            &[
                "Route: <sip:1>",
                "Route: <sip:2>",
                "P-Asserted-Identity: <sip:a>",
                "P-Asserted-Identity: <sip:b>",
            ],
            "",
        );
        let b = sip_msg(
            &[
                "Route: <sip:2>",
                "Route: <sip:1>",
                "P-Asserted-Identity: <sip:b>",
                "P-Asserted-Identity: <sip:a>",
            ],
            "",
        );
        let rows = diff(&a, &b).unwrap();
        assert_eq!(
            find(&rows, "Headers", "Route").a.as_deref(),
            Some("<sip:1>, <sip:2>")
        );
        assert_eq!(
            find(&rows, "Headers", "P-Asserted-Identity").status,
            Status::Same
        );
    }

    #[test]
    fn sip_start_line() {
        let a = sip_msg(&[], "");
        let rows = diff(&a, &a).unwrap();
        let start = rows.iter().find(|r| r.section == "Start line").unwrap();
        assert_eq!(start.a.as_deref(), Some("INVITE sip:b@example.com"));
        assert_eq!(start.status, Status::Same);
    }

    const SDP_A: &str = "v=0\r\no=- 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 1.1.1.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0 97\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:97 AMR/8000\r\n";
    const SDP_B: &str = "v=0\r\no=- 1 1 IN IP4 2.2.2.2\r\ns=-\r\nc=IN IP4 2.2.2.2\r\nt=0 0\r\nm=audio 6000 RTP/AVP 0 97\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\n";

    #[test]
    fn sdp_codec_dropped() {
        let ct = "Content-Type: application/sdp";
        let a = sip_msg(&[ct], SDP_A);
        let b = sip_msg(&[ct], SDP_B);
        let rows = diff(&a, &b).unwrap();
        assert_eq!(
            find(&rows, "m=audio", "a=rtpmap:97").status,
            Status::Dropped
        );
        assert_eq!(find(&rows, "m=audio", "a=ptime:20").status, Status::Added);
        assert_eq!(find(&rows, "m=audio", "a=rtpmap:0").status, Status::Same);
        let m = find(&rows, "m=audio", "m");
        assert_eq!(m.status, Status::Same);
        assert_eq!(
            m.a.as_deref(),
            Some("m=audio \u{2039}port\u{203a} RTP/AVP 0 97")
        );
        assert_eq!(find(&rows, "session", "c").status, Status::Changed);
        assert_eq!(find(&rows, "session", "o").status, Status::Changed);
    }

    #[test]
    fn sdp_one_sided_is_reported() {
        let none = sip_msg(&[], "");
        let sdp = sip_msg(&["Content-Type: application/sdp"], SDP_B);
        let rows = diff(&none, &sdp).unwrap();
        assert_eq!(find(&rows, "m=audio", "a=ptime:20").status, Status::Added);
        assert_eq!(find(&rows, "session", "c").status, Status::Added);
        let rows = diff(&sdp, &none).unwrap();
        assert_eq!(find(&rows, "m=audio", "m").status, Status::Dropped);
        assert_eq!(find(&rows, "session", "o").status, Status::Dropped);
    }

    #[test]
    fn sdp_absent_on_both_sides_gives_no_sdp_rows() {
        let a = sip_msg(&[], "");
        let rows = diff(&a, &a).unwrap();
        assert!(rows
            .iter()
            .all(|r| r.section == "Start line" || r.section == "Headers"));
    }

    fn raw_msg(start: &str, headers: &[&str], body: &str) -> Message {
        let mut text = format!("{start}\r\n");
        for h in headers {
            text.push_str(h);
            text.push_str("\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        msg(Payload::Sip(sip::parse(text.as_bytes()).unwrap()))
    }

    fn invite(headers: &[&str], body: &str) -> Message {
        raw_msg("INVITE sip:b@example.com SIP/2.0", headers, body)
    }

    fn ringing(headers: &[&str], body: &str) -> Message {
        raw_msg("SIP/2.0 183 Session Progress", headers, body)
    }

    fn sdp_with(port: u16, attrs: &[&str]) -> String {
        let mut s = format!(
            "v=0\r\no=- 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 1.1.1.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
        );
        for a in attrs {
            s.push_str(a);
            s.push_str("\r\n");
        }
        s
    }

    const SDP_CT: &str = "Content-Type: application/sdp";

    fn multipart_body(parts: &[(&str, &str)]) -> String {
        let mut s = String::new();
        for (ct, body) in parts {
            s.push_str(&format!("--b1\r\nContent-Type: {ct}\r\n\r\n{body}\r\n"));
        }
        s.push_str("--b1--\r\n");
        s
    }

    const MULTI_CT: &str = "Content-Type: multipart/mixed;boundary=b1";

    fn section_rows<'a>(rows: &'a [DiffRow], section: &str) -> Vec<&'a DiffRow> {
        rows.iter().filter(|r| r.section == section).collect()
    }

    #[test]
    fn multipart_sdp_pairs_by_type() {
        let xml = "<x a=\"1\"/>";
        let a = invite(
            &[MULTI_CT],
            &multipart_body(&[
                ("application/sdp", &sdp_with(4000, &[])),
                ("application/3gpp-ims+xml", xml),
            ]),
        );
        let b_sdp = sdp_with(4000, &[]).replace("IN IP4 1.1.1.1", "IN IP4 2.2.2.2");
        let b = invite(
            &[MULTI_CT],
            &multipart_body(&[
                ("application/3gpp-ims+xml", xml),
                ("application/sdp", &b_sdp),
            ]),
        );
        let rows = diff(&a, &b).unwrap();
        let c = find(&rows, "Body: application/sdp \u{203a} session", "c");
        assert_eq!(c.status, Status::Changed);
        let x = find(&rows, "Body: application/3gpp-ims+xml", "x@a");
        assert_eq!(x.status, Status::Same);
        for r in rows.iter().filter(|r| r.section.starts_with("Body")) {
            let text = format!("{} {:?} {:?}", r.field, r.a, r.b);
            assert!(!text.contains("Content-Type"), "{text}");
            assert!(!text.contains("--b1"), "{text}");
        }
        assert!(rows
            .iter()
            .all(|r| !r.section.starts_with("session") && r.section != "m=audio"));
    }

    const INNER_REGISTER: &str = "REGISTER sip:ims.example.org SIP/2.0\r\nTo: <sip:a@ims.example.org>\r\nContact: <sip:a@CONTACT>\r\nExpires: EXPIRES\r\nContent-Length: 0\r\n\r\n";

    fn inner(contact: &str, expires: &str) -> String {
        INNER_REGISTER
            .replace("CONTACT", contact)
            .replace("EXPIRES", expires)
    }

    #[test]
    fn message_sip_body_diffed_as_sip() {
        let ct = "Content-Type: message/sip";
        let a = invite(&[ct], &inner("1.1.1.1", "3600"));
        let b = invite(&[ct], &inner("2.2.2.2", "600"));
        let rows = diff(&a, &b).unwrap();
        let headers = "Body: message/sip \u{203a} Headers";
        let contact = find(&rows, headers, "Contact");
        assert_eq!(contact.status, Status::Changed);
        assert!(contact.per_run);
        assert!(contact.a.as_deref().unwrap().contains("1.1.1.1"));
        assert!(contact.b.as_deref().unwrap().contains("2.2.2.2"));
        assert_eq!(find(&rows, headers, "Expires").status, Status::Changed);
        assert_eq!(find(&rows, headers, "To").status, Status::Same);
        let start = find(&rows, "Body: message/sip \u{203a} Start line", "Request");
        assert_eq!(start.a.as_deref(), Some("REGISTER sip:ims.example.org"));
        assert!(rows.iter().all(|r| !r.field.starts_with("REGISTER")));
    }

    fn reginfo(contact_state: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?>\r\n<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"1\" state=\"full\">\r\n  <registration aor=\"sip:a@x\" id=\"1\" state=\"active\">\r\n    <contact id=\"1\" state=\"{contact_state}\" event=\"registered\">\r\n      <uri>sip:a@1.1.1.1</uri>\r\n    </contact>\r\n  </registration>\r\n</reginfo>"
        )
    }

    #[test]
    fn reginfo_xml_changes_by_path() {
        let ct = "Content-Type: application/reginfo+xml";
        let a = invite(&[ct], &reginfo("active"));
        let b = invite(&[ct], &reginfo("terminated"));
        let rows = diff(&a, &b).unwrap();
        let section = "Body: application/reginfo+xml";
        let changed: Vec<&DiffRow> = section_rows(&rows, section)
            .into_iter()
            .filter(|r| r.status == Status::Changed)
            .collect();
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert_eq!(
            changed[0].field,
            "reginfo/registration[aor=sip:a@x]/contact[id=1]@state"
        );
        assert_eq!(changed[0].a.as_deref(), Some("active"));
        assert_eq!(changed[0].b.as_deref(), Some("terminated"));
        let uri = find(
            &rows,
            section,
            "reginfo/registration[aor=sip:a@x]/contact[id=1]/uri",
        );
        assert_eq!(uri.status, Status::Same);
    }

    #[test]
    fn sdp_port_zero_is_changed() {
        let a = invite(&[SDP_CT], &sdp_with(6000, &[]));
        let b = ringing(&[SDP_CT], &sdp_with(0, &[]));
        let rows = diff(&a, &b).unwrap();
        let m = find(&rows, "m=audio", "m");
        assert_eq!(m.status, Status::Changed);
        assert_eq!(m.a.as_deref(), Some("m=audio 6000 RTP/AVP 0"));
        assert_eq!(m.b.as_deref(), Some("m=audio 0 RTP/AVP 0"));
        let c = ringing(&[SDP_CT], &sdp_with(7000, &[]));
        let rows = diff(&a, &c).unwrap();
        let m = find(&rows, "m=audio", "m");
        assert_eq!(m.status, Status::Changed);
        assert_eq!(m.b.as_deref(), Some("m=audio 7000 RTP/AVP 0"));
    }

    #[test]
    fn sdp_port_masked_for_same_kind() {
        let a = invite(&[SDP_CT], &sdp_with(6000, &[]));
        let b = invite(&[SDP_CT], &sdp_with(7000, &[]));
        let rows = diff(&a, &b).unwrap();
        let m = find(&rows, "m=audio", "m");
        assert_eq!(m.status, Status::Same);
        assert_eq!(
            m.a.as_deref(),
            Some("m=audio \u{2039}port\u{203a} RTP/AVP 0")
        );
        let zero = invite(&[SDP_CT], &sdp_with(0, &[]));
        let rows = diff(&a, &zero).unwrap();
        assert_eq!(find(&rows, "m=audio", "m").status, Status::Changed);
        let rows = diff(&zero, &zero).unwrap();
        assert_eq!(find(&rows, "m=audio", "m").status, Status::Same);
    }

    #[test]
    fn sdp_direction_single_row() {
        let a = invite(&[SDP_CT], &sdp_with(6000, &["a=sendrecv"]));
        let b = invite(&[SDP_CT], &sdp_with(6000, &["a=sendonly"]));
        let rows = diff(&a, &b).unwrap();
        let dir = find(&rows, "m=audio", "direction");
        assert_eq!(dir.status, Status::Changed);
        assert_eq!(dir.a.as_deref(), Some("a=sendrecv"));
        assert_eq!(dir.b.as_deref(), Some("a=sendonly"));
        let count = rows.iter().filter(|r| r.field.contains("send")).count();
        assert_eq!(count, 0);
    }

    #[test]
    fn qos_lines_keyed_by_side() {
        let a = invite(
            &[SDP_CT],
            &sdp_with(
                6000,
                &[
                    "a=curr:qos local none",
                    "a=curr:qos remote none",
                    "a=des:qos mandatory local sendrecv",
                    "a=des:qos mandatory remote sendrecv",
                ],
            ),
        );
        let b = invite(
            &[SDP_CT],
            &sdp_with(
                6000,
                &[
                    "a=curr:qos local sendrecv",
                    "a=curr:qos remote none",
                    "a=des:qos mandatory local sendrecv",
                    "a=des:qos mandatory remote sendrecv",
                ],
            ),
        );
        let rows = diff(&a, &b).unwrap();
        assert_eq!(
            find(&rows, "m=audio", "curr:qos local").status,
            Status::Changed
        );
        assert_eq!(
            find(&rows, "m=audio", "curr:qos remote").status,
            Status::Same
        );
        assert_eq!(find(&rows, "m=audio", "des:qos local").status, Status::Same);
        assert_eq!(
            find(&rows, "m=audio", "des:qos remote").status,
            Status::Same
        );
    }

    #[test]
    fn one_sided_body_part() {
        let both = invite(
            &[MULTI_CT],
            &multipart_body(&[
                ("application/sdp", &sdp_with(4000, &[])),
                ("application/3gpp-ims+xml", "<x a=\"1\"/>"),
            ]),
        );
        let only_sdp = invite(
            &[MULTI_CT],
            &multipart_body(&[("application/sdp", &sdp_with(4000, &[]))]),
        );
        let section = "Body: application/3gpp-ims+xml";
        let rows = diff(&both, &only_sdp).unwrap();
        let xml = section_rows(&rows, section);
        assert!(!xml.is_empty());
        assert!(xml
            .iter()
            .all(|r| r.status == Status::Dropped && r.b.is_none()));
        let rows = diff(&only_sdp, &both).unwrap();
        let xml = section_rows(&rows, section);
        assert!(!xml.is_empty());
        assert!(xml
            .iter()
            .all(|r| r.status == Status::Added && r.a.is_none()));
    }

    #[test]
    fn binary_and_plain_text_parts() {
        let bin = |bytes: &[u8]| {
            let mut text =
                b"INVITE sip:b@example.com SIP/2.0\r\nContent-Type: application/octet-stream\r\n"
                    .to_vec();
            text.extend(format!("Content-Length: {}\r\n\r\n", bytes.len()).bytes());
            text.extend(bytes);
            msg(Payload::Sip(sip::parse(&text).unwrap()))
        };
        let rows = diff(&bin(&[0xff, 1, 2]), &bin(&[0xff, 1, 3])).unwrap();
        let r = find(&rows, "Body: application/octet-stream", "body");
        assert_eq!(r.status, Status::Changed);
        assert!(r.a.as_deref().unwrap().starts_with("3 bytes"));
        let rows = diff(&bin(&[0xff, 1, 2]), &bin(&[0xff, 1, 2])).unwrap();
        assert_eq!(
            find(&rows, "Body: application/octet-stream", "body").status,
            Status::Same
        );
        let txt = "Content-Type: text/plain";
        let rows = diff(
            &invite(&[txt], "one\r\ntwo\r\nthree"),
            &invite(&[txt], "one\r\n2\r\nthree\r\nfour"),
        )
        .unwrap();
        let lines = section_rows(&rows, "Body: text/plain");
        let statuses: Vec<Status> = lines.iter().map(|r| r.status).collect();
        assert_eq!(
            statuses,
            [Status::Same, Status::Changed, Status::Same, Status::Added]
        );
    }

    fn avp(code: u32, flags: u8, vendor: Option<u32>, value: AvpValue) -> Avp {
        Avp {
            code,
            flags,
            vendor_id: vendor,
            value,
            inferred: false,
        }
    }

    fn dia(hop: u32, session: &str, vsai_flags: u8) -> Message {
        msg(Payload::Diameter(DiameterMessage {
            version: 1,
            flags: 0x80,
            command_code: 272,
            application_id: 4,
            hop_by_hop: hop,
            end_to_end: hop,
            avps: vec![
                avp(263, 0x40, None, AvpValue::Text(session.to_string())),
                avp(
                    260,
                    0x40,
                    None,
                    AvpValue::Grouped(vec![avp(
                        258,
                        vsai_flags,
                        None,
                        AvpValue::Unsigned(16777216),
                    )]),
                ),
            ],
        }))
    }

    #[test]
    fn protocol_mismatch_is_error() {
        let a = sip_msg(&[], "");
        let b = dia(1, "s", 0x40);
        assert_eq!(diff(&a, &b), Err(DiffError::ProtocolMismatch));
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&Status::Changed).unwrap(),
            "\"changed\""
        );
    }

    /// One INVITE of a test run: its Date, Timestamp, Session-ID and icid
    /// change per run, its orig-ioi does not.
    fn run_invite(run: &str, ioi: &str) -> Message {
        sip_msg(
            &[
                &format!("Date: Sun, 01 Nov 2026 10:00:0{run} GMT"),
                &format!("Timestamp: 5{run}"),
                &format!("Session-ID: {run}abc"),
                &format!("P-Charging-Vector: icid-value=\"icid-{run}\";orig-ioi={ioi}"),
            ],
            "",
        )
    }

    #[test]
    fn per_run_sip_fields_are_marked_in_every_scope() {
        let a = run_invite("1", "home");
        let b = run_invite("2", "home");
        let same = diff_in(&a, &b, Scope::SameCapture).unwrap();
        assert_eq!(same, diff(&a, &b).unwrap());
        let across = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        for rows in [&same, &across] {
            for field in ["Date", "Timestamp", "Session-ID", "P-Charging-Vector"] {
                let r = find(rows, "Headers", field);
                assert_eq!(r.status, Status::Changed, "{field}");
                assert!(r.per_run, "{field}");
            }
        }
        let c = run_invite("1", "visited");
        let rows = diff_in(&a, &c, Scope::AcrossCaptures).unwrap();
        let pcv = find(&rows, "Headers", "P-Charging-Vector");
        assert_eq!(pcv.status, Status::Changed, "orig-ioi compares too");
        let rows = diff_in(&a, &a, Scope::AcrossCaptures).unwrap();
        assert_eq!(
            find(&rows, "Headers", "P-Charging-Vector").status,
            Status::Same
        );
    }

    #[test]
    fn per_run_fields_are_marked_inside_an_embedded_message() {
        let ct = "Content-Type: message/sip";
        let inner = |run: &str| {
            format!(
                "MESSAGE sip:b@x SIP/2.0\r\nDate: Sun, 01 Nov 2026 10:00:0{run} GMT\r\nSubject: hi\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let a = invite(&[ct], &inner("1"));
        let b = invite(&[ct], &inner("2"));
        let headers = "Body: message/sip \u{203a} Headers";
        let rows = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        let date = find(&rows, headers, "Date");
        assert_eq!(date.status, Status::Changed);
        assert!(date.per_run);
        let subject = find(&rows, headers, "Subject");
        assert_eq!(subject.status, Status::Same);
        assert!(!subject.per_run);
    }

    #[test]
    fn per_run_diameter_fields_are_marked_in_every_scope() {
        let a = dia(1, "ingress;1;run1", 0x40);
        let b = dia(2, "ingress;1;run2", 0x40);
        for scope in [Scope::SameCapture, Scope::AcrossCaptures] {
            let rows = diff_in(&a, &b, scope).unwrap();
            for (section, field) in [
                ("AVPs", "Session-Id"),
                ("Header", "Hop-by-Hop"),
                ("Header", "End-to-End"),
            ] {
                let r = find(&rows, section, field);
                assert_eq!(r.status, Status::Changed, "{field}");
                assert!(r.per_run, "{field}");
            }
            let vsai = find(&rows, "AVPs", "Vendor-Specific-Application-Id");
            assert_eq!(vsai.status, Status::Same);
            assert!(!vsai.per_run);
        }
    }

    /// An SDP body of a test run: session id and version, addresses and
    /// the audio port change per run, the codec does not.
    fn run_sdp(run: u16, codec: &str) -> String {
        format!(
            "v=0\r\no=- 10{run} 20{run} IN IP4 10.0.0.{run}\r\ns=-\r\nc=IN IP4 10.0.0.{run}\r\nt=0 0\r\n\
             m=audio 400{run} RTP/AVP 96\r\na=rtpmap:96 {codec}\r\nm=video 0 RTP/AVP 97\r\n"
        )
    }

    /// The rows of `rows` whose section ends in `section` and whose field
    /// is `field`, by status.
    fn statuses(rows: &[DiffRow], section: &str, field: &str) -> Vec<Status> {
        rows.iter()
            .filter(|r| r.section.ends_with(section) && r.field == field)
            .map(|r| r.status)
            .collect()
    }

    #[test]
    fn per_run_sdp_values_are_marked_only_across_captures() {
        let sdp = "Content-Type: application/sdp";
        // An offer against an answer keeps its ports unmasked in one capture.
        let a = invite(&[sdp], &run_sdp(1, "AMR-WB/16000"));
        let b = ringing(&[sdp], &run_sdp(2, "AMR-WB/16000"));
        let same = diff_in(&a, &b, Scope::SameCapture).unwrap();
        assert_eq!(statuses(&same, "session", "o"), [Status::Changed]);
        assert_eq!(statuses(&same, "session", "c"), [Status::Changed]);
        assert_eq!(statuses(&same, "m=audio", "m"), [Status::Changed]);
        let sdp_rows = |rows: &[DiffRow]| {
            rows.iter()
                .filter(|r| r.section != "Headers" && r.section != "Start line")
                .filter(|r| r.per_run)
                .count()
        };
        assert_eq!(sdp_rows(&same), 0);
        let across = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        assert_eq!(statuses(&across, "session", "o"), [Status::Changed]);
        assert_eq!(statuses(&across, "session", "c"), [Status::Changed]);
        assert_eq!(statuses(&across, "m=audio", "m"), [Status::Changed]);
        assert_eq!(statuses(&across, "m=video", "m"), [Status::Same]);
        let marked: Vec<&str> = across
            .iter()
            .filter(|r| r.per_run && r.section != "Headers")
            .map(|r| r.field.as_str())
            .collect();
        assert_eq!(marked, ["o", "c", "m", "m"]);
        let o = across.iter().find(|r| r.field == "o").unwrap();
        assert!(o.a.as_deref().unwrap().contains("10.0.0.1"), "{o:?}");
        assert!(o.b.as_deref().unwrap().contains("10.0.0.2"), "{o:?}");
        let c = ringing(&[sdp], &run_sdp(3, "AMR/8000"));
        let across = diff_in(&a, &c, Scope::AcrossCaptures).unwrap();
        assert_eq!(
            statuses(&across, "m=audio", "a=rtpmap:96"),
            [Status::Changed]
        );
    }

    #[test]
    fn identical_per_run_sdp_values_are_same_and_marked() {
        let sdp = "Content-Type: application/sdp";
        let a = invite(&[sdp], &run_sdp(1, "AMR-WB/16000"));
        let rows = diff_in(&a, &a, Scope::AcrossCaptures).unwrap();
        assert_eq!(statuses(&rows, "session", "o"), [Status::Same]);
        assert!(rows.iter().find(|r| r.field == "o").unwrap().per_run);
    }

    #[test]
    fn a_rejected_stream_still_shows_across_captures() {
        let sdp = "Content-Type: application/sdp";
        let a = invite(&[sdp], &run_sdp(1, "AMR-WB/16000"));
        let rejected = run_sdp(2, "AMR-WB/16000").replace("m=audio 4002", "m=audio 0");
        let b = invite(&[sdp], &rejected);
        let across = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        assert_eq!(statuses(&across, "m=audio", "m"), [Status::Changed]);
    }

    #[test]
    fn per_run_sdp_values_are_marked_in_multipart_and_embedded_bodies() {
        let multipart = |run: u16| {
            invite(
                &[MULTI_CT],
                &multipart_body(&[("application/sdp", &run_sdp(run, "PCMA/8000"))]),
            )
        };
        let embedded = |run: u16| {
            let sdp = run_sdp(run, "PCMA/8000");
            let inner = format!(
                "MESSAGE sip:b@x SIP/2.0\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                sdp.len()
            );
            ringing(&["Content-Type: message/sip"], &inner)
        };
        for (a, b) in [(multipart(1), multipart(2)), (embedded(1), embedded(2))] {
            let same = diff_in(&a, &b, Scope::SameCapture).unwrap();
            assert_eq!(statuses(&same, "session", "o"), [Status::Changed]);
            let across = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
            assert_eq!(statuses(&across, "session", "o"), [Status::Changed]);
            assert_eq!(statuses(&across, "session", "c"), [Status::Changed]);
            assert!(across
                .iter()
                .filter(|r| r.field == "o" || r.field == "c")
                .all(|r| r.per_run));
        }
    }

    #[test]
    fn a_changed_call_id_is_changed_and_per_run() {
        let a = sip_msg(&["Call-ID: one"], "");
        let b = sip_msg(&["Call-ID: two"], "");
        let rows = diff(&a, &b).unwrap();
        let call_id = find(&rows, "Headers", "Call-ID");
        assert_eq!(call_id.status, Status::Changed);
        assert!(call_id.per_run);
        assert_eq!(call_id.a.as_deref(), Some("one"));
        assert_eq!(call_id.b.as_deref(), Some("two"));
    }

    #[test]
    fn an_identical_call_id_is_same_and_per_run() {
        let a = sip_msg(&["Call-ID: one", "Subject: hi"], "");
        let rows = diff(&a, &a).unwrap();
        let call_id = find(&rows, "Headers", "Call-ID");
        assert_eq!(call_id.status, Status::Same);
        assert!(call_id.per_run);
        assert!(!find(&rows, "Headers", "Subject").per_run);
    }

    #[test]
    fn per_run_headers_keep_their_real_values_and_status() {
        let a = sip_msg(
            &[
                "From: <sip:a@x>;tag=111",
                "CSeq: 1 INVITE",
                "Via: SIP/2.0/UDP a;branch=z9hG4bK1",
                "Max-Forwards: 70",
            ],
            "",
        );
        let b = sip_msg(
            &[
                "From: <sip:a@x>;tag=222",
                "CSeq: 7 INVITE",
                "Via: SIP/2.0/UDP a;branch=z9hG4bK2",
                "Max-Forwards: 69",
            ],
            "",
        );
        let rows = diff(&a, &b).unwrap();
        for field in ["From", "CSeq", "Via", "Max-Forwards"] {
            let r = find(&rows, "Headers", field);
            assert_eq!(r.status, Status::Changed, "{field}");
            assert!(r.per_run, "{field}");
        }
        let from = find(&rows, "Headers", "From");
        assert_eq!(from.a.as_deref(), Some("<sip:a@x>;tag=111"));
    }

    #[test]
    fn a_cross_capture_icid_change_is_changed_and_per_run() {
        let a = run_invite("1", "home");
        let b = run_invite("2", "home");
        let rows = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        let pcv = find(&rows, "Headers", "P-Charging-Vector");
        assert_eq!(pcv.status, Status::Changed);
        assert!(pcv.per_run);
        assert!(pcv.a.as_deref().unwrap().contains("icid-1"));
    }

    #[test]
    fn cross_capture_sdp_origin_changes_are_changed_and_per_run() {
        let a = invite(&[SDP_CT], &run_sdp(1, "AMR-WB/16000"));
        let b = invite(&[SDP_CT], &run_sdp(2, "AMR-WB/16000"));
        let rows = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        for field in ["o", "c"] {
            let r = rows.iter().find(|r| r.field == field).unwrap();
            assert_eq!(r.status, Status::Changed, "{field}");
            assert!(r.per_run, "{field}");
        }
        let o = rows.iter().find(|r| r.field == "o").unwrap();
        assert!(o.a.as_deref().unwrap().contains("10.0.0.1"), "{o:?}");
        let same_capture = diff_in(&a, &b, Scope::SameCapture).unwrap();
        assert!(same_capture.iter().all(|r| !r.per_run || r.field != "o"));
    }

    #[test]
    fn same_kind_media_port_stays_masked_and_is_not_per_run() {
        let a = invite(&[SDP_CT], &sdp_with(6000, &[]));
        let b = invite(&[SDP_CT], &sdp_with(7000, &[]));
        let rows = diff(&a, &b).unwrap();
        let m = find(&rows, "m=audio", "m");
        assert_eq!(m.status, Status::Same);
        assert!(!m.per_run);
        assert_eq!(
            m.a.as_deref(),
            Some("m=audio \u{2039}port\u{203a} RTP/AVP 0")
        );
    }

    #[test]
    fn no_row_is_hidden_any_more() {
        let a = dia(1, "ingress;1;run1", 0x40);
        let b = dia(2, "ingress;1;run2", 0x40);
        let rows = diff_in(&a, &b, Scope::AcrossCaptures).unwrap();
        let hop = find(&rows, "Header", "Hop-by-Hop");
        assert_eq!(hop.status, Status::Changed);
        assert!(hop.per_run);
        let session = find(&rows, "AVPs", "Session-Id");
        assert_eq!(session.status, Status::Changed);
        assert!(session.per_run);
    }
}
