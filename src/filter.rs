//! Filters that decide which messages and lanes the ladder shows.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::{Message, Payload};
use crate::sip::StartLine;

/// The SIP methods offered in the filter popup.
pub const SIP_METHODS: [&str; 14] = [
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "REGISTER",
    "OPTIONS",
    "SUBSCRIBE",
    "NOTIFY",
    "PRACK",
    "UPDATE",
    "MESSAGE",
    "INFO",
    "PUBLISH",
    "REFER",
];

/// Diameter commands offered in the filter popup, grouped by interface:
/// `(code, "request/answer abbreviations")`.
pub const DIAMETER_GROUPS: &[(&str, &[(u32, &str)])] = &[
    (
        "Diameter base",
        &[(257, "CER/CEA"), (280, "DWR/DWA"), (282, "DPR/DPA")],
    ),
    (
        "Cx, Dx",
        &[
            (300, "UAR/UAA"),
            (302, "LIR/LIA"),
            (303, "MAR/MAA"),
            (301, "SAR/SAA"),
            (304, "RTR/RTA"),
            (305, "PPR/PPA"),
        ],
    ),
    (
        "Sh",
        &[
            (306, "UDR/UDA"),
            (307, "PUR/PUA"),
            (308, "SNR/SNA"),
            (309, "PNR/PNA"),
        ],
    ),
    (
        "Rx",
        &[
            (265, "AAR/AAA"),
            (258, "RAR/RAA"),
            (275, "STR/STA"),
            (274, "ASR/ASA"),
        ],
    ),
    ("Gx, Ro", &[(272, "CCR/CCA")]),
];

/// Reason phrases for the status codes the summary names (RFC 3261
/// section 21 and common extensions).
const STATUS_REASONS: [(u16, &str); 12] = [
    (100, "Trying"),
    (180, "Ringing"),
    (181, "Call Is Being Forwarded"),
    (183, "Session Progress"),
    (200, "OK"),
    (202, "Accepted"),
    (401, "Unauthorized"),
    (404, "Not Found"),
    (407, "Proxy Authentication Required"),
    (486, "Busy Here"),
    (487, "Request Terminated"),
    (503, "Service Unavailable"),
];

/// Which message kinds are hidden from the ladder.
#[derive(Serialize, Deserialize, Default, Clone, PartialEq, Eq, Debug)]
pub struct MessageFilter {
    /// SIP methods (upper case); hides the request and all its responses.
    #[serde(default)]
    pub hidden_methods: BTreeSet<String>,
    /// SIP responses as (method of the CSeq, status code).
    #[serde(default)]
    pub hidden_responses: BTreeSet<(String, u16)>,
    /// Diameter command codes; hides requests and answers.
    #[serde(default)]
    pub hidden_commands: BTreeSet<u32>,
    /// Whether DNS messages are shown.
    #[serde(default)]
    pub show_dns: bool,
}

impl MessageFilter {
    /// Whether `m` passes the filter.
    pub fn shows(&self, m: &Message) -> bool {
        match &m.payload {
            Payload::Diameter(d) => !self.hidden_commands.contains(&d.command_code),
            Payload::Dns(_) => self.show_dns,
            Payload::Sip(s) => {
                let method = match &s.start {
                    StartLine::Request { method, .. } => method.to_ascii_uppercase(),
                    StartLine::Response { .. } => cseq_method(s.header("CSeq")),
                };
                if self.hidden_methods.contains(&method) {
                    return false;
                }
                match &s.start {
                    StartLine::Request { .. } => true,
                    StartLine::Response { code, .. } => {
                        !self.hidden_responses.contains(&(method, *code))
                    }
                }
            }
        }
    }

    /// A one-line description such as `OPTIONS, 100 Trying, DWR/DWA hidden`,
    /// or `all shown` when nothing is hidden.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = self.hidden_methods.iter().cloned().collect();
        let codes: BTreeSet<u16> = self.hidden_responses.iter().map(|(_, c)| *c).collect();
        parts.extend(codes.into_iter().map(status_text));
        parts.extend(self.hidden_commands.iter().map(|c| command_text(*c)));
        if parts.is_empty() {
            return "all shown".to_string();
        }
        format!("{} hidden", parts.join(", "))
    }
}

/// The method of a CSeq header value (`2 REGISTER`), upper case; empty when
/// the header is missing or malformed.
fn cseq_method(cseq: Option<&str>) -> String {
    cseq.and_then(|v| v.split_whitespace().nth(1))
        .map(str::to_ascii_uppercase)
        .unwrap_or_default()
}

/// `100 Trying`, or just the code when its phrase is not known.
fn status_text(code: u16) -> String {
    match STATUS_REASONS.iter().find(|(c, _)| *c == code) {
        Some((_, reason)) => format!("{code} {reason}"),
        None => code.to_string(),
    }
}

/// `DWR/DWA` for a known command code, `Cmd <code>` otherwise.
fn command_text(code: u32) -> String {
    DIAMETER_GROUPS
        .iter()
        .flat_map(|(_, commands)| commands.iter())
        .find(|(c, _)| *c == code)
        .map_or_else(|| format!("Cmd {code}"), |(_, name)| (*name).to_string())
}

/// How a lane selection picks messages.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Mode {
    /// Messages with at least one checked end.
    #[default]
    Touching,
    /// Messages with both ends checked.
    Between,
}

/// What happens to lanes that are not checked.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Others {
    /// Fold them into a single "others" lane.
    #[default]
    Fold,
    /// Keep them as lanes of their own.
    Keep,
}

/// A selection of lanes (by name) to focus the ladder on.
#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ComponentFilter {
    /// Names of the checked lanes; empty means the filter is off.
    pub checked: BTreeSet<String>,
    /// Whether a message needs one or both ends checked to pass.
    pub mode: Mode,
    /// Whether unchecked lanes fold into one lane or stay as they are.
    pub others: Others,
}

impl ComponentFilter {
    /// Whether any lane is checked; an inactive filter shows everything.
    pub fn active(&self) -> bool {
        !self.checked.is_empty()
    }

    /// Whether a message from lane `from` to lane `to` passes.
    pub fn shows(&self, from: &str, to: &str) -> bool {
        if !self.active() {
            return true;
        }
        let (a, b) = (self.checked.contains(from), self.checked.contains(to));
        match self.mode {
            Mode::Touching => a || b,
            Mode::Between => a && b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter::DiameterMessage;
    use crate::net::Transport;
    use crate::sip;

    fn sip_message(text: &str) -> Message {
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
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.as_bytes().to_vec(),
        }
    }

    fn request(method: &str) -> Message {
        sip_message(&format!(
            "{method} sip:b@x SIP/2.0\r\nCSeq: 1 {method}\r\nCall-ID: c\r\n\r\n"
        ))
    }

    fn response(code: u16, method: &str) -> Message {
        sip_message(&format!(
            "SIP/2.0 {code} X\r\nCSeq: 1 {method}\r\nCall-ID: c\r\n\r\n"
        ))
    }

    fn diameter(command_code: u32, request: bool) -> Message {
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
            src: "10.0.0.1:3868".parse().unwrap(),
            dst: "10.0.0.2:3868".parse().unwrap(),
            transport: Transport::Tcp,
            payload: Payload::Diameter(DiameterMessage {
                version: 1,
                flags: if request { 0x80 } else { 0 },
                command_code,
                application_id: 0,
                hop_by_hop: 1,
                end_to_end: 1,
                avps: Vec::new(),
            }),
            raw: Vec::new(),
        }
    }

    #[test]
    fn hiding_a_method_hides_request_and_responses() {
        let f = MessageFilter {
            hidden_methods: BTreeSet::from(["OPTIONS".to_string()]),
            ..MessageFilter::default()
        };
        assert!(!f.shows(&request("OPTIONS")));
        assert!(!f.shows(&response(200, "OPTIONS")));
        assert!(f.shows(&request("INVITE")));
        assert!(f.shows(&response(200, "INVITE")));
    }

    #[test]
    fn hiding_a_response_hides_only_that_code_for_that_method() {
        let f = MessageFilter {
            hidden_responses: BTreeSet::from([("REGISTER".to_string(), 100)]),
            ..MessageFilter::default()
        };
        assert!(!f.shows(&response(100, "REGISTER")));
        assert!(f.shows(&response(100, "INVITE")));
        assert!(f.shows(&response(200, "REGISTER")));
        assert!(f.shows(&request("REGISTER")));
    }

    #[test]
    fn hiding_a_command_hides_request_and_answer() {
        let f = MessageFilter {
            hidden_commands: BTreeSet::from([280]),
            ..MessageFilter::default()
        };
        assert!(!f.shows(&diameter(280, true)));
        assert!(!f.shows(&diameter(280, false)));
        assert!(f.shows(&diameter(272, true)));
    }

    #[test]
    fn dns_messages_follow_show_dns() {
        let mut m = request("INVITE");
        m.payload = Payload::Dns(crate::dns::DnsSummary {
            id: 1,
            response: false,
            rcode: 0,
            questions: vec![("a.example.org".to_string(), "A".to_string())],
            answers: Vec::new(),
        });
        let mut f = MessageFilter::default();
        assert!(!f.shows(&m));
        f.show_dns = true;
        assert!(f.shows(&m));
    }

    #[test]
    fn default_filter_shows_everything() {
        let f = MessageFilter::default();
        assert!(f.shows(&request("INVITE")));
        assert!(f.shows(&diameter(280, true)));
        assert_eq!(f.summary(), "all shown");
    }

    #[test]
    fn summary_names_what_is_hidden() {
        let f = MessageFilter {
            hidden_methods: BTreeSet::from(["OPTIONS".to_string()]),
            hidden_responses: BTreeSet::from([("INVITE".to_string(), 100)]),
            hidden_commands: BTreeSet::from([280]),
            show_dns: false,
        };
        assert_eq!(f.summary(), "OPTIONS, 100 Trying, DWR/DWA hidden");
    }

    #[test]
    fn summary_handles_unknown_codes() {
        let f = MessageFilter {
            hidden_responses: BTreeSet::from([("INVITE".to_string(), 299)]),
            hidden_commands: BTreeSet::from([999]),
            ..MessageFilter::default()
        };
        assert_eq!(f.summary(), "299, Cmd 999 hidden");
    }

    #[test]
    fn component_filter_defaults_and_inactive_shows_all() {
        let f = ComponentFilter::default();
        assert!(!f.active());
        assert_eq!(f.mode, Mode::Touching);
        assert_eq!(f.others, Others::Fold);
        assert!(f.shows("A", "B"));
    }

    #[test]
    fn component_filter_modes() {
        let mut f = ComponentFilter {
            checked: BTreeSet::from(["A".to_string(), "B".to_string()]),
            ..ComponentFilter::default()
        };
        assert!(f.active());
        assert!(f.shows("A", "C"));
        assert!(f.shows("C", "B"));
        assert!(!f.shows("C", "D"));
        f.mode = Mode::Between;
        assert!(f.shows("A", "B"));
        assert!(!f.shows("A", "C"));
        assert!(!f.shows("C", "D"));
    }

    #[test]
    fn known_lists_have_expected_sizes() {
        assert_eq!(SIP_METHODS.len(), 14);
        assert_eq!(DIAMETER_GROUPS.len(), 5);
    }
}
