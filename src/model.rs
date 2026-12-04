//! Loading a capture into an ordered list of decoded messages.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use crate::capture::{for_each_packet, CaptureError};
use crate::diameter::{self, Avp, AvpValue, DiameterMessage};
use crate::dns::{self, DnsSummary};
use crate::framing::{Frame, Framer, Protocol};
use crate::merge::{merge, split_capture, MergeOptions, MergeReport};
use crate::net::{Decoder, Segment, Transport};
use crate::settings::DecodeSettings;
use crate::sip::{self, SipMessage, StartLine};

/// SIP error responses that belong to normal flows: authentication
/// challenges (401, 407) and the answer to a cancelled request (487).
const ROUTINE_SIP_ERRORS: [u16; 3] = [401, 407, 487];
/// First Diameter result code that reports a failure (RFC 6733 section 7.1).
const DIAMETER_FIRST_FAILURE: u64 = 3000;

/// DNS server port; responses come from it (RFC 1035 section 4.2).
const DNS_PORT: u16 = 53;

/// Diameter header flag bits (RFC 6733 section 3): R, P, E, T.
const DIAMETER_FLAG_LETTERS: [(u8, char); 4] = [(0x80, 'R'), (0x40, 'P'), (0x20, 'E'), (0x10, 'T')];

/// Errors from loading a capture.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("cannot read capture: {0}")]
    Capture(#[from] CaptureError),
    #[error("too many captures to merge, the limit is 65536")]
    TooManyCaptures,
}

/// A decoded SIP, Diameter or DNS message.
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Sip(SipMessage),
    Diameter(DiameterMessage),
    Dns(DnsSummary),
}

/// One message found in a capture.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// Index in timestamp order.
    pub id: usize,
    pub ts: f64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub transport: Transport,
    pub payload: Payload,
    /// The message bytes as framed from the wire.
    pub raw: Vec<u8>,
    /// Which loaded capture file the message came from (0 for the first).
    pub source: u16,
    /// The capture point the message was seen at: the merge input it came
    /// from, or `source` for a capture opened as it was read. Loopback
    /// lanes and the retransmission key use it, since every capture point
    /// has its own loopback.
    pub capture_point: u16,
    /// Index of the pcapng interface it was captured on (0 for pcap).
    pub interface: u32,
    /// Source MAC of the Ethernet frame, when the link layer has one.
    pub src_mac: Option<[u8; 6]>,
    /// IPv4 TTL or IPv6 hop limit of the packet.
    pub ttl: Option<u8>,
    /// Link-layer packet type of a Linux cooked (SLL or SLL2) frame: 0 sent
    /// to this host, 4 sent by it, and so on; `None` for other link types.
    pub pkt_type: Option<u8>,
    /// IPv4 identification field (of the first fragment for a reassembled
    /// datagram); `None` for IPv6.
    pub ip_id: Option<u16>,
    /// True for a UDP SIP retransmission: the same payload sent again by the
    /// same source at least T1 (500 ms, RFC 3261 section 17.1.1.1) later.
    /// Set by `merge::merge`; loaders leave it false.
    pub retransmission: bool,
}

/// The `tag` parameter of the From header of a SIP message (RFC 3261
/// section 20.20); `None` for Diameter, a missing header or an empty tag.
pub(crate) fn from_tag(m: &Message) -> Option<String> {
    header_tag(m, "From")
}

/// The `tag` parameter of the To header of a SIP message (RFC 3261 section
/// 20.39); `None` for Diameter, a missing header or an empty tag.
pub(crate) fn to_tag(m: &Message) -> Option<String> {
    header_tag(m, "To")
}

/// The `tag` parameter of the SIP header `header`, outside any `<...>` URI.
fn header_tag(m: &Message, header: &str) -> Option<String> {
    let Payload::Sip(sip) = &m.payload else {
        return None;
    };
    let value = sip.header(header)?;
    let params = match value.rsplit_once('>') {
        Some((_, after)) => after,
        None => value.split_once(';').map_or("", |(_, rest)| rest),
    };
    params
        .split(';')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("tag"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Counters describing a load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Raw packets read from the capture.
    pub packets: usize,
    /// Messages kept.
    pub messages: usize,
    /// SIP or Diameter frames that failed to parse.
    pub skipped: usize,
}

impl Message {
    /// The grouping key: `sip:<Call-ID>` or `dia:<Session-Id>`.
    pub fn key(&self) -> Option<String> {
        match &self.payload {
            Payload::Sip(m) => m.call_id().map(|id| format!("sip:{id}")),
            Payload::Diameter(m) => m.session_id().map(|id| format!("dia:{id}")),
            Payload::Dns(_) => None,
        }
    }

    /// A short label such as `INVITE` or `CCR-I`.
    pub fn label(&self) -> String {
        match &self.payload {
            Payload::Sip(m) => m.label(),
            Payload::Diameter(m) => m.label(),
            Payload::Dns(m) => m.label(),
        }
    }

    /// True for a response that reports a failure: a SIP final response of
    /// 400 or above other than the routine ones (401 and 407 challenges,
    /// 487 after CANCEL; RFC 3261 sections 21.4 and 9.1), a DNS NXDOMAIN or
    /// SERVFAIL response (RFC 1035 section 4.1.1), or a Diameter
    /// answer whose Result-Code or Experimental-Result-Code is 3000 or above
    /// (1xxx informational and 2xxx success; RFC 6733 section 7.1).
    pub fn is_failure(&self) -> bool {
        match &self.payload {
            Payload::Sip(m) => matches!(
                m.start,
                StartLine::Response { code, .. }
                    if code >= 400 && !ROUTINE_SIP_ERRORS.contains(&code)
            ),
            Payload::Diameter(m) => {
                !m.is_request() && m.result_code().is_some_and(|c| c >= DIAMETER_FIRST_FAILURE)
            }
            Payload::Dns(m) => m.is_failure(),
        }
    }

    /// Identifiers that link this message to others across protocols:
    /// `icid:<v>` (P-Charging-Vector or Diameter charging id) and
    /// `sid:<v>` (SIP Session-ID header). Empty values are never ids.
    pub fn correlation_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        let mut push = |prefix: &str, value: &str| {
            if !value.trim().is_empty() {
                ids.push(format!("{prefix}:{value}"));
            }
        };
        match &self.payload {
            Payload::Sip(m) => {
                if let Some(icid) = m.icid() {
                    push("icid", &icid);
                }
                if let Some(sid) = m.session_id_header() {
                    push("sid", sid);
                }
            }
            Payload::Diameter(m) => {
                if let Some(id) = m.charging_id() {
                    push("icid", &id);
                }
            }
            Payload::Dns(_) => {}
        }
        ids
    }

    /// The text shown in the detail view.
    pub fn display_text(&self) -> String {
        match &self.payload {
            Payload::Sip(_) => String::from_utf8_lossy(&self.raw).into_owned(),
            Payload::Diameter(m) => diameter_text(m),
            Payload::Dns(m) => m.text(),
        }
    }
}

pub(crate) fn diameter_text(m: &DiameterMessage) -> String {
    let flags: String = DIAMETER_FLAG_LETTERS
        .iter()
        .filter(|(bit, _)| m.flags & bit != 0)
        .map(|(_, letter)| *letter)
        .collect();
    let mut out = format!(
        "{}  app={} hbh=0x{:08x} e2e=0x{:08x} flags={}\n",
        m.label(),
        m.application_id,
        m.hop_by_hop,
        m.end_to_end,
        flags
    );
    push_avps(&mut out, &m.avps, 0);
    out
}

fn push_avps(out: &mut String, avps: &[Avp], depth: usize) {
    let indent = "  ".repeat(depth + 1);
    for avp in avps {
        let mut flags = String::new();
        if avp.vendor_bit() {
            flags.push('V');
        }
        if avp.mandatory() {
            flags.push('M');
        }
        let name = avp.name();
        match &avp.value {
            AvpValue::Grouped(children) => {
                out.push_str(&format!("{indent}{name} [{flags}]:\n"));
                push_avps(out, children, depth + 1);
            }
            _ => {
                let value = avp.display_value();
                out.push_str(&format!("{indent}{name} [{flags}] = {value}\n"));
            }
        }
    }
}

fn parse_frame(frame: Frame, source: u16) -> Option<Message> {
    let payload = match frame.protocol {
        Protocol::Sip => Payload::Sip(sip::parse(&frame.bytes).ok()?),
        Protocol::Diameter => Payload::Diameter(diameter::parse(&frame.bytes).ok()?),
    };
    Some(Message {
        id: 0,
        ts: frame.ts,
        src: frame.src,
        dst: frame.dst,
        transport: frame.transport,
        payload,
        raw: frame.bytes,
        source,
        capture_point: source,
        interface: frame.origin.interface,
        src_mac: frame.origin.src_mac,
        ttl: frame.origin.ttl,
        pkt_type: frame.origin.pkt_type,
        ip_id: frame.origin.ip_id,
        retransmission: false,
    })
}

/// True for a UDP segment to or from the DNS port.
fn is_dns(segment: &Segment) -> bool {
    segment.transport == Transport::Udp
        && (segment.src.port() == DNS_PORT || segment.dst.port() == DNS_PORT)
}

/// The DNS message a UDP segment carries; `None` when it is malformed.
fn dns_message(segment: &Segment, source: u16) -> Option<Message> {
    let summary = dns::summarize(&segment.payload)?;
    Some(Message {
        id: 0,
        ts: segment.ts,
        src: segment.src,
        dst: segment.dst,
        transport: segment.transport,
        payload: Payload::Dns(summary),
        raw: segment.payload.clone(),
        source,
        capture_point: source,
        interface: segment.origin.interface,
        src_mac: segment.origin.src_mac,
        ttl: segment.origin.ttl,
        pkt_type: segment.origin.pkt_type,
        ip_id: segment.origin.ip_id,
        retransmission: false,
    })
}

/// Host names learned from DNS answers in the capture, keyed by address.
pub type HostNames = BTreeMap<IpAddr, String>;

/// Everything a capture load produces.
#[derive(Debug)]
pub struct Decoded {
    /// Messages ordered by timestamp.
    pub messages: Vec<Message>,
    pub stats: Stats,
    /// Names from DNS responses seen in the capture; the first answer for an
    /// address wins.
    pub hosts: HostNames,
}

/// Decodes a capture into messages ordered by timestamp, collecting host
/// names from any DNS responses (UDP source port 53) along the way. UDP
/// traffic to or from port 53 also becomes [`Payload::Dns`] messages.
///
/// Packets are decoded one at a time as they are read, so only the decoded
/// messages are kept, never a copy of every packet.
pub fn load_capture(data: &[u8], settings: &DecodeSettings) -> Result<Decoded, LoadError> {
    load_capture_from(data, settings, 0)
}

/// Like [`load_capture`], tagging every message with the `source` index of
/// the capture file it was read from.
pub fn load_capture_from(
    data: &[u8],
    settings: &DecodeSettings,
    source: u16,
) -> Result<Decoded, LoadError> {
    let mut decoder = Decoder::new();
    let mut framer = Framer::new(
        settings.sip_ports.clone(),
        settings.diameter_ports.clone(),
        settings.detect,
    );
    let mut messages = Vec::new();
    let mut hosts = HostNames::new();
    let mut packets = 0;
    let mut skipped = 0;
    for_each_packet(data, |packet| {
        packets += 1;
        for segment in decoder.decode(packet) {
            if is_dns(&segment) {
                for (ip, name) in dns::host_names(&segment.payload) {
                    hosts.entry(ip).or_insert(name);
                }
                if let Some(m) = dns_message(&segment, source) {
                    messages.push(m);
                }
            }
            for frame in framer.push(segment) {
                match parse_frame(frame, source) {
                    Some(m) => messages.push(m),
                    None => skipped += 1,
                }
            }
        }
    })?;
    messages.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    for (i, m) in messages.iter_mut().enumerate() {
        m.id = i;
    }
    let stats = Stats {
        packets,
        messages: messages.len(),
        skipped,
    };
    Ok(Decoded {
        messages,
        stats,
        hosts,
    })
}

/// Decodes several captures into one message list. Each capture is a
/// separate source, tagged with its position in `captures`; whatever its
/// format (pcap or pcapng), its interfaces stay within that one source.
///
/// One capture with default options is decoded as by [`load_capture`] and
/// no merge report is made. One capture with other options (a clean-up of
/// an already merged capture) is split by capture point (see [`split_capture`])
/// and merged with them, so they survive a re-decode. Several are merged
/// with `opts` (see [`merge`]): their stats are summed and their DNS host
/// names combined, the earlier capture winning for an address named in
/// both.
pub fn load_captures(
    captures: &[Vec<u8>],
    settings: &DecodeSettings,
    opts: &MergeOptions,
) -> Result<(Decoded, Option<MergeReport>), LoadError> {
    if let [only] = captures {
        return load_one_capture(only, settings, opts);
    }
    let mut sources = Vec::with_capacity(captures.len());
    let mut stats = Stats::default();
    let mut hosts = HostNames::new();
    for (index, data) in captures.iter().enumerate() {
        let source = u16::try_from(index).map_err(|_| LoadError::TooManyCaptures)?;
        let decoded = load_capture_from(data, settings, source)?;
        stats.packets += decoded.stats.packets;
        stats.skipped += decoded.stats.skipped;
        for (ip, name) in decoded.hosts {
            hosts.entry(ip).or_insert(name);
        }
        sources.push(decoded.messages);
    }
    Ok(merged(sources, stats, hosts, opts))
}

/// Decodes one capture: plainly with default options, else split by
/// interface and merged with `opts`.
fn load_one_capture(
    data: &[u8],
    settings: &DecodeSettings,
    opts: &MergeOptions,
) -> Result<(Decoded, Option<MergeReport>), LoadError> {
    let decoded = load_capture(data, settings)?;
    if *opts == MergeOptions::default() {
        return Ok((decoded, None));
    }
    let sources = split_capture(decoded.messages);
    Ok(merged(sources, decoded.stats, decoded.hosts, opts))
}

/// Merges `sources` with `opts`; `stats` keeps its packet and skip counts
/// and takes the merged message count.
fn merged(
    sources: Vec<Vec<Message>>,
    mut stats: Stats,
    hosts: HostNames,
    opts: &MergeOptions,
) -> (Decoded, Option<MergeReport>) {
    let (messages, report) = merge(sources, opts);
    stats.messages = messages.len();
    let decoded = Decoded {
        messages,
        stats,
        hosts,
    };
    (decoded, Some(report))
}

#[cfg(test)]
mod tests {
    fn sip_with_from(from: &str) -> Message {
        let text = format!("INVITE sip:b@x SIP/2.0\r\nFrom: {from}\r\nCall-ID: c\r\n\r\n");
        Message {
            id: 0,
            ts: 0.0,
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: crate::net::Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.into_bytes(),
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

    #[test]
    fn to_tag_cases() {
        let tag = |to: &str| {
            let text = format!("INVITE sip:b@x SIP/2.0\r\nTo: {to}\r\nCall-ID: c\r\n\r\n");
            to_tag(&sip_message(&text))
        };
        assert_eq!(tag("<sip:a@b>;TAG=abc"), Some("abc".to_string()));
        assert_eq!(tag("\"A>B\" <sip:a@b>;tag=7"), Some("7".to_string()));
        assert_eq!(tag("<sip:a@b;tag=9>;tag=1"), Some("1".to_string()));
        assert_eq!(tag("<sip:a@b;tag=9>"), None);
        assert_eq!(tag("sip:a@b;tag=2"), Some("2".to_string()));
        assert_eq!(tag("<sip:a@b>;tag="), None);
        let no_to = sip_message("INVITE sip:b@x SIP/2.0\r\nCall-ID: c\r\n\r\n");
        assert_eq!(to_tag(&no_to), None);
        assert_eq!(from_tag(&no_to), None);
    }

    #[test]
    fn from_tag_cases() {
        let tag = |from: &str| from_tag(&sip_with_from(from));
        assert_eq!(tag("<sip:a@b>;TAG=abc"), Some("abc".to_string()));
        assert_eq!(tag("\"A>B\" <sip:a@b>;tag=7"), Some("7".to_string()));
        assert_eq!(tag("<sip:a@b;tag=9>;tag=1"), Some("1".to_string()));
        assert_eq!(tag("<sip:a@b;tag=9>"), None);
        assert_eq!(tag("sip:a@b;tag=2"), Some("2".to_string()));
        assert_eq!(tag("<sip:a@b>;tag="), None);
    }

    use super::*;

    fn sip_message(text: &str) -> Message {
        Message {
            id: 0,
            ts: 0.0,
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.as_bytes().to_vec(),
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

    /// A Diameter CCA (or CCR when `request`) carrying Result-Code `code`.
    fn diameter_answer(request: bool, code: u32) -> Message {
        let mut avp = 268u32.to_be_bytes().to_vec();
        avp.push(0x40);
        avp.extend_from_slice(&12u32.to_be_bytes()[1..]);
        avp.extend_from_slice(&code.to_be_bytes());
        let mut bytes = vec![1];
        bytes.extend_from_slice(&((20 + avp.len()) as u32).to_be_bytes()[1..]);
        bytes.push(if request { 0x80 } else { 0 });
        bytes.extend_from_slice(&272u32.to_be_bytes()[1..]);
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&avp);
        let mut m = sip_message("OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n");
        m.payload = Payload::Diameter(diameter::parse(&bytes).unwrap());
        m
    }

    #[test]
    fn failures_are_errors_but_not_routine_responses() {
        let response = |code: u16| {
            sip_message(&format!(
                "SIP/2.0 {code} Reason\r\nCall-ID: c\r\nContent-Length: 0\r\n\r\n"
            ))
        };
        for code in [403, 404, 480, 486, 500, 503, 603] {
            assert!(response(code).is_failure(), "{code}");
        }
        for code in [100, 180, 200, 302, 401, 407, 487] {
            assert!(!response(code).is_failure(), "{code}");
        }
        assert!(!sip_message("INVITE sip:b@x SIP/2.0\r\nContent-Length: 0\r\n\r\n").is_failure());
        assert!(diameter_answer(false, 5001).is_failure());
        assert!(diameter_answer(false, 3002).is_failure());
        assert!(!diameter_answer(false, 2001).is_failure());
        assert!(!diameter_answer(false, 1001).is_failure());
        assert!(!diameter_answer(true, 5001).is_failure());
    }

    #[test]
    fn sip_correlation_and_text() {
        let text = "INVITE sip:b@x SIP/2.0\r\nCall-ID: c1\r\nP-Charging-Vector: icid-value=\"i9\"; orig-ioi=a\r\nSession-ID: abc;remote=def\r\nContent-Length: 0\r\n\r\n";
        let m = sip_message(text);
        assert_eq!(m.correlation_ids(), vec!["icid:i9", "sid:abc"]);
        assert_eq!(m.display_text(), text);
    }

    #[test]
    fn empty_ids_are_not_correlation_ids() {
        let m = sip_message("INVITE sip:b@x SIP/2.0\r\nCall-ID: c1\r\nP-Charging-Vector: icid-value=\"\"\r\nSession-ID: ;remote=x\r\nContent-Length: 0\r\n\r\n");
        assert!(m.correlation_ids().is_empty());
    }

    #[test]
    fn sip_keepalives_are_not_skipped() {
        use crate::capture_fixtures::{pcap_bytes, udp_v4};
        let invite = "\r\nINVITE sip:b@x SIP/2.0\r\nCall-ID: c1\r\nContent-Length: 0\r\n\r\n";
        let packets = vec![
            (1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"\r\n\r\n")),
            (2.0, udp_v4("10.0.0.2:5060", "10.0.0.1:5060", b"\r\n")),
            (3.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &[0, 0, 0, 0])),
            (
                4.0,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", invite.as_bytes()),
            ),
        ];
        let crate::model::Decoded {
            messages, stats, ..
        } = load_capture(&pcap_bytes(1, &packets), &DecodeSettings::default()).unwrap();
        assert_eq!(stats.packets, 4);
        assert_eq!(stats.skipped, 0);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].key().as_deref(), Some("sip:c1"));
    }

    #[test]
    fn loaded_messages_carry_source_interface_mac_and_ttl() {
        use crate::capture_fixtures::{pcapng_bytes_multi, udp_v4};
        let msg = b"OPTIONS sip:x SIP/2.0\r\nCall-ID: c\r\nContent-Length: 0\r\n\r\n";
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", msg);
        let cap = pcapng_bytes_multi(&[1, 1], &[(1, 1.0, frame)]);
        let decoded = load_capture_from(&cap, &DecodeSettings::default(), 7).unwrap();
        let m = &decoded.messages[0];
        assert_eq!(m.source, 7);
        assert_eq!(m.interface, 1);
        assert_eq!(m.src_mac, Some([0x02, 0, 0, 0, 0, 0x01]));
        assert_eq!(m.ttl, Some(64));
        let first = load_capture(&cap, &DecodeSettings::default()).unwrap();
        assert_eq!(first.messages[0].source, 0);
    }

    /// A DNS A query for the proxy name, then the matching answer.
    fn dns_capture() -> Vec<u8> {
        use crate::capture_fixtures::{dns_a_response, pcap_bytes, udp_v4};
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in "ingress.ims.example.org".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let answer = dns_a_response("ingress.ims.example.org", [10, 0, 0, 2]);
        let packets = vec![
            (1.0, udp_v4("10.0.0.1:40000", "10.0.0.53:53", &query)),
            (1.1, udp_v4("10.0.0.53:53", "10.0.0.1:40000", &answer)),
        ];
        pcap_bytes(1, &packets)
    }

    #[test]
    fn dns_over_udp_port_53_becomes_messages_without_keys() {
        let decoded = load_capture(&dns_capture(), &DecodeSettings::default()).unwrap();
        assert_eq!(decoded.messages.len(), 2);
        assert_eq!(decoded.stats.skipped, 0);
        let labels: Vec<String> = decoded.messages.iter().map(Message::label).collect();
        assert_eq!(
            labels,
            vec!["DNS A ingress.ims.example.org", "DNS answer (1)"]
        );
        for m in &decoded.messages {
            assert!(matches!(m.payload, Payload::Dns(_)));
            assert_eq!(m.key(), None);
            assert!(m.correlation_ids().is_empty());
            assert!(!m.is_failure());
        }
        assert!(decoded.messages[1].display_text().contains("A 10.0.0.2"));
        assert_eq!(
            decoded
                .hosts
                .get(&"10.0.0.2".parse().unwrap())
                .map(String::as_str),
            Some("ingress.ims.example.org")
        );
    }

    #[test]
    fn sip_without_call_id_has_no_key() {
        let m = sip_message("OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(m.key(), None);
    }

    #[test]
    fn diameter_text_layout() {
        let avps = |code: u32, flags: u8, vendor: Option<u32>, data: &[u8]| {
            let hdr = if vendor.is_some() { 12 } else { 8 };
            let mut out = code.to_be_bytes().to_vec();
            out.push(if vendor.is_some() {
                flags | 0x80
            } else {
                flags
            });
            out.extend_from_slice(&((hdr + data.len()) as u32).to_be_bytes()[1..]);
            if let Some(v) = vendor {
                out.extend_from_slice(&v.to_be_bytes());
            }
            out.extend_from_slice(data);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out
        };
        let group = avps(
            297,
            0x40,
            None,
            &avps(298, 0x40, None, &5001u32.to_be_bytes()),
        );
        let body = [avps(263, 0x40, None, b"s1"), group].concat();
        let mut bytes = vec![1];
        bytes.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
        bytes.push(0x80);
        bytes.extend_from_slice(&272u32.to_be_bytes()[1..]);
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&0x11u32.to_be_bytes());
        bytes.extend_from_slice(&0x22u32.to_be_bytes());
        bytes.extend_from_slice(&body);
        let msg = diameter::parse(&bytes).unwrap();
        let m = Message {
            payload: Payload::Diameter(msg),
            raw: bytes,
            ..sip_message("OPTIONS sip:x SIP/2.0\r\n\r\n")
        };
        let text = m.display_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "CCR  app=4 hbh=0x00000011 e2e=0x00000022 flags=R");
        assert_eq!(lines[1], "  Session-Id [M] = s1");
        assert_eq!(lines[2], "  Experimental-Result [M]:");
        assert_eq!(lines[3], "    Experimental-Result-Code [M] = 5001");
        assert_eq!(m.key().as_deref(), Some("dia:s1"));
    }

    /// An OPTIONS request with Call-ID `id`, as UDP from `src` to `dst`.
    fn options_frame(src: &str, dst: &str, id: &str) -> Vec<u8> {
        let text = format!("OPTIONS sip:x SIP/2.0\r\nCall-ID: {id}\r\nContent-Length: 0\r\n\r\n");
        crate::capture_fixtures::udp_v4(src, dst, text.as_bytes())
    }

    #[test]
    fn one_capture_loads_without_a_merge() {
        use crate::capture_fixtures::pcap_bytes;
        let cap = pcap_bytes(
            1,
            &[(1.0, options_frame("10.0.0.1:5060", "10.0.0.2:5060", "a"))],
        );
        let settings = DecodeSettings::default();
        let (decoded, report) = load_captures(
            std::slice::from_ref(&cap),
            &settings,
            &MergeOptions::default(),
        )
        .unwrap();
        assert_eq!(report, None);
        assert_eq!(
            decoded.messages,
            load_capture(&cap, &settings).unwrap().messages
        );
    }

    #[test]
    fn a_pcap_and_a_pcapng_keep_separate_sources() {
        use crate::capture_fixtures::{pcap_bytes, pcapng_bytes_multi};
        let shared = options_frame("10.0.0.1:5060", "10.0.0.2:5060", "shared");
        let pcap = pcap_bytes(
            1,
            &[
                (1.0, shared.clone()),
                (2.0, options_frame("10.0.0.1:5060", "10.0.0.2:5060", "a")),
            ],
        );
        let pcapng = pcapng_bytes_multi(
            &[1],
            &[
                (0, 1.01, shared),
                (0, 3.0, options_frame("10.0.0.3:5060", "10.0.0.2:5060", "b")),
            ],
        );
        let (decoded, report) = load_captures(
            &[pcap, pcapng],
            &DecodeSettings::default(),
            &MergeOptions::default(),
        )
        .unwrap();
        let report = report.unwrap();
        assert_eq!(report.per_source, vec![2, 2]);
        assert_eq!(report.duplicates, 1);
        let sources: Vec<(Option<String>, u16)> = decoded
            .messages
            .iter()
            .map(|m| (m.key(), m.source))
            .collect();
        assert_eq!(
            sources,
            vec![
                (Some("sip:shared".to_string()), 0),
                (Some("sip:a".to_string()), 0),
                (Some("sip:b".to_string()), 1),
            ]
        );
        let ids: Vec<usize> = decoded.messages.iter().map(|m| m.id).collect();
        assert_eq!(ids, vec![0, 1, 2]);
        assert_eq!(decoded.stats.packets, 4);
        assert_eq!(decoded.stats.messages, 3);
    }

    /// Cleanup options for a single capture: the defaults with a host name,
    /// so the capture is split and merged.
    fn cleanup_opts() -> MergeOptions {
        MergeOptions {
            captured_on: vec!["node".to_string()],
            ..MergeOptions::default()
        }
    }

    /// `frame` (Ethernet/IPv4) with its IPv4 identification set to `id`.
    fn with_ip_id(mut frame: Vec<u8>, id: u16) -> Vec<u8> {
        const IP_ID_OFFSET: usize = 14 + 4;
        frame[IP_ID_OFFSET..IP_ID_OFFSET + 2].copy_from_slice(&id.to_be_bytes());
        frame
    }

    #[test]
    fn same_node_sll2_copies_are_two_capture_points_and_one_message() {
        use crate::capture_fixtures::{ip_only, pcapng_bytes, sll2_wrap};
        let ip = ip_only(&options_frame("10.0.0.1:5060", "10.0.0.2:7060", "n"));
        let with_type = |pkt_type| {
            let mut data = sll2_wrap(&ip);
            data[10] = pkt_type;
            data
        };
        const OUTGOING: u8 = 4;
        const HOST: u8 = 0;
        let cap = pcapng_bytes(
            276,
            &[(1.0, with_type(OUTGOING)), (1.0005, with_type(HOST))],
        );
        let settings = DecodeSettings::default();
        let plain = load_capture(&cap, &settings).unwrap();
        assert_eq!(split_capture(plain.messages).len(), 2);
        let (merged, report) =
            load_captures(std::slice::from_ref(&cap), &settings, &cleanup_opts()).unwrap();
        assert_eq!(merged.messages.len(), 1);
        assert_eq!(report.unwrap().duplicates, 1);
    }

    #[test]
    fn one_lane_copies_with_equal_ip_id_are_duplicates() {
        use crate::capture_fixtures::pcap_bytes;
        let frame = options_frame("10.0.0.1:5060", "10.0.0.2:5060", "c");
        let load = |first: u16, second: u16| {
            let cap = pcap_bytes(
                1,
                &[
                    (1.0, with_ip_id(frame.clone(), first)),
                    (1.001, with_ip_id(frame.clone(), second)),
                ],
            );
            let captures = std::slice::from_ref(&cap);
            let (merged, report) =
                load_captures(captures, &DecodeSettings::default(), &cleanup_opts()).unwrap();
            (merged.messages.len(), report.unwrap().duplicates)
        };
        assert_eq!(load(0x4242, 0x4242), (1, 1));
        assert_eq!(load(0x4242, 0x4243), (2, 0));
        assert_eq!(load(0, 0), (2, 0));
    }

    #[test]
    fn one_capture_with_options_is_merged_by_interface() {
        use crate::capture_fixtures::pcapng_bytes_multi;
        let frame = options_frame("10.0.0.1:5060", "10.0.0.2:5060", "twice");
        let cap = pcapng_bytes_multi(&[1, 1], &[(0, 1.0, frame.clone()), (1, 1.01, frame)]);
        let settings = DecodeSettings::default();
        let captures = std::slice::from_ref(&cap);
        let (plain, report) = load_captures(captures, &settings, &MergeOptions::default()).unwrap();
        assert_eq!(report, None);
        assert_eq!(plain.messages.len(), 2);
        let opts = MergeOptions {
            captured_on: vec!["ingress".to_string()],
            ..MergeOptions::default()
        };
        let (merged, report) = load_captures(captures, &settings, &opts).unwrap();
        let report = report.unwrap();
        assert_eq!(report.per_source, vec![1, 1]);
        assert_eq!(report.duplicates, 1);
        assert_eq!(merged.messages.len(), 1);
        assert_eq!(merged.stats.messages, 1);
        assert_eq!(merged.stats.packets, 2);
    }
}
