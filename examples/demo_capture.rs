//! Writes the synthetic capture the README demo is recorded on.
//!
//! `cargo run --release --example demo_capture -- OUT.pcap` writes a classic
//! pcap holding:
//!
//! - DNS answers that name every host, so the ladder lanes show names;
//! - a call through relay, a B2BUA whose outgoing leg has the Call-ID
//!   `b2b-<incoming Call-ID>`, which the `embed` rule in
//!   `docs/call-id-rules.md` groups with the incoming leg;
//! - a Diameter credit control session (RFC 4006) for that call;
//! - a MESSAGE;
//! - a call that ends in 486 Busy Here.
//!
//! Addresses come from the RFC 5737 documentation ranges, names are under
//! example.com and numbers are in the fictional +1 555 0100 to 0199 range.

use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::ExitCode;

/// Exit status when the file cannot be written.
const EXIT_WRITE: u8 = 1;
/// Exit status when no output path is given.
const EXIT_USAGE: u8 = 2;
const USAGE: &str = "usage: demo_capture OUT.pcap";

/// Seconds since the epoch of the first packet: 2026-03-12 10:15:00 UTC.
const CAPTURE_START: f64 = 1_773_310_500.0;

// Link, network and transport layers.
const MAC_SRC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const MAC_DST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPV4_VERSION_IHL: u8 = 0x45;
const IPV4_HEADER_LEN: usize = 20;
const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const TTL: u8 = 64;
const UDP_HEADER_LEN: usize = 8;
/// Data offset of a TCP header without options: five 32-bit words, in the
/// high nibble.
const TCP_DATA_OFFSET: u8 = 5 << 4;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_WINDOW: u16 = 65535;
/// Time between the packets of the TCP handshake.
const TCP_HANDSHAKE_STEP: f64 = 0.0004;

// Classic pcap file header.
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const PCAP_SNAPLEN: u32 = 65535;
const LINKTYPE_ETHERNET: u32 = 1;
const MICROS_PER_SECOND: u64 = 1_000_000;

// DNS (RFC 1035, RFC 2782).
const DNS_PORT: u16 = 53;
/// First port DNS queries are sent from; the host's last octet is added.
const DNS_CLIENT_PORT_BASE: u16 = 50_000;
const DNS_FLAGS_QUERY: u16 = 0x0100;
const DNS_FLAGS_RESPONSE: u16 = 0x8180;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_SRV: u16 = 33;
const DNS_CLASS_IN: u16 = 1;
const DNS_TTL_SECONDS: u32 = 300;
const SRV_PRIORITY: u16 = 10;
const SRV_WEIGHT: u16 = 50;
/// Time a resolver takes to answer.
const DNS_ANSWER_DELAY: f64 = 0.003;

// SIP (RFC 3261).
const SIP_PORT: u16 = 5060;
const MAX_FORWARDS: usize = 70;
const ALLOW: &str = "INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE";
const PHONE_AGENT: &str = "softphone/2.4";
const RELAY_AGENT: &str = "relay/1.0";
const GATE_AGENT: &str = "gate/5.2";

// Diameter (RFC 6733, RFC 4006).
const DIAMETER_PORT: u16 = 3868;
const DIAMETER_VERSION: u8 = 1;
const DIAMETER_HEADER_LEN: usize = 20;
const DIAMETER_FLAG_REQUEST: u8 = 0x80;
const DIAMETER_FLAG_PROXIABLE: u8 = 0x40;
const AVP_FLAG_MANDATORY: u8 = 0x40;
const AVP_HEADER_LEN: usize = 8;
const AVP_ALIGNMENT: usize = 4;
const CMD_CREDIT_CONTROL: u32 = 272;
const APP_CREDIT_CONTROL: u32 = 4;
const AVP_AUTH_APPLICATION_ID: u32 = 258;
const AVP_SESSION_ID: u32 = 263;
const AVP_ORIGIN_HOST: u32 = 264;
const AVP_RESULT_CODE: u32 = 268;
const AVP_DESTINATION_REALM: u32 = 283;
const AVP_ORIGIN_REALM: u32 = 296;
const AVP_CC_REQUEST_NUMBER: u32 = 415;
const AVP_CC_REQUEST_TYPE: u32 = 416;
const AVP_CC_TIME: u32 = 420;
const AVP_GRANTED_SERVICE_UNIT: u32 = 431;
const AVP_REQUESTED_SERVICE_UNIT: u32 = 437;
const AVP_SUBSCRIPTION_ID: u32 = 443;
const AVP_SUBSCRIPTION_ID_DATA: u32 = 444;
const AVP_USED_SERVICE_UNIT: u32 = 446;
const AVP_SUBSCRIPTION_ID_TYPE: u32 = 450;
const AVP_SERVICE_CONTEXT_ID: u32 = 461;
const CC_REQUEST_INITIAL: u32 = 1;
const CC_REQUEST_TERMINATION: u32 = 3;
const SUBSCRIPTION_ID_E164: u32 = 0;
const RESULT_SUCCESS: u32 = 2001;
const SERVICE_CONTEXT: &str = "voice@example.com";
const REALM: &str = "a.example.com";
const BILLING_SESSION: &str = "relay.a.example.com;1773310509;1";
const RELAY_DIAMETER_PORT: u16 = 41870;
const GRANTED_SECONDS: u32 = 600;
const USED_SECONDS: u32 = 18;

/// A host of the demo network.
#[derive(Debug, Clone, Copy)]
struct Host {
    name: &'static str,
    ip: Ipv4Addr,
}

const fn host(name: &'static str, [a, b, c, d]: [u8; 4]) -> Host {
    Host {
        name,
        ip: Ipv4Addr::new(a, b, c, d),
    }
}

const PHONE_A: Host = host("phone-a.a.example.com", [192, 0, 2, 10]);
const PHONE_C: Host = host("phone-c.a.example.com", [192, 0, 2, 11]);
const RELAY: Host = host("relay.a.example.com", [192, 0, 2, 20]);
const EDGE: Host = host("edge.a.example.com", [192, 0, 2, 30]);
const RESOLVER: Host = host("ns.a.example.com", [192, 0, 2, 53]);
const BILLING: Host = host("billing.a.example.com", [192, 0, 2, 60]);
const PEER: Host = host("peer.b.example.com", [198, 51, 100, 40]);
const GATE: Host = host("gate.c.example.com", [203, 0, 113, 50]);

impl Host {
    /// The host's SIP address.
    fn sip(self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, SIP_PORT)
    }

    /// The address the host sends DNS queries from.
    fn dns_client(self) -> SocketAddrV4 {
        let port = DNS_CLIENT_PORT_BASE + u16::from(self.ip.octets()[3]);
        SocketAddrV4::new(self.ip, port)
    }
}

/// `value` as a 16-bit length field.
fn len16(value: usize) -> [u8; 2] {
    u16::try_from(value)
        .expect("length fits 16 bits")
        .to_be_bytes()
}

/// `value` as the 24-bit length field of Diameter.
fn len24(value: usize) -> [u8; 3] {
    let [_, a, b, c] = u32::try_from(value).expect("length fits").to_be_bytes();
    [a, b, c]
}

/// The Internet checksum (RFC 1071) of `bytes`.
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The checksum of a UDP or TCP `segment`, which also covers the IPv4
/// pseudo header (RFC 768, RFC 793).
fn transport_checksum(src: SocketAddrV4, dst: SocketAddrV4, protocol: u8, segment: &[u8]) -> u16 {
    let mut covered = Vec::with_capacity(12 + segment.len());
    covered.extend_from_slice(&src.ip().octets());
    covered.extend_from_slice(&dst.ip().octets());
    covered.extend_from_slice(&[0, protocol]);
    covered.extend_from_slice(&len16(segment.len()));
    covered.extend_from_slice(segment);
    internet_checksum(&covered)
}

/// One IPv4 packet waiting to be written.
#[derive(Debug)]
struct Packet {
    ts: f64,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    segment: Vec<u8>,
}

impl Packet {
    /// The packet in an Ethernet frame, with `ident` as its IPv4
    /// identification.
    fn frame(&self, ident: u16) -> Vec<u8> {
        let mut ip = vec![IPV4_VERSION_IHL, 0];
        ip.extend_from_slice(&len16(IPV4_HEADER_LEN + self.segment.len()));
        ip.extend_from_slice(&ident.to_be_bytes());
        ip.extend_from_slice(&IPV4_DONT_FRAGMENT.to_be_bytes());
        ip.extend_from_slice(&[TTL, self.protocol, 0, 0]);
        ip.extend_from_slice(&self.src.octets());
        ip.extend_from_slice(&self.dst.octets());
        let checksum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());

        let mut frame = [MAC_DST, MAC_SRC].concat();
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&self.segment);
        frame
    }
}

/// The packets of the capture, in any order until written.
#[derive(Debug, Default)]
struct Capture {
    packets: Vec<Packet>,
}

impl Capture {
    /// Adds an IPv4 packet carrying `segment`, sent `offset` seconds into
    /// the capture.
    fn push(
        &mut self,
        offset: f64,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        protocol: u8,
        segment: Vec<u8>,
    ) {
        self.packets.push(Packet {
            ts: CAPTURE_START + offset,
            src: *src.ip(),
            dst: *dst.ip(),
            protocol,
            segment,
        });
    }

    /// Adds a UDP datagram sent `offset` seconds into the capture.
    fn udp(&mut self, offset: f64, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        let mut segment = Vec::with_capacity(UDP_HEADER_LEN + payload.len());
        segment.extend_from_slice(&src.port().to_be_bytes());
        segment.extend_from_slice(&dst.port().to_be_bytes());
        segment.extend_from_slice(&len16(UDP_HEADER_LEN + payload.len()));
        segment.extend_from_slice(&[0, 0]);
        segment.extend_from_slice(payload);
        let checksum = transport_checksum(src, dst, IP_PROTO_UDP, &segment);
        segment[6..8].copy_from_slice(&checksum.to_be_bytes());
        self.push(offset, src, dst, IP_PROTO_UDP, segment);
    }

    /// Adds a TCP segment sent `offset` seconds into the capture.
    fn tcp(
        &mut self,
        offset: f64,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        header: TcpHeader,
        payload: &[u8],
    ) {
        let mut segment = Vec::new();
        segment.extend_from_slice(&src.port().to_be_bytes());
        segment.extend_from_slice(&dst.port().to_be_bytes());
        segment.extend_from_slice(&header.seq.to_be_bytes());
        segment.extend_from_slice(&header.ack.to_be_bytes());
        segment.extend_from_slice(&[TCP_DATA_OFFSET, header.flags]);
        segment.extend_from_slice(&TCP_WINDOW.to_be_bytes());
        segment.extend_from_slice(&[0, 0, 0, 0]);
        segment.extend_from_slice(payload);
        let checksum = transport_checksum(src, dst, IP_PROTO_TCP, &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        self.push(offset, src, dst, IP_PROTO_TCP, segment);
    }

    /// Adds SIP messages over UDP, each sent its offset after `start`.
    fn sip(&mut self, start: f64, messages: Vec<(f64, SipMessage)>) {
        for (offset, message) in messages {
            self.udp(start + offset, message.src, message.dst, &message.bytes);
        }
    }

    /// Adds the query of `lookup` from `client` at `offset` and the
    /// resolver's answer a moment later.
    fn resolve(&mut self, offset: f64, client: Host, lookup: &Lookup) {
        let client = client.dns_client();
        let server = SocketAddrV4::new(RESOLVER.ip, DNS_PORT);
        self.udp(offset, client, server, &lookup.message(false));
        let answered = offset + DNS_ANSWER_DELAY;
        self.udp(answered, server, client, &lookup.message(true));
    }

    /// The capture as a classic little-endian pcap with microsecond
    /// timestamps, packets in time order.
    fn pcap_bytes(mut self) -> Vec<u8> {
        self.packets.sort_by(|a, b| a.ts.total_cmp(&b.ts));
        let mut out = Vec::new();
        out.extend_from_slice(&PCAP_MAGIC.to_le_bytes());
        out.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        out.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&PCAP_SNAPLEN.to_le_bytes());
        out.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
        for (ident, packet) in (1u16..).zip(&self.packets) {
            let frame = packet.frame(ident);
            let micros = (packet.ts * MICROS_PER_SECOND as f64).round() as u64;
            let seconds = u32::try_from(micros / MICROS_PER_SECOND).expect("time fits");
            let fraction = u32::try_from(micros % MICROS_PER_SECOND).expect("micros fit");
            let len = u32::try_from(frame.len()).expect("frame fits");
            for field in [seconds, fraction, len, len] {
                out.extend_from_slice(&field.to_le_bytes());
            }
            out.extend_from_slice(&frame);
        }
        out
    }
}

/// The numbers of a TCP segment header.
#[derive(Debug, Clone, Copy)]
struct TcpHeader {
    seq: u32,
    ack: u32,
    flags: u8,
}

/// One TCP connection and the next sequence number of each side.
#[derive(Debug)]
struct TcpConnection {
    client: SocketAddrV4,
    server: SocketAddrV4,
    client_seq: u32,
    server_seq: u32,
}

impl TcpConnection {
    /// Opens a connection with the three-way handshake at `offset`.
    fn open(
        capture: &mut Capture,
        offset: f64,
        client: SocketAddrV4,
        server: SocketAddrV4,
    ) -> Self {
        let (client_isn, server_isn) = (0x3c1a_0000, 0x7e52_0000);
        let (client_seq, server_seq) = (client_isn + 1, server_isn + 1);
        let syn = TcpHeader {
            seq: client_isn,
            ack: 0,
            flags: TCP_SYN,
        };
        let syn_ack = TcpHeader {
            seq: server_isn,
            ack: client_seq,
            flags: TCP_SYN | TCP_ACK,
        };
        let ack = TcpHeader {
            seq: client_seq,
            ack: server_seq,
            flags: TCP_ACK,
        };
        capture.tcp(offset, client, server, syn, &[]);
        capture.tcp(offset + TCP_HANDSHAKE_STEP, server, client, syn_ack, &[]);
        capture.tcp(offset + 2.0 * TCP_HANDSHAKE_STEP, client, server, ack, &[]);
        TcpConnection {
            client,
            server,
            client_seq,
            server_seq,
        }
    }

    /// Sends `payload` from the client at `offset`.
    fn client_sends(&mut self, capture: &mut Capture, offset: f64, payload: &[u8]) {
        let header = TcpHeader {
            seq: self.client_seq,
            ack: self.server_seq,
            flags: TCP_PSH | TCP_ACK,
        };
        capture.tcp(offset, self.client, self.server, header, payload);
        self.client_seq += u32::try_from(payload.len()).expect("payload fits");
    }

    /// Sends `payload` from the server at `offset`.
    fn server_sends(&mut self, capture: &mut Capture, offset: f64, payload: &[u8]) {
        let header = TcpHeader {
            seq: self.server_seq,
            ack: self.client_seq,
            flags: TCP_PSH | TCP_ACK,
        };
        capture.tcp(offset, self.server, self.client, header, payload);
        self.server_seq += u32::try_from(payload.len()).expect("payload fits");
    }
}

/// A DNS name in wire format, without compression.
fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).expect("label fits"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The `in-addr.arpa` name of `ip`.
fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// One resource record of a DNS answer.
#[derive(Debug)]
struct Record {
    owner: String,
    rtype: u16,
    rdata: Vec<u8>,
}

impl Record {
    /// An A record naming `host`.
    fn a(host: Host) -> Record {
        let rdata = host.ip.octets().to_vec();
        Record {
            owner: host.name.to_string(),
            rtype: DNS_TYPE_A,
            rdata,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = dns_name(&self.owner);
        out.extend_from_slice(&self.rtype.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&DNS_TTL_SECONDS.to_be_bytes());
        out.extend_from_slice(&len16(self.rdata.len()));
        out.extend_from_slice(&self.rdata);
        out
    }
}

/// One DNS question and what the resolver answers to it.
#[derive(Debug)]
struct Lookup {
    id: u16,
    name: String,
    qtype: u16,
    answers: Vec<Record>,
    additional: Vec<Record>,
}

impl Lookup {
    /// The A lookup of `host`.
    fn a(id: u16, host: Host) -> Lookup {
        let name = host.name.to_string();
        let answers = vec![Record::a(host)];
        Lookup {
            id,
            name,
            qtype: DNS_TYPE_A,
            answers,
            additional: Vec::new(),
        }
    }

    /// The reverse lookup of `host`'s address.
    fn ptr(id: u16, host: Host) -> Lookup {
        let name = reverse_name(host.ip);
        let answer = Record {
            owner: name.clone(),
            rtype: DNS_TYPE_PTR,
            rdata: dns_name(host.name),
        };
        Lookup {
            id,
            name,
            qtype: DNS_TYPE_PTR,
            answers: vec![answer],
            additional: Vec::new(),
        }
    }

    /// The SRV lookup of SIP over UDP in `domain`, served by `host`, whose
    /// address comes in the additional section (RFC 3263).
    fn sip_srv(id: u16, domain: &str, host: Host) -> Lookup {
        let name = format!("_sip._udp.{domain}");
        let mut rdata = Vec::new();
        for field in [SRV_PRIORITY, SRV_WEIGHT, SIP_PORT] {
            rdata.extend_from_slice(&field.to_be_bytes());
        }
        rdata.extend_from_slice(&dns_name(host.name));
        let answer = Record {
            owner: name.clone(),
            rtype: DNS_TYPE_SRV,
            rdata,
        };
        let additional = vec![Record::a(host)];
        Lookup {
            id,
            name,
            qtype: DNS_TYPE_SRV,
            answers: vec![answer],
            additional,
        }
    }

    /// The query (`response` false) or the answer as a DNS message.
    fn message(&self, response: bool) -> Vec<u8> {
        let (flags, answers, additional): (u16, &[Record], &[Record]) = if response {
            (DNS_FLAGS_RESPONSE, &self.answers, &self.additional)
        } else {
            (DNS_FLAGS_QUERY, &[], &[])
        };
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&len16(1));
        out.extend_from_slice(&len16(answers.len()));
        out.extend_from_slice(&len16(0));
        out.extend_from_slice(&len16(additional.len()));
        out.extend_from_slice(&dns_name(&self.name));
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        for record in answers.iter().chain(additional) {
            out.extend_from_slice(&record.bytes());
        }
        out
    }
}

/// A SIP message and the addresses it travels between.
#[derive(Debug)]
struct SipMessage {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    bytes: Vec<u8>,
}

/// A message body and its content type.
#[derive(Debug)]
struct Body {
    content_type: &'static str,
    text: String,
}

/// An SDP offer or answer for one audio stream (RFC 4566).
fn sdp(session: u32, ip: Ipv4Addr, port: u16) -> Body {
    let text = format!(
        "v=0\r\n\
         o=- {session} 1 IN IP4 {ip}\r\n\
         s=-\r\n\
         c=IN IP4 {ip}\r\n\
         t=0 0\r\n\
         m=audio {port} RTP/AVP 0 8 101\r\n\
         a=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\n\
         a=fmtp:101 0-15\r\n\
         a=sendrecv\r\n"
    );
    Body {
        content_type: "application/sdp",
        text,
    }
}

/// A start line, headers and an optional body as SIP bytes, with
/// Content-Length added.
fn sip_bytes(start: &str, headers: &[String], body: Option<&Body>) -> Vec<u8> {
    let mut out = format!("{start}\r\n");
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    match body {
        Some(body) => {
            out.push_str(&format!("Content-Type: {}\r\n", body.content_type));
            out.push_str(&format!("Content-Length: {}\r\n\r\n", body.text.len()));
            out.push_str(&body.text);
        }
        None => out.push_str("Content-Length: 0\r\n\r\n"),
    }
    out.into_bytes()
}

/// What a request is to its dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    /// Starts a dialog or stands alone, such as INVITE or MESSAGE.
    Initial,
    /// Sent inside an established dialog, such as BYE or the ACK for 2xx.
    InDialog,
    /// The ACK for an error response: hop by hop, with one Via.
    AckForError,
}

/// One SIP transaction: method, CSeq number and the seed of its branches.
#[derive(Debug, Clone, Copy)]
struct Transaction {
    method: &'static str,
    cseq: u32,
    branch: &'static str,
}

const fn transaction(method: &'static str, cseq: u32, branch: &'static str) -> Transaction {
    Transaction {
        method,
        cseq,
        branch,
    }
}

/// One SIP dialog along its path: the UAC first, the UAS last and at most
/// one proxy between them. Hop `n` joins `path[n]` and `path[n + 1]`.
#[derive(Debug)]
struct Leg {
    call_id: &'static str,
    path: Vec<Host>,
    /// From value with its tag.
    from: String,
    /// To value without a tag.
    to: String,
    to_tag: &'static str,
    request_uri: String,
    caller_contact: String,
    callee_contact: String,
    caller_agent: &'static str,
    callee_agent: &'static str,
    /// Whether the proxy stays on the path with Record-Route.
    record_route: bool,
}

impl Leg {
    fn has_proxy(&self) -> bool {
        self.path.len() > 2
    }

    /// The Route or Record-Route value naming the proxy.
    fn proxy_route(&self) -> String {
        format!("<sip:{};lr>", self.path[1].name)
    }

    /// Via headers of `tx` on `hop`, top first. `only_top` keeps just the
    /// sender's own Via, as a hop by hop ACK does.
    fn vias(&self, hop: usize, tx: Transaction, only_top: bool) -> Vec<String> {
        let first = if only_top { hop } else { 0 };
        let via = |n: usize| {
            let sender = self.path[n].sip();
            format!("Via: SIP/2.0/UDP {sender};branch=z9hG4bK{}{n}", tx.branch)
        };
        (first..=hop).rev().map(via).collect()
    }

    /// The request of `tx` as it crosses `hop`.
    fn request(
        &self,
        hop: usize,
        tx: Transaction,
        kind: RequestKind,
        body: Option<&Body>,
    ) -> SipMessage {
        let uri = match kind {
            RequestKind::InDialog => &self.callee_contact,
            RequestKind::Initial | RequestKind::AckForError => &self.request_uri,
        };
        let mut headers = self.vias(hop, tx, kind == RequestKind::AckForError);
        let max_forwards = match kind {
            RequestKind::AckForError => MAX_FORWARDS,
            RequestKind::Initial | RequestKind::InDialog => MAX_FORWARDS - hop,
        };
        headers.push(format!("Max-Forwards: {max_forwards}"));
        if hop == 0 && self.has_proxy() {
            headers.push(format!("Route: {}", self.proxy_route()));
        }
        if kind == RequestKind::Initial && self.record_route && hop > 0 {
            headers.push(format!("Record-Route: {}", self.proxy_route()));
        }
        headers.push(format!("From: {}", self.from));
        match kind {
            RequestKind::Initial => headers.push(format!("To: {}", self.to)),
            RequestKind::InDialog | RequestKind::AckForError => {
                headers.push(format!("To: {};tag={}", self.to, self.to_tag));
            }
        }
        headers.push(format!("Call-ID: {}", self.call_id));
        headers.push(format!("CSeq: {} {}", tx.cseq, tx.method));
        if kind == RequestKind::Initial && tx.method == "INVITE" {
            headers.push(format!("Contact: <{}>", self.caller_contact));
            headers.push(format!("Allow: {ALLOW}"));
        }
        headers.push(format!("User-Agent: {}", self.caller_agent));
        let start = format!("{} {uri} SIP/2.0", tx.method);
        SipMessage {
            src: self.path[hop].sip(),
            dst: self.path[hop + 1].sip(),
            bytes: sip_bytes(&start, &headers, body),
        }
    }

    /// The response `status` to `tx` as it crosses `hop` back towards the
    /// UAC.
    fn response(
        &self,
        hop: usize,
        tx: Transaction,
        status: &str,
        body: Option<&Body>,
    ) -> SipMessage {
        let trying = status.starts_with("100");
        let forms_dialog =
            tx.method == "INVITE" && (status.starts_with("18") || status.starts_with('2'));
        let mut headers = self.vias(hop, tx, false);
        if forms_dialog && self.record_route && self.has_proxy() {
            headers.push(format!("Record-Route: {}", self.proxy_route()));
        }
        headers.push(format!("From: {}", self.from));
        if trying {
            headers.push(format!("To: {}", self.to));
        } else {
            headers.push(format!("To: {};tag={}", self.to, self.to_tag));
        }
        headers.push(format!("Call-ID: {}", self.call_id));
        headers.push(format!("CSeq: {} {}", tx.cseq, tx.method));
        if forms_dialog {
            headers.push(format!("Contact: <{}>", self.callee_contact));
        }
        if !trying {
            headers.push(format!("Server: {}", self.callee_agent));
        }
        SipMessage {
            src: self.path[hop + 1].sip(),
            dst: self.path[hop].sip(),
            bytes: sip_bytes(&format!("SIP/2.0 {status}"), &headers, body),
        }
    }
}

/// A Diameter AVP with the M flag, padded to four bytes (RFC 6733
/// section 4.1).
fn avp(code: u32, data: &[u8]) -> Vec<u8> {
    let mut out = code.to_be_bytes().to_vec();
    out.push(AVP_FLAG_MANDATORY);
    out.extend_from_slice(&len24(AVP_HEADER_LEN + data.len()));
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(AVP_ALIGNMENT), 0);
    out
}

fn avp_u32(code: u32, value: u32) -> Vec<u8> {
    avp(code, &value.to_be_bytes())
}

fn avp_text(code: u32, text: &str) -> Vec<u8> {
    avp(code, text.as_bytes())
}

fn avp_grouped(code: u32, members: &[Vec<u8>]) -> Vec<u8> {
    avp(code, &members.concat())
}

/// A message of the credit control application (RFC 6733 section 3);
/// `ids` are the hop-by-hop and end-to-end identifiers.
fn credit_control_message(request: bool, ids: (u32, u32), avps: &[Vec<u8>]) -> Vec<u8> {
    let body = avps.concat();
    let flags = if request {
        DIAMETER_FLAG_REQUEST | DIAMETER_FLAG_PROXIABLE
    } else {
        DIAMETER_FLAG_PROXIABLE
    };
    let mut out = vec![DIAMETER_VERSION];
    out.extend_from_slice(&len24(DIAMETER_HEADER_LEN + body.len()));
    out.push(flags);
    out.extend_from_slice(&CMD_CREDIT_CONTROL.to_be_bytes()[1..]);
    out.extend_from_slice(&APP_CREDIT_CONTROL.to_be_bytes());
    out.extend_from_slice(&ids.0.to_be_bytes());
    out.extend_from_slice(&ids.1.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// A Credit-Control-Request from relay (RFC 4006 section 3.1).
fn credit_control_request(request_type: u32, number: u32, ids: (u32, u32)) -> Vec<u8> {
    let units = if request_type == CC_REQUEST_INITIAL {
        avp_grouped(AVP_REQUESTED_SERVICE_UNIT, &[avp_u32(AVP_CC_TIME, 0)])
    } else {
        avp_grouped(AVP_USED_SERVICE_UNIT, &[avp_u32(AVP_CC_TIME, USED_SECONDS)])
    };
    let subscription = [
        avp_u32(AVP_SUBSCRIPTION_ID_TYPE, SUBSCRIPTION_ID_E164),
        avp_text(AVP_SUBSCRIPTION_ID_DATA, "15550101"),
    ];
    let avps = [
        avp_text(AVP_SESSION_ID, BILLING_SESSION),
        avp_text(AVP_ORIGIN_HOST, RELAY.name),
        avp_text(AVP_ORIGIN_REALM, REALM),
        avp_text(AVP_DESTINATION_REALM, REALM),
        avp_u32(AVP_AUTH_APPLICATION_ID, APP_CREDIT_CONTROL),
        avp_text(AVP_SERVICE_CONTEXT_ID, SERVICE_CONTEXT),
        avp_u32(AVP_CC_REQUEST_TYPE, request_type),
        avp_u32(AVP_CC_REQUEST_NUMBER, number),
        avp_grouped(AVP_SUBSCRIPTION_ID, &subscription),
        units,
    ];
    credit_control_message(true, ids, &avps)
}

/// The Credit-Control-Answer from billing (RFC 4006 section 3.2).
fn credit_control_answer(request_type: u32, number: u32, ids: (u32, u32)) -> Vec<u8> {
    let mut avps = vec![
        avp_text(AVP_SESSION_ID, BILLING_SESSION),
        avp_u32(AVP_RESULT_CODE, RESULT_SUCCESS),
        avp_text(AVP_ORIGIN_HOST, BILLING.name),
        avp_text(AVP_ORIGIN_REALM, REALM),
        avp_u32(AVP_AUTH_APPLICATION_ID, APP_CREDIT_CONTROL),
        avp_u32(AVP_CC_REQUEST_TYPE, request_type),
        avp_u32(AVP_CC_REQUEST_NUMBER, number),
    ];
    if request_type == CC_REQUEST_INITIAL {
        let granted = [avp_u32(AVP_CC_TIME, GRANTED_SECONDS)];
        avps.push(avp_grouped(AVP_GRANTED_SERVICE_UNIT, &granted));
    }
    credit_control_message(false, ids, &avps)
}

/// A MESSAGE from phone-c to phone-a through edge, sent at `t`.
fn message_call(capture: &mut Capture, t: f64) {
    let leg = Leg {
        call_id: "c25e8f03b71a4d96",
        path: vec![PHONE_C, EDGE, PHONE_A],
        from: "<sip:+15550103@a.example.com>;tag=61f0c2".to_string(),
        to: "<sip:+15550101@a.example.com>".to_string(),
        to_tag: "9b3e7a",
        request_uri: "sip:+15550101@a.example.com".to_string(),
        caller_contact: format!("sip:+15550103@{}", PHONE_C.sip()),
        callee_contact: format!("sip:+15550101@{}", PHONE_A.sip()),
        caller_agent: PHONE_AGENT,
        callee_agent: PHONE_AGENT,
        record_route: false,
    };
    let tx = transaction("MESSAGE", 1, "4c1d9e");
    let text = Body {
        content_type: "text/plain",
        text: "Running five minutes late.".to_string(),
    };
    let body = Some(&text);

    capture.resolve(t, PHONE_C, &Lookup::a(0x2b00, EDGE));
    capture.resolve(t + 0.012, EDGE, &Lookup::ptr(0x2b01, PHONE_C));
    capture.sip(
        t,
        vec![
            (0.010, leg.request(0, tx, RequestKind::Initial, body)),
            (0.018, leg.request(1, tx, RequestKind::Initial, body)),
            (0.045, leg.response(1, tx, "200 OK", None)),
            (0.047, leg.response(0, tx, "200 OK", None)),
        ],
    );
}

/// A call from phone-a to peer, sent at `t`. Relay is a B2BUA: it answers
/// phone-a's leg and calls peer on a second leg with the Call-ID
/// `b2b-<Call-ID>`, and asks billing for credit over Diameter.
fn relayed_call(capture: &mut Capture, t: f64) {
    use RequestKind::{InDialog, Initial};

    let incoming = Leg {
        call_id: "3f9a2c71e8d4b605",
        path: vec![PHONE_A, RELAY],
        from: "<sip:+15550101@a.example.com>;tag=8d21f0".to_string(),
        to: "<sip:+15550102@b.example.com>".to_string(),
        to_tag: "a95c13",
        request_uri: "sip:+15550102@b.example.com;user=phone".to_string(),
        caller_contact: format!("sip:+15550101@{}", PHONE_A.sip()),
        callee_contact: format!("sip:{}", RELAY.sip()),
        caller_agent: PHONE_AGENT,
        callee_agent: RELAY_AGENT,
        record_route: false,
    };
    let outgoing = Leg {
        call_id: "b2b-3f9a2c71e8d4b605",
        path: vec![RELAY, PEER],
        from: "<sip:+15550101@a.example.com>;tag=4b7e29".to_string(),
        to: "<sip:+15550102@b.example.com>".to_string(),
        to_tag: "e07d6a",
        request_uri: "sip:+15550102@b.example.com;user=phone".to_string(),
        caller_contact: format!("sip:{}", RELAY.sip()),
        callee_contact: format!("sip:+15550102@{}", PEER.sip()),
        caller_agent: RELAY_AGENT,
        callee_agent: PHONE_AGENT,
        record_route: false,
    };
    let (invite_in, invite_out) = (
        transaction("INVITE", 1, "7a20c4"),
        transaction("INVITE", 1, "e19b53"),
    );
    let (ack_in, ack_out) = (
        transaction("ACK", 1, "0d6f81"),
        transaction("ACK", 1, "5ac2e7"),
    );
    let (bye_in, bye_out) = (
        transaction("BYE", 2, "b84e10"),
        transaction("BYE", 2, "29d7fa"),
    );
    let offer_a = sdp(4021, PHONE_A.ip, 40_000);
    let offer_relay = sdp(7710, RELAY.ip, 30_000);
    let answer_peer = sdp(9135, PEER.ip, 42_000);
    let answer_relay = sdp(7711, RELAY.ip, 30_002);

    capture.resolve(t, PHONE_A, &Lookup::a(0x2b10, RELAY));
    capture.resolve(t + 0.013, RELAY, &Lookup::ptr(0x2b11, PHONE_A));
    capture.resolve(t + 0.017, RELAY, &Lookup::a(0x2b12, BILLING));
    capture.resolve(
        t + 0.031,
        RELAY,
        &Lookup::sip_srv(0x2b13, "b.example.com", PEER),
    );
    capture.sip(
        t,
        vec![
            (
                0.010,
                incoming.request(0, invite_in, Initial, Some(&offer_a)),
            ),
            (0.012, incoming.response(0, invite_in, "100 Trying", None)),
            (
                0.036,
                outgoing.request(0, invite_out, Initial, Some(&offer_relay)),
            ),
            (0.210, outgoing.response(0, invite_out, "180 Ringing", None)),
            (0.212, incoming.response(0, invite_in, "180 Ringing", None)),
            (
                3.400,
                outgoing.response(0, invite_out, "200 OK", Some(&answer_peer)),
            ),
            (
                3.402,
                incoming.response(0, invite_in, "200 OK", Some(&answer_relay)),
            ),
            (3.420, incoming.request(0, ack_in, InDialog, None)),
            (3.422, outgoing.request(0, ack_out, InDialog, None)),
            (21.500, incoming.request(0, bye_in, InDialog, None)),
            (21.502, outgoing.request(0, bye_out, InDialog, None)),
            (21.540, outgoing.response(0, bye_out, "200 OK", None)),
            (21.542, incoming.response(0, bye_in, "200 OK", None)),
        ],
    );

    let client = SocketAddrV4::new(RELAY.ip, RELAY_DIAMETER_PORT);
    let server = SocketAddrV4::new(BILLING.ip, DIAMETER_PORT);
    let mut diameter = TcpConnection::open(capture, t + 0.021, client, server);
    let (initial, last) = ((0x1a2b_0001, 0x5c3d_0001), (0x1a2b_0002, 0x5c3d_0002));
    let ccr_i = credit_control_request(CC_REQUEST_INITIAL, 0, initial);
    let cca_i = credit_control_answer(CC_REQUEST_INITIAL, 0, initial);
    let ccr_t = credit_control_request(CC_REQUEST_TERMINATION, 1, last);
    let cca_t = credit_control_answer(CC_REQUEST_TERMINATION, 1, last);
    diameter.client_sends(capture, t + 0.022, &ccr_i);
    diameter.server_sends(capture, t + 0.029, &cca_i);
    diameter.client_sends(capture, t + 21.550, &ccr_t);
    diameter.server_sends(capture, t + 21.556, &cca_t);
}

/// A call from phone-c through edge to a number behind gate, which is
/// busy, sent at `t`.
fn busy_call(capture: &mut Capture, t: f64) {
    use RequestKind::{AckForError, Initial};

    let leg = Leg {
        call_id: "71c0e4b29a5d3f88",
        path: vec![PHONE_C, EDGE, GATE],
        from: "<sip:+15550103@a.example.com>;tag=2f9c40".to_string(),
        to: "<sip:+15550150@c.example.com>".to_string(),
        to_tag: "d3a618",
        request_uri: "sip:+15550150@c.example.com;user=phone".to_string(),
        caller_contact: format!("sip:+15550103@{}", PHONE_C.sip()),
        callee_contact: format!("sip:{}", GATE.sip()),
        caller_agent: PHONE_AGENT,
        callee_agent: GATE_AGENT,
        record_route: true,
    };
    let invite = transaction("INVITE", 1, "c6e035");
    let ack = transaction("ACK", 1, "c6e035");
    let offer = sdp(5310, PHONE_C.ip, 40_100);

    capture.resolve(t, PHONE_C, &Lookup::a(0x2b20, EDGE));
    capture.resolve(
        t + 0.013,
        EDGE,
        &Lookup::sip_srv(0x2b21, "c.example.com", GATE),
    );
    capture.sip(
        t,
        vec![
            (0.010, leg.request(0, invite, Initial, Some(&offer))),
            (0.012, leg.response(0, invite, "100 Trying", None)),
            (0.020, leg.request(1, invite, Initial, Some(&offer))),
            (0.031, leg.response(1, invite, "100 Trying", None)),
            (0.640, leg.response(1, invite, "486 Busy Here", None)),
            (0.641, leg.request(1, ack, AckForError, None)),
            (0.643, leg.response(0, invite, "486 Busy Here", None)),
            (0.650, leg.request(0, ack, AckForError, None)),
        ],
    );
}

/// The whole demo capture as pcap bytes.
fn demo_capture() -> Vec<u8> {
    let mut capture = Capture::default();
    message_call(&mut capture, 2.0);
    relayed_call(&mut capture, 9.0);
    busy_call(&mut capture, 47.0);
    capture.pcap_bytes()
}

fn main() -> ExitCode {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    if let Err(e) = fs::write(&path, demo_capture()) {
        eprintln!("cannot write {}: {e}", path.to_string_lossy());
        return ExitCode::from(EXIT_WRITE);
    }
    println!("wrote {}", path.to_string_lossy());
    ExitCode::SUCCESS
}
