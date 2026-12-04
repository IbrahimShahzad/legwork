//! Message framing: classify segments by port and split TCP and SCTP byte
//! streams into whole SIP or Diameter messages.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;

use crate::net::{Origin, Segment, Transport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Sip,
    Diameter,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub origin: Origin,
    pub ts: f64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub transport: Transport,
    pub protocol: Protocol,
    pub bytes: Vec<u8>,
}

/// SIP headers larger than this without a blank line are treated as garbage.
const MAX_SIP_HEADER_LEN: usize = 64 * 1024;
/// Largest SIP body accepted from a Content-Length header.
const MAX_SIP_BODY_LEN: usize = 16 * 1024 * 1024;
/// Smallest valid Diameter message: the 20-byte header (RFC 6733 section 3).
const DIAMETER_HEADER_LEN: usize = 20;
const DIAMETER_VERSION: u8 = 1;
/// Command flags R, P, E, T occupy the high nibble; the low bits are reserved.
const DIAMETER_RESERVED_FLAGS: u8 = 0x0F;
/// Bytes needed to judge a header: version, length and flags.
const DIAMETER_PROBE_LEN: usize = 5;
/// Larger Diameter messages are treated as misframed data.
const MAX_DIAMETER_LEN: usize = 1024 * 1024;
const SIP_VERSION: &[u8] = b"SIP/2.0";
const HEADER_END: &[u8] = b"\r\n\r\n";

/// Reassembly state of one direction of a TCP or SCTP flow.
#[derive(Debug)]
struct Stream {
    protocol: Protocol,
    buf: Vec<u8>,
    next_seq: Option<u32>,
    /// Origin of the segment that put the first buffered byte in place.
    start_origin: Origin,
}

#[derive(Debug, Default)]
pub struct Framer {
    sip_ports: BTreeSet<u16>,
    diameter_ports: BTreeSet<u16>,
    detect: bool,
    streams: HashMap<(SocketAddr, SocketAddr), Stream>,
}

/// Result of trying to cut one message off the front of a buffer.
enum Cut {
    Message(usize),
    NeedMore,
    Invalid,
}

impl Framer {
    pub fn new(sip_ports: BTreeSet<u16>, diameter_ports: BTreeSet<u16>, detect: bool) -> Self {
        Self {
            sip_ports,
            diameter_ports,
            detect,
            streams: HashMap::new(),
        }
    }

    /// Feeds one segment and returns the messages it completes, in order.
    pub fn push(&mut self, mut s: Segment) -> Vec<Frame> {
        if s.payload.is_empty() {
            return Vec::new();
        }
        let key = (s.src, s.dst);
        let known = self.streams.get(&key).map(|st| st.protocol);
        let protocol = match known.filter(|_| s.transport != Transport::Udp) {
            Some(p) => p,
            None => match self.classify(&s) {
                Some(p) => p,
                None => return Vec::new(),
            },
        };
        if s.transport == Transport::Udp {
            if protocol == Protocol::Sip && is_sip_keepalive(&s.payload) {
                return Vec::new();
            }
            let bytes = std::mem::take(&mut s.payload);
            return vec![frame_of(&s, protocol, bytes)];
        }
        let stream = self.streams.entry(key).or_insert(Stream {
            protocol,
            buf: Vec::new(),
            next_seq: None,
            start_origin: s.origin,
        });
        stream.protocol = protocol;
        let data = match accept_payload(stream, &s) {
            Some(d) => d,
            None => return Vec::new(),
        };
        if stream.buf.is_empty() {
            stream.start_origin = s.origin;
        }
        stream.buf.extend_from_slice(data);
        let first_origin = stream.start_origin;
        let messages = drain_messages(stream);
        // A remainder left after cutting a message began in this segment;
        // with nothing cut, the buffer still starts where it did before.
        if !messages.is_empty() && !stream.buf.is_empty() {
            stream.start_origin = s.origin;
        }
        messages
            .into_iter()
            .enumerate()
            .map(|(i, bytes)| {
                let mut frame = frame_of(&s, protocol, bytes);
                if i == 0 {
                    frame.origin = first_origin;
                }
                frame
            })
            .collect()
    }

    /// Diameter if either port is a Diameter port, else SIP if either port is
    /// a SIP port, else (with detect on) a payload sniff.
    pub fn classify(&self, s: &Segment) -> Option<Protocol> {
        let ports = [s.src.port(), s.dst.port()];
        if ports.iter().any(|p| self.diameter_ports.contains(p)) {
            return Some(Protocol::Diameter);
        }
        if ports.iter().any(|p| self.sip_ports.contains(p)) {
            return Some(Protocol::Sip);
        }
        if !self.detect {
            return None;
        }
        sniff(&s.payload)
    }
}

/// A UDP keepalive on a SIP port: only CRLF bytes (RFC 5626 section 4.4.1
/// double CRLF ping and its single CRLF pong) or only zero bytes, as some
/// NAT keepalive implementations send. Neither is a message to parse.
fn is_sip_keepalive(payload: &[u8]) -> bool {
    payload.iter().all(|&b| b == b'\r' || b == b'\n') || payload.iter().all(|&b| b == 0)
}

fn frame_of(s: &Segment, protocol: Protocol, bytes: Vec<u8>) -> Frame {
    Frame {
        origin: s.origin,
        ts: s.ts,
        src: s.src,
        dst: s.dst,
        transport: s.transport,
        protocol,
        bytes,
    }
}

/// Applies the TCP retransmission and gap rules and returns the new bytes to
/// append. SCTP segments carry no sequence number and are always accepted.
fn accept_payload<'a>(stream: &mut Stream, s: &'a Segment) -> Option<&'a [u8]> {
    let Some(seq) = s.tcp_seq else {
        return Some(&s.payload);
    };
    let len = u32::try_from(s.payload.len()).ok()?;
    let end = seq.wrapping_add(len);
    let Some(next) = stream.next_seq else {
        stream.next_seq = Some(end);
        return Some(&s.payload);
    };
    // Signed distances in u32 wrapping arithmetic.
    if (end.wrapping_sub(next) as i32) <= 0 {
        return None;
    }
    let start_offset = seq.wrapping_sub(next) as i32;
    stream.next_seq = Some(end);
    if start_offset > 0 {
        stream.buf.clear();
        return Some(&s.payload);
    }
    let skip = usize::try_from(-i64::from(start_offset)).ok()?;
    s.payload.get(skip..)
}

fn drain_messages(stream: &mut Stream) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if stream.protocol == Protocol::Sip {
            let blanks = stream
                .buf
                .iter()
                .take_while(|b| **b == b'\r' || **b == b'\n')
                .count();
            stream.buf.drain(..blanks);
        }
        if stream.buf.is_empty() {
            break;
        }
        let cut = match stream.protocol {
            Protocol::Sip => cut_sip(&stream.buf),
            Protocol::Diameter => cut_diameter(&stream.buf),
        };
        match cut {
            Cut::Message(n) => out.push(stream.buf.drain(..n).collect()),
            Cut::NeedMore => break,
            Cut::Invalid if stream.protocol == Protocol::Diameter => {
                if !resync_diameter(&mut stream.buf) {
                    break;
                }
            }
            Cut::Invalid => {
                stream.buf.clear();
                break;
            }
        }
    }
    out
}

fn cut_sip(buf: &[u8]) -> Cut {
    let Some(header_end) = find(buf, HEADER_END) else {
        return if buf.len() > MAX_SIP_HEADER_LEN {
            Cut::Invalid
        } else {
            Cut::NeedMore
        };
    };
    let Some(body_len) = content_length(&buf[..header_end]) else {
        return Cut::Invalid;
    };
    let total = header_end + HEADER_END.len() + body_len;
    if buf.len() < total {
        Cut::NeedMore
    } else {
        Cut::Message(total)
    }
}

/// Plausible Diameter header at the start of `buf`: version 1, reserved
/// command flag bits clear, length within bounds. Needs at least 5 bytes.
fn diameter_header_len(buf: &[u8]) -> Option<usize> {
    let [version, l0, l1, l2, flags, ..] = *buf else {
        return None;
    };
    if version != DIAMETER_VERSION || flags & DIAMETER_RESERVED_FLAGS != 0 {
        return None;
    }
    let len = (usize::from(l0) << 16) | (usize::from(l1) << 8) | usize::from(l2);
    (DIAMETER_HEADER_LEN..=MAX_DIAMETER_LEN)
        .contains(&len)
        .then_some(len)
}

fn cut_diameter(buf: &[u8]) -> Cut {
    if buf.len() < DIAMETER_PROBE_LEN {
        return Cut::NeedMore;
    }
    match diameter_header_len(buf) {
        None => Cut::Invalid,
        Some(len) if buf.len() < len => Cut::NeedMore,
        Some(len) => Cut::Message(len),
    }
}

/// Drops bytes up to the next plausible Diameter header after the first
/// byte. With none in the buffer only the last 19 bytes are kept, since a
/// header may straddle segments. Returns whether a header was found.
fn resync_diameter(buf: &mut Vec<u8>) -> bool {
    let found = (1..buf.len()).find(|&i| diameter_header_len(&buf[i..]).is_some());
    match found {
        Some(i) => {
            buf.drain(..i);
            true
        }
        None => {
            let keep_from = buf.len().saturating_sub(DIAMETER_HEADER_LEN - 1);
            buf.drain(..keep_from);
            false
        }
    }
}

/// Reads Content-Length from a SIP header block (RFC 3261 section 20.14).
/// Names are case-insensitive and `l` is the compact form (section 7.3.3).
/// A missing header means 0; an unparsable or oversized value is `None`.
fn content_length(headers: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(headers);
    for line in text.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if !(name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("l")) {
            continue;
        }
        return value
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= MAX_SIP_BODY_LEN);
    }
    Some(0)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn sniff(payload: &[u8]) -> Option<Protocol> {
    if looks_like_sip(payload) {
        return Some(Protocol::Sip);
    }
    if looks_like_diameter(payload) {
        return Some(Protocol::Diameter);
    }
    None
}

/// A status line starting with `SIP/2.0 `, or a request line of the form
/// `Method URI SIP/2.0`.
fn looks_like_sip(payload: &[u8]) -> bool {
    if payload.starts_with(b"SIP/2.0 ") {
        return true;
    }
    let line_end = payload
        .iter()
        .position(|b| *b == b'\r' || *b == b'\n')
        .unwrap_or(payload.len());
    let line = &payload[..line_end];
    let mut parts = line.split(|b| *b == b' ');
    let (Some(method), Some(uri), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !method.is_empty()
        && method
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'-')
        && !uri.is_empty()
        && version == SIP_VERSION
}

/// Version byte 1 and a 3-byte length of at least 20 that fits the payload.
fn looks_like_diameter(payload: &[u8]) -> bool {
    if payload.len() < DIAMETER_HEADER_LEN || payload[0] != DIAMETER_VERSION {
        return false;
    }
    let len =
        (usize::from(payload[1]) << 16) | (usize::from(payload[2]) << 8) | usize::from(payload[3]);
    len >= DIAMETER_HEADER_LEN && len <= payload.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], port))
    }

    fn seg(transport: Transport, dst_port: u16, seq: Option<u32>, payload: &[u8]) -> Segment {
        Segment {
            origin: Origin::default(),
            ts: 1.0,
            src: addr(40000),
            dst: addr(dst_port),
            transport,
            tcp_seq: seq,
            payload: payload.to_vec(),
        }
    }

    fn framer(detect: bool) -> Framer {
        Framer::new(
            [5060u16, 6060].into_iter().collect(),
            [3868u16].into_iter().collect(),
            detect,
        )
    }

    fn sip_msg(body: &str) -> Vec<u8> {
        format!(
            "INVITE sip:a SIP/2.0\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn diameter_msg(len: usize) -> Vec<u8> {
        let mut m = vec![0u8; len];
        m[0] = 1;
        m[1..4].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
        m
    }

    #[test]
    fn tcp_message_origin_is_that_of_its_first_segment() {
        let mut f = framer(false);
        let msg = sip_msg("hello");
        let (a, b) = msg.split_at(10);
        let with_ttl = |seq, payload: &[u8], ttl| {
            let mut s = seg(Transport::Tcp, 5060, Some(seq), payload);
            s.origin.ttl = Some(ttl);
            s
        };
        assert!(f.push(with_ttl(1, a, 11)).is_empty());
        let frames = f.push(with_ttl(1 + a.len() as u32, b, 22));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].origin.ttl, Some(11));
    }

    #[test]
    fn message_over_three_segments_keeps_the_first_origin() {
        let mut f = framer(false);
        let msg = sip_msg("hello world");
        let (a, rest) = msg.split_at(10);
        let (b, c) = rest.split_at(10);
        let mk = |seq, payload: &[u8], ttl| {
            let mut s = seg(Transport::Tcp, 5060, Some(seq), payload);
            s.origin.ttl = Some(ttl);
            s
        };
        assert!(f.push(mk(1, a, 11)).is_empty());
        assert!(f.push(mk(1 + a.len() as u32, b, 22)).is_empty());
        let frames = f.push(mk(1 + (a.len() + b.len()) as u32, c, 33));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].origin.ttl, Some(11));
    }

    #[test]
    fn later_frames_in_one_push_use_the_current_segment_origin() {
        let mut f = framer(false);
        let msg = sip_msg("x");
        let (a, rest) = msg.split_at(5);
        let mut tail = rest.to_vec();
        tail.extend_from_slice(&msg);
        let mk = |seq, payload: &[u8], ttl| {
            let mut s = seg(Transport::Tcp, 5060, Some(seq), payload);
            s.origin.ttl = Some(ttl);
            s
        };
        f.push(mk(1, a, 1));
        let frames = f.push(mk(1 + a.len() as u32, &tail, 2));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].origin.ttl, Some(1));
        assert_eq!(frames[1].origin.ttl, Some(2));
    }

    #[test]
    fn custom_sip_port_is_sip() {
        let f = framer(false);
        let to = |p| seg(Transport::Udp, p, None, b"x");
        assert_eq!(f.classify(&to(6060)), Some(Protocol::Sip));
        assert_eq!(f.classify(&to(7060)), None);
        assert_eq!(f.classify(&to(3868)), Some(Protocol::Diameter));
    }

    #[test]
    fn detect_finds_sip_on_unknown_port() {
        let f = framer(true);
        let s = seg(
            Transport::Udp,
            9999,
            None,
            b"OPTIONS sip:a SIP/2.0\r\nVia: x\r\n\r\n",
        );
        assert_eq!(f.classify(&s), Some(Protocol::Sip));
        let r = seg(Transport::Udp, 9999, None, b"SIP/2.0 200 OK\r\n\r\n");
        assert_eq!(f.classify(&r), Some(Protocol::Sip));
        let n = seg(Transport::Udp, 9999, None, b"hello world\r\n");
        assert_eq!(f.classify(&n), None);
        assert_eq!(framer(false).classify(&s), None);
    }

    #[test]
    fn detect_finds_diameter_on_unknown_port() {
        let f = framer(true);
        let ok = seg(Transport::Tcp, 9999, Some(1), &diameter_msg(40));
        assert_eq!(f.classify(&ok), Some(Protocol::Diameter));
        let short = seg(Transport::Tcp, 9999, Some(1), &diameter_msg(40)[..30]);
        assert_eq!(f.classify(&short), None);
    }

    #[test]
    fn udp_empty_payload_ignored() {
        let mut f = framer(false);
        assert!(f.push(seg(Transport::Udp, 5060, None, b"")).is_empty());
    }

    #[test]
    fn udp_sip_keepalives_are_dropped() {
        let mut f = framer(false);
        for payload in [&b"\r\n\r\n"[..], b"\r\n", b"\0", b"\0\0\0\0"] {
            assert!(f.push(seg(Transport::Udp, 5060, None, payload)).is_empty());
        }
    }

    #[test]
    fn udp_datagram_is_one_frame() {
        let mut f = framer(false);
        let frames = f.push(seg(
            Transport::Udp,
            5060,
            None,
            b"INVITE sip:a SIP/2.0\r\n\r\n",
        ));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].protocol, Protocol::Sip);
    }

    #[test]
    fn two_sip_messages_in_one_tcp_segment() {
        let mut f = framer(false);
        let mut data = sip_msg("hello");
        data.extend(sip_msg(""));
        let frames = f.push(seg(Transport::Tcp, 5060, Some(100), &data));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].bytes, sip_msg("hello"));
        assert_eq!(frames[1].bytes, sip_msg(""));
    }

    #[test]
    fn sip_split_across_segments_with_compact_length() {
        let mut f = framer(false);
        let data = b"MESSAGE sip:a SIP/2.0\r\nl: 4\r\n\r\nabcd".to_vec();
        assert!(f
            .push(seg(Transport::Tcp, 5060, Some(1), &data[..30]))
            .is_empty());
        let frames = f.push(seg(Transport::Tcp, 5060, Some(31), &data[30..]));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, data);
    }

    #[test]
    fn sip_content_length_case_insensitive_and_keepalive_skipped() {
        let mut f = framer(false);
        let mut data = b"\r\n\r\n".to_vec();
        data.extend(b"MESSAGE sip:a SIP/2.0\r\ncontent-length : 2\r\n\r\nhi");
        let frames = f.push(seg(Transport::Tcp, 5060, Some(1), &data));
        assert_eq!(frames.len(), 1);
        assert!(frames[0].bytes.ends_with(b"hi"));
    }

    #[test]
    fn malformed_content_length_clears_buffer() {
        let mut f = framer(false);
        let bad = b"MESSAGE sip:a SIP/2.0\r\nContent-Length: abc\r\n\r\n";
        assert!(f.push(seg(Transport::Tcp, 5060, Some(1), bad)).is_empty());
        let next = sip_msg("");
        let frames = f.push(seg(Transport::Tcp, 5060, Some(1 + bad.len() as u32), &next));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, next);
    }

    #[test]
    fn oversized_sip_headers_clear_buffer() {
        let mut f = framer(false);
        let junk = vec![b'a'; 70 * 1024];
        assert!(f.push(seg(Transport::Tcp, 5060, Some(1), &junk)).is_empty());
        let next = sip_msg("");
        let frames = f.push(seg(
            Transport::Tcp,
            5060,
            Some(1 + junk.len() as u32),
            &next,
        ));
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn diameter_split_across_segments() {
        let mut f = framer(false);
        let m = diameter_msg(120);
        assert!(f
            .push(seg(Transport::Tcp, 3868, Some(1), &m[..50]))
            .is_empty());
        let frames = f.push(seg(Transport::Tcp, 3868, Some(51), &m[50..]));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes.len(), 120);
        assert_eq!(frames[0].protocol, Protocol::Diameter);
    }

    #[test]
    fn diameter_over_sctp_frames_by_length() {
        let mut f = framer(false);
        let mut m = diameter_msg(60);
        m.extend(diameter_msg(30));
        assert!(f
            .push(seg(Transport::Sctp, 3868, None, &m[..25]))
            .is_empty());
        let frames = f.push(seg(Transport::Sctp, 3868, None, &m[25..]));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].bytes.len(), 60);
        assert_eq!(frames[1].bytes.len(), 30);
    }

    #[test]
    fn diameter_udp_is_whole_payload() {
        let mut f = framer(false);
        let frames = f.push(seg(Transport::Udp, 3868, None, &diameter_msg(40)));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes.len(), 40);
    }

    #[test]
    fn diameter_length_under_20_clears_buffer() {
        let mut f = framer(false);
        let mut bad = vec![0u8; 24];
        bad[0] = 1;
        bad[3] = 10;
        assert!(f.push(seg(Transport::Tcp, 3868, Some(1), &bad)).is_empty());
        let good = diameter_msg(20);
        let frames = f.push(seg(Transport::Tcp, 3868, Some(25), &good));
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn tcp_retransmission_dropped() {
        let mut f = framer(false);
        let data = sip_msg("hello");
        assert_eq!(f.push(seg(Transport::Tcp, 5060, Some(500), &data)).len(), 1);
        assert!(f
            .push(seg(Transport::Tcp, 5060, Some(500), &data))
            .is_empty());
    }

    #[test]
    fn tcp_sequence_wraps() {
        let mut f = framer(false);
        let a = sip_msg("");
        let start = u32::MAX - 5;
        assert_eq!(f.push(seg(Transport::Tcp, 5060, Some(start), &a)).len(), 1);
        let next = start.wrapping_add(a.len() as u32);
        assert_eq!(f.push(seg(Transport::Tcp, 5060, Some(next), &a)).len(), 1);
        assert!(f
            .push(seg(Transport::Tcp, 5060, Some(start), &a))
            .is_empty());
    }

    #[test]
    fn tcp_gap_resynchronizes() {
        let mut f = framer(false);
        let a = sip_msg("");
        let partial = &a[..10];
        assert!(f
            .push(seg(Transport::Tcp, 5060, Some(1), partial))
            .is_empty());
        let frames = f.push(seg(Transport::Tcp, 5060, Some(1000), &a));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, a);
    }

    #[test]
    fn tcp_overlapping_segment_trims_seen_prefix() {
        let mut f = framer(false);
        let a = sip_msg("hello");
        assert!(f
            .push(seg(Transport::Tcp, 5060, Some(1), &a[..20]))
            .is_empty());
        let frames = f.push(seg(Transport::Tcp, 5060, Some(11), &a[10..]));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, a);
    }

    #[test]
    fn directions_are_independent() {
        let mut f = framer(false);
        let a = sip_msg("");
        let mut back = seg(Transport::Tcp, 5060, Some(1), &a);
        std::mem::swap(&mut back.src, &mut back.dst);
        assert_eq!(f.push(seg(Transport::Tcp, 5060, Some(1), &a)).len(), 1);
        assert_eq!(f.push(back).len(), 1);
    }

    #[test]
    fn diameter_leading_garbage_resynchronizes() {
        let mut f = framer(false);
        let garbage = vec![0xAAu8; 30];
        assert!(f
            .push(seg(Transport::Tcp, 3868, Some(1), &garbage))
            .is_empty());
        let good = diameter_msg(40);
        let frames = f.push(seg(Transport::Tcp, 3868, Some(31), &good));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, good);
    }

    #[test]
    fn diameter_huge_bogus_length_resynchronizes() {
        let mut f = framer(false);
        let mut bogus = vec![0u8; 24];
        bogus[0] = 1;
        bogus[1..4].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
        let good = diameter_msg(40);
        let mut data = bogus.clone();
        data.extend(&good);
        let frames = f.push(seg(Transport::Tcp, 3868, Some(1), &data));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, good);
    }

    #[test]
    fn diameter_reserved_flags_are_implausible() {
        let mut f = framer(false);
        let mut bad = diameter_msg(40);
        bad[4] = 0x01;
        let good = diameter_msg(30);
        let mut data = bad;
        data.extend(&good);
        let frames = f.push(seg(Transport::Tcp, 3868, Some(1), &data));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].bytes, good);
    }

    #[test]
    fn unclassified_segment_yields_nothing() {
        let mut f = framer(false);
        assert!(f
            .push(seg(
                Transport::Udp,
                7060,
                None,
                b"INVITE sip:a SIP/2.0\r\n\r\n"
            ))
            .is_empty());
    }
}
