//! IPv4, IPv6, UDP, TCP and SCTP decoding with IPv4 fragment reassembly.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::capture::{packet_type, source_mac, strip_link_layer, Packet};
use crate::sctp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Sctp,
}

/// Where a packet came from: capture interface and link/network header
/// details of the sender.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// Index of the pcapng interface (0 for classic pcap).
    pub interface: u32,
    /// Source MAC of an Ethernet frame; `None` for other link types.
    pub src_mac: Option<[u8; 6]>,
    /// IPv4 TTL or IPv6 hop limit of the packet.
    pub ttl: Option<u8>,
    /// Link-layer packet type of a Linux cooked (SLL or SLL2) frame: 0 sent
    /// to this host, 4 sent by it, and so on; `None` for other link types.
    pub pkt_type: Option<u8>,
    /// IPv4 identification field (of the first fragment for a reassembled
    /// datagram); `None` for IPv6.
    pub ip_id: Option<u16>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub origin: Origin,
    pub ts: f64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub transport: Transport,
    pub tcp_seq: Option<u32>,
    pub payload: Vec<u8>,
}

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const TCP_MIN_HEADER_LEN: usize = 20;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_SCTP: u8 = 132;
const PROTO_HOP_BY_HOP: u8 = 0;
const PROTO_ROUTING: u8 = 43;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_AUTH: u8 = 51;
const PROTO_DEST_OPTS: u8 = 60;

const IPV4_MORE_FRAGMENTS: u16 = 0x2000;
const IPV4_OFFSET_MASK: u16 = 0x1fff;
const FRAGMENT_UNIT_BYTES: usize = 8;
/// Largest reassembled IPv4 payload (65535 minus the minimal header).
const MAX_REASSEMBLED_LEN: usize = 65_535 - IPV4_MIN_HEADER_LEN;

/// Incomplete fragment sets older than this (capture time) are dropped.
const FRAGMENT_MAX_AGE_SECS: f64 = 30.0;
/// Upper bound on concurrently tracked fragment sets.
const MAX_FRAGMENT_SETS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FragmentKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    protocol: u8,
}

/// Fragments of one IPv4 datagram collected so far.
#[derive(Debug)]
struct FragmentSet {
    first_seen: f64,
    /// Fragment data keyed by byte offset into the datagram payload.
    pieces: BTreeMap<usize, Vec<u8>>,
    /// Total payload length, known once the fragment without MF arrived.
    total_len: Option<usize>,
    /// Origin of the offset-0 fragment once seen, else of the first arrival.
    origin: Origin,
}

impl FragmentSet {
    /// Returns the payload once the pieces cover `0..total_len` without gaps.
    fn assemble(&self) -> Option<Vec<u8>> {
        let total = self.total_len?;
        let mut out = Vec::with_capacity(total);
        for (&offset, data) in &self.pieces {
            if offset > out.len() {
                return None;
            }
            let skip = out.len() - offset;
            if let Some(new) = data.get(skip..) {
                out.extend_from_slice(new);
            }
        }
        if out.len() < total {
            return None;
        }
        out.truncate(total);
        Some(out)
    }
}

/// Decodes raw packets into transport segments. Holds the IPv4 fragment table.
#[derive(Debug, Default)]
pub struct Decoder {
    fragments: HashMap<FragmentKey, FragmentSet>,
    newest_ts: f64,
}

/// Addresses and metadata of an IP packet whose payload is a transport PDU.
struct IpContext {
    ts: f64,
    origin: Origin,
    src: IpAddr,
    dst: IpAddr,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of incomplete IPv4 fragment sets currently held.
    pub fn pending_fragment_sets(&self) -> usize {
        self.fragments.len()
    }

    /// Decodes one captured frame. Anything that is not a valid IPv4 or IPv6
    /// packet carrying UDP, TCP or SCTP yields no segments.
    pub fn decode<'a>(&mut self, p: impl Into<Packet<'a>>) -> Vec<Segment> {
        let p = p.into();
        if p.ts > self.newest_ts {
            self.newest_ts = p.ts;
        }
        self.expire_fragments();
        let Some(ip) = strip_link_layer(p) else {
            return Vec::new();
        };
        let origin = Origin {
            interface: p.interface,
            src_mac: source_mac(p),
            ttl: None,
            pkt_type: packet_type(p),
            ip_id: None,
        };
        match ip.first().map(|b| b >> 4) {
            Some(4) => self.decode_ipv4(p.ts, origin, ip),
            Some(6) => decode_ipv6(p.ts, origin, ip),
            _ => Vec::new(),
        }
    }

    fn decode_ipv4(&mut self, ts: f64, origin: Origin, ip: &[u8]) -> Vec<Segment> {
        let Some(header) = ip.get(..IPV4_MIN_HEADER_LEN) else {
            return Vec::new();
        };
        let ihl = usize::from(header[0] & 0x0f) * 4;
        // A total length of 0 appears in host captures of TCP segmentation
        // offload (TSO/LSO) packets, where the NIC fills it in later; the
        // captured length is the best available bound then.
        let total_len = match usize::from(u16::from_be_bytes([header[2], header[3]])) {
            0 => ip.len(),
            len => len,
        };
        if ihl < IPV4_MIN_HEADER_LEN || total_len < ihl || ip.len() < ihl {
            return Vec::new();
        }
        let end = total_len.min(ip.len());
        let payload = &ip[ihl..end];
        let ctx = IpContext {
            ts,
            origin: Origin {
                ttl: Some(header[8]),
                ip_id: Some(u16::from_be_bytes([header[4], header[5]])),
                ..origin
            },
            src: IpAddr::V4(Ipv4Addr::new(
                header[12], header[13], header[14], header[15],
            )),
            dst: IpAddr::V4(Ipv4Addr::new(
                header[16], header[17], header[18], header[19],
            )),
        };
        let protocol = header[9];
        let flags_frag = u16::from_be_bytes([header[6], header[7]]);
        let more = flags_frag & IPV4_MORE_FRAGMENTS != 0;
        let offset = usize::from(flags_frag & IPV4_OFFSET_MASK) * FRAGMENT_UNIT_BYTES;

        if !more && offset == 0 {
            return decode_transport(&ctx, protocol, payload);
        }
        let key = FragmentKey {
            src: Ipv4Addr::new(header[12], header[13], header[14], header[15]),
            dst: Ipv4Addr::new(header[16], header[17], header[18], header[19]),
            id: u16::from_be_bytes([header[4], header[5]]),
            protocol,
        };
        match self.add_fragment(key, (ts, ctx.origin), (offset, more), payload) {
            Some((datagram, origin)) => {
                decode_transport(&IpContext { origin, ..ctx }, protocol, &datagram)
            }
            None => Vec::new(),
        }
    }

    /// Stores a fragment, given as (timestamp, origin) and (offset, more
    /// fragments), and returns the full payload with the origin of its first
    /// fragment when it is complete.
    fn add_fragment(
        &mut self,
        key: FragmentKey,
        (ts, origin): (f64, Origin),
        (offset, more): (usize, bool),
        data: &[u8],
    ) -> Option<(Vec<u8>, Origin)> {
        let end = offset + data.len();
        if data.is_empty() || end > MAX_REASSEMBLED_LEN {
            return None;
        }
        if !self.fragments.contains_key(&key) && self.fragments.len() >= MAX_FRAGMENT_SETS {
            self.evict_oldest_fragment_set();
        }
        let set = self
            .fragments
            .entry(key.clone())
            .or_insert_with(|| FragmentSet {
                first_seen: ts,
                pieces: BTreeMap::new(),
                total_len: None,
                origin,
            });
        if offset == 0 {
            set.origin = origin;
        }
        set.pieces.insert(offset, data.to_vec());
        if !more {
            set.total_len = Some(end);
        }
        let datagram = set.assemble()?;
        let origin = set.origin;
        self.fragments.remove(&key);
        Some((datagram, origin))
    }

    fn expire_fragments(&mut self) {
        let cutoff = self.newest_ts - FRAGMENT_MAX_AGE_SECS;
        self.fragments.retain(|_, set| set.first_seen >= cutoff);
    }

    fn evict_oldest_fragment_set(&mut self) {
        let oldest = self
            .fragments
            .iter()
            .min_by(|a, b| a.1.first_seen.total_cmp(&b.1.first_seen))
            .map(|(key, _)| key.clone());
        if let Some(key) = oldest {
            self.fragments.remove(&key);
        }
    }
}

fn decode_ipv6(ts: f64, origin: Origin, ip: &[u8]) -> Vec<Segment> {
    let Some(header) = ip.get(..IPV6_HEADER_LEN) else {
        return Vec::new();
    };
    // A payload length of 0 comes from offloaded (LSO) host captures or
    // jumbograms (RFC 2675); use the captured length then.
    let end = match usize::from(u16::from_be_bytes([header[4], header[5]])) {
        0 => ip.len(),
        payload_len => (IPV6_HEADER_LEN + payload_len).min(ip.len()),
    };
    let (Ok(src), Ok(dst)) = (
        <[u8; 16]>::try_from(&header[8..24]),
        <[u8; 16]>::try_from(&header[24..40]),
    ) else {
        return Vec::new();
    };
    let ctx = IpContext {
        ts,
        origin: Origin {
            ttl: Some(header[7]),
            ..origin
        },
        src: IpAddr::V6(Ipv6Addr::from(src)),
        dst: IpAddr::V6(Ipv6Addr::from(dst)),
    };

    let mut next = header[6];
    let mut rest = &ip[IPV6_HEADER_LEN..end];
    loop {
        let ext_len = match next {
            PROTO_HOP_BY_HOP | PROTO_ROUTING | PROTO_DEST_OPTS => {
                rest.get(1).map(|l| (usize::from(*l) + 1) * 8)
            }
            // RFC 4302: the length field counts 4-byte units minus two.
            PROTO_AUTH => rest.get(1).map(|l| (usize::from(*l) + 2) * 4),
            PROTO_FRAGMENT => return Vec::new(), // IPv6 reassembly is out of scope
            _ => break,
        };
        let (Some(len), Some(following)) = (ext_len, rest.first().copied()) else {
            return Vec::new();
        };
        let Some(after) = rest.get(len..) else {
            return Vec::new();
        };
        next = following;
        rest = after;
    }
    decode_transport(&ctx, next, rest)
}

fn decode_transport(ctx: &IpContext, protocol: u8, payload: &[u8]) -> Vec<Segment> {
    match protocol {
        PROTO_UDP => decode_udp(ctx, payload),
        PROTO_TCP => decode_tcp(ctx, payload),
        PROTO_SCTP => decode_sctp(ctx, payload),
        _ => Vec::new(),
    }
}

fn segment(
    ctx: &IpContext,
    transport: Transport,
    ports: (u16, u16),
    tcp_seq: Option<u32>,
    payload: &[u8],
) -> Segment {
    Segment {
        origin: ctx.origin,
        ts: ctx.ts,
        src: SocketAddr::new(ctx.src, ports.0),
        dst: SocketAddr::new(ctx.dst, ports.1),
        transport,
        tcp_seq,
        payload: payload.to_vec(),
    }
}

fn decode_udp(ctx: &IpContext, pdu: &[u8]) -> Vec<Segment> {
    let Some(header) = pdu.get(..UDP_HEADER_LEN) else {
        return Vec::new();
    };
    let ports = (
        u16::from_be_bytes([header[0], header[1]]),
        u16::from_be_bytes([header[2], header[3]]),
    );
    let udp_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let end = if udp_len >= UDP_HEADER_LEN {
        udp_len.min(pdu.len())
    } else {
        pdu.len()
    };
    vec![segment(
        ctx,
        Transport::Udp,
        ports,
        None,
        &pdu[UDP_HEADER_LEN..end],
    )]
}

fn decode_tcp(ctx: &IpContext, pdu: &[u8]) -> Vec<Segment> {
    let Some(header) = pdu.get(..TCP_MIN_HEADER_LEN) else {
        return Vec::new();
    };
    let header_len = usize::from(header[12] >> 4) * 4;
    let Some(payload) = pdu
        .get(header_len..)
        .filter(|_| header_len >= TCP_MIN_HEADER_LEN)
    else {
        return Vec::new();
    };
    if payload.is_empty() {
        return Vec::new();
    }
    let ports = (
        u16::from_be_bytes([header[0], header[1]]),
        u16::from_be_bytes([header[2], header[3]]),
    );
    let seq = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    vec![segment(ctx, Transport::Tcp, ports, Some(seq), payload)]
}

fn decode_sctp(ctx: &IpContext, pdu: &[u8]) -> Vec<Segment> {
    let Some((src, dst, chunks)) = sctp::data_chunks(pdu) else {
        return Vec::new();
    };
    chunks
        .iter()
        .filter(|data| !data.is_empty())
        .map(|data| segment(ctx, Transport::Sctp, (src, dst), None, data))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{LinkType, RawPacket};
    use crate::capture_fixtures::*;

    fn eth(ts: f64, data: Vec<u8>) -> RawPacket {
        RawPacket {
            ts,
            interface: 0,
            link_type: LinkType::Ethernet,
            data,
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    #[test]
    fn decodes_udp_v4() {
        let mut d = Decoder::new();
        let segs = d.decode(&eth(1.5, udp_v4("10.0.0.1:5060", "10.0.0.2:6060", b"x")));
        assert_eq!(
            segs,
            vec![Segment {
                origin: Origin {
                    interface: 0,
                    src_mac: Some([0x02, 0, 0, 0, 0, 0x01]),
                    ttl: Some(64),
                    pkt_type: None,
                    ip_id: Some(0),
                },
                ts: 1.5,
                src: addr("10.0.0.1:5060"),
                dst: addr("10.0.0.2:6060"),
                transport: Transport::Udp,
                tcp_seq: None,
                payload: b"x".to_vec(),
            }]
        );
    }

    #[test]
    fn origin_of_ipv6_frame_has_mac_and_hop_limit() {
        let mut d = Decoder::new();
        let frame = udp_v6("[2001:db8::1]:5060", "[2001:db8::2]:5060", b"x");
        let segs = d.decode(&eth(1.0, frame));
        assert_eq!(segs[0].origin.src_mac, Some([0x02, 0, 0, 0, 0, 0x01]));
        assert_eq!(segs[0].origin.ttl, Some(64));
    }

    #[test]
    fn origin_carries_the_capture_interface() {
        let mut d = Decoder::new();
        let mut p = eth(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x"));
        p.interface = 3;
        assert_eq!(d.decode(&p)[0].origin.interface, 3);
    }

    #[test]
    fn sll2_origin_has_no_mac_but_keeps_ttl() {
        let mut d = Decoder::new();
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let p = RawPacket {
            ts: 1.0,
            interface: 0,
            link_type: LinkType::LinuxSll2,
            data: sll2_wrap(&frame[14..]),
        };
        let segs = d.decode(&p);
        assert_eq!(segs[0].origin.src_mac, None);
        assert_eq!(segs[0].origin.ttl, Some(64));
    }

    #[test]
    fn sll2_origin_carries_the_packet_type() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let mut data = sll2_wrap(&frame[14..]);
        data[10] = 4;
        let p = RawPacket {
            ts: 1.0,
            interface: 0,
            link_type: LinkType::LinuxSll2,
            data,
        };
        assert_eq!(Decoder::new().decode(&p)[0].origin.pkt_type, Some(4));
    }

    #[test]
    fn ipv4_origin_carries_the_identification_and_ipv6_none() {
        const IP_ID_OFFSET: usize = 14 + 4;
        let mut frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        frame[IP_ID_OFFSET..IP_ID_OFFSET + 2].copy_from_slice(&0x1234u16.to_be_bytes());
        let segs = Decoder::new().decode(&eth(1.0, frame));
        assert_eq!(segs[0].origin.ip_id, Some(0x1234));
        assert_eq!(segs[0].origin.pkt_type, None);
        let v6 = udp_v6("[2001:db8::1]:5060", "[2001:db8::2]:5060", b"x");
        assert_eq!(Decoder::new().decode(&eth(1.0, v6))[0].origin.ip_id, None);
    }

    #[test]
    fn reassembled_datagram_carries_the_fragment_identification() {
        let frags = udp_v4_fragments("10.0.0.1:5060", "10.0.0.2:5060", 7, &[b'a'; 40], 16);
        let mut d = Decoder::new();
        let segs: Vec<Segment> = frags
            .into_iter()
            .flat_map(|f| d.decode(&eth(1.0, f)))
            .collect();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].origin.ip_id, Some(7));
    }

    #[test]
    fn reassembled_datagram_takes_origin_of_first_fragment() {
        let mut frags = udp_v4_fragments("10.0.0.1:5060", "10.0.0.2:5060", 7, &[b'a'; 40], 16);
        assert!(frags.len() >= 3);
        // The fixture sets TTL 64; give each fragment its own TTL and
        // interface, and deliver the first fragment last.
        const TTL_OFFSET: usize = 14 + 8;
        let mut packets = Vec::new();
        for (i, f) in frags.iter_mut().enumerate() {
            f[TTL_OFFSET] = 10 + i as u8;
            let mut p = eth(1.0, f.clone());
            p.interface = i as u32;
            packets.push(p);
        }
        let mut d = Decoder::new();
        let mut segs = Vec::new();
        for p in packets.iter().skip(1).chain(packets.first()) {
            segs.extend(d.decode(p));
        }
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].origin.ttl, Some(10));
        assert_eq!(segs[0].origin.interface, 0);
    }

    #[test]
    fn vlan_tagged_frame_yields_source_mac() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let mut tagged = frame[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        tagged.extend_from_slice(&frame[12..]);
        let segs = Decoder::new().decode(&eth(1.0, tagged));
        assert_eq!(segs[0].origin.src_mac, Some([0x02, 0, 0, 0, 0, 0x01]));
    }

    #[test]
    fn decodes_tcp_with_seq() {
        let mut d = Decoder::new();
        let segs = d.decode(&eth(
            0.0,
            tcp_v4("10.0.0.1:5060", "10.0.0.2:6060", 1000, b"abc"),
        ));
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].tcp_seq, Some(1000));
        assert_eq!(segs[0].transport, Transport::Tcp);
        assert_eq!(segs[0].payload, b"abc");
    }

    #[test]
    fn pure_ack_yields_no_segment() {
        let mut d = Decoder::new();
        let frame = tcp_v4("10.0.0.1:5060", "10.0.0.2:6060", 1, b"");
        assert!(d.decode(&eth(0.0, frame)).is_empty());
    }

    #[test]
    fn decodes_ipv6_udp() {
        let mut d = Decoder::new();
        let frame = udp_v6("[2001:db8::1]:5060", "[2001:db8::2]:6060", b"hi");
        let segs = d.decode(&eth(0.0, frame));
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].src, addr("[2001:db8::1]:5060"));
        assert_eq!(segs[0].dst, addr("[2001:db8::2]:6060"));
        assert_eq!(segs[0].payload, b"hi");
    }

    #[test]
    fn ipv4_total_length_zero_uses_captured_length() {
        let mut frame = udp_v4("10.0.0.1:5060", "10.0.0.2:6060", b"offloaded");
        frame[14 + 2] = 0;
        frame[14 + 3] = 0;
        let mut d = Decoder::new();
        let segs = d.decode(&eth(0.0, frame));
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].payload, b"offloaded");
    }

    #[test]
    fn ipv6_payload_length_zero_uses_captured_length() {
        let mut frame = udp_v6("[2001:db8::1]:5060", "[2001:db8::2]:6060", b"offloaded");
        frame[14 + 4] = 0;
        frame[14 + 5] = 0;
        let mut d = Decoder::new();
        let segs = d.decode(&eth(0.0, frame));
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].payload, b"offloaded");
    }

    #[test]
    fn ipv6_extension_headers_are_skipped() {
        let frame = udp_v6("[2001:db8::1]:5060", "[2001:db8::2]:6060", b"hi");
        // Insert a destination options header (8 bytes) after the IPv6 header.
        let mut data = frame[..14 + 40].to_vec();
        data[14 + 6] = 60;
        data.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
        data.extend_from_slice(&frame[14 + 40..]);
        let plen = u16::from_be_bytes([data[14 + 4], data[14 + 5]]) + 8;
        data[14 + 4..14 + 6].copy_from_slice(&plen.to_be_bytes());
        let mut d = Decoder::new();
        let segs = d.decode(&eth(0.0, data));
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].payload, b"hi");
    }

    #[test]
    fn reassembles_ipv4_fragments() {
        let payload: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let frags = udp_v4_fragments("10.0.0.1:5060", "10.0.0.2:6060", 7, &payload, 1480);
        assert_eq!(frags.len(), 3);
        let mut d = Decoder::new();
        let mut out = Vec::new();
        for (n, i) in [2usize, 0, 1].into_iter().enumerate() {
            let segs = d.decode(&eth(n as f64, frags[i].clone()));
            if n < 2 {
                assert!(segs.is_empty(), "no segment before the last fragment");
            }
            out.extend(segs);
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, payload);
        assert_eq!(out[0].transport, Transport::Udp);
        assert_eq!(out[0].src, addr("10.0.0.1:5060"));
    }

    #[test]
    fn stale_incomplete_fragments_are_dropped() {
        let payload = vec![7u8; 3000];
        let frags = udp_v4_fragments("10.0.0.1:5060", "10.0.0.2:6060", 7, &payload, 1480);
        let mut d = Decoder::new();
        assert!(d.decode(&eth(0.0, frags[0].clone())).is_empty());
        // A packet 31 seconds later ages the first fragment out.
        let _ = d.decode(&eth(31.0, udp_v4("10.0.0.3:1", "10.0.0.4:2", b"z")));
        assert!(d.decode(&eth(31.0, frags[1].clone())).is_empty());
        assert!(d.decode(&eth(31.0, frags[2].clone())).is_empty());
    }

    #[test]
    fn fragment_table_is_capped() {
        let mut d = Decoder::new();
        for id in 0..(MAX_FRAGMENT_SETS as u16 + 10) {
            let frags = udp_v4_fragments("10.0.0.1:1", "10.0.0.2:2", id, &[1u8; 100], 64);
            d.decode(&eth(0.0, frags[0].clone()));
        }
        assert!(d.pending_fragment_sets() <= MAX_FRAGMENT_SETS);
    }

    #[test]
    fn sctp_two_data_chunks() {
        let mut d = Decoder::new();
        let frame = sctp_v4("10.0.0.1:3868", "10.0.0.2:3868", &[b"one", b"second!"]);
        let segs = d.decode(&eth(2.0, frame));
        assert_eq!(segs.len(), 2);
        assert!(segs.iter().all(|s| s.transport == Transport::Sctp));
        assert_eq!(segs[0].payload, b"one");
        assert_eq!(segs[1].payload, b"second!");
        assert_eq!(segs[0].src, addr("10.0.0.1:3868"));
    }

    #[test]
    fn garbage_is_no_segments() {
        let mut d = Decoder::new();
        for link_type in [LinkType::Null, LinkType::RawIp] {
            for data in [
                vec![],
                vec![0x45],
                vec![0x45; 10],
                vec![0x60; 20],
                vec![0xff; 60],
            ] {
                let p = RawPacket {
                    ts: 0.0,
                    interface: 0,
                    link_type,
                    data,
                };
                assert!(d.decode(&p).is_empty());
            }
        }
    }
}
