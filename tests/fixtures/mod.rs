//! Shared test fixtures: capture file writers and frame builders.
//!
//! Included by integration tests as `mod fixtures;` and by unit tests via
//! `#[path = "../tests/fixtures/mod.rs"]`, so not every helper is used by
//! every including crate.
#![allow(dead_code)]

use std::net::{SocketAddrV4, SocketAddrV6};

use etherparse::PacketBuilder;

const MAC_SRC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const MAC_DST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const TTL: u8 = 64;
const TCP_WINDOW: u16 = 65535;
const SLL2_HEADER_LEN: usize = 20;
const ETHERNET_HEADER_LEN: usize = 14;

fn parse_addr(s: &str) -> SocketAddrV4 {
    s.parse()
        .unwrap_or_else(|e| panic!("bad fixture address {s}: {e}"))
}

fn split_ts(ts: f64) -> (u32, u32) {
    let micros_total = (ts * 1_000_000.0).round() as u64;
    (
        (micros_total / 1_000_000) as u32,
        (micros_total % 1_000_000) as u32,
    )
}

/// Writes a classic little-endian, microsecond-resolution pcap file.
pub fn pcap_bytes(link_type: u32, packets: &[(f64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&link_type.to_le_bytes());
    for (ts, data) in packets {
        let (sec, usec) = split_ts(*ts);
        let len = data.len() as u32;
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn push_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let padded = body.len().div_ceil(4) * 4;
    let total = (12 + padded) as u32;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + padded - body.len(), 0);
    out.extend_from_slice(&total.to_le_bytes());
}

/// Writes a little-endian pcapng file with one interface (microsecond
/// resolution, the pcapng default) and one enhanced packet block per packet.
pub fn pcapng_bytes(link_type: u32, packets: &[(f64, Vec<u8>)]) -> Vec<u8> {
    pcapng_bytes_with_options(link_type, None, None, packets)
}

/// Like [`pcapng_bytes`], but the interface description block can carry
/// raw `if_tsresol` and `if_tsoffset` options. Packet timestamps are still
/// written as microsecond counts, so a custom `tsresol` changes how they are
/// interpreted by the reader.
pub fn pcapng_bytes_with_options(
    link_type: u32,
    tsresol: Option<u8>,
    tsoffset: Option<i64>,
    packets: &[(f64, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::new();

    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_block(&mut out, 0x0a0d_0d0a, &shb);

    let mut idb = Vec::new();
    idb.extend_from_slice(&(link_type as u16).to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    if let Some(resol) = tsresol {
        idb.extend_from_slice(&9u16.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&[resol, 0, 0, 0]);
    }
    if let Some(offset) = tsoffset {
        idb.extend_from_slice(&14u16.to_le_bytes());
        idb.extend_from_slice(&8u16.to_le_bytes());
        idb.extend_from_slice(&offset.to_le_bytes());
    }
    if tsresol.is_some() || tsoffset.is_some() {
        idb.extend_from_slice(&[0, 0, 0, 0]); // opt_endofopt
    }
    push_block(&mut out, 1, &idb);

    for (ts, data) in packets {
        let micros = (ts * 1_000_000.0).round() as u64;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((micros >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(micros as u32).to_le_bytes());
        epb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        epb.extend_from_slice(data);
        push_block(&mut out, 6, &epb);
    }
    out
}

/// Writes a little-endian pcapng file with one plain interface per entry of
/// `link_types` (ids in order) and one enhanced packet block per packet,
/// each given as `(interface id, ts, frame)`.
pub fn pcapng_bytes_multi(link_types: &[u32], packets: &[(u32, f64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_block(&mut out, 0x0a0d_0d0a, &shb);
    for link_type in link_types {
        let mut idb = Vec::new();
        idb.extend_from_slice(&(*link_type as u16).to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&65535u32.to_le_bytes());
        push_block(&mut out, 1, &idb);
    }
    for (if_id, ts, data) in packets {
        let micros = (ts * 1_000_000.0).round() as u64;
        let mut epb = Vec::new();
        epb.extend_from_slice(&if_id.to_le_bytes());
        epb.extend_from_slice(&((micros >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(micros as u32).to_le_bytes());
        epb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        epb.extend_from_slice(data);
        push_block(&mut out, 6, &epb);
    }
    out
}

/// Builds an Ethernet/IPv4/UDP frame. Addresses look like "10.0.0.1:5060".
pub fn udp_v4(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let (s, d) = (parse_addr(src), parse_addr(dst));
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(s.ip().octets(), d.ip().octets(), TTL)
        .udp(s.port(), d.port());
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).expect("build udp frame");
    out
}

/// Builds a DNS response payload answering an A query for `name` with
/// `ipv4` (the answer owner is a compression pointer to the question).
pub fn dns_a_response(name: &str, ipv4: [u8; 4]) -> Vec<u8> {
    let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN
    msg.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    msg.extend_from_slice(&ipv4);
    msg
}

/// Builds an Ethernet/IPv4/TCP frame carrying `payload` at sequence `seq`.
pub fn tcp_v4(src: &str, dst: &str, seq: u32, payload: &[u8]) -> Vec<u8> {
    let (s, d) = (parse_addr(src), parse_addr(dst));
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv4(s.ip().octets(), d.ip().octets(), TTL)
        .tcp(s.port(), d.port(), seq, TCP_WINDOW);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).expect("build tcp frame");
    out
}

/// Strips the 14-byte Ethernet header from a frame built by this module.
pub fn ip_only(eth: &[u8]) -> Vec<u8> {
    eth[ETHERNET_HEADER_LEN..].to_vec()
}

/// Prefixes an IP packet with a Linux cooked v2 (SLL2) header.
pub fn sll2_wrap(ip: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SLL2_HEADER_LEN + ip.len());
    out.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol: IPv4
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&1u32.to_be_bytes()); // interface index
    out.extend_from_slice(&1u16.to_be_bytes()); // ARPHRD_ETHER
    out.push(0); // packet type: to us
    out.push(6); // link-layer address length
    out.extend_from_slice(&MAC_SRC);
    out.extend_from_slice(&[0, 0]); // address padding
    out.extend_from_slice(ip);
    out
}

const ETHERTYPE_IPV4: u16 = 0x0800;
const IPV4_HEADER_LEN: usize = 20;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_SCTP: u8 = 132;
const SCTP_PPID_DIAMETER: u32 = 46;
const FRAG_MORE_FRAGMENTS: u16 = 0x2000;

/// Builds an Ethernet/IPv4 frame by hand (header checksum left at zero).
/// `flags_frag` is the raw flags and fragment-offset field.
fn ipv4_frame(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    id: u16,
    flags_frag: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAC_DST);
    out.extend_from_slice(&MAC_SRC);
    out.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    out.push(0x45);
    out.push(0);
    out.extend_from_slice(&((IPV4_HEADER_LEN + payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags_frag.to_be_bytes());
    out.push(TTL);
    out.push(proto);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(payload);
    out
}

/// Builds an Ethernet/IPv6/UDP frame. Addresses look like "[2001:db8::1]:5060".
pub fn udp_v6(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let s: SocketAddrV6 = src
        .parse()
        .unwrap_or_else(|e| panic!("bad fixture address {src}: {e}"));
    let d: SocketAddrV6 = dst
        .parse()
        .unwrap_or_else(|e| panic!("bad fixture address {dst}: {e}"));
    let builder = PacketBuilder::ethernet2(MAC_SRC, MAC_DST)
        .ipv6(s.ip().octets(), d.ip().octets(), TTL)
        .udp(s.port(), d.port());
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut out, payload)
        .expect("build udp v6 frame");
    out
}

/// Builds Ethernet/IPv4 fragments of one UDP datagram. Each fragment carries
/// `frag_len` bytes of the IP payload (UDP header plus data); `frag_len` must
/// be a multiple of 8.
pub fn udp_v4_fragments(
    src: &str,
    dst: &str,
    id: u16,
    payload: &[u8],
    frag_len: usize,
) -> Vec<Vec<u8>> {
    assert_eq!(frag_len % 8, 0, "fragment length must be a multiple of 8");
    let (s, d) = (parse_addr(src), parse_addr(dst));
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&s.port().to_be_bytes());
    datagram.extend_from_slice(&d.port().to_be_bytes());
    datagram.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    let chunks: Vec<&[u8]> = datagram.chunks(frag_len).collect();
    let last = chunks.len() - 1;
    chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut flags_frag = (i * frag_len / 8) as u16;
            if i != last {
                flags_frag |= FRAG_MORE_FRAGMENTS;
            }
            ipv4_frame(
                s.ip().octets(),
                d.ip().octets(),
                IP_PROTO_UDP,
                id,
                flags_frag,
                chunk,
            )
        })
        .collect()
}

/// Builds an Ethernet/IPv4/SCTP frame with one DATA chunk per element of
/// `chunks` (RFC 9260 section 3.3.1): flags 0x03 (B and E), TSN counting up
/// from 1, stream 0, PPID 46 (Diameter), each chunk padded to 4 bytes.
pub fn sctp_v4(src: &str, dst: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let (s, d) = (parse_addr(src), parse_addr(dst));
    let mut sctp = Vec::new();
    sctp.extend_from_slice(&s.port().to_be_bytes());
    sctp.extend_from_slice(&d.port().to_be_bytes());
    sctp.extend_from_slice(&1u32.to_be_bytes()); // verification tag
    sctp.extend_from_slice(&0u32.to_be_bytes()); // checksum
    for (i, data) in chunks.iter().enumerate() {
        sctp.push(0); // type DATA
        sctp.push(0x03);
        sctp.extend_from_slice(&((16 + data.len()) as u16).to_be_bytes());
        sctp.extend_from_slice(&(i as u32 + 1).to_be_bytes()); // TSN
        sctp.extend_from_slice(&0u16.to_be_bytes()); // stream id
        sctp.extend_from_slice(&(i as u16).to_be_bytes()); // stream seq
        sctp.extend_from_slice(&SCTP_PPID_DIAMETER.to_be_bytes());
        sctp.extend_from_slice(data);
        sctp.resize(sctp.len() + (4 - data.len() % 4) % 4, 0);
    }
    ipv4_frame(s.ip().octets(), d.ip().octets(), IP_PROTO_SCTP, 1, 0, &sctp)
}
