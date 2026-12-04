//! Reading pcap and pcapng captures and stripping link layers.

use std::io::Read;

use flate2::read::MultiGzDecoder;
use pcap_parser::traits::PcapNGPacketBlock;
use pcap_parser::{Block, LegacyPcapSlice, PcapBlockOwned, PcapNGSlice};
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::StreamingDecoder;
use thiserror::Error;

/// Link-layer types the decoder understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    Null,
    RawIp,
    LinuxSll,
    LinuxSll2,
}

/// One captured frame with its link type, owning its bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct RawPacket {
    /// Seconds since the epoch.
    pub ts: f64,
    /// Index of the pcapng interface the frame was captured on (0 for
    /// classic pcap).
    pub interface: u32,
    pub link_type: LinkType,
    pub data: Vec<u8>,
}

/// One captured frame borrowed from the capture bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Packet<'a> {
    /// Seconds since the epoch.
    pub ts: f64,
    /// Index of the pcapng interface the frame was captured on (0 for
    /// classic pcap).
    pub interface: u32,
    pub link_type: LinkType,
    pub data: &'a [u8],
}

impl<'a> From<&'a RawPacket> for Packet<'a> {
    fn from(p: &'a RawPacket) -> Self {
        Packet {
            ts: p.ts,
            interface: p.interface,
            link_type: p.link_type,
            data: &p.data,
        }
    }
}

impl Packet<'_> {
    fn to_owned_packet(self) -> RawPacket {
        RawPacket {
            ts: self.ts,
            interface: self.interface,
            link_type: self.link_type,
            data: self.data.to_vec(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CaptureError {
    #[error("not a pcap or pcapng capture")]
    NotACapture,
    #[error("unsupported link type {0}")]
    UnsupportedLinkType(u32),
}

/// First bytes of a gzip stream.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
/// First bytes of a zstd frame.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// Last three bytes of a skippable zstd frame's magic. The first byte is
/// 0x50 to 0x5f.
const ZSTD_SKIPPABLE_MAGIC_TAIL: [u8; 3] = [0x2a, 0x4d, 0x18];
const BYTES_PER_MIB: u64 = 1 << 20;
const BYTES_PER_GIB: u64 = 1 << 30;

/// Why a compressed capture could not be unpacked.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecompressError {
    #[error("corrupt {format} data: {detail}")]
    Corrupt {
        format: &'static str,
        detail: String,
    },
    #[error("decompressed capture is larger than the limit of {}", format_limit(*.limit))]
    TooLarge { limit: u64 },
}

/// A limit in bytes as "N GiB" or "N MiB" when it is a whole number of
/// them, else as bytes.
fn format_limit(limit: u64) -> String {
    if limit > 0 && limit.is_multiple_of(BYTES_PER_GIB) {
        return format!("{} GiB", limit / BYTES_PER_GIB);
    }
    if limit > 0 && limit.is_multiple_of(BYTES_PER_MIB) {
        return format!("{} MiB", limit / BYTES_PER_MIB);
    }
    format!("{limit} bytes")
}

/// Unpacks a gzip or zstd file and returns the capture inside. The format
/// is taken from the magic bytes, never from the file name. Anything else
/// is returned as it is, for the pcap parser to judge.
///
/// Fails with [`DecompressError::TooLarge`] when the unpacked data would
/// exceed `limit` bytes, and with [`DecompressError::Corrupt`] when the
/// stream is damaged or cut off.
pub fn decompress_if_needed(data: Vec<u8>, limit: u64) -> Result<Vec<u8>, DecompressError> {
    if data.starts_with(&GZIP_MAGIC) {
        let mut out = Vec::new();
        read_limited(
            "gzip",
            MultiGzDecoder::new(data.as_slice()),
            limit,
            &mut out,
        )?;
        return Ok(out);
    }
    if is_zstd(&data) {
        return unpack_zstd(&data, limit);
    }
    Ok(data)
}

/// Whether `data` starts with a zstd frame, plain or skippable.
fn is_zstd(data: &[u8]) -> bool {
    data.starts_with(&ZSTD_MAGIC) || starts_with_skippable_frame(data)
}

fn starts_with_skippable_frame(data: &[u8]) -> bool {
    data.len() >= ZSTD_MAGIC.len()
        && data[0] & 0xf0 == 0x50
        && data[1..ZSTD_MAGIC.len()] == ZSTD_SKIPPABLE_MAGIC_TAIL
}

/// Unpacks every frame of a zstd file, one after another. Tools such as
/// pzstd write several frames, each after a skippable frame; skippable
/// frames hold no capture data and are passed over.
fn unpack_zstd(data: &[u8], limit: u64) -> Result<Vec<u8>, DecompressError> {
    let mut input = data;
    let mut out = Vec::new();
    while !input.is_empty() {
        match StreamingDecoder::new(&mut input) {
            Ok(frame) => read_limited("zstd", frame, limit, &mut out)?,
            Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                length,
                ..
            })) => input = skip_frame(input, length)?,
            Err(e) => return Err(corrupt("zstd", e)),
        }
    }
    Ok(out)
}

/// `input` after the `length` bytes of a skippable frame's body.
fn skip_frame(input: &[u8], length: u32) -> Result<&[u8], DecompressError> {
    usize::try_from(length)
        .ok()
        .and_then(|length| input.get(length..))
        .ok_or_else(|| corrupt("zstd", "skippable frame runs past the end of the file"))
}

/// Reads `source` to its end onto `out`, failing once `out` holds more
/// than `limit` bytes.
fn read_limited<R: Read>(
    format: &'static str,
    source: R,
    limit: u64,
    out: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    let room = limit.saturating_sub(out.len() as u64);
    source
        .take(room.saturating_add(1))
        .read_to_end(out)
        .map_err(|e| corrupt(format, e))?;
    if out.len() as u64 > limit {
        return Err(DecompressError::TooLarge { limit });
    }
    Ok(())
}

fn corrupt(format: &'static str, detail: impl std::fmt::Display) -> DecompressError {
    DecompressError::Corrupt {
        format,
        detail: detail.to_string(),
    }
}

const DLT_NULL: u32 = 0;
const DLT_EN10MB: u32 = 1;
const DLT_RAW: u32 = 101;
const DLT_LINUX_SLL: u32 = 113;
const DLT_LINUX_SLL2: u32 = 276;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;

const ETHERNET_HEADER_LEN: usize = 14;
const ETHERNET_MAC_LEN: usize = 6;
const VLAN_TAG_LEN: usize = 4;
const NULL_HEADER_LEN: usize = 4;
const SLL_HEADER_LEN: usize = 16;
const SLL2_HEADER_LEN: usize = 20;
/// Offset of the big-endian 16-bit packet type in an SLL v1 header.
const SLL_PACKET_TYPE_AT: usize = 0;
/// Offset of the one-byte packet type in an SLL2 header.
const SLL2_PACKET_TYPE_AT: usize = 10;

/// pcapng default timestamp resolution (microseconds) when the interface
/// carries no valid if_tsresol option.
const DEFAULT_UNITS_PER_SEC: u64 = 1_000_000;
const NANOS_PER_SEC: f64 = 1_000_000_000.0;
const MICROS_PER_SEC: f64 = 1_000_000.0;

impl LinkType {
    fn from_dlt(dlt: u32) -> Result<Self, CaptureError> {
        match dlt {
            DLT_NULL => Ok(Self::Null),
            DLT_EN10MB => Ok(Self::Ethernet),
            DLT_RAW => Ok(Self::RawIp),
            DLT_LINUX_SLL => Ok(Self::LinuxSll),
            DLT_LINUX_SLL2 => Ok(Self::LinuxSll2),
            other => Err(CaptureError::UnsupportedLinkType(other)),
        }
    }
}

/// Per-interface state of a pcapng section.
struct Interface {
    link_type: LinkType,
    units_per_sec: u64,
    ts_offset_secs: u64,
}

/// Reads every packet of a pcap or pcapng capture held in memory.
///
/// Copies each packet; [`for_each_packet`] visits them without copying.
pub fn read_packets(data: &[u8]) -> Result<Vec<RawPacket>, CaptureError> {
    let mut packets = Vec::new();
    for_each_packet(data, |p| packets.push(p.to_owned_packet()))?;
    Ok(packets)
}

/// Calls `visit` for every packet of a pcap or pcapng capture held in
/// memory, in file order, borrowing the packet bytes from `data`.
///
/// A capture that is cut off mid-record yields the packets read before the
/// damage; only the file header decides between success and
/// [`CaptureError::NotACapture`]. In pcapng, packets of an interface with an
/// unsupported link type are skipped; Simple Packet Blocks belong to
/// interface 0 and, having no timestamp of their own, take the timestamp of
/// the previous packet (0.0 when none came before); the read fails only when the capture
/// declares interfaces and none of them is supported.
pub fn for_each_packet<F>(data: &[u8], visit: F) -> Result<(), CaptureError>
where
    F: FnMut(Packet<'_>),
{
    if PcapNGSlice::from_slice(data).is_ok() {
        return read_pcapng(data, visit);
    }
    if LegacyPcapSlice::from_slice(data).is_ok() {
        return read_legacy(data, visit);
    }
    Err(CaptureError::NotACapture)
}

fn read_legacy<F>(data: &[u8], mut visit: F) -> Result<(), CaptureError>
where
    F: FnMut(Packet<'_>),
{
    let slice = LegacyPcapSlice::from_slice(data).map_err(|_| CaptureError::NotACapture)?;
    let link_type = LinkType::from_dlt(slice.header.network.0 as u32)?;
    let frac_per_sec = if slice.header.is_nanosecond_precision() {
        NANOS_PER_SEC
    } else {
        MICROS_PER_SEC
    };

    for block in slice {
        let Ok(PcapBlockOwned::Legacy(frame)) = block else {
            break;
        };
        visit(Packet {
            ts: f64::from(frame.ts_sec) + f64::from(frame.ts_usec) / frac_per_sec,
            interface: 0,
            link_type,
            data: frame.data,
        });
    }
    Ok(())
}

/// Converts an enhanced packet timestamp to seconds. Saturating arithmetic
/// keeps a hostile `if_tsoffset` from overflowing.
fn pcapng_ts(ts_high: u32, ts_low: u32, iface: &Interface) -> f64 {
    let ticks = (u64::from(ts_high) << 32) | u64::from(ts_low);
    let units = iface.units_per_sec.max(1);
    let secs = iface.ts_offset_secs.saturating_add(ticks / units);
    secs as f64 + (ticks % units) as f64 / units as f64
}

fn read_pcapng<F>(data: &[u8], mut visit: F) -> Result<(), CaptureError>
where
    F: FnMut(Packet<'_>),
{
    let slice = PcapNGSlice::from_slice(data).map_err(|_| CaptureError::NotACapture)?;

    // Interfaces of the current section by id; `None` for an interface
    // whose link type is not supported, so its packets are skipped.
    let mut interfaces: Vec<Option<Interface>> = Vec::new();
    let mut supported_seen = false;
    let mut first_unsupported: Option<u32> = None;
    let mut last_ts = 0.0;
    for block in slice {
        let Ok(PcapBlockOwned::NG(block)) = block else {
            break;
        };
        match block {
            Block::SectionHeader(_) => interfaces.clear(),
            Block::InterfaceDescription(idb) => {
                let dlt = idb.linktype.0 as u32;
                let iface = match LinkType::from_dlt(dlt) {
                    Ok(link_type) => {
                        supported_seen = true;
                        Some(Interface {
                            link_type,
                            units_per_sec: idb.ts_resolution().unwrap_or(DEFAULT_UNITS_PER_SEC),
                            ts_offset_secs: idb.ts_offset().max(0) as u64,
                        })
                    }
                    Err(_) => {
                        first_unsupported.get_or_insert(dlt);
                        None
                    }
                };
                interfaces.push(iface);
            }
            Block::EnhancedPacket(epb) => {
                let Some(Some(iface)) = interfaces.get(epb.if_id as usize) else {
                    continue;
                };
                // The parsed data slice includes the block's 4-byte padding.
                let captured = epb.data.len().min(epb.caplen as usize);
                last_ts = pcapng_ts(epb.ts_high, epb.ts_low, iface);
                visit(Packet {
                    ts: last_ts,
                    interface: epb.if_id,
                    link_type: iface.link_type,
                    data: &epb.data[..captured],
                });
            }
            Block::SimplePacket(spb) => {
                let Some(Some(iface)) = interfaces.first() else {
                    continue;
                };
                visit(Packet {
                    ts: last_ts,
                    interface: 0,
                    link_type: iface.link_type,
                    data: spb.packet_data(),
                });
            }
            _ => {}
        }
    }
    match first_unsupported {
        Some(dlt) if !supported_seen => Err(CaptureError::UnsupportedLinkType(dlt)),
        _ => Ok(()),
    }
}

fn be_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at + 2)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

fn is_ip_ethertype(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_IPV4 || ethertype == ETHERTYPE_IPV6
}

/// Returns `data[header_len..]` when the protocol field is an IP ethertype.
fn ip_after(data: &[u8], header_len: usize, proto_at: usize) -> Option<&[u8]> {
    if !is_ip_ethertype(be_u16(data, proto_at)?) {
        return None;
    }
    data.get(header_len..)
}

/// Returns the source MAC address of an Ethernet frame; `None` for other
/// link types and for frames too short to hold the header.
pub fn source_mac<'a>(p: impl Into<Packet<'a>>) -> Option<[u8; 6]> {
    let p = p.into();
    if p.link_type != LinkType::Ethernet {
        return None;
    }
    let mac = p.data.get(ETHERNET_MAC_LEN..2 * ETHERNET_MAC_LEN)?;
    mac.try_into().ok()
}

/// Returns the link-layer packet type of a Linux cooked frame (SLL v1 or
/// SLL2): 0 for a packet to this host, 4 for one sent by it, and so on.
/// `None` for other link types and for frames too short to hold it.
pub fn packet_type<'a>(p: impl Into<Packet<'a>>) -> Option<u8> {
    let p = p.into();
    match p.link_type {
        LinkType::LinuxSll => u8::try_from(be_u16(p.data, SLL_PACKET_TYPE_AT)?).ok(),
        LinkType::LinuxSll2 => p.data.get(SLL2_PACKET_TYPE_AT).copied(),
        LinkType::Ethernet | LinkType::Null | LinkType::RawIp => None,
    }
}

/// Returns the IP packet inside a captured frame, or `None` for frames that
/// are too short or carry something other than IPv4 or IPv6.
///
/// Ethernet frames may carry one 802.1Q tag.
pub fn strip_link_layer<'a>(p: impl Into<Packet<'a>>) -> Option<&'a [u8]> {
    let p = p.into();
    let data = p.data;
    match p.link_type {
        LinkType::Ethernet => {
            let ethertype_at = ETHERNET_HEADER_LEN - 2;
            if be_u16(data, ethertype_at)? == ETHERTYPE_VLAN {
                return ip_after(
                    data,
                    ETHERNET_HEADER_LEN + VLAN_TAG_LEN,
                    ethertype_at + VLAN_TAG_LEN,
                );
            }
            ip_after(data, ETHERNET_HEADER_LEN, ethertype_at)
        }
        LinkType::Null => data.get(NULL_HEADER_LEN..),
        LinkType::RawIp => Some(data),
        LinkType::LinuxSll => ip_after(data, SLL_HEADER_LEN, SLL_HEADER_LEN - 2),
        LinkType::LinuxSll2 => ip_after(data, SLL2_HEADER_LEN, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::capture_fixtures::*;

    const CLOSE_ENOUGH: f64 = 1e-6;

    fn two_frames() -> Vec<(f64, Vec<u8>)> {
        vec![
            (
                1_700_000_000.25,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"one"),
            ),
            (
                1_700_000_001.5,
                udp_v4("10.0.0.2:5060", "10.0.0.1:5060", b"two"),
            ),
        ]
    }

    fn assert_matches(got: &[RawPacket], want: &[(f64, Vec<u8>)]) {
        assert_eq!(got.len(), want.len());
        for (g, (ts, data)) in got.iter().zip(want) {
            assert!((g.ts - ts).abs() < CLOSE_ENOUGH, "ts {} vs {}", g.ts, ts);
            assert_eq!(&g.data, data);
            assert_eq!(g.link_type, LinkType::Ethernet);
        }
    }

    const TEST_LIMIT: u64 = 1 << 20;

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    #[test]
    fn gzip_pcap_is_unpacked() {
        let cap = pcap_bytes(1, &two_frames());
        let got = decompress_if_needed(gzip(&cap), TEST_LIMIT).unwrap();
        assert_eq!(got, cap);
        assert_matches(&read_packets(&got).unwrap(), &two_frames());
    }

    #[test]
    fn gzip_pcapng_is_unpacked() {
        let cap = pcapng_bytes(1, &two_frames());
        let got = decompress_if_needed(gzip(&cap), TEST_LIMIT).unwrap();
        assert_matches(&read_packets(&got).unwrap(), &two_frames());
    }

    #[test]
    fn zstd_pcap_is_unpacked() {
        let cap = pcap_bytes(1, &two_frames());
        let got = decompress_if_needed(zstd(&cap), TEST_LIMIT).unwrap();
        assert_eq!(got, cap);
        assert_matches(&read_packets(&got).unwrap(), &two_frames());
    }

    #[test]
    fn zstd_pcapng_is_unpacked() {
        let cap = pcapng_bytes(1, &two_frames());
        let got = decompress_if_needed(zstd(&cap), TEST_LIMIT).unwrap();
        assert_matches(&read_packets(&got).unwrap(), &two_frames());
    }

    #[test]
    fn concatenated_gzip_members_are_joined() {
        let mut both = gzip(b"abc");
        both.extend(gzip(b"def"));
        assert_eq!(decompress_if_needed(both, TEST_LIMIT).unwrap(), b"abcdef");
    }

    /// A skippable zstd frame holding `payload`, as pzstd writes before
    /// each data frame.
    fn skippable(payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x50, 0x2a, 0x4d, 0x18];
        frame.extend((payload.len() as u32).to_le_bytes());
        frame.extend(payload);
        frame
    }

    #[test]
    fn concatenated_zstd_frames_are_joined() {
        let mut both = zstd(b"abc");
        both.extend(zstd(b"def"));
        assert_eq!(decompress_if_needed(both, TEST_LIMIT).unwrap(), b"abcdef");
    }

    #[test]
    fn skippable_zstd_frames_are_passed_over() {
        let cap = pcap_bytes(1, &two_frames());
        let (head, tail) = cap.split_at(cap.len() / 2);
        let mut packed = skippable(&[1, 2, 3, 4]);
        packed.extend(zstd(head));
        packed.extend(skippable(&[]));
        packed.extend(zstd(tail));
        assert_eq!(decompress_if_needed(packed, TEST_LIMIT).unwrap(), cap);
    }

    #[test]
    fn a_skippable_frame_running_past_the_end_is_an_error() {
        let mut packed = skippable(&[1, 2, 3, 4]);
        packed.truncate(packed.len() - 1);
        let err = decompress_if_needed(packed, TEST_LIMIT).unwrap_err();
        assert!(
            matches!(err, DecompressError::Corrupt { format: "zstd", .. }),
            "{err}"
        );
    }

    #[test]
    fn the_limit_covers_all_zstd_frames_together() {
        let mut both = zstd(&[7u8; 3000]);
        both.extend(zstd(&[7u8; 3000]));
        let err = decompress_if_needed(both.clone(), 5999).unwrap_err();
        assert_eq!(err, DecompressError::TooLarge { limit: 5999 });
        assert_eq!(decompress_if_needed(both, 6000).unwrap().len(), 6000);
    }

    #[test]
    fn uncompressed_data_passes_through() {
        let cap = pcap_bytes(1, &two_frames());
        assert_eq!(decompress_if_needed(cap.clone(), TEST_LIMIT).unwrap(), cap);
        assert!(decompress_if_needed(Vec::new(), TEST_LIMIT)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn truncated_gzip_is_an_error() {
        let mut packed = gzip(&pcap_bytes(1, &two_frames()));
        packed.truncate(packed.len() / 2);
        let err = decompress_if_needed(packed, TEST_LIMIT).unwrap_err();
        assert!(
            matches!(err, DecompressError::Corrupt { format: "gzip", .. }),
            "{err}"
        );
    }

    #[test]
    fn garbage_after_the_gzip_magic_is_an_error() {
        let err = decompress_if_needed(vec![0x1f, 0x8b, 0xff, 0xff, 0xff], TEST_LIMIT).unwrap_err();
        assert!(
            matches!(err, DecompressError::Corrupt { format: "gzip", .. }),
            "{err}"
        );
    }

    #[test]
    fn truncated_zstd_is_an_error() {
        let mut packed = zstd(&pcap_bytes(1, &two_frames()));
        packed.truncate(packed.len() - 3);
        let err = decompress_if_needed(packed, TEST_LIMIT).unwrap_err();
        assert!(
            matches!(err, DecompressError::Corrupt { format: "zstd", .. }),
            "{err}"
        );
    }

    #[test]
    fn bare_zstd_magic_is_an_error() {
        let err = decompress_if_needed(ZSTD_MAGIC.to_vec(), TEST_LIMIT).unwrap_err();
        assert!(
            matches!(err, DecompressError::Corrupt { format: "zstd", .. }),
            "{err}"
        );
    }

    #[test]
    fn output_over_the_limit_is_refused_and_at_the_limit_is_kept() {
        let data = vec![7u8; 4096];
        for packed in [gzip(&data), zstd(&data)] {
            let err = decompress_if_needed(packed.clone(), 4095).unwrap_err();
            assert_eq!(err, DecompressError::TooLarge { limit: 4095 });
            assert_eq!(decompress_if_needed(packed, 4096).unwrap(), data);
        }
    }

    #[test]
    fn a_small_stream_expanding_far_past_the_limit_is_cut_off() {
        let bomb = gzip(&vec![0u8; 8 << 20]);
        assert!(bomb.len() < 64 << 10);
        let err = decompress_if_needed(bomb, TEST_LIMIT).unwrap_err();
        assert_eq!(err, DecompressError::TooLarge { limit: TEST_LIMIT });
    }

    #[test]
    fn limit_error_names_the_limit() {
        let gib = DecompressError::TooLarge { limit: 1 << 30 }.to_string();
        assert!(gib.contains("1 GiB"), "{gib}");
        let mib = DecompressError::TooLarge { limit: 1 << 20 }.to_string();
        assert!(mib.contains("1 MiB"), "{mib}");
        let odd = DecompressError::TooLarge { limit: 1000 }.to_string();
        assert!(odd.contains("1000 bytes"), "{odd}");
    }

    #[test]
    fn reads_classic_pcap() {
        let frames = two_frames();
        let got = read_packets(&pcap_bytes(1, &frames)).unwrap();
        assert_matches(&got, &frames);
    }

    #[test]
    fn rejects_non_capture() {
        assert_eq!(read_packets(b"hello"), Err(CaptureError::NotACapture));
    }

    #[test]
    fn reads_pcapng() {
        let frames = two_frames();
        let got = read_packets(&pcapng_bytes(1, &frames)).unwrap();
        assert_matches(&got, &frames);
    }

    #[test]
    fn strips_ethernet_to_ip() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let p = RawPacket {
            ts: 0.0,
            interface: 0,
            link_type: LinkType::Ethernet,
            data: frame.clone(),
        };
        assert_eq!(strip_link_layer(&p), Some(&frame[14..]));
    }

    #[test]
    fn for_each_packet_borrows_every_packet_in_order() {
        let frames = two_frames();
        let cap = pcap_bytes(1, &frames);
        let mut seen = Vec::new();
        for_each_packet(&cap, |p| seen.push((p.ts, p.data.to_vec()))).unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].1, frames[1].1);
        assert!(for_each_packet(b"hello", |_| {}).is_err());
    }

    #[test]
    fn pcapng_unsupported_interface_is_skipped() {
        let a = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"keep");
        let b = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"skip");
        let cap = pcapng_bytes_multi(
            &[147, 1],
            &[(0, 1.0, b.clone()), (1, 2.0, a.clone()), (0, 3.0, b)],
        );
        let got = read_packets(&cap).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, a);
        assert_eq!(got[0].link_type, LinkType::Ethernet);
    }

    #[test]
    fn pcapng_with_only_unsupported_interfaces_fails() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let cap = pcapng_bytes_multi(&[147, 148], &[(0, 1.0, frame)]);
        assert_eq!(
            read_packets(&cap),
            Err(CaptureError::UnsupportedLinkType(147))
        );
    }

    #[test]
    fn pcapng_packets_carry_their_interface_index() {
        let f = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let cap = pcapng_bytes_multi(
            &[1, 1],
            &[(1, 1.0, f.clone()), (0, 2.0, f.clone()), (1, 3.0, f)],
        );
        let got = read_packets(&cap).unwrap();
        let ifaces: Vec<u32> = got.iter().map(|p| p.interface).collect();
        assert_eq!(ifaces, vec![1, 0, 1]);
    }

    #[test]
    fn classic_pcap_packets_are_interface_zero() {
        let got = read_packets(&pcap_bytes(1, &two_frames())).unwrap();
        assert!(got.iter().all(|p| p.interface == 0));
    }

    #[test]
    fn pcapng_simple_packet_block_uses_interface_zero_and_previous_ts() {
        let f = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let mut cap = pcapng_bytes_multi(&[1], &[(0, 5.0, f.clone())]);
        let mut body = (f.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&f);
        body.resize(4 + f.len().div_ceil(4) * 4, 0);
        let total = (12 + body.len()) as u32;
        cap.extend_from_slice(&3u32.to_le_bytes());
        cap.extend_from_slice(&total.to_le_bytes());
        cap.extend_from_slice(&body);
        cap.extend_from_slice(&total.to_le_bytes());
        let got = read_packets(&cap).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].interface, 0);
        assert!((got[1].ts - 5.0).abs() < CLOSE_ENOUGH);
        assert_eq!(got[1].data, f);
    }

    #[test]
    fn pcapng_simple_packet_block_without_previous_packet_has_ts_zero() {
        let f = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let mut cap = pcapng_bytes_multi(&[1], &[]);
        let mut body = (f.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&f);
        body.resize(4 + f.len().div_ceil(4) * 4, 0);
        let total = (12 + body.len()) as u32;
        cap.extend_from_slice(&3u32.to_le_bytes());
        cap.extend_from_slice(&total.to_le_bytes());
        cap.extend_from_slice(&body);
        cap.extend_from_slice(&total.to_le_bytes());
        let got = read_packets(&cap).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ts, 0.0);
    }

    #[test]
    fn strips_sll2_to_ip() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let ip = &frame[14..];
        let cap = pcap_bytes(276, &[(1.0, sll2_wrap(ip))]);
        let got = read_packets(&cap).unwrap();
        assert_eq!(got[0].link_type, LinkType::LinuxSll2);
        assert_eq!(strip_link_layer(&got[0]), Some(ip));
    }

    #[test]
    fn packet_type_comes_from_the_cooked_header() {
        let ip = ip_only(&udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x"));
        let mut sll2 = sll2_wrap(&ip);
        sll2[10] = 4;
        let p = |link_type, data| RawPacket {
            ts: 1.0,
            interface: 0,
            link_type,
            data,
        };
        assert_eq!(packet_type(&p(LinkType::LinuxSll2, sll2)), Some(4));
        let mut sll = 4u16.to_be_bytes().to_vec();
        sll.extend_from_slice(&[0; 12]);
        sll.extend_from_slice(&0x0800u16.to_be_bytes());
        sll.extend_from_slice(&ip);
        assert_eq!(packet_type(&p(LinkType::LinuxSll, sll)), Some(4));
        let eth = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        assert_eq!(packet_type(&p(LinkType::Ethernet, eth)), None);
        assert_eq!(packet_type(&p(LinkType::RawIp, ip)), None);
        assert_eq!(packet_type(&p(LinkType::LinuxSll2, vec![0; 10])), None);
    }

    #[test]
    fn strips_vlan_tagged_ethernet() {
        let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        let mut tagged = frame[..12].to_vec();
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
        tagged.extend_from_slice(&frame[12..]);
        let p = RawPacket {
            ts: 0.0,
            interface: 0,
            link_type: LinkType::Ethernet,
            data: tagged,
        };
        assert_eq!(strip_link_layer(&p), Some(&frame[14..]));
    }

    #[test]
    fn non_ip_ethertype_is_none() {
        let mut frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x");
        frame[12] = 0x08;
        frame[13] = 0x06; // ARP
        let p = RawPacket {
            ts: 0.0,
            interface: 0,
            link_type: LinkType::Ethernet,
            data: frame,
        };
        assert_eq!(strip_link_layer(&p), None);
    }

    #[test]
    fn short_frames_are_none() {
        for lt in [
            LinkType::Ethernet,
            LinkType::Null,
            LinkType::LinuxSll,
            LinkType::LinuxSll2,
        ] {
            let p = RawPacket {
                ts: 0.0,
                interface: 0,
                link_type: lt,
                data: vec![0; 3],
            };
            assert_eq!(strip_link_layer(&p), None);
        }
    }

    #[test]
    fn rejects_unknown_link_type() {
        let cap = pcap_bytes(147, &two_frames());
        assert_eq!(
            read_packets(&cap),
            Err(CaptureError::UnsupportedLinkType(147))
        );
    }

    #[test]
    fn hostile_pcapng_timestamp_offset_does_not_panic() {
        let frames = vec![(5.5, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", b"x"))];
        let cap = pcapng_bytes_with_options(1, Some(0), Some(i64::MAX), &frames);
        let got = read_packets(&cap).unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].ts.is_finite());
        assert!(got[0].ts >= i64::MAX as f64);
    }
}
