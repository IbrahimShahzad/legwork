//! Merging several captures of the same traffic into one message list.
//!
//! Captures taken on different hosts see the same packets. A merge lines
//! their clocks up, drops the copies, flags UDP SIP retransmissions and
//! numbers the result by time.
//!
//! Rules:
//! - A duplicate is a message with the same source address, destination
//!   address, transport and payload bytes as a kept message from a
//!   different source no more than `window_ms` earlier (after clock
//!   alignment). The window is measured from the last kept copy of each
//!   other source, and the first copy seen is the one kept.
//! - Within one source a later copy is a duplicate only when it also
//!   carries the same non-zero IPv4 identification as the kept copy: two
//!   captures of one datagram on the same host. Equal bytes alone never
//!   make a duplicate there, so real double sends stay visible.
//!   Byte-identical messages framed from one TCP segment share its
//!   identification, so this rule would count all but the first as copies.
//! - Loopback traffic (127.0.0.0/8, ::1) never counts as a duplicate: each
//!   host has its own loopback, so equal packets are different packets.
//! - A UDP SIP message sent again with the same payload by the same source
//!   address at least T1 (500 ms, RFC 3261 section 17.1.1.1) after the
//!   previous send is a retransmission. It is flagged and always kept.
//! - Every merged message carries its input index as `capture_point`, so
//!   loopback lanes and retransmissions are told apart per capture point
//!   even when several points come from one file.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::model::{Message, Payload};
use crate::net::Transport;

/// Default duplicate window in milliseconds.
pub const DEFAULT_WINDOW_MS: u32 = 50;

/// SIP timer T1 in seconds (RFC 3261 section 17.1.1.1): the shortest gap
/// between a UDP request and its first retransmission.
const SIP_T1_SECS: f64 = 0.5;

/// Tolerance for floating point time comparisons, in seconds.
const TIME_EPSILON_SECS: f64 = 1e-9;

/// Milliseconds per second.
const MS_PER_SEC: f64 = 1000.0;

/// How captures are merged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MergeOptions {
    /// Remove duplicates from the result; when false they are only counted.
    pub drop_duplicates: bool,
    /// Shift every source by its estimated clock offset against source 0.
    pub align_clocks: bool,
    /// Whether the view shows flagged retransmissions. The merge always
    /// keeps them; this setting travels with the options for the view.
    pub keep_retransmissions_visible: bool,
    /// Largest gap between two copies of a packet, in milliseconds.
    pub window_ms: u32,
    /// Host name each source was captured on, by source index.
    pub captured_on: Vec<String>,
}

impl Default for MergeOptions {
    /// Drop duplicates, align clocks, show retransmissions, 50 ms window.
    fn default() -> Self {
        Self {
            drop_duplicates: true,
            align_clocks: true,
            keep_retransmissions_visible: true,
            window_ms: DEFAULT_WINDOW_MS,
            captured_on: Vec::new(),
        }
    }
}

/// What a merge did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MergeReport {
    /// Messages read from each input source, by input index.
    pub per_source: Vec<usize>,
    /// Messages found to be copies of a message from another source.
    pub duplicates: usize,
    /// Clock offset of each source against source 0, in milliseconds, added
    /// to its timestamps when aligning; `None` when it shares no packet
    /// with source 0. Source 0 is always `Some(0)`.
    pub offsets_ms: Vec<Option<i64>>,
    /// Messages flagged as UDP SIP retransmissions.
    pub retransmissions: usize,
}

/// Identity of a packet on the wire: source, destination, transport and a
/// hash of the payload bytes. Equal keys are confirmed by comparing bytes.
type PacketKey = (SocketAddr, SocketAddr, u8, u64);

/// Where a packet was seen from: sender MAC, TTL and link-layer packet
/// type (outgoing or to this host on a Linux cooked capture) as captured.
type Vantage = (Option<[u8; 6]>, Option<u8>, Option<u8>);

/// A message with the index of the input source it came from.
type Laned = (usize, Message);

/// Merges captures into one list ordered by time.
///
/// Offsets come from the median time difference of shared packets against
/// source 0 and are applied when `opts.align_clocks` is set. Duplicates are
/// then dropped (or only counted), retransmissions flagged, and `id`
/// re-numbered densely from 0 in time order. The input ids are not kept;
/// a message is traced back to its capture by `source` and `interface`,
/// and `capture_point` is set to the index of its input source.
pub fn merge(sources: Vec<Vec<Message>>, opts: &MergeOptions) -> (Vec<Message>, MergeReport) {
    #[cfg(test)]
    count_run();
    let per_source = sources.iter().map(Vec::len).collect();
    let offsets_ms = clock_offsets(&as_refs(&sources));
    let shifts = if opts.align_clocks {
        offsets_ms.clone()
    } else {
        Vec::new()
    };
    let laned = into_time_order(sources, &shifts);
    let (mut merged, duplicates) = remove_duplicates(laned, opts);
    let retransmissions = flag_retransmissions(&mut merged);
    for (id, m) in merged.iter_mut().enumerate() {
        m.id = id;
    }
    let report = MergeReport {
        per_source,
        duplicates,
        offsets_ms,
        retransmissions,
    };
    (merged, report)
}

/// What [`merge`] would report for `sources` and `opts`, without cloning
/// any message or building the merged list.
///
/// Counts are those of the merge; the retransmission count follows
/// `opts.drop_duplicates` the same way the merged list does.
pub fn report(sources: &[Vec<Message>], opts: &MergeOptions) -> MergeReport {
    report_refs(&as_refs(sources), opts)
}

/// [`report`] over sources that are references, such as the output of
/// [`split_capture_refs`].
pub fn report_refs(sources: &[Vec<&Message>], opts: &MergeOptions) -> MergeReport {
    #[cfg(test)]
    count_run();
    let offsets_ms = clock_offsets(sources);
    let shifts = if opts.align_clocks {
        offsets_ms.as_slice()
    } else {
        &[]
    };
    let ordered = time_ordered_refs(sources, shifts);
    let (kept, duplicates) = keep_refs(&ordered, opts);
    MergeReport {
        per_source: sources.iter().map(Vec::len).collect(),
        duplicates,
        offsets_ms,
        retransmissions: count_retransmissions(&kept),
    }
}

/// The sources as vectors of references.
fn as_refs(sources: &[Vec<Message>]) -> Vec<Vec<&Message>> {
    sources.iter().map(|s| s.iter().collect()).collect()
}

#[cfg(test)]
thread_local! {
    /// How many merges or reports ran on this thread.
    static RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts one merge or report run on this thread.
#[cfg(test)]
fn count_run() {
    RUNS.with(|runs| runs.set(runs.get() + 1));
}

/// How many merges or reports ran on this thread so far.
#[cfg(test)]
pub(crate) fn runs() -> usize {
    RUNS.with(std::cell::Cell::get)
}

/// A message by reference with its shifted time and input index.
type LanedRef<'a> = (usize, f64, &'a Message);

/// Every message by reference with its shifted time, sorted by time like
/// [`into_time_order`].
fn time_ordered_refs<'a>(
    sources: &[Vec<&'a Message>],
    shifts_ms: &[Option<i64>],
) -> Vec<LanedRef<'a>> {
    let mut out: Vec<LanedRef> = Vec::with_capacity(sources.iter().map(Vec::len).sum());
    for (lane, messages) in sources.iter().enumerate() {
        let shift = shifts_ms.get(lane).copied().flatten().unwrap_or(0) as f64 / MS_PER_SEC;
        out.extend(messages.iter().map(|&m| (lane, m.ts + shift, m)));
    }
    out.sort_by(|a, b| a.1.total_cmp(&b.1));
    out
}

/// The borrowing twin of [`remove_duplicates`]: the kept messages with
/// their times and the duplicate count.
fn keep_refs<'a>(ordered: &[LanedRef<'a>], opts: &MergeOptions) -> (Vec<LanedRef<'a>>, usize) {
    let window = f64::from(opts.window_ms) / MS_PER_SEC + TIME_EPSILON_SECS;
    let mut last_seen: HashMap<PacketKey, Vec<(usize, usize)>> = HashMap::new();
    let mut kept: Vec<LanedRef> = Vec::with_capacity(ordered.len());
    let mut duplicates = 0;
    for &(lane, ts, m) in ordered {
        if is_loopback_packet(m) {
            kept.push((lane, ts, m));
            continue;
        }
        let entries = last_seen.entry(packet_key(m)).or_default();
        let copy = entries.iter().any(|&(other, at)| {
            let earlier = kept[at].2;
            (other != lane || same_ip_datagram(earlier, m))
                && ts - kept[at].1 <= window
                && earlier.raw == m.raw
        });
        if copy {
            duplicates += 1;
            if !opts.drop_duplicates {
                kept.push((lane, ts, m));
            }
            continue;
        }
        remember(entries, lane, kept.len());
        kept.push((lane, ts, m));
    }
    (kept, duplicates)
}

/// The borrowing twin of [`flag_retransmissions`]: how many would be
/// flagged. The input index of each message stands for the capture point
/// the merge would give it.
fn count_retransmissions(kept: &[LanedRef]) -> usize {
    let mut previous: HashMap<RetransmissionKey, usize> = HashMap::new();
    let mut flagged = 0;
    for (at, &(lane, ts, m)) in kept.iter().enumerate() {
        if m.transport != Transport::Udp || !matches!(m.payload, Payload::Sip(_)) {
            continue;
        }
        let key = retransmission_key(m, lane_point(lane));
        let Some(&before) = previous.get(&key) else {
            previous.insert(key, at);
            continue;
        };
        let (_, earlier_ts, earlier) = kept[before];
        if earlier.raw != m.raw || ts - earlier_ts + TIME_EPSILON_SECS < SIP_T1_SECS {
            continue;
        }
        flagged += 1;
        previous.insert(key, at);
    }
    flagged
}

/// The lane for a loopback address: the host its capture point was
/// captured on, so each host's loopback gets its own lane. `None` for other
/// addresses or a capture point without a host name.
pub fn loopback_lane(ip: IpAddr, capture_point: u16, captured_on: &[String]) -> Option<String> {
    if !ip.is_loopback() {
        return None;
    }
    captured_on.get(usize::from(capture_point)).cloned()
}

/// Splits messages into one source per (capture file, interface), ordered
/// by that pair; message order inside each part is kept.
pub fn split_sources(messages: Vec<Message>) -> Vec<Vec<Message>> {
    let groups = interface_groups(&messages);
    take_groups(messages, groups)
}

/// Splits the messages of one capture file into its capture points: by
/// interface when the file has several, else by vantage point (see
/// [`by_mac_ttl`]). One capture point comes back as one source.
pub fn split_capture(messages: Vec<Message>) -> Vec<Vec<Message>> {
    let groups = capture_groups(&messages);
    take_groups(messages, groups)
}

/// Like [`split_capture`] but borrowing: the same sources as references
/// into `messages`, nothing cloned.
pub fn split_capture_refs(messages: &[Message]) -> Vec<Vec<&Message>> {
    capture_groups(messages)
        .into_iter()
        .map(|group| group.into_iter().map(|at| &messages[at]).collect())
        .collect()
}

/// Splits a capture without interface information by vantage point.
///
/// A packet seen twice with different (source MAC, TTL, link-layer packet
/// type) triples was captured at two points; each such triple becomes its
/// own source, ordered by triple. The packet type tells the sending and the
/// receiving pod apart on a Linux cooked capture of one node, where MAC and
/// TTL are equal. Messages with any other triple stay together in a first
/// source. Without such repeats the messages come back as one source.
pub fn by_mac_ttl(messages: Vec<Message>) -> Vec<Vec<Message>> {
    let groups = vantage_groups(&messages);
    take_groups(messages, groups)
}

/// Whether the messages of one capture file come from more than one
/// capture point. Cheap for the common case: it compares every message's
/// interface and vantage point with the first message's, without
/// allocating, and hashes payloads only when a second vantage point exists.
pub fn has_several_capture_points(messages: &[Message]) -> bool {
    let Some(first) = messages.first() else {
        return false;
    };
    let interface = (first.source, first.interface);
    if messages
        .iter()
        .any(|m| (m.source, m.interface) != interface)
    {
        return true;
    }
    let pair = vantage(first);
    messages.iter().any(|m| vantage(m) != pair) && packet_seen_twice_apart(messages)
}

/// Whether some packet appears at two different vantage points. Each
/// packet keeps only the first one it was seen at; the walk stops at the
/// first packet seen at another.
fn packet_seen_twice_apart(messages: &[Message]) -> bool {
    let mut first_pair: HashMap<PacketKey, Vantage> = HashMap::new();
    for m in messages {
        let pair = vantage(m);
        let seen = *first_pair.entry(packet_key(m)).or_insert(pair);
        if seen != pair {
            return true;
        }
    }
    false
}

/// Indices of the messages of each capture point, as [`split_capture`]
/// groups them.
fn capture_groups(messages: &[Message]) -> Vec<Vec<usize>> {
    let mut groups = interface_groups(messages);
    if groups.len() != 1 {
        return groups;
    }
    groups.clear();
    vantage_groups(messages)
}

/// Indices of the messages of each (capture file, interface), ordered by
/// that pair.
fn interface_groups(messages: &[Message]) -> Vec<Vec<usize>> {
    let mut parts: BTreeMap<(u16, u32), Vec<usize>> = BTreeMap::new();
    for (at, m) in messages.iter().enumerate() {
        parts.entry((m.source, m.interface)).or_default().push(at);
    }
    parts.into_values().collect()
}

/// Indices of the messages of each vantage point (see [`by_mac_ttl`]).
fn vantage_groups(messages: &[Message]) -> Vec<Vec<usize>> {
    let vantage_set = vantage_pairs(messages);
    if vantage_set.is_empty() {
        return match messages.is_empty() {
            true => Vec::new(),
            false => vec![(0..messages.len()).collect()],
        };
    }
    let mut rest = Vec::new();
    let mut parts: BTreeMap<Vantage, Vec<usize>> = BTreeMap::new();
    for (at, m) in messages.iter().enumerate() {
        let pair = vantage(m);
        match vantage_set.contains(&pair) {
            true => parts.entry(pair).or_default().push(at),
            false => rest.push(at),
        }
    }
    let mut out = Vec::with_capacity(parts.len() + 1);
    if !rest.is_empty() {
        out.push(rest);
    }
    out.extend(parts.into_values());
    out
}

/// Moves each message into the group that lists its index, keeping the
/// order inside a group. Every index must appear in at most one group.
fn take_groups(messages: Vec<Message>, groups: Vec<Vec<usize>>) -> Vec<Vec<Message>> {
    let mut slots: Vec<Option<Message>> = messages.into_iter().map(Some).collect();
    groups
        .into_iter()
        .map(|group| {
            group
                .into_iter()
                .filter_map(|at| slots[at].take())
                .collect()
        })
        .collect()
}

/// The vantage points of packets that appear with more than one.
fn vantage_pairs(messages: &[Message]) -> BTreeSet<Vantage> {
    let mut seen: HashMap<PacketKey, BTreeSet<Vantage>> = HashMap::new();
    for m in messages {
        seen.entry(packet_key(m)).or_default().insert(vantage(m));
    }
    seen.into_values()
        .filter(|pairs| pairs.len() > 1)
        .flatten()
        .collect()
}

/// The vantage point a message was captured at.
fn vantage(m: &Message) -> Vantage {
    (m.src_mac, m.ttl, m.pkt_type)
}

/// One host clock: capture file, interface, sender MAC and TTL of a
/// source's first message. Lanes that differ only by link-layer packet type
/// (the sending and receiving pod on one node) share it.
type ClockKey = (u16, u32, Option<[u8; 6]>, Option<u8>);

/// The clock a source was captured with; `None` for an empty source.
fn clock_key(messages: &[&Message]) -> Option<ClockKey> {
    let m = messages.first()?;
    Some((m.source, m.interface, m.src_mac, m.ttl))
}

/// Offset of every source against source 0, in milliseconds.
///
/// Sources on one clock (see [`ClockKey`]) get one offset, estimated from
/// all their messages together, so alignment never reorders packets taken
/// on one host. Sources on source 0's clock get 0.
fn clock_offsets(sources: &[Vec<&Message>]) -> Vec<Option<i64>> {
    let Some(first) = sources.first() else {
        return Vec::new();
    };
    let keys: Vec<Option<ClockKey>> = sources.iter().map(|s| clock_key(s)).collect();
    let reference_key = clock_key(first);
    let reference = reference_times(&clock_messages(sources, &keys, reference_key));
    let mut per_clock: HashMap<Option<ClockKey>, Option<i64>> = HashMap::new();
    per_clock.insert(reference_key, Some(0));
    keys.iter()
        .map(|&key| {
            *per_clock
                .entry(key)
                .or_insert_with(|| source_offset(&clock_messages(sources, &keys, key), &reference))
        })
        .collect()
}

/// The messages of every source captured with clock `key`.
fn clock_messages<'a>(
    sources: &[Vec<&'a Message>],
    keys: &[Option<ClockKey>],
    key: Option<ClockKey>,
) -> Vec<&'a Message> {
    sources
        .iter()
        .zip(keys)
        .filter(|(_, k)| **k == key)
        .flat_map(|(s, _)| s.iter().copied())
        .collect()
}

/// Sorted send times of each non-loopback packet in the reference source.
fn reference_times(messages: &[&Message]) -> HashMap<PacketKey, Vec<f64>> {
    let mut times: HashMap<PacketKey, Vec<f64>> = HashMap::new();
    for m in messages.iter().filter(|m| !is_loopback_packet(m)) {
        times.entry(packet_key(m)).or_default().push(m.ts);
    }
    for list in times.values_mut() {
        list.sort_by(f64::total_cmp);
    }
    times
}

/// Median of (reference time minus source time) over the source's packets
/// that the reference also saw, each paired with the nearest reference copy.
fn source_offset(messages: &[&Message], reference: &HashMap<PacketKey, Vec<f64>>) -> Option<i64> {
    let mut diffs: Vec<f64> = messages
        .iter()
        .filter(|m| !is_loopback_packet(m))
        .filter_map(|m| {
            let times = reference.get(&packet_key(m))?;
            Some(nearest(times, m.ts)? - m.ts)
        })
        .collect();
    let mid = median(&mut diffs)?;
    Some((mid * MS_PER_SEC).round() as i64)
}

/// The value in a sorted, non-empty list closest to `ts`.
fn nearest(sorted: &[f64], ts: f64) -> Option<f64> {
    let at = sorted.partition_point(|&t| t < ts);
    let after = sorted.get(at).copied();
    let before = at.checked_sub(1).and_then(|i| sorted.get(i).copied());
    match (before, after) {
        (Some(b), Some(a)) => Some(if ts - b <= a - ts { b } else { a }),
        (b, a) => b.or(a),
    }
}

/// Median of the values (mean of the two middle ones for an even count);
/// `None` when empty.
fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        return Some(values[mid]);
    }
    Some((values[mid - 1] + values[mid]) / 2.0)
}

/// Tags every message with its input index (also as its `capture_point`),
/// shifts it by its source's offset when one is given, and sorts by time.
/// The sort is stable, so ties keep input-source order and then capture
/// order.
fn into_time_order(sources: Vec<Vec<Message>>, shifts_ms: &[Option<i64>]) -> Vec<Laned> {
    let mut laned: Vec<Laned> = Vec::with_capacity(sources.iter().map(Vec::len).sum());
    for (lane, messages) in sources.into_iter().enumerate() {
        let shift = shifts_ms.get(lane).copied().flatten().unwrap_or(0) as f64 / MS_PER_SEC;
        let point = lane_point(lane);
        laned.extend(messages.into_iter().map(|mut m| {
            m.ts += shift;
            m.capture_point = point;
            (lane, m)
        }));
    }
    laned.sort_by(|a, b| a.1.ts.total_cmp(&b.1.ts));
    laned
}

/// Walks messages in time order, counting each copy of a packet already
/// kept from another source within the window and dropping it when the
/// options say so. Returns the kept messages and the duplicate count.
fn remove_duplicates(laned: Vec<Laned>, opts: &MergeOptions) -> (Vec<Message>, usize) {
    let window = f64::from(opts.window_ms) / MS_PER_SEC + TIME_EPSILON_SECS;
    let mut last_seen: HashMap<PacketKey, Vec<(usize, usize)>> = HashMap::new();
    let mut kept: Vec<Message> = Vec::with_capacity(laned.len());
    let mut duplicates = 0;
    for (lane, m) in laned {
        if is_loopback_packet(&m) {
            kept.push(m);
            continue;
        }
        let key = packet_key(&m);
        let entries = last_seen.entry(key).or_default();
        let copy = entries.iter().any(|&(other, at)| {
            let earlier = &kept[at];
            (other != lane || same_ip_datagram(earlier, &m))
                && m.ts - earlier.ts <= window
                && earlier.raw == m.raw
        });
        if copy {
            duplicates += 1;
            if !opts.drop_duplicates {
                kept.push(m);
            }
            continue;
        }
        remember(entries, lane, kept.len());
        kept.push(m);
    }
    (kept, duplicates)
}

/// Whether two messages of one lane carry the same non-zero IPv4
/// identification, so they are two captured copies of one datagram rather
/// than two sends. A zero or missing identification proves nothing.
fn same_ip_datagram(earlier: &Message, later: &Message) -> bool {
    matches!(earlier.ip_id, Some(id) if id != 0 && later.ip_id == Some(id))
}

/// Records the latest kept copy of a packet for a source lane.
fn remember(entries: &mut Vec<(usize, usize)>, lane: usize, at: usize) {
    match entries.iter_mut().find(|(other, _)| *other == lane) {
        Some(entry) => entry.1 = at,
        None => entries.push((lane, at)),
    }
}

/// Flags UDP SIP messages sent again by the same source address with the
/// same payload at least T1 after the previous send. Messages must be in
/// time order. A loopback sender is told apart by the capture point it was
/// seen at, since every host has its own loopback. Returns how many were
/// flagged.
fn flag_retransmissions(messages: &mut [Message]) -> usize {
    let mut previous: HashMap<RetransmissionKey, usize> = HashMap::new();
    let mut flagged = 0;
    for at in 0..messages.len() {
        let m = &messages[at];
        if m.transport != Transport::Udp || !matches!(m.payload, Payload::Sip(_)) {
            continue;
        }
        let key = retransmission_key(m, m.capture_point);
        let Some(&before) = previous.get(&key) else {
            previous.insert(key, at);
            continue;
        };
        let earlier = &messages[before];
        if earlier.raw != m.raw || m.ts - earlier.ts + TIME_EPSILON_SECS < SIP_T1_SECS {
            continue;
        }
        messages[at].retransmission = true;
        flagged += 1;
        previous.insert(key, at);
    }
    flagged
}

/// Sender address, capture point for a loopback sender, and payload hash:
/// equal keys are sends of the same message by the same sender.
type RetransmissionKey = (SocketAddr, Option<u16>, u64);

/// The retransmission key of `m` seen at `capture_point`.
fn retransmission_key(m: &Message, capture_point: u16) -> RetransmissionKey {
    let host = m.src.ip().is_loopback().then_some(capture_point);
    (m.src, host, payload_hash(&m.raw))
}

/// The capture point of input source `lane`; the last one for an index
/// past `u16`, which the loaders never produce.
fn lane_point(lane: usize) -> u16 {
    u16::try_from(lane).unwrap_or(u16::MAX)
}

/// True when either end of the packet is a loopback address.
fn is_loopback_packet(m: &Message) -> bool {
    m.src.ip().is_loopback() || m.dst.ip().is_loopback()
}

/// The duplicate lookup key of a message.
fn packet_key(m: &Message) -> PacketKey {
    (
        m.src,
        m.dst,
        transport_code(m.transport),
        payload_hash(&m.raw),
    )
}

/// A hashable code for a transport.
fn transport_code(transport: Transport) -> u8 {
    match transport {
        Transport::Udp => 0,
        Transport::Tcp => 1,
        Transport::Sctp => 2,
    }
}

/// Hash of the raw payload bytes.
fn payload_hash(raw: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    raw.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Payload;
    use crate::sip;

    fn opts() -> MergeOptions {
        MergeOptions {
            drop_duplicates: true,
            align_clocks: false,
            keep_retransmissions_visible: true,
            window_ms: DEFAULT_WINDOW_MS,
            captured_on: vec!["ingress".to_string(), "relay".to_string()],
        }
    }

    fn msg_between(source: u16, ts: f64, src: &str, dst: &str, cseq: u32) -> Message {
        let text = format!("OPTIONS sip:x SIP/2.0\r\nCall-ID: c1\r\nCSeq: {cseq} OPTIONS\r\n\r\n");
        Message {
            id: 99,
            ts,
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.into_bytes(),
            source,
            capture_point: source,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
        }
    }

    fn msg(source: u16, ts: f64, cseq: u32) -> Message {
        msg_between(source, ts, "10.0.0.1:5060", "10.0.0.2:5060", cseq)
    }

    #[test]
    fn duplicates_across_sources_are_dropped_and_counted() {
        let a = vec![msg(0, 1.000, 1)];
        let b = vec![msg(1, 1.010, 1), msg(1, 2.000, 2)];
        let (merged, report) = merge(vec![a, b], &opts());
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].source, 0);
        assert_eq!(report.duplicates, 1);
        assert_eq!(report.per_source, vec![1, 2]);
    }

    /// `msg` carrying IPv4 identification `ip_id`.
    fn with_ip_id(source: u16, ts: f64, cseq: u32, ip_id: u16) -> Message {
        Message {
            ip_id: Some(ip_id),
            ..msg(source, ts, cseq)
        }
    }

    #[test]
    fn report_equals_the_report_of_merge() {
        let a = vec![msg(0, 1.000, 1), msg(0, 5.000, 2), msg(0, 5.600, 2)];
        let b = vec![msg(1, 1.010, 1), msg(1, 2.000, 3)];
        let same_lane = vec![
            with_ip_id(0, 1.000, 1, 9),
            with_ip_id(0, 1.001, 1, 9),
            with_ip_id(0, 1.002, 1, 10),
            with_ip_id(0, 3.000, 2, 0),
            with_ip_id(0, 3.001, 2, 0),
        ];
        let cases = [vec![a, b], vec![same_lane]];
        for sources in cases {
            for (drop, align) in [(true, true), (true, false), (false, true), (false, false)] {
                let o = MergeOptions {
                    drop_duplicates: drop,
                    align_clocks: align,
                    ..opts()
                };
                let expected = merge(sources.clone(), &o).1;
                assert_eq!(report(&sources, &o), expected, "{drop} {align}");
            }
        }
        let one_lane = vec![vec![with_ip_id(0, 1.000, 1, 9), with_ip_id(0, 1.001, 1, 9)]];
        assert_eq!(report(&one_lane, &opts()).duplicates, 1);
    }

    #[test]
    fn same_lane_copy_with_equal_ip_id_is_a_duplicate() {
        let a = vec![with_ip_id(0, 1.000, 1, 9), with_ip_id(0, 1.001, 1, 9)];
        let (merged, report) = merge(vec![a], &opts());
        assert_eq!((merged.len(), report.duplicates), (1, 1));
    }

    #[test]
    fn same_lane_copies_need_an_equal_non_zero_ip_id() {
        let different = vec![with_ip_id(0, 1.000, 1, 9), with_ip_id(0, 1.001, 1, 10)];
        let (merged, report) = merge(vec![different], &opts());
        assert_eq!((merged.len(), report.duplicates), (2, 0));
        let zero = vec![with_ip_id(0, 1.000, 1, 0), with_ip_id(0, 1.001, 1, 0)];
        let (merged, report) = merge(vec![zero], &opts());
        assert_eq!((merged.len(), report.duplicates), (2, 0));
    }

    #[test]
    fn same_lane_copy_outside_the_window_is_kept() {
        let a = vec![with_ip_id(0, 1.000, 1, 9), with_ip_id(0, 1.051, 1, 9)];
        let (merged, report) = merge(vec![a], &opts());
        assert_eq!((merged.len(), report.duplicates), (2, 0));
    }

    #[test]
    fn same_lane_loopback_copy_with_equal_ip_id_is_kept() {
        let lo = |ts| Message {
            ip_id: Some(9),
            ..msg_between(0, ts, "127.0.0.1:5060", "127.0.0.1:5070", 1)
        };
        let (merged, report) = merge(vec![vec![lo(1.000), lo(1.001)]], &opts());
        assert_eq!((merged.len(), report.duplicates), (2, 0));
    }

    #[test]
    fn lanes_that_differ_only_by_packet_type_share_one_clock_offset() {
        // Three lanes of one capture file: another node, and the sending and
        // receiving pod of one node.
        let at = |ts, cseq, ttl, pkt_type| Message {
            ttl: Some(ttl),
            pkt_type,
            ..msg(0, ts, cseq)
        };
        const OUTGOING: Option<u8> = Some(4);
        const HOST: Option<u8> = Some(0);
        let other_node = vec![at(1.0010, 1, 62, HOST), at(3.0010, 3, 62, HOST)];
        let outgoing = vec![at(1.0000, 1, 64, OUTGOING), at(3.0000, 3, 64, OUTGOING)];
        let reply = vec![at(1.0004, 2, 64, HOST)];
        let sources = vec![other_node, outgoing, reply];
        let o = MergeOptions {
            align_clocks: true,
            ..opts()
        };
        assert_eq!(
            report(&sources, &o).offsets_ms,
            vec![Some(0), Some(1), Some(1)]
        );
        let (merged, report) = merge(sources, &o);
        assert_eq!(report.offsets_ms, vec![Some(0), Some(1), Some(1)]);
        let cseqs: Vec<String> = merged
            .iter()
            .map(|m| match &m.payload {
                Payload::Sip(s) => s.header("CSeq").unwrap_or_default().to_string(),
                _ => String::new(),
            })
            .collect();
        assert_eq!(cseqs, vec!["1 OPTIONS", "2 OPTIONS", "3 OPTIONS"]);
    }

    #[test]
    fn vantage_points_differ_by_link_layer_packet_type() {
        let at = |ts, pkt_type| Message {
            ttl: Some(64),
            pkt_type: Some(pkt_type),
            ..msg(0, ts, 1)
        };
        let messages = vec![at(1.000, 4), at(1.001, 0)];
        assert!(has_several_capture_points(&messages));
        let parts = split_capture(messages);
        let shape: Vec<Vec<f64>> = parts
            .iter()
            .map(|p| p.iter().map(|m| m.ts).collect())
            .collect();
        assert_eq!(shape, vec![vec![1.001], vec![1.000]]);
        let (merged, report) = merge(parts, &opts());
        assert_eq!((merged.len(), report.duplicates), (1, 1));
    }

    #[test]
    fn duplicates_are_kept_when_dropping_is_off() {
        let a = vec![msg(0, 1.000, 1)];
        let b = vec![msg(1, 1.010, 1)];
        let o = MergeOptions {
            drop_duplicates: false,
            ..opts()
        };
        let (merged, report) = merge(vec![a, b], &o);
        assert_eq!(merged.len(), 2);
        assert_eq!(report.duplicates, 1);
    }

    #[test]
    fn same_packet_twice_in_one_source_is_kept() {
        let a = vec![msg(0, 1.000, 1), msg(0, 1.010, 1)];
        let (merged, report) = merge(vec![a], &opts());
        assert_eq!(merged.len(), 2);
        assert_eq!(report.duplicates, 0);
    }

    #[test]
    fn loopback_packets_are_never_duplicates() {
        let v4 = |s, ts| msg_between(s, ts, "127.0.0.1:5060", "127.0.0.1:5070", 1);
        let v6 = |s, ts| msg_between(s, ts, "[::1]:5060", "[::1]:5070", 2);
        let a = vec![v4(0, 1.000), v6(0, 2.000)];
        let b = vec![v4(1, 1.010), v6(1, 2.010)];
        let (merged, report) = merge(vec![a, b], &opts());
        assert_eq!(merged.len(), 4);
        assert_eq!(report.duplicates, 0);
    }

    #[test]
    fn window_edges_drop_49_ms_and_keep_51_ms() {
        let (merged, report) = merge(
            vec![vec![msg(0, 1.000, 1)], vec![msg(1, 1.049, 1)]],
            &opts(),
        );
        assert_eq!((merged.len(), report.duplicates), (1, 1));
        let (merged, report) = merge(
            vec![vec![msg(0, 1.000, 1)], vec![msg(1, 1.051, 1)]],
            &opts(),
        );
        assert_eq!((merged.len(), report.duplicates), (2, 0));
    }

    #[test]
    fn udp_sip_retransmission_is_flagged_and_kept() {
        let a = vec![msg(0, 1.000, 1), msg(0, 1.500, 1), msg(0, 2.500, 1)];
        let (merged, report) = merge(vec![a], &opts());
        assert_eq!(merged.len(), 3);
        let flags: Vec<bool> = merged.iter().map(|m| m.retransmission).collect();
        assert_eq!(flags, vec![false, true, true]);
        assert_eq!(report.retransmissions, 2);
    }

    #[test]
    fn loopback_sends_on_different_hosts_are_not_retransmissions() {
        let lo = |s, ts| msg_between(s, ts, "127.0.0.1:5060", "127.0.0.1:5070", 1);
        let (merged, report) = merge(vec![vec![lo(0, 1.0)], vec![lo(1, 2.0)]], &opts());
        assert!(merged.iter().all(|m| !m.retransmission));
        assert_eq!(report.retransmissions, 0);
    }

    #[test]
    fn capture_points_of_one_file_keep_loopback_sends_apart() {
        let lo = |ts| msg_between(0, ts, "127.0.0.1:5060", "127.0.0.1:5070", 1);
        let sources = vec![vec![lo(1.0)], vec![lo(2.0)]];
        assert_eq!(report(&sources, &opts()).retransmissions, 0);
        let (merged, report) = merge(sources, &opts());
        assert!(merged.iter().all(|m| !m.retransmission));
        assert_eq!(report.retransmissions, 0);
        let points: Vec<(u16, u16)> = merged.iter().map(|m| (m.source, m.capture_point)).collect();
        assert_eq!(points, vec![(0, 0), (0, 1)]);
    }

    #[test]
    fn resend_under_t1_is_not_a_retransmission() {
        let a = vec![msg(0, 1.000, 1), msg(0, 1.400, 1)];
        let (merged, report) = merge(vec![a], &opts());
        assert!(merged.iter().all(|m| !m.retransmission));
        assert_eq!(report.retransmissions, 0);
    }

    #[test]
    fn tcp_resend_is_not_a_retransmission() {
        let mut second = msg(0, 2.000, 1);
        second.transport = Transport::Tcp;
        let mut first = msg(0, 1.000, 1);
        first.transport = Transport::Tcp;
        let (merged, report) = merge(vec![vec![first, second]], &opts());
        assert!(merged.iter().all(|m| !m.retransmission));
        assert_eq!(report.retransmissions, 0);
    }

    #[test]
    fn offset_is_the_median_of_shared_packet_differences() {
        let a = vec![msg(0, 10.000, 1), msg(0, 11.000, 2), msg(0, 12.000, 3)];
        let b = vec![msg(1, 8.000, 1), msg(1, 8.990, 2), msg(1, 10.010, 3)];
        let o = MergeOptions {
            align_clocks: true,
            ..opts()
        };
        let (merged, report) = merge(vec![a, b], &o);
        assert_eq!(report.offsets_ms, vec![Some(0), Some(2000)]);
        assert_eq!(report.duplicates, 3);
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn offset_is_reported_but_not_applied_without_alignment() {
        let a = vec![msg(0, 10.000, 1)];
        let b = vec![msg(1, 8.000, 1)];
        let (merged, report) = merge(vec![a, b], &opts());
        assert_eq!(report.offsets_ms, vec![Some(0), Some(2000)]);
        assert_eq!(report.duplicates, 0);
        assert_eq!(merged[0].ts, 8.000);
    }

    #[test]
    fn offset_is_none_without_shared_packets() {
        let a = vec![msg(0, 1.0, 1)];
        let b = vec![msg(1, 5.0, 2)];
        let o = MergeOptions {
            align_clocks: true,
            ..opts()
        };
        let (merged, report) = merge(vec![a, b], &o);
        assert_eq!(report.offsets_ms, vec![Some(0), None]);
        assert_eq!(merged[1].ts, 5.0);
    }

    #[test]
    fn ids_are_dense_and_follow_time() {
        let a = vec![msg(0, 1.0, 1), msg(0, 3.0, 3)];
        let b = vec![msg(1, 2.0, 2), msg(1, 4.0, 4)];
        let (merged, _) = merge(vec![a, b], &opts());
        let ids: Vec<usize> = merged.iter().map(|m| m.id).collect();
        assert_eq!(ids, vec![0, 1, 2, 3]);
        assert!(merged.windows(2).all(|w| w[0].ts <= w[1].ts));
        let sources: Vec<u16> = merged.iter().map(|m| m.source).collect();
        assert_eq!(sources, vec![0, 1, 0, 1]);
    }

    #[test]
    fn loopback_lane_names_the_capturing_host() {
        let on = vec!["ingress".to_string(), "relay".to_string()];
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(loopback_lane(lo, 1, &on).as_deref(), Some("relay"));
        assert_eq!(
            loopback_lane("::1".parse().unwrap(), 0, &on).as_deref(),
            Some("ingress")
        );
        assert_eq!(loopback_lane("10.0.0.1".parse().unwrap(), 0, &on), None);
        assert_eq!(loopback_lane(lo, 5, &on), None);
    }

    #[test]
    fn split_sources_groups_by_source_and_interface() {
        let mut on_eth1 = msg(0, 2.0, 2);
        on_eth1.interface = 1;
        let parts = split_sources(vec![
            msg(0, 1.0, 1),
            on_eth1,
            msg(1, 3.0, 3),
            msg(0, 4.0, 4),
        ]);
        let shape: Vec<Vec<f64>> = parts
            .iter()
            .map(|p| p.iter().map(|m| m.ts).collect())
            .collect();
        assert_eq!(shape, vec![vec![1.0, 4.0], vec![2.0], vec![3.0]]);
    }

    #[test]
    fn by_mac_ttl_splits_vantage_points_of_packets_seen_twice() {
        let at = |ts, cseq, mac: u8, ttl| {
            let mut m = msg(0, ts, cseq);
            m.src_mac = Some([0, 0, 0, 0, 0, mac]);
            m.ttl = Some(ttl);
            m
        };
        let parts = by_mac_ttl(vec![
            at(1.0, 1, 1, 64),
            at(1.001, 1, 2, 63),
            at(2.0, 2, 3, 64),
        ]);
        let shape: Vec<Vec<f64>> = parts
            .iter()
            .map(|p| p.iter().map(|m| m.ts).collect())
            .collect();
        assert_eq!(shape, vec![vec![2.0], vec![1.0], vec![1.001]]);
    }

    #[test]
    fn by_mac_ttl_keeps_one_source_without_repeats() {
        let parts = by_mac_ttl(vec![msg(0, 1.0, 1), msg(0, 2.0, 2)]);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].len(), 2);
    }

    #[test]
    fn borrowed_split_matches_the_owned_split() {
        let mut on_eth1 = msg(0, 2.0, 2);
        on_eth1.interface = 1;
        let messages = vec![msg(0, 1.0, 1), on_eth1, msg(0, 4.0, 4)];
        let refs: Vec<Vec<f64>> = split_capture_refs(&messages)
            .iter()
            .map(|p| p.iter().map(|m| m.ts).collect())
            .collect();
        let owned: Vec<Vec<f64>> = split_capture(messages)
            .iter()
            .map(|p| p.iter().map(|m| m.ts).collect())
            .collect();
        assert_eq!(refs, owned);
        assert_eq!(refs, vec![vec![1.0, 4.0], vec![2.0]]);
    }

    #[test]
    fn several_capture_points_need_interfaces_or_repeats_at_two_vantages() {
        let one = vec![msg(0, 1.0, 1), msg(0, 2.0, 2)];
        assert!(!has_several_capture_points(&one));
        let mut on_eth1 = msg(0, 2.0, 2);
        on_eth1.interface = 1;
        assert!(has_several_capture_points(&[msg(0, 1.0, 1), on_eth1]));
        let at = |ts, ttl| {
            let mut m = msg(0, ts, 1);
            m.ttl = Some(ttl);
            m
        };
        assert!(has_several_capture_points(&[at(1.0, 64), at(1.001, 63)]));
        let mut different = msg(0, 2.0, 2);
        different.ttl = Some(63);
        assert!(!has_several_capture_points(&[msg(0, 1.0, 1), different]));
    }

    #[test]
    fn several_capture_points_look_past_the_first_pair() {
        let at = |ts, cseq, ttl| {
            let mut m = msg(0, ts, cseq);
            m.ttl = Some(ttl);
            m
        };
        let spread = [at(1.0, 1, 64), at(2.0, 2, 63), at(3.0, 3, 62)];
        assert!(!has_several_capture_points(&spread));
        let repeated_later = [at(1.0, 1, 64), at(2.0, 2, 63), at(2.001, 2, 62)];
        assert!(has_several_capture_points(&repeated_later));
        let same_pair_twice = [at(1.0, 1, 64), at(1.001, 1, 64), at(2.0, 2, 63)];
        assert!(!has_several_capture_points(&same_pair_twice));
        assert!(!has_several_capture_points(&[]));
    }
}
