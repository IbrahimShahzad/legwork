//! Grouping messages into calls, user links and link suggestions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::Message;
use crate::rules::RuleSet;

/// Errors from reading or writing links.
#[derive(Debug, thiserror::Error)]
pub enum CallsError {
    #[error("links file error: {0}")]
    Io(#[from] io::Error),
    #[error("links file is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// User-made links: each group is a set of keys forming one call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Links {
    pub groups: Vec<Vec<String>>,
    /// Leg color of a key as a palette index (16..=255).
    #[serde(default)]
    pub colors: BTreeMap<String, u8>,
}

impl Links {
    /// Reads links from `path`. A missing file gives empty links.
    pub fn load(path: &Path) -> Result<Links, CallsError> {
        match fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Links::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes links to `path` atomically, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<(), CallsError> {
        crate::settings::write_atomic(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

/// Lowercase hex SHA-256 of the capture bytes.
pub fn capture_hash(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where the links for a capture are stored: `<data_dir>/links/<hash>.json`.
pub fn links_path(data_dir: &Path, hash: &str) -> PathBuf {
    data_dir.join("links").join(format!("{hash}.json"))
}

/// Ids shared by 2 to [`MAX_SUGGESTION_GROUP`] keys, sorted by id, each with
/// its key indexes in ascending order. `message_ids` holds each message's
/// ids (correlation ids plus rule ids, see [`Store::message_ids`]), aligned
/// with `message_keys`.
fn correlation_groups(
    message_ids: &[Vec<String>],
    message_keys: &[Option<usize>],
) -> Vec<(String, Vec<usize>)> {
    let mut by_id: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (ids, key) in message_ids.iter().zip(message_keys) {
        let Some(idx) = *key else { continue };
        for id in ids {
            let members = by_id.entry(id.clone()).or_default();
            // One more than the cap is enough to know the id is skipped.
            if members.len() <= MAX_SUGGESTION_GROUP {
                members.insert(idx);
            }
        }
    }
    by_id
        .into_iter()
        .filter(|(_, members)| (2..=MAX_SUGGESTION_GROUP).contains(&members.len()))
        .map(|(id, members)| (id, members.into_iter().collect()))
        .collect()
}

/// One call: one or more linked keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub id: usize,
    /// Keys ordered by first message time.
    pub keys: Vec<String>,
    /// Message ids in time order.
    pub message_ids: Vec<usize>,
    /// True when the call has more than one key.
    pub linked: bool,
}

/// Calls that are linked or suggested together, in first message order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// Call ids, ascending by first message.
    pub calls: Vec<usize>,
    /// For each call but the first, the shared correlation id that ties it
    /// to an earlier call of the cluster (or to any call when none is earlier).
    pub reasons: BTreeMap<usize, String>,
}

/// The reason call `id` joins its cluster: the id shared with the earliest
/// earlier neighbour, else with the earliest later one. `neighbours` holds
/// `(other call, reason)` pairs per call in suggestion order.
fn tie_reason(neighbours: &BTreeMap<usize, Vec<(usize, String)>>, id: usize) -> Option<String> {
    let list = neighbours.get(&id)?;
    let earlier = list.iter().filter(|(o, _)| *o < id).min_by_key(|(o, _)| *o);
    let later = list.iter().filter(|(o, _)| *o > id).min_by_key(|(o, _)| *o);
    earlier.or(later).map(|(_, r)| r.clone())
}

/// Root of `i` in a union-find forest, compressing the path.
fn find_root(parent: &mut [usize], i: usize) -> usize {
    let mut root = i;
    while parent[root] != root {
        root = parent[root];
    }
    let mut cur = i;
    while parent[cur] != root {
        let next = parent[cur];
        parent[cur] = root;
        cur = next;
    }
    root
}

/// A proposed link between two keys in different calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// The key whose first message is earlier.
    pub a: String,
    pub b: String,
    /// The shared correlation id, for example `icid:3f2a`.
    pub reason: String,
}

/// Correlation ids shared by more keys than this are not suggested.
///
/// A real call has up to a few tens of legs: every B2BUA hop on the
/// originating and terminating sides adds its own Call-ID, then forks, and
/// the Rx, Ro and Rf sessions that carry the same icid. One call through a
/// few B2BUAs can already put 13 keys on one icid. An id on many more keys than that is not
/// a per-call id: test tools and some networks reuse one icid for every
/// call. Offering every pair of such keys would be noise, and the number of
/// pairs grows with the square of the keys (2,000 calls give about 2
/// million).
pub const MAX_SUGGESTION_GROUP: usize = 32;

/// Messages plus the links the user has made between their keys.
#[derive(Debug, Clone)]
pub struct Store {
    messages: Vec<Message>,
    /// Keys in order of first message time.
    keys: Vec<String>,
    /// Index into `keys` by key.
    key_index: HashMap<String, usize>,
    /// Index into `keys` of each message, by position in `messages`.
    message_keys: Vec<Option<usize>>,
    /// Correlation ids shared by 2 to `MAX_SUGGESTION_GROUP` keys, sorted by
    /// id, with the sharing key indexes in ascending order.
    correlations: Vec<(String, Vec<usize>)>,
    /// Positions in `correlations` of the ids each key carries, by key index,
    /// ascending (so the ids are in sorted order).
    key_correlations: Vec<Vec<usize>>,
    /// Linked groups as key indexes; every group has at least two members.
    groups: Vec<BTreeSet<usize>>,
    /// Leg colors by key, including keys absent from the current capture.
    colors: BTreeMap<String, u8>,
    /// Annotation fingerprint of each message, by position in `messages`
    /// (see [`crate::annotations::numbered_fingerprints`]).
    fingerprints: Vec<String>,
    /// Correlation ids then rule ids of each message, by position in
    /// `messages`.
    message_ids: Vec<Vec<String>>,
}

impl Store {
    /// Builds a store without call-id rules. Link keys absent from
    /// `messages` are dropped.
    pub fn new(messages: Vec<Message>, links: Links) -> Self {
        Store::with_rules(messages, links, &RuleSet::default())
    }

    /// Builds a store whose message ids include the ids `rules` derive, so
    /// calls carrying the same rule id are clustered and suggested together.
    /// Link keys absent from `messages` are dropped.
    pub fn with_rules(messages: Vec<Message>, links: Links, rules: &RuleSet) -> Self {
        let mut first: HashMap<String, (f64, usize)> = HashMap::new();
        for (pos, m) in messages.iter().enumerate() {
            let Some(key) = m.key() else { continue };
            let entry = first.entry(key).or_insert((m.ts, pos));
            if m.ts.total_cmp(&entry.0).is_lt() {
                *entry = (m.ts, pos);
            }
        }
        let mut ordered: Vec<(String, (f64, usize))> = first.into_iter().collect();
        ordered.sort_by(|a, b| a.1 .0.total_cmp(&b.1 .0).then(a.1 .1.cmp(&b.1 .1)));
        let keys: Vec<String> = ordered.into_iter().map(|(k, _)| k).collect();
        let key_index: HashMap<String, usize> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.clone(), i))
            .collect();
        let message_keys: Vec<Option<usize>> = messages
            .iter()
            .map(|m| m.key().and_then(|k| key_index.get(&k).copied()))
            .collect();
        let message_ids: Vec<Vec<String>> = messages
            .iter()
            .map(|m| {
                let mut ids = m.correlation_ids();
                ids.extend(rules.ids(m));
                ids
            })
            .collect();
        let correlations = correlation_groups(&message_ids, &message_keys);
        let mut key_correlations = vec![Vec::new(); keys.len()];
        for (pos, (_, members)) in correlations.iter().enumerate() {
            for &k in members {
                key_correlations[k].push(pos);
            }
        }
        let fingerprints =
            crate::annotations::numbered_fingerprints(messages.iter().map(|m| m.raw.as_slice()));
        let mut store = Store {
            fingerprints,
            message_ids,
            messages,
            keys,
            key_index,
            message_keys,
            correlations,
            key_correlations,
            groups: Vec::new(),
            colors: links.colors.clone(),
        };
        for group in &links.groups {
            let present: Vec<&String> = group
                .iter()
                .filter(|k| store.key_index.contains_key(*k))
                .collect();
            for pair in present.windows(2) {
                store.link(pair[0], pair[1]);
            }
        }
        store
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    /// The annotation fingerprint of the message at position `id`, or an
    /// empty string (which matches nothing) when there is none.
    pub fn fingerprint(&self, id: usize) -> &str {
        self.fingerprints.get(id).map_or("", String::as_str)
    }

    /// The ids of the message at `pos`: its correlation ids followed by the
    /// ids call-id rules derive from it; empty for an unknown position.
    pub fn message_ids(&self, pos: usize) -> &[String] {
        self.message_ids.get(pos).map_or(&[], Vec::as_slice)
    }

    /// Keys in order of first message time; a key's position is its index.
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Index into [`Store::keys`] of `key`.
    pub fn key_index(&self, key: &str) -> Option<usize> {
        self.key_index.get(key).copied()
    }

    /// Index into [`Store::keys`] of the message at `pos` in
    /// [`Store::messages`]; `None` for a message without a key.
    pub fn message_key(&self, pos: usize) -> Option<usize> {
        self.message_keys.get(pos).copied().flatten()
    }

    fn group_of(&self, idx: usize) -> Option<usize> {
        self.groups.iter().position(|g| g.contains(&idx))
    }

    /// The linked group of every key index, `None` for unlinked keys.
    fn group_of_keys(&self) -> Vec<Option<usize>> {
        let mut out = vec![None; self.keys.len()];
        for (g, members) in self.groups.iter().enumerate() {
            for &k in members {
                if let Some(slot) = out.get_mut(k) {
                    *slot = Some(g);
                }
            }
        }
        out
    }

    /// Links two keys into one call. Unknown keys are ignored.
    pub fn link(&mut self, a: &str, b: &str) {
        let (Some(&ia), Some(&ib)) = (self.key_index.get(a), self.key_index.get(b)) else {
            return;
        };
        if ia == ib {
            return;
        }
        match (self.group_of(ia), self.group_of(ib)) {
            (Some(ga), Some(gb)) if ga == gb => {}
            (Some(ga), Some(gb)) => {
                let moved = self.groups.remove(gb);
                let target = if gb < ga { ga - 1 } else { ga };
                self.groups[target].extend(moved);
            }
            (Some(g), None) => {
                self.groups[g].insert(ib);
            }
            (None, Some(g)) => {
                self.groups[g].insert(ia);
            }
            (None, None) => self.groups.push(BTreeSet::from([ia, ib])),
        }
    }

    /// Removes a key from its group. A group left with one key dissolves.
    pub fn unlink(&mut self, key: &str) {
        let Some(&idx) = self.key_index.get(key) else {
            return;
        };
        let Some(g) = self.group_of(idx) else { return };
        self.groups[g].remove(&idx);
        if self.groups[g].len() < 2 {
            self.groups.remove(g);
        }
    }

    /// Calls ordered by first message time; ids are positions in that order.
    pub fn calls(&self) -> Vec<Call> {
        // Key indexes are already in first-time order, so the first member
        // of each call is its earliest key and members stay sorted.
        let group_of = self.group_of_keys();
        let mut call_keys: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (idx, group) in group_of.iter().enumerate() {
            let leader = match *group {
                Some(g) => self.groups[g].iter().next().copied().unwrap_or(idx),
                None => idx,
            };
            call_keys.entry(leader).or_default().push(idx);
        }
        // BTreeMap iterates by leader index, which is first-time order.
        let by_leader: Vec<Vec<usize>> = call_keys.into_values().collect();

        let mut call_of_key = vec![0usize; self.keys.len()];
        for (id, members) in by_leader.iter().enumerate() {
            for &k in members {
                call_of_key[k] = id;
            }
        }
        let mut message_ids: Vec<Vec<(f64, usize)>> = vec![Vec::new(); by_leader.len()];
        for (pos, m) in self.messages.iter().enumerate() {
            if let Some(idx) = self.message_key(pos) {
                message_ids[call_of_key[idx]].push((m.ts, m.id));
            }
        }
        by_leader
            .into_iter()
            .zip(message_ids)
            .enumerate()
            .map(|(id, (members, mut msgs))| {
                msgs.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                Call {
                    id,
                    linked: members.len() > 1,
                    keys: members.iter().map(|&i| self.keys[i].clone()).collect(),
                    message_ids: msgs.into_iter().map(|(_, id)| id).collect(),
                }
            })
            .collect()
    }

    /// Pairs of keys in different calls that share a correlation id, ordered
    /// by key. Ids shared by more than [`MAX_SUGGESTION_GROUP`] keys are
    /// skipped.
    pub fn suggestions(&self) -> Vec<Suggestion> {
        let group_of = self.group_of_keys();
        let same_call = |a: usize, b: usize| group_of[a].is_some() && group_of[a] == group_of[b];
        // Ids are sorted, so the first insert is the reason.
        let mut pairs: BTreeMap<(usize, usize), &str> = BTreeMap::new();
        for (id, members) in &self.correlations {
            for (i, &a) in members.iter().enumerate() {
                for &b in &members[i + 1..] {
                    if !same_call(a, b) {
                        pairs.entry((a, b)).or_insert(id);
                    }
                }
            }
        }
        pairs
            .into_iter()
            .map(|((a, b), reason)| Suggestion {
                a: self.keys[a].clone(),
                b: self.keys[b].clone(),
                reason: reason.to_string(),
            })
            .collect()
    }

    /// Connected components of `calls` where two calls are joined when a
    /// suggestion exists between their keys, ordered by first call.
    ///
    /// `calls` must be the full output of [`Store::calls`]: call ids are used
    /// as positions.
    pub fn clusters(&self, calls: &[Call]) -> Vec<Cluster> {
        debug_assert!(
            calls.iter().enumerate().all(|(i, c)| c.id == i),
            "clusters needs the full Store::calls output"
        );
        let call_of: HashMap<&str, usize> = calls
            .iter()
            .flat_map(|c| c.keys.iter().map(move |k| (k.as_str(), c.id)))
            .collect();
        let edges: Vec<(usize, usize, String)> = self
            .suggestions()
            .into_iter()
            .filter_map(|s| {
                let a = *call_of.get(s.a.as_str())?;
                let b = *call_of.get(s.b.as_str())?;
                (a != b).then(|| (a.min(b), a.max(b), s.reason))
            })
            .collect();
        let mut parent: Vec<usize> = (0..calls.len()).collect();
        for (a, b, _) in &edges {
            let (ra, rb) = (find_root(&mut parent, *a), find_root(&mut parent, *b));
            // The smaller root wins so a cluster is rooted at its first call.
            parent[ra.max(rb)] = ra.min(rb);
        }
        let mut by_root: BTreeMap<usize, Cluster> = BTreeMap::new();
        for id in 0..calls.len() {
            let root = find_root(&mut parent, id);
            let cluster = by_root.entry(root).or_insert_with(|| Cluster {
                calls: Vec::new(),
                reasons: BTreeMap::new(),
            });
            cluster.calls.push(id);
        }
        let mut neighbours: BTreeMap<usize, Vec<(usize, String)>> = BTreeMap::new();
        for (a, b, reason) in &edges {
            neighbours.entry(*a).or_default().push((*b, reason.clone()));
            neighbours.entry(*b).or_default().push((*a, reason.clone()));
        }
        for cluster in by_root.values_mut() {
            for &id in cluster.calls.iter().skip(1) {
                if let Some(reason) = tie_reason(&neighbours, id) {
                    cluster.reasons.insert(id, reason);
                }
            }
        }
        by_root.into_values().collect()
    }

    /// The first correlation id, in sorted order, that both keys carry.
    pub fn shared_id(&self, a: &str, b: &str) -> Option<String> {
        let list_a = self.key_correlations.get(self.key_index(a)?)?;
        let list_b = self.key_correlations.get(self.key_index(b)?)?;
        let common = list_a.iter().find(|p| list_b.binary_search(p).is_ok())?;
        Some(self.correlations[*common].0.clone())
    }

    /// Every correlation id the key carries, sorted.
    pub fn key_ids(&self, key: &str) -> Vec<String> {
        let Some(list) = self
            .key_index(key)
            .and_then(|i| self.key_correlations.get(i))
        else {
            return Vec::new();
        };
        list.iter()
            .map(|&p| self.correlations[p].0.clone())
            .collect()
    }

    /// The leg color of `key` as a palette index.
    pub fn color(&self, key: &str) -> Option<u8> {
        self.colors.get(key).copied()
    }

    /// Sets or clears the leg color of `key`.
    pub fn set_color(&mut self, key: &str, color: Option<u8>) {
        match color {
            Some(c) => self.colors.insert(key.to_string(), c),
            None => self.colors.remove(key),
        };
    }

    /// The current linked groups, ordered by first message time.
    pub fn links(&self) -> Links {
        Links {
            colors: self.colors.clone(),
            groups: self
                .calls()
                .into_iter()
                .filter(|c| c.linked)
                .map(|c| c.keys)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter;
    use crate::model::Payload;
    use crate::net::Transport;
    use crate::sip;

    fn sip_msg(id: usize, ts: f64, call_id: &str, icid: Option<&str>) -> Message {
        let pcv = icid
            .map(|i| format!("P-Charging-Vector: icid-value=\"{i}\"\r\n"))
            .unwrap_or_default();
        let text = format!(
            "INVITE sip:b@x SIP/2.0\r\nCall-ID: {call_id}\r\n{pcv}Content-Length: 0\r\n\r\n"
        );
        Message {
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
            id,
            ts,
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.into_bytes(),
        }
    }

    fn sip_leg_icid(
        id: usize,
        ts: f64,
        call_id: &str,
        from_tag: &str,
        icid: Option<&str>,
    ) -> Message {
        let pcv = icid
            .map(|i| format!("P-Charging-Vector: icid-value=\"{i}\"\r\n"))
            .unwrap_or_default();
        let text = format!(
            "INVITE sip:b@x SIP/2.0\r\nCall-ID: {call_id}\r\nFrom: <sip:a@x>;tag={from_tag}\r\n{pcv}Content-Length: 0\r\n\r\n"
        );
        let mut m = sip_msg(id, ts, call_id, None);
        m.payload = Payload::Sip(sip::parse(text.as_bytes()).unwrap());
        m.raw = text.into_bytes();
        m
    }

    fn sip_leg(id: usize, ts: f64, call_id: &str, from_tag: &str) -> Message {
        sip_leg_icid(id, ts, call_id, from_tag, None)
    }

    fn b2b_rules() -> RuleSet {
        RuleSet::parse(
            br#"{"rules":[{"name":"b2b","match":"^B2B\\.[01]-(?P<id>[A-Z2-7]{16})-[a-z2-7]+$","derive":{"parts":["call_id","from_tag"],"separator":"\u0000","hash":"sha256","bytes":10,"encoding":"base32"}}]}"#,
        )
        .unwrap()
    }

    fn b2b_legs() -> Vec<Message> {
        vec![
            sip_leg(0, 0.0, "abc@ue", "x1"),
            sip_leg(1, 1.0, "B2B.0-3HT3JQ35S5HFOG4D-leguidaa", "leguidaa"),
            sip_leg(2, 2.0, "B2B.1-VHE2JXURBQMKRNR7-leguidbb", "leguidbb"),
        ]
    }

    #[test]
    fn rule_chain_forms_one_cluster() {
        let store = Store::with_rules(b2b_legs(), Links::default(), &b2b_rules());
        let clusters = store.clusters(&store.calls());
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].calls, vec![0, 1, 2]);
        assert_eq!(clusters[0].reasons[&1], "b2b:3HT3JQ35S5HFOG4D");
        assert_eq!(clusters[0].reasons[&2], "b2b:VHE2JXURBQMKRNR7");
    }

    #[test]
    fn store_without_rules_does_not_link_b2b_legs() {
        let store = Store::new(b2b_legs(), Links::default());
        assert_eq!(store.clusters(&store.calls()).len(), 3);
    }

    #[test]
    fn message_ids_hold_rule_ids_after_correlation_ids() {
        let leg = sip_leg_icid(
            0,
            0.0,
            "B2B.0-3HT3JQ35S5HFOG4D-leguidaa",
            "leguidaa",
            Some("i9"),
        );
        let store = Store::with_rules(vec![leg], Links::default(), &b2b_rules());
        let ids = store.message_ids(0);
        assert_eq!(ids[0], "icid:i9");
        assert_eq!(ids[1], "b2b:3HT3JQ35S5HFOG4D");
        assert!(store.message_ids(99).is_empty());
    }

    fn avp(code: u32, flags: u8, vendor: Option<u32>, data: &[u8]) -> Vec<u8> {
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
    }

    fn aar(id: usize, ts: f64, session: &str, charging_id: &str) -> Message {
        let body = [
            avp(263, 0x40, None, session.as_bytes()),
            avp(505, 0xC0, Some(10415), charging_id.as_bytes()),
        ]
        .concat();
        let mut bytes = vec![1];
        bytes.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
        bytes.push(0x80);
        bytes.extend_from_slice(&265u32.to_be_bytes()[1..]);
        bytes.extend_from_slice(&16777236u32.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&body);
        Message {
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
            id,
            ts,
            src: "10.0.0.3:3868".parse().unwrap(),
            dst: "10.0.0.4:3868".parse().unwrap(),
            transport: Transport::Tcp,
            payload: Payload::Diameter(diameter::parse(&bytes).unwrap()),
            raw: bytes,
        }
    }

    fn three_calls() -> Store {
        Store::new(
            vec![
                sip_msg(0, 1.0, "A", None),
                sip_msg(1, 2.0, "B", None),
                sip_msg(2, 3.0, "A", None),
                sip_msg(3, 4.0, "C", None),
            ],
            Links::default(),
        )
    }

    #[test]
    fn unlinked_keys_are_separate_calls() {
        let calls = three_calls().calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].keys, vec!["sip:A"]);
        assert_eq!(calls[0].message_ids, vec![0, 2]);
        assert!(!calls[0].linked);
        assert_eq!(calls[2].id, 2);
    }

    #[test]
    fn messages_without_key_are_excluded() {
        let text = "OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let mut m = sip_msg(0, 1.0, "A", None);
        m.payload = Payload::Sip(sip::parse(text.as_bytes()).unwrap());
        assert!(Store::new(vec![m], Links::default()).calls().is_empty());
    }

    #[test]
    fn link_merges_calls_and_message_ids_stay_in_time_order() {
        let mut s = three_calls();
        s.link("sip:C", "sip:A");
        let calls = s.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].keys, vec!["sip:A", "sip:C"]);
        assert_eq!(calls[0].message_ids, vec![0, 2, 3]);
        assert!(calls[0].linked);
        assert_eq!(calls[1].keys, vec!["sip:B"]);
    }

    #[test]
    fn link_is_transitive() {
        let mut s = three_calls();
        s.link("sip:A", "sip:B");
        s.link("sip:B", "sip:C");
        let calls = s.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].keys, vec!["sip:A", "sip:B", "sip:C"]);
    }

    #[test]
    fn link_ignores_unknown_keys_and_self() {
        let mut s = three_calls();
        s.link("sip:A", "sip:nope");
        s.link("sip:A", "sip:A");
        assert_eq!(s.calls().len(), 3);
        assert!(s.links().groups.is_empty());
    }

    #[test]
    fn unlink_removes_only_that_key() {
        let mut s = three_calls();
        s.link("sip:A", "sip:B");
        s.link("sip:B", "sip:C");
        s.unlink("sip:B");
        let calls = s.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].keys, vec!["sip:A", "sip:C"]);
        assert_eq!(calls[1].keys, vec!["sip:B"]);
        s.unlink("sip:C");
        assert_eq!(s.calls().len(), 3);
        assert!(s.links().groups.is_empty());
    }

    #[test]
    fn suggests_keys_sharing_icid() {
        let mut s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("3f2a")),
                sip_msg(1, 2.0, "B", Some("3f2a")),
                sip_msg(2, 3.0, "C", Some("zzzz")),
            ],
            Links::default(),
        );
        assert_eq!(
            s.suggestions(),
            vec![Suggestion {
                a: "sip:A".into(),
                b: "sip:B".into(),
                reason: "icid:3f2a".into()
            }]
        );
        s.link("sip:A", "sip:B");
        assert!(s.suggestions().is_empty());
    }

    #[test]
    fn id_shared_by_too_many_keys_is_not_suggested() {
        let mut messages: Vec<Message> = (0..=MAX_SUGGESTION_GROUP)
            .map(|i| sip_msg(i, i as f64, &format!("K{i}"), Some("shared")))
            .collect();
        let n = messages.len();
        messages.push(sip_msg(n, 100.0, "X", Some("pair")));
        messages.push(sip_msg(n + 1, 101.0, "Y", Some("pair")));
        let s = Store::new(messages, Links::default());
        let sug = s.suggestions();
        assert!(sug.iter().all(|x| x.reason != "icid:shared"), "{sug:?}");
        assert_eq!(sug.len(), 1);
        assert_eq!(sug[0].reason, "icid:pair");
    }

    #[test]
    fn id_shared_by_max_keys_is_suggested() {
        let messages: Vec<Message> = (0..MAX_SUGGESTION_GROUP)
            .map(|i| sip_msg(i, i as f64, &format!("K{i}"), Some("shared")))
            .collect();
        let s = Store::new(messages, Links::default());
        let n = MAX_SUGGESTION_GROUP;
        assert_eq!(s.suggestions().len(), n * (n - 1) / 2);
    }

    #[test]
    fn keys_and_message_keys_index_each_other() {
        let s = three_calls();
        assert_eq!(s.keys(), ["sip:A", "sip:B", "sip:C"]);
        assert_eq!(s.message_key(2), Some(0));
        assert_eq!(s.message_key(3), Some(2));
        assert_eq!(s.message_key(99), None);
    }

    #[test]
    fn sip_and_diameter_suggested_by_charging_id() {
        let s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("3f2a")),
                aar(1, 2.0, "rx1", "3f2a"),
            ],
            Links::default(),
        );
        let sug = s.suggestions();
        assert_eq!(sug.len(), 1);
        assert_eq!((sug[0].a.as_str(), sug[0].b.as_str()), ("sip:A", "dia:rx1"));
        assert_eq!(sug[0].reason, "icid:3f2a");
    }

    #[test]
    fn links_round_trip_through_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = links_path(dir.path(), "abc");
        assert_eq!(path, dir.path().join("links").join("abc.json"));
        assert_eq!(Links::load(&path).unwrap(), Links::default());
        let mut s = three_calls();
        s.link("sip:A", "sip:C");
        s.links().save(&path).unwrap();
        let loaded = Links::load(&path).unwrap();
        assert_eq!(loaded, s.links());
        let restored = Store::new(three_calls().messages().to_vec(), loaded);
        assert_eq!(restored.calls(), s.calls());
    }

    #[test]
    fn stale_links_are_dropped_on_new() {
        let links = Links {
            groups: vec![vec!["sip:A".into(), "sip:gone".into(), "sip:B".into()]],
            ..Links::default()
        };
        let s = Store::new(three_calls().messages().to_vec(), links);
        assert_eq!(s.links().groups, vec![vec!["sip:A", "sip:B"]]);
        let only_gone = Links {
            groups: vec![vec!["sip:gone".into(), "sip:also".into()]],
            ..Links::default()
        };
        let s = Store::new(three_calls().messages().to_vec(), only_gone);
        assert_eq!(s.calls().len(), 3);
    }

    #[test]
    fn old_links_file_without_colors_loads() {
        let links: Links = serde_json::from_str(r#"{"groups":[["sip:A","sip:B"]]}"#).unwrap();
        assert_eq!(links.groups, vec![vec!["sip:A", "sip:B"]]);
        assert!(links.colors.is_empty());
    }

    #[test]
    fn clusters_join_calls_sharing_an_icid() {
        let s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("3f2a")),
                sip_msg(1, 2.0, "B", Some("3f2a")),
                sip_msg(2, 3.0, "C", Some("zzzz")),
            ],
            Links::default(),
        );
        let clusters = s.clusters(&s.calls());
        let calls: Vec<&Vec<usize>> = clusters.iter().map(|c| &c.calls).collect();
        assert_eq!(calls, vec![&vec![0, 1], &vec![2]]);
        assert_eq!(
            clusters[0].reasons.get(&1).map(String::as_str),
            Some("icid:3f2a")
        );
        assert!(!clusters[0].reasons.contains_key(&0));
        assert!(clusters[1].reasons.is_empty());
    }

    #[test]
    fn linked_call_and_suggested_call_form_one_cluster() {
        let mut s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("3f2a")),
                sip_msg(1, 2.0, "B", None),
                sip_msg(2, 3.0, "C", Some("3f2a")),
            ],
            Links::default(),
        );
        s.link("sip:A", "sip:B");
        let calls = s.calls();
        assert_eq!(calls.len(), 2);
        let clusters = s.clusters(&calls);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].calls, vec![0, 1]);
        assert_eq!(clusters[0].reasons[&1], "icid:3f2a");
    }

    /// A call through several B2BUAs: six SIP legs and three Diameter
    /// sessions carry one icid.
    #[test]
    fn icid_of_a_long_call_groups_every_leg_and_session() {
        let mut messages: Vec<Message> = (0..6)
            .map(|i| sip_msg(i, i as f64, &format!("leg{i}"), Some("i1")))
            .collect();
        messages.extend((6..9).map(|i| aar(i, i as f64, &format!("s{i}"), "i1")));
        let s = Store::new(messages, Links::default());
        let clusters = s.clusters(&s.calls());
        assert_eq!(clusters.len(), 1, "{clusters:?}");
        assert_eq!(clusters[0].calls.len(), 9);
    }

    #[test]
    fn cluster_never_exceeds_suggestion_cap() {
        let messages: Vec<Message> = (0..=MAX_SUGGESTION_GROUP)
            .map(|i| sip_msg(i, i as f64, &format!("K{i}"), Some("shared")))
            .collect();
        let s = Store::new(messages, Links::default());
        let clusters = s.clusters(&s.calls());
        assert_eq!(clusters.len(), MAX_SUGGESTION_GROUP + 1);
        assert!(clusters.iter().all(|c| c.calls.len() == 1));
    }

    #[test]
    fn colors_round_trip_through_links() {
        let mut s = three_calls();
        assert_eq!(s.color("sip:A"), None);
        s.set_color("sip:A", Some(73));
        s.set_color("sip:B", Some(175));
        s.set_color("sip:B", None);
        assert_eq!(s.color("sip:A"), Some(73));
        assert_eq!(s.color("sip:B"), None);
        let links = s.links();
        assert_eq!(links.colors, BTreeMap::from([("sip:A".to_string(), 73)]));
        let restored = Store::new(three_calls().messages().to_vec(), links);
        assert_eq!(restored.color("sip:A"), Some(73));
    }

    #[test]
    fn colors_of_absent_keys_are_kept() {
        let links = Links {
            groups: Vec::new(),
            colors: BTreeMap::from([("sip:gone".to_string(), 110)]),
        };
        let s = Store::new(three_calls().messages().to_vec(), links);
        assert_eq!(s.links().colors.get("sip:gone"), Some(&110));
    }

    #[test]
    fn shared_id_finds_common_icid() {
        let s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("3f2a")),
                sip_msg(1, 2.0, "B", Some("3f2a")),
                sip_msg(2, 3.0, "C", Some("zzzz")),
            ],
            Links::default(),
        );
        assert_eq!(s.shared_id("sip:A", "sip:B").as_deref(), Some("icid:3f2a"));
        assert_eq!(s.shared_id("sip:A", "sip:C"), None);
        assert_eq!(s.shared_id("sip:A", "sip:nope"), None);
        assert_eq!(s.key_ids("sip:A"), vec!["icid:3f2a"]);
        assert!(s.key_ids("sip:C").is_empty());
    }

    #[test]
    fn clusters_and_reasons_for_several_calls() {
        let s = Store::new(
            vec![
                sip_msg(0, 1.0, "A", Some("i1")),
                sip_msg(1, 2.0, "B", Some("i2")),
                sip_msg(2, 3.0, "C", Some("i1")),
                sip_msg(3, 4.0, "D", Some("i2")),
                sip_msg(4, 5.0, "E", Some("i3")),
                sip_msg(5, 6.0, "F", Some("i1")),
                sip_msg(6, 7.0, "F", Some("i3")),
            ],
            Links::default(),
        );
        let calls = s.calls();
        let clusters = s.clusters(&calls);
        let shape: Vec<Vec<usize>> = clusters.iter().map(|c| c.calls.clone()).collect();
        assert_eq!(shape, vec![vec![0, 2, 4, 5], vec![1, 3]]);
        let reasons = |c: &Cluster| -> Vec<(usize, String)> {
            c.reasons.iter().map(|(k, v)| (*k, v.clone())).collect()
        };
        assert_eq!(
            reasons(&clusters[0]),
            vec![
                (2, "icid:i1".into()),
                (4, "icid:i3".into()),
                (5, "icid:i1".into())
            ]
        );
        assert_eq!(reasons(&clusters[1]), vec![(3, "icid:i2".into())]);
    }

    #[test]
    fn failed_links_save_leaves_the_old_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.json");
        std::fs::write(&path, b"old").unwrap();
        std::fs::create_dir(dir.path().join("l.json.tmp")).unwrap();
        assert!(Links::default().save(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn load_rejects_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.json");
        std::fs::write(&path, b"{").unwrap();
        assert!(matches!(Links::load(&path), Err(CallsError::Json(_))));
    }

    #[test]
    fn capture_hash_is_sha256_hex() {
        assert_eq!(
            capture_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
