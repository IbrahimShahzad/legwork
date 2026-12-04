//! Host names learned from DNS answers inside a capture (RFC 1035).
//!
//! Only responses are read, and every record section (answer, authority,
//! additional) is scanned, because IMS lookups are mostly NAPTR and SRV
//! queries whose A and AAAA records arrive in the additional section
//! (RFC 3263). An A or AAAA record names its address by the record's owner;
//! when that owner is the end of a CNAME chain, the chain is followed back to
//! the name that was looked up. PTR records map the address encoded in the
//! `in-addr.arpa` or `ip6.arpa` owner name to the pointer target.
//!
//! [`summarize`] reads any message, query or response, into a
//! [`DnsSummary`] for the call flow.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DNS header length in bytes.
const HEADER_LEN: usize = 12;
/// QR bit in the flags field: set on responses.
const FLAG_RESPONSE: u16 = 0x8000;
const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_NAPTR: u16 = 35;
const TYPE_ANY: u16 = 255;
/// Response code bits of the flags field.
const RCODE_MASK: u16 = 0x000F;
/// Response codes with a name (RFC 1035 section 4.1.1).
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
/// Longest CNAME chain followed back to the queried name.
const MAX_CNAME_HOPS: usize = 8;
/// Upper bound on compression pointer jumps while reading one name, so a
/// pointer loop in hostile input cannot spin forever.
const MAX_POINTER_JUMPS: usize = 32;
/// Longest name accepted (RFC 1035 section 2.3.4).
const MAX_NAME_LEN: usize = 255;

/// A DNS message reduced to what the call flow shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSummary {
    /// Transaction id; a query and its answer carry the same one.
    pub id: u16,
    /// True for a response (the QR bit).
    pub response: bool,
    /// Response code (RCODE) of the header; 0 is success.
    pub rcode: u8,
    /// Question name and type, such as `("_sip._udp.ims.example.org", "SRV")`.
    pub questions: Vec<(String, String)>,
    /// Answer records as text, such as `A 10.0.0.1` or
    /// `SRV 10 50 5060 ingress.ims.example.org`.
    pub answers: Vec<String>,
}

impl DnsSummary {
    /// The flow label: `DNS SRV <name>` for a query, `DNS answer (n)` for a
    /// response with `n` answers, `DNS NXDOMAIN` or `DNS SERVFAIL` for those
    /// failures, `DNS rcode n` for any other nonzero code.
    pub fn label(&self) -> String {
        if !self.response {
            return match self.questions.first() {
                Some((name, kind)) => format!("DNS {kind} {name}"),
                None => "DNS query".to_string(),
            };
        }
        match self.rcode {
            0 => format!("DNS answer ({})", self.answers.len()),
            RCODE_NXDOMAIN => "DNS NXDOMAIN".to_string(),
            RCODE_SERVFAIL => "DNS SERVFAIL".to_string(),
            other => format!("DNS rcode {other}"),
        }
    }

    /// True for a response that reports a failure: NXDOMAIN or SERVFAIL.
    pub fn is_failure(&self) -> bool {
        self.response && matches!(self.rcode, RCODE_NXDOMAIN | RCODE_SERVFAIL)
    }

    /// The text shown in the Message view: the label, then the question
    /// and answer sections.
    pub fn text(&self) -> String {
        let mut out = format!("{}  id=0x{:04x}\n", self.label(), self.id);
        if !self.questions.is_empty() {
            out.push_str("Questions:\n");
            for (name, kind) in &self.questions {
                out.push_str(&format!("  {kind} {name}\n"));
            }
        }
        if !self.answers.is_empty() {
            out.push_str("Answers:\n");
            for answer in &self.answers {
                out.push_str(&format!("  {answer}\n"));
            }
        }
        out
    }
}

/// Reads a DNS message into a summary; `None` when it is malformed. Only
/// the question and answer sections are read.
pub fn summarize(msg: &[u8]) -> Option<DnsSummary> {
    let id = be_u16(msg, 0)?;
    let flags = be_u16(msg, 2)?;
    let question_count = be_u16(msg, 4)?;
    let answer_count = be_u16(msg, 6)?;
    let mut pos = HEADER_LEN;
    let mut questions = Vec::new();
    for _ in 0..question_count {
        let (name, next) = read_name(msg, pos)?;
        questions.push((name, type_name(be_u16(msg, next)?)));
        pos = next.checked_add(4)?;
    }
    let mut answers = Vec::new();
    for _ in 0..answer_count {
        let (_, next) = read_name(msg, pos)?;
        let rtype = be_u16(msg, next)?;
        let rdlen = usize::from(be_u16(msg, next.checked_add(8)?)?);
        let rdata_at = next.checked_add(10)?;
        let rdata = msg.get(rdata_at..rdata_at.checked_add(rdlen)?)?;
        answers.push(record_text(msg, rtype, rdata_at, rdata));
        pos = rdata_at + rdlen;
    }
    Some(DnsSummary {
        id,
        response: flags & FLAG_RESPONSE != 0,
        rcode: (flags & RCODE_MASK) as u8,
        questions,
        answers,
    })
}

/// The mnemonic of a record type, or `TYPE<n>` when it has none here.
fn type_name(rtype: u16) -> String {
    let known = match rtype {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_NAPTR => "NAPTR",
        TYPE_ANY => "ANY",
        other => return format!("TYPE{other}"),
    };
    known.to_string()
}

/// One answer record as text: the type, then its data when it is a type
/// shown in detail (A, AAAA, CNAME, NS, PTR, SRV, NAPTR, MX), else the
/// data length.
fn record_text(msg: &[u8], rtype: u16, rdata_at: usize, rdata: &[u8]) -> String {
    let kind = type_name(rtype);
    let name_at = |at: usize| read_name(msg, at).map(|(n, _)| n);
    let detail = match rtype {
        TYPE_A => <[u8; 4]>::try_from(rdata)
            .ok()
            .map(|o| Ipv4Addr::from(o).to_string()),
        TYPE_AAAA => <[u8; 16]>::try_from(rdata)
            .ok()
            .map(|o| Ipv6Addr::from(o).to_string()),
        TYPE_CNAME | TYPE_NS | TYPE_PTR => name_at(rdata_at),
        TYPE_MX => be_u16(rdata, 0)
            .zip(name_at(rdata_at + 2))
            .map(|(p, n)| format!("{p} {n}")),
        TYPE_SRV => srv_text(msg, rdata_at, rdata),
        TYPE_NAPTR => naptr_text(msg, rdata_at, rdata),
        _ => None,
    };
    match detail {
        Some(d) => format!("{kind} {d}"),
        None => format!("{kind} ({} bytes)", rdata.len()),
    }
}

/// `priority weight port target` of an SRV record (RFC 2782).
fn srv_text(msg: &[u8], rdata_at: usize, rdata: &[u8]) -> Option<String> {
    let priority = be_u16(rdata, 0)?;
    let weight = be_u16(rdata, 2)?;
    let port = be_u16(rdata, 4)?;
    let (target, _) = read_name(msg, rdata_at + 6)?;
    Some(format!("{priority} {weight} {port} {target}"))
}

/// `order preference "flags" "service" "regexp" replacement` of a NAPTR
/// record (RFC 3403 section 4.1).
fn naptr_text(msg: &[u8], rdata_at: usize, rdata: &[u8]) -> Option<String> {
    let order = be_u16(rdata, 0)?;
    let preference = be_u16(rdata, 2)?;
    let mut at = 4;
    let mut strings = Vec::new();
    for _ in 0..3 {
        let len = usize::from(*rdata.get(at)?);
        let text = rdata.get(at + 1..at + 1 + len)?;
        strings.push(String::from_utf8_lossy(text).into_owned());
        at += 1 + len;
    }
    let (replacement, _) = read_name(msg, rdata_at + at)?;
    Some(format!(
        "{order} {preference} \"{}\" \"{}\" \"{}\" {replacement}",
        strings[0], strings[1], strings[2]
    ))
}

/// Returns every (address, host name) pair a DNS response payload carries.
/// Queries, malformed messages and unsupported records yield nothing.
pub fn host_names(payload: &[u8]) -> Vec<(IpAddr, String)> {
    parse(payload).unwrap_or_default()
}

fn parse(msg: &[u8]) -> Option<Vec<(IpAddr, String)>> {
    let flags = be_u16(msg, 2)?;
    if flags & FLAG_RESPONSE == 0 {
        return None;
    }
    let questions = be_u16(msg, 4)?;
    // Answer, authority and additional counts, read as one run of records.
    let records = [6, 8, 10]
        .iter()
        .map(|&at| be_u16(msg, at).map(usize::from))
        .sum::<Option<usize>>()?;

    let mut pos = HEADER_LEN;
    for _ in 0..questions {
        let (_, next) = read_name(msg, pos)?;
        pos = next.checked_add(4)?; // QTYPE and QCLASS
    }

    // CNAME target -> alias, to walk an address back to the queried name.
    let mut alias_of: HashMap<String, String> = HashMap::new();
    let mut addresses: Vec<(IpAddr, String)> = Vec::new();
    let mut found = Vec::new();
    for _ in 0..records {
        let (owner, next) = read_name(msg, pos)?;
        let rtype = be_u16(msg, next)?;
        let rdlen = usize::from(be_u16(msg, next + 8)?);
        let rdata_at = next + 10;
        let rdata = msg.get(rdata_at..rdata_at.checked_add(rdlen)?)?;
        match rtype {
            TYPE_A => {
                if let Ok(octets) = <[u8; 4]>::try_from(rdata) {
                    addresses.push((IpAddr::V4(Ipv4Addr::from(octets)), owner));
                }
            }
            TYPE_AAAA => {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                    addresses.push((IpAddr::V6(Ipv6Addr::from(octets)), owner));
                }
            }
            TYPE_CNAME => {
                if let Some((target, _)) = read_name(msg, rdata_at) {
                    alias_of.entry(target).or_insert(owner);
                }
            }
            TYPE_PTR => {
                if let (Some(ip), Some((target, _))) =
                    (reverse_address(&owner), read_name(msg, rdata_at))
                {
                    found.push((ip, target));
                }
            }
            _ => {}
        }
        pos = rdata_at + rdlen;
    }
    for (ip, owner) in addresses {
        found.push((ip, queried_name(owner, &alias_of)));
    }
    Some(found)
}

/// Follows CNAME records backwards from `name` to the name first looked up.
fn queried_name(mut name: String, alias_of: &HashMap<String, String>) -> String {
    for _ in 0..MAX_CNAME_HOPS {
        match alias_of.get(&name) {
            Some(alias) => name = alias.clone(),
            None => break,
        }
    }
    name
}

/// Reads a possibly compressed name at `pos`; returns it lowercased without
/// the trailing dot, and the offset just past it in the original message.
fn read_name(msg: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut len = 0;
    let mut cursor = pos;
    let mut resume = None;
    let mut jumps = 0;
    loop {
        let byte = *msg.get(cursor)?;
        match byte & 0xC0 {
            0x00 if byte == 0 => {
                let end = resume.unwrap_or(cursor + 1);
                return Some((labels.join("."), end));
            }
            0x00 => {
                let label_len = usize::from(byte);
                let label = msg.get(cursor + 1..cursor + 1 + label_len)?;
                len += label_len + 1;
                if len > MAX_NAME_LEN {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                cursor += 1 + label_len;
            }
            0xC0 => {
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return None;
                }
                let target = usize::from(be_u16(msg, cursor)? & 0x3FFF);
                resume.get_or_insert(cursor + 2);
                cursor = target;
            }
            _ => return None,
        }
    }
}

/// Decodes the address in a reverse-lookup owner name, for example
/// `5.1.0.10.in-addr.arpa` gives 10.0.1.5 (RFC 1035 section 3.5, RFC 3596
/// section 2.5 for `ip6.arpa` nibbles).
fn reverse_address(owner: &str) -> Option<IpAddr> {
    if let Some(rest) = owner.strip_suffix(".in-addr.arpa") {
        let mut octets: Vec<u8> = rest
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        octets.reverse();
        let octets: [u8; 4] = octets.try_into().ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    let rest = owner.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<u8> = rest
        .split('.')
        .map(|p| u8::from_str_radix(p, 16).ok().filter(|_| p.len() == 1))
        .collect::<Option<_>>()?;
    if nibbles.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, pair) in nibbles.rchunks(2).enumerate() {
        octets[i] = (pair[1] << 4) | pair[0];
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

fn be_u16(msg: &[u8], at: usize) -> Option<u16> {
    let bytes = msg.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in n.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn header(flags: u16, questions: u16, answers: u16) -> Vec<u8> {
        let mut h = vec![0x12, 0x34];
        h.extend_from_slice(&flags.to_be_bytes());
        h.extend_from_slice(&questions.to_be_bytes());
        h.extend_from_slice(&answers.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0]);
        h
    }

    fn record(owner: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = owner.to_vec();
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    fn question(n: &str, qtype: u16) -> Vec<u8> {
        let mut q = name(n);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn a_answer_with_compressed_owner_maps_address_to_question_name() {
        let mut msg = header(0x8180, 1, 1);
        msg.extend(question("INGRESS.ims.example.org", TYPE_A));
        // Owner is a pointer to the question name at offset 12.
        msg.extend(record(&[0xC0, 0x0C], TYPE_A, &[10, 0, 1, 5]));
        assert_eq!(
            host_names(&msg),
            vec![(
                "10.0.1.5".parse().unwrap(),
                "ingress.ims.example.org".to_string()
            )]
        );
    }

    #[test]
    fn cname_chain_keeps_the_name_that_was_asked() {
        let mut msg = header(0x8180, 1, 2);
        msg.extend(question("relay.ims.example.org", TYPE_A));
        msg.extend(record(&[0xC0, 0x0C], 5, &name("node7.example.org")));
        msg.extend(record(&name("node7.example.org"), TYPE_A, &[10, 0, 2, 7]));
        assert_eq!(
            host_names(&msg),
            vec![(
                "10.0.2.7".parse().unwrap(),
                "relay.ims.example.org".to_string()
            )]
        );
    }

    #[test]
    fn srv_answer_with_address_in_additional_section() {
        // The shape of an IMS SRV lookup: the answer is an SRV record and
        // the target's A record rides in the additional section.
        let mut msg = header(0x8180, 1, 1);
        msg[11] = 1; // ARCOUNT
        msg.extend(question("_sip._udp.gw2.ims.example.org", 33));
        let mut srv = vec![0, 10, 0, 50, 0x13, 0xC4]; // priority, weight, port
        srv.extend(name("gw2.ims.example.org"));
        msg.extend(record(&[0xC0, 0x0C], 33, &srv));
        msg.extend(record(
            &name("gw2.ims.example.org"),
            TYPE_A,
            &[192, 0, 2, 199],
        ));
        assert_eq!(
            host_names(&msg),
            vec![(
                "192.0.2.199".parse().unwrap(),
                "gw2.ims.example.org".to_string()
            )]
        );
    }

    #[test]
    fn aaaa_answer() {
        let mut msg = header(0x8180, 1, 1);
        msg.extend(question("db.example.org", TYPE_AAAA));
        let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
        msg.extend(record(&[0xC0, 0x0C], TYPE_AAAA, &addr.octets()));
        assert_eq!(
            host_names(&msg),
            vec![(IpAddr::V6(addr), "db.example.org".to_string())]
        );
    }

    #[test]
    fn ptr_answers_for_ipv4_and_ipv6() {
        let mut msg = header(0x8180, 1, 2);
        msg.extend(question("5.1.0.10.in-addr.arpa", TYPE_PTR));
        msg.extend(record(&[0xC0, 0x0C], TYPE_PTR, &name("gate.example.org")));
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
        msg.extend(record(&name(v6), TYPE_PTR, &name("conv.example.org")));
        assert_eq!(
            host_names(&msg),
            vec![
                ("10.0.1.5".parse().unwrap(), "gate.example.org".to_string()),
                (
                    "2001:db8::1".parse().unwrap(),
                    "conv.example.org".to_string()
                ),
            ]
        );
    }

    #[test]
    fn summary_of_an_srv_query() {
        let mut msg = header(0x0100, 1, 0);
        msg.extend(question("_sip._udp.ims.example.org", 33));
        let s = summarize(&msg).unwrap();
        assert_eq!(s.id, 0x1234);
        assert!(!s.response);
        assert_eq!(
            s.questions,
            vec![("_sip._udp.ims.example.org".to_string(), "SRV".to_string())]
        );
        assert!(s.answers.is_empty());
        assert_eq!(s.label(), "DNS SRV _sip._udp.ims.example.org");
        assert!(!s.is_failure());
    }

    #[test]
    fn summary_of_responses_lists_answers() {
        let mut msg = header(0x8180, 1, 3);
        msg.extend(question("gw2.ims.example.org", 33));
        let mut srv = vec![0, 10, 0, 50, 0x13, 0xC4];
        srv.extend(name("ingress.ims.example.org"));
        msg.extend(record(&[0xC0, 0x0C], 33, &srv));
        msg.extend(record(&[0xC0, 0x0C], TYPE_A, &[10, 0, 0, 1]));
        msg.extend(record(&[0xC0, 0x0C], TYPE_CNAME, &name("x.example.org")));
        let s = summarize(&msg).unwrap();
        assert!(s.response);
        assert_eq!(
            s.answers,
            vec![
                "SRV 10 50 5060 ingress.ims.example.org",
                "A 10.0.0.1",
                "CNAME x.example.org"
            ]
        );
        assert_eq!(s.label(), "DNS answer (3)");
        assert!(!s.is_failure());
    }

    #[test]
    fn summary_of_error_responses() {
        let mut nx = header(0x8183, 1, 0);
        nx.extend(question("nope.example.org", TYPE_A));
        let s = summarize(&nx).unwrap();
        assert_eq!(s.label(), "DNS NXDOMAIN");
        assert!(s.is_failure());
        let mut fail = header(0x8182, 1, 0);
        fail.extend(question("nope.example.org", TYPE_A));
        let s = summarize(&fail).unwrap();
        assert_eq!(s.label(), "DNS SERVFAIL");
        assert!(s.is_failure());
    }

    #[test]
    fn summary_text_prints_question_and_answer_sections() {
        let mut msg = header(0x8180, 1, 1);
        msg.extend(question("ingress.example.org", TYPE_A));
        msg.extend(record(&[0xC0, 0x0C], TYPE_A, &[10, 0, 1, 5]));
        let text = summarize(&msg).unwrap().text();
        assert!(text.starts_with("DNS answer (1)"), "{text}");
        assert!(
            text.contains("Questions:\n  A ingress.example.org\n"),
            "{text}"
        );
        assert!(text.contains("Answers:\n  A 10.0.1.5\n"), "{text}");
    }

    #[test]
    fn summary_of_garbage_is_none() {
        assert!(summarize(b"").is_none());
        assert!(summarize(&[0xff; 7]).is_none());
        let mut cut = header(0x0100, 1, 0);
        cut.extend(&question("a.example.org", 1)[..5]);
        assert!(summarize(&cut).is_none());
    }

    #[test]
    fn queries_and_garbage_yield_nothing() {
        let mut query = header(0x0100, 1, 0);
        query.extend(question("ingress.example.org", TYPE_A));
        assert!(host_names(&query).is_empty());
        assert!(host_names(b"").is_empty());
        assert!(host_names(&[0xff; 7]).is_empty());
    }

    #[test]
    fn truncated_answer_and_pointer_loop_yield_nothing() {
        let mut msg = header(0x8180, 1, 1);
        msg.extend(question("ingress.example.org", TYPE_A));
        let full = record(&[0xC0, 0x0C], TYPE_A, &[10, 0, 1, 5]);
        msg.extend(&full[..full.len() - 2]);
        assert!(host_names(&msg).is_empty());

        // A name that points at itself.
        let mut looped = header(0x8180, 1, 0);
        looped.extend([0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(host_names(&looped).is_empty());
    }
}
