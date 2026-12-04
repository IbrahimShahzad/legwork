//! End-to-end loading of a capture into messages.

mod fixtures;

use std::collections::BTreeSet;

use fixtures::{ip_only, pcap_bytes, sctp_v4, sll2_wrap, tcp_v4, udp_v4};
use legwork::calls::{Links, Store};
use legwork::diff::{diff, Status};
use legwork::model::{load_capture, Decoded, Payload};
use legwork::net::Transport;
use legwork::settings::DecodeSettings;

const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_LINUX_SLL2: u32 = 276;
const VENDOR_3GPP: u32 = 10415;

fn avp(code: u32, data: &[u8]) -> Vec<u8> {
    let len = 8 + data.len();
    let mut out = code.to_be_bytes().to_vec();
    out.push(0x40);
    out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

fn ccr(session: &str) -> Vec<u8> {
    let body = [avp(263, session.as_bytes()), avp(416, &1u32.to_be_bytes())].concat();
    let mut out = vec![1];
    out.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
    out.push(0x80);
    out.extend_from_slice(&272u32.to_be_bytes()[1..]);
    out.extend_from_slice(&4u32.to_be_bytes());
    out.extend_from_slice(&0x11u32.to_be_bytes());
    out.extend_from_slice(&0x22u32.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn settings() -> DecodeSettings {
    DecodeSettings {
        sip_ports: BTreeSet::from([5060, 6060]),
        ..DecodeSettings::default()
    }
}

const INVITE: &str = "INVITE sip:bob@example.com SIP/2.0\r\nCall-ID: abc@host\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
const OK: &str =
    "SIP/2.0 200 OK\r\nCall-ID: abc@host\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

#[test]
fn loads_mixed_capture() {
    let packets = vec![
        (
            1.0,
            udp_v4("10.0.0.1:5000", "10.0.0.2:6060", INVITE.as_bytes()),
        ),
        (
            2.0,
            tcp_v4("10.0.0.2:5060", "10.0.0.1:5001", 1, OK.as_bytes()),
        ),
        (
            3.0,
            tcp_v4("10.0.0.3:4000", "10.0.0.4:3868", 1, &ccr("sess;1;2")),
        ),
        (
            4.0,
            udp_v4("10.0.0.1:5000", "10.0.0.2:5060", b"\x00garbage"),
        ),
    ];
    let data = pcap_bytes(LINKTYPE_ETHERNET, &packets);
    let Decoded {
        messages, stats, ..
    } = load_capture(&data, &settings()).unwrap();

    assert_eq!(messages.len(), 3);
    assert_eq!(stats.packets, 4);
    assert_eq!(stats.messages, 3);
    assert_eq!(stats.skipped, 1);
    let ids: Vec<usize> = messages.iter().map(|m| m.id).collect();
    assert_eq!(ids, vec![0, 1, 2]);
    assert_eq!(messages[0].key().as_deref(), Some("sip:abc@host"));
    assert_eq!(messages[0].transport, Transport::Udp);
    assert_eq!(messages[1].key().as_deref(), Some("sip:abc@host"));
    assert_eq!(messages[1].transport, Transport::Tcp);
    assert_eq!(messages[2].key().as_deref(), Some("dia:sess;1;2"));
    assert!(matches!(messages[2].payload, Payload::Diameter(_)));
    assert_eq!(messages[0].label(), "INVITE");
    assert_eq!(messages[2].label(), "CCR-I");
}

#[test]
fn rejects_non_capture() {
    assert!(load_capture(b"not a capture", &settings()).is_err());
}

fn vendor_avp(code: u32, data: &[u8]) -> Vec<u8> {
    let len = 12 + data.len();
    let mut out = code.to_be_bytes().to_vec();
    out.push(0xc0);
    out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&VENDOR_3GPP.to_be_bytes());
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// A Ro CCR-I with IMS-Charging-Identifier nested in
/// Service-Information / IMS-Information (TS 32.299).
fn ro_ccr(session: &str, icid: &str) -> Vec<u8> {
    let ims_info = vendor_avp(841, icid.as_bytes());
    let ims_info = vendor_avp(876, &ims_info);
    let service_info = vendor_avp(873, &ims_info);
    let body = [
        avp(263, session.as_bytes()),
        avp(416, &1u32.to_be_bytes()),
        service_info,
    ]
    .concat();
    let mut out = vec![1];
    out.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
    out.push(0x80);
    out.extend_from_slice(&272u32.to_be_bytes()[1..]);
    out.extend_from_slice(&4u32.to_be_bytes());
    out.extend_from_slice(&0x11u32.to_be_bytes());
    out.extend_from_slice(&0x22u32.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn b2bua_invite(call_id: &str, privacy: bool) -> String {
    let privacy = if privacy { "Privacy: none\r\n" } else { "" };
    format!(
        "INVITE sip:bob@example.com SIP/2.0\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
         P-Charging-Vector: icid-value=\"3f2a\"\r\n{privacy}Content-Length: 0\r\n\r\n"
    )
}

#[test]
fn b2bua_call_links_and_diffs() {
    let inbound = b2bua_invite("a", true);
    let outbound = b2bua_invite("b", false);
    let frames = vec![
        (
            1.0,
            udp_v4("10.0.0.1:5000", "10.0.0.2:6060", inbound.as_bytes()),
        ),
        (
            1.1,
            udp_v4("10.0.0.2:5000", "10.0.0.3:5060", outbound.as_bytes()),
        ),
        (
            1.2,
            sctp_v4(
                "10.0.0.3:4000",
                "10.0.0.4:3868",
                &[&ro_ccr("ro;1;1", "3f2a")],
            ),
        ),
    ];
    let packets: Vec<(f64, Vec<u8>)> = frames
        .into_iter()
        .map(|(ts, f)| (ts, sll2_wrap(&ip_only(&f))))
        .collect();
    let data = pcap_bytes(LINKTYPE_LINUX_SLL2, &packets);
    let Decoded {
        messages, stats, ..
    } = load_capture(&data, &settings()).unwrap();
    assert_eq!(stats.skipped, 0);
    assert_eq!(messages.len(), 3);

    let ccr = &messages[2];
    let key = ccr.key().unwrap();
    assert!(key.starts_with("dia:"), "{key}");
    assert!(ccr.label().starts_with("CCR-I"), "{}", ccr.label());

    let mut store = Store::new(messages.clone(), Links::default());
    assert_eq!(store.calls().len(), 3);
    let suggestions = store.suggestions();
    assert!(suggestions.iter().all(|s| s.reason == "icid:3f2a"));
    for s in &suggestions {
        store.link(&s.a, &s.b);
    }
    let calls = store.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].keys.len(), 3);
    assert!(calls[0].linked);

    let rows = diff(&messages[0], &messages[1]).unwrap();
    let status_of = |field: &str| {
        rows.iter()
            .find(|r| r.field.eq_ignore_ascii_case(field))
            .map(|r| r.status)
    };
    assert_eq!(status_of("Privacy"), Some(Status::Dropped));
    assert_eq!(status_of("Call-ID"), Some(Status::Changed));
}
