//! Builds a Wireshark display filter that reproduces the current view.

use std::net::IpAddr;

use crate::filter::{MessageFilter, Mode};
use crate::settings::DecodeSettings;

/// Default SIP port (RFC 3261).
const DEFAULT_SIP_PORT: u16 = 5060;
/// Default Diameter port (RFC 6733).
const DEFAULT_DIAMETER_PORT: u16 = 3868;
/// Separator between the elements of an `in {..}` set. Wireshark 4.0 and
/// later reject sets whose elements are separated by whitespace only.
const SET_SEPARATOR: &str = ", ";

/// The addresses of the checked component lanes and how they pick messages.
#[derive(Debug, Clone, Copy)]
pub struct Components<'a> {
    /// Addresses of the checked lanes.
    pub ips: &'a [IpAddr],
    /// Touching keeps a message with one end checked, Between needs both.
    pub mode: Mode,
}

/// Builds the display filter for the message keys (`sip:<Call-ID>` and
/// `dia:<Session-Id>`), the optional component addresses and the hidden
/// message kinds. Returns an empty string when no key names a message.
/// `_ports` is reserved for the port hint and future use; it does not
/// change the filter text today.
pub fn display_filter(
    keys: &[String],
    components: Option<Components>,
    filter: &MessageFilter,
    _ports: &DecodeSettings,
) -> String {
    let Some(mut out) = key_clause(keys) else {
        return String::new();
    };
    if let Some(clause) = components.and_then(components_clause) {
        out.push_str(" && ");
        out.push_str(&clause);
    }
    for clause in hidden_clauses(filter) {
        out.push_str(" && ");
        out.push_str(&clause);
    }
    out
}

/// The address clause for the component lanes in their mode; `None` when
/// there are no addresses.
fn components_clause(components: Components) -> Option<String> {
    let (v4, v6): (Vec<&IpAddr>, Vec<&IpAddr>) = components.ips.iter().partition(|ip| ip.is_ipv4());
    let family = |prefix: &str, list: &[&IpAddr]| family_clause(prefix, list, components.mode);
    match (family("ip", &v4), family("ipv6", &v6)) {
        (Some(a), Some(b)) => Some(format!("({a} || {b})")),
        (Some(c), None) | (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// The clause for one address family (`prefix` is `ip` or `ipv6`):
/// `<prefix>.addr in {..}` when Touching, `(<prefix>.src in {..} &&
/// <prefix>.dst in {..})` when Between; `None` when `list` is empty.
fn family_clause(prefix: &str, list: &[&IpAddr], mode: Mode) -> Option<String> {
    if list.is_empty() {
        return None;
    }
    let items: Vec<String> = list.iter().map(|ip| ip.to_string()).collect();
    let set = items.join(SET_SEPARATOR);
    Some(match mode {
        Mode::Touching => format!("{prefix}.addr in {{{set}}}"),
        Mode::Between => format!("({prefix}.src in {{{set}}} && {prefix}.dst in {{{set}}})"),
    })
}

/// The `in {..}` clause for the keys, parenthesised when both SIP and
/// Diameter keys are present; `None` when there are no usable keys.
fn key_clause(keys: &[String]) -> Option<String> {
    let sip = in_set("sip.Call-ID", keys, "sip:");
    let dia = in_set("diameter.Session-Id", keys, "dia:");
    match (sip, dia) {
        (Some(s), Some(d)) => Some(format!("({s} || {d})")),
        (Some(c), None) | (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// `field in {"a", "b"}` for the keys with `prefix`, or `None` when none match.
fn in_set(field: &str, keys: &[String], prefix: &str) -> Option<String> {
    let values: Vec<String> = keys
        .iter()
        .filter_map(|k| k.strip_prefix(prefix))
        .map(quote)
        .collect();
    if values.is_empty() {
        return None;
    }
    Some(format!("{field} in {{{}}}", values.join(SET_SEPARATOR)))
}

/// `value` as a quoted display-filter string, escaping `\` and `"`.
fn quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// The negated clauses for each hidden method, response and command. A
/// hidden method hides its requests and their responses, so it is matched
/// on the CSeq method, which both carry.
fn hidden_clauses(filter: &MessageFilter) -> Vec<String> {
    let methods = filter
        .hidden_methods
        .iter()
        .map(|m| format!("!(sip.CSeq.method == {})", quote(m)));
    let responses = filter.hidden_responses.iter().map(|(method, code)| {
        format!(
            "!(sip.Status-Code == {code} && sip.CSeq.method == {})",
            quote(method)
        )
    });
    let commands = filter
        .hidden_commands
        .iter()
        .map(|c| format!("!(diameter.cmd.code == {c})"));
    methods.chain(responses).chain(commands).collect()
}

/// A `Decode As` hint listing the ports that differ from 5060 and 3868, or
/// `None` when every port is standard.
pub fn decode_as_hint(ports: &DecodeSettings) -> Option<String> {
    let sip = ports
        .sip_ports
        .iter()
        .filter(|p| **p != DEFAULT_SIP_PORT)
        .map(|p| format!("udp.port {p}, tcp.port {p} \u{2192} SIP"));
    let dia = ports
        .diameter_ports
        .iter()
        .filter(|p| **p != DEFAULT_DIAMETER_PORT)
        .map(|p| format!("tcp.port {p}, sctp.port {p} \u{2192} Diameter"));
    let parts: Vec<String> = sip.chain(dia).collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!("Decode As: {}", parts.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Mode;
    use std::collections::BTreeSet;

    fn keys(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn build(k: &[&str], c: Option<&[IpAddr]>, f: &MessageFilter) -> String {
        let c = c.map(|ips| Components {
            ips,
            mode: Mode::Touching,
        });
        display_filter(&keys(k), c, f, &DecodeSettings::default())
    }

    fn between(k: &[&str], ips: &[IpAddr]) -> String {
        let c = Components {
            ips,
            mode: Mode::Between,
        };
        display_filter(
            &keys(k),
            Some(c),
            &MessageFilter::default(),
            &DecodeSettings::default(),
        )
    }

    #[test]
    fn one_sip_key() {
        let out = build(&["sip:abc@host"], None, &MessageFilter::default());
        assert_eq!(out, r#"sip.Call-ID in {"abc@host"}"#);
    }

    #[test]
    fn two_sip_keys_are_comma_separated() {
        let out = build(&["sip:a", "sip:b"], None, &MessageFilter::default());
        assert_eq!(out, r#"sip.Call-ID in {"a", "b"}"#);
    }

    #[test]
    fn diameter_only() {
        let out = build(&["dia:s;1;2"], None, &MessageFilter::default());
        assert_eq!(out, r#"diameter.Session-Id in {"s;1;2"}"#);
    }

    #[test]
    fn mixed_keys_are_parenthesised() {
        let out = build(&["sip:a", "dia:x"], None, &MessageFilter::default());
        assert_eq!(
            out,
            r#"(sip.Call-ID in {"a"} || diameter.Session-Id in {"x"})"#
        );
    }

    #[test]
    fn strings_are_escaped() {
        let out = build(&[r#"sip:a"b\c"#], None, &MessageFilter::default());
        assert_eq!(out, r#"sip.Call-ID in {"a\"b\\c"}"#);
    }

    fn ips(items: &[&str]) -> Vec<IpAddr> {
        items.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn components_v4_only() {
        let l = ips(&["10.0.0.1", "10.0.0.2"]);
        let out = build(&["sip:a"], Some(&l), &MessageFilter::default());
        assert_eq!(
            out,
            r#"sip.Call-ID in {"a"} && ip.addr in {10.0.0.1, 10.0.0.2}"#
        );
    }

    #[test]
    fn components_v6_only() {
        let l = ips(&["::1"]);
        let out = build(&["sip:a"], Some(&l), &MessageFilter::default());
        assert_eq!(out, r#"sip.Call-ID in {"a"} && ipv6.addr in {::1}"#);
    }

    #[test]
    fn components_mixed_families() {
        let l = ips(&["10.0.0.1", "::1"]);
        let out = build(&["sip:a"], Some(&l), &MessageFilter::default());
        assert_eq!(
            out,
            r#"sip.Call-ID in {"a"} && (ip.addr in {10.0.0.1} || ipv6.addr in {::1})"#
        );
    }

    #[test]
    fn empty_components_add_nothing() {
        let out = build(&["sip:a"], Some(&[]), &MessageFilter::default());
        assert_eq!(out, r#"sip.Call-ID in {"a"}"#);
    }

    #[test]
    fn hidden_method() {
        let f = MessageFilter {
            hidden_methods: BTreeSet::from(["OPTIONS".to_string()]),
            ..MessageFilter::default()
        };
        assert_eq!(
            build(&["sip:a"], None, &f),
            r#"sip.Call-ID in {"a"} && !(sip.CSeq.method == "OPTIONS")"#
        );
    }

    #[test]
    fn between_v4_needs_both_ends() {
        let l = ips(&["10.0.0.1", "10.0.0.2"]);
        assert_eq!(
            between(&["sip:a"], &l),
            r#"sip.Call-ID in {"a"} && (ip.src in {10.0.0.1, 10.0.0.2} && ip.dst in {10.0.0.1, 10.0.0.2})"#
        );
    }

    #[test]
    fn between_v6_only() {
        let l = ips(&["::1"]);
        assert_eq!(
            between(&["sip:a"], &l),
            r#"sip.Call-ID in {"a"} && (ipv6.src in {::1} && ipv6.dst in {::1})"#
        );
    }

    #[test]
    fn between_mixed_families_or_joins_per_family() {
        let l = ips(&["10.0.0.1", "::1"]);
        assert_eq!(
            between(&["sip:a"], &l),
            r#"sip.Call-ID in {"a"} && ((ip.src in {10.0.0.1} && ip.dst in {10.0.0.1}) || (ipv6.src in {::1} && ipv6.dst in {::1}))"#
        );
    }

    #[test]
    fn between_without_addresses_adds_nothing() {
        assert_eq!(between(&["sip:a"], &[]), r#"sip.Call-ID in {"a"}"#);
    }

    #[test]
    fn hidden_response() {
        let f = MessageFilter {
            hidden_responses: BTreeSet::from([("REGISTER".to_string(), 100)]),
            ..MessageFilter::default()
        };
        assert_eq!(
            build(&["sip:a"], None, &f),
            r#"sip.Call-ID in {"a"} && !(sip.Status-Code == 100 && sip.CSeq.method == "REGISTER")"#
        );
    }

    #[test]
    fn hidden_command() {
        let f = MessageFilter {
            hidden_commands: BTreeSet::from([280]),
            ..MessageFilter::default()
        };
        assert_eq!(
            build(&["dia:x"], None, &f),
            r#"diameter.Session-Id in {"x"} && !(diameter.cmd.code == 280)"#
        );
    }

    #[test]
    fn no_keys_yields_empty_string() {
        assert_eq!(build(&[], None, &MessageFilter::default()), "");
    }

    #[test]
    fn hint_absent_for_default_ports() {
        assert_eq!(decode_as_hint(&DecodeSettings::default()), None);
    }

    #[test]
    fn hint_lists_non_standard_ports() {
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            diameter_ports: BTreeSet::from([3868, 3869]),
            ..DecodeSettings::default()
        };
        assert_eq!(
            decode_as_hint(&s).as_deref(),
            Some(
                "Decode As: udp.port 6060, tcp.port 6060 \u{2192} SIP, \
                 tcp.port 3869, sctp.port 3869 \u{2192} Diameter"
            )
        );
    }

    #[test]
    fn hint_when_default_port_is_removed() {
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5080]),
            ..DecodeSettings::default()
        };
        assert_eq!(
            decode_as_hint(&s).as_deref(),
            Some("Decode As: udp.port 5080, tcp.port 5080 \u{2192} SIP")
        );
    }
}
