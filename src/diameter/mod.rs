//! Diameter message parsing (RFC 6733).

pub mod dict;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dict::AvpKind;

/// Size of the fixed Diameter header (RFC 6733 section 3).
const HEADER_LEN: usize = 20;
/// AVP header without and with the vendor id (RFC 6733 section 4.1).
const AVP_HEADER_LEN: usize = 8;
const AVP_VENDOR_HEADER_LEN: usize = 12;
/// Maximum Grouped nesting that is decoded; deeper groups stay raw bytes.
const MAX_GROUP_DEPTH: usize = 16;
/// Number of bytes of an opaque value shown by Display.
const BYTES_DISPLAY_LIMIT: usize = 64;
/// Seconds between the NTP epoch (1900) and the Unix epoch (1970).
const NTP_UNIX_OFFSET_SECS: u64 = 2_208_988_800;

const FLAG_REQUEST: u8 = 0x80;
const AVP_FLAG_VENDOR: u8 = 0x80;
const AVP_FLAG_MANDATORY: u8 = 0x40;
/// AVP flag bits that RFC 6733 section 4.1 reserves; they are always zero.
const AVP_FLAGS_RESERVED: u8 = 0x1f;
/// An unknown payload this long or shorter is shown as grouped only when
/// one of its children is a dictionary AVP, since a few bytes parse as an
/// AVP header by chance far more often than a longer run does.
const INFER_SHORT_PAYLOAD_LEN: usize = 12;
/// Suffix added to the name of an AVP whose grouping was inferred.
const INFERRED_SUFFIX: &str = " (inferred)";

const AVP_SESSION_ID: u32 = 263;
const AVP_RESULT_CODE: u32 = 268;
const AVP_EXPERIMENTAL_RESULT: u32 = 297;
const AVP_EXPERIMENTAL_RESULT_CODE: u32 = 298;
const AVP_CC_REQUEST_TYPE: u32 = 416;
const AVP_AF_CHARGING_IDENTIFIER: u32 = 505;
const AVP_IMS_CHARGING_IDENTIFIER: u32 = 841;

/// Errors from parsing a Diameter message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DiameterError {
    #[error("message shorter than the {HEADER_LEN} byte header")]
    TooShort,
    #[error("invalid message length {0}")]
    BadMessageLength(usize),
    #[error("AVP at offset {0} has an invalid length")]
    BadAvpLength(usize),
}

/// A decoded Diameter message.
#[derive(Debug, Clone, PartialEq)]
pub struct DiameterMessage {
    pub version: u8,
    pub flags: u8,
    pub command_code: u32,
    pub application_id: u32,
    pub hop_by_hop: u32,
    pub end_to_end: u32,
    pub avps: Vec<Avp>,
}

/// A decoded AVP.
#[derive(Debug, Clone, PartialEq)]
pub struct Avp {
    pub code: u32,
    pub flags: u8,
    pub vendor_id: Option<u32>,
    pub value: AvpValue,
    /// True when the dictionary does not know this AVP and its payload was
    /// decoded as grouped because it parses exactly as a sequence of AVPs.
    pub inferred: bool,
}

/// The decoded data of an AVP.
#[derive(Debug, Clone, PartialEq)]
pub enum AvpValue {
    Grouped(Vec<Avp>),
    Text(String),
    Unsigned(u64),
    Integer(i64),
    Address(IpAddr),
    /// Seconds since 1900-01-01 (RFC 6733 section 4.3.1, Time).
    Time(u32),
    Bytes(Vec<u8>),
}

impl Avp {
    /// Dictionary name, or `AVP <code>` / `AVP <code>/<vendor>` if unknown,
    /// followed by ` (inferred)` when the grouping was inferred.
    pub fn name(&self) -> String {
        let mut name = match dict::avp(self.code, self.vendor_id) {
            Some(def) => def.name.to_string(),
            None => match self.vendor_id {
                Some(v) => format!("AVP {}/{}", self.code, v),
                None => format!("AVP {}", self.code),
            },
        };
        if self.inferred {
            name.push_str(INFERRED_SUFFIX);
        }
        name
    }

    /// The value as shown in the message pane: Enumerated as `NAME (n)`
    /// when the dictionary knows the name, others as displayed.
    pub fn display_value(&self) -> String {
        match &self.value {
            AvpValue::Integer(n) => match dict::enum_name(self.code, self.vendor_id, *n) {
                Some(name) => format!("{name} ({n})"),
                None => n.to_string(),
            },
            other => other.to_string(),
        }
    }

    /// The M (mandatory) flag.
    pub fn mandatory(&self) -> bool {
        self.flags & AVP_FLAG_MANDATORY != 0
    }

    /// The V (vendor-specific) flag.
    pub fn vendor_bit(&self) -> bool {
        self.flags & AVP_FLAG_VENDOR != 0
    }

    /// The value as shown in a comparison: Enumerated as `NAME (n)` when the
    /// dictionary knows the name, Time as `YYYY-MM-DD HH:MM:SS UTC`, opaque
    /// bytes as text when printable else full hex, others as displayed.
    pub fn decoded_value(&self) -> String {
        match &self.value {
            AvpValue::Integer(_) => self.display_value(),
            AvpValue::Time(secs) => format_ntp_time_utc(*secs).unwrap_or_else(|| secs.to_string()),
            AvpValue::Bytes(bytes) if is_binary_octet_string(self.code, self.vendor_id) => {
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            }
            AvpValue::Bytes(bytes) => printable_or_hex(bytes),
            other => other.to_string(),
        }
    }
}

impl fmt::Display for AvpValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AvpValue::Grouped(children) => write!(f, "[{} AVPs]", children.len()),
            AvpValue::Text(s) => f.write_str(s),
            AvpValue::Unsigned(n) => write!(f, "{n}"),
            AvpValue::Integer(n) => write!(f, "{n}"),
            AvpValue::Address(ip) => write!(f, "{ip}"),
            AvpValue::Time(secs) => match format_ntp_time(*secs) {
                Some(s) => f.write_str(&s),
                None => write!(f, "{secs}"),
            },
            AvpValue::Bytes(b) => {
                for byte in b.iter().take(BYTES_DISPLAY_LIMIT) {
                    write!(f, "{byte:02x}")?;
                }
                if b.len() > BYTES_DISPLAY_LIMIT {
                    f.write_str("...")?;
                }
                Ok(())
            }
        }
    }
}

/// Splits NTP seconds into a UTC date and time; `None` before 1970.
fn ntp_civil(secs: u32) -> Option<[i64; 6]> {
    let unix = u64::from(secs).checked_sub(NTP_UNIX_OFFSET_SECS)?;
    let days = (unix / 86_400) as i64;
    let rem = (unix % 86_400) as i64;
    let (y, m, d) = civil_from_days(days);
    Some([y, m, d, rem / 3600, rem % 3600 / 60, rem % 60])
}

/// Formats NTP seconds as an ISO 8601 UTC time; `None` before 1970.
fn format_ntp_time(secs: u32) -> Option<String> {
    let [y, m, d, h, min, s] = ntp_civil(secs)?;
    Some(format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z"))
}

/// Formats NTP seconds as `YYYY-MM-DD HH:MM:SS UTC`; `None` before 1970.
fn format_ntp_time_utc(secs: u32) -> Option<String> {
    let [y, m, d, h, min, s] = ntp_civil(secs)?;
    Some(format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC"))
}

/// Bytes as text when they are non-empty UTF-8 without control
/// characters, else as lowercase hex.
fn printable_or_hex(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.is_empty() && !text.chars().any(char::is_control) => text.to_string(),
        _ => bytes.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// Converts days since 1970-01-01 to a proleptic Gregorian date.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Parses one complete Diameter message.
pub fn parse(bytes: &[u8]) -> Result<DiameterMessage, DiameterError> {
    if bytes.len() < HEADER_LEN {
        return Err(DiameterError::TooShort);
    }
    let length =
        (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
    if length < HEADER_LEN || length > bytes.len() {
        return Err(DiameterError::BadMessageLength(length));
    }
    let avps = parse_avps(&bytes[HEADER_LEN..length], 0, HEADER_LEN)?;
    Ok(DiameterMessage {
        version: bytes[0],
        flags: bytes[4],
        command_code: (u32::from(bytes[5]) << 16)
            | (u32::from(bytes[6]) << 8)
            | u32::from(bytes[7]),
        application_id: be_u32(&bytes[8..12]),
        hop_by_hop: be_u32(&bytes[12..16]),
        end_to_end: be_u32(&bytes[16..20]),
        avps,
    })
}

/// Parses a sequence of AVPs. `base` is the offset of `data` in the message,
/// used only for error reporting.
fn parse_avps(data: &[u8], depth: usize, base: usize) -> Result<Vec<Avp>, DiameterError> {
    let mut avps = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let rest = &data[pos..];
        let at = base + pos;
        if rest.len() < AVP_HEADER_LEN {
            return Err(DiameterError::BadAvpLength(at));
        }
        let flags = rest[4];
        let len = (usize::from(rest[5]) << 16) | (usize::from(rest[6]) << 8) | usize::from(rest[7]);
        let has_vendor = flags & AVP_FLAG_VENDOR != 0;
        let header_len = if has_vendor {
            AVP_VENDOR_HEADER_LEN
        } else {
            AVP_HEADER_LEN
        };
        if len < header_len || len > rest.len() {
            return Err(DiameterError::BadAvpLength(at));
        }
        let vendor_id = has_vendor.then(|| be_u32(&rest[8..12]));
        let code = be_u32(&rest[0..4]);
        let payload = &rest[header_len..len];
        let (value, inferred) = match dict::avp(code, vendor_id) {
            Some(def) => (
                decode_known(def.kind, code, vendor_id, payload, depth, at + header_len),
                false,
            ),
            None => decode_unknown(payload, depth, at + header_len),
        };
        avps.push(Avp {
            code,
            flags,
            vendor_id,
            value,
            inferred,
        });
        // Padding to a 4 byte boundary; the last AVP may omit it.
        pos += len.next_multiple_of(4);
    }
    Ok(avps)
}

/// Decodes the payload of an AVP the dictionary does not know, returning
/// the value and whether its grouping was inferred.
///
/// The payload is shown as grouped when it parses exactly as a sequence of
/// AVPs (see [`exact_children`]), the nesting stays within
/// [`MAX_GROUP_DEPTH`], and either the payload is longer than
/// [`INFER_SHORT_PAYLOAD_LEN`] bytes or one of its children is in the
/// dictionary. Otherwise printable UTF-8 is shown as text and anything else
/// stays raw bytes.
fn decode_unknown(data: &[u8], depth: usize, base: usize) -> (AvpValue, bool) {
    if depth < MAX_GROUP_DEPTH {
        if let Some(children) = exact_children(data) {
            let plausible = data.len() > INFER_SHORT_PAYLOAD_LEN
                || children
                    .iter()
                    .any(|&(code, vendor)| dict::avp(code, vendor).is_some());
            if plausible {
                if let Ok(avps) = parse_avps(data, depth + 1, base) {
                    return (AvpValue::Grouped(avps), true);
                }
            }
        }
    }
    match std::str::from_utf8(data) {
        Ok(text) if is_printable(text) => (AvpValue::Text(text.to_string()), false),
        _ => (AvpValue::Bytes(data.to_vec()), false),
    }
}

/// Non-empty text without control characters other than tab, CR and LF.
fn is_printable(text: &str) -> bool {
    !text.is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

/// The `(code, vendor)` of each child when `data` is exactly a sequence of
/// at least one well formed AVP, else `None`.
///
/// Well formed means every header is complete, its reserved flag bits are
/// zero, its length covers the header (8 bytes, or 12 with the V flag) and
/// stays inside `data`, and the padding to the next 4 byte boundary is
/// present and zero. Only the last AVP may omit its padding, and nothing
/// may follow it.
fn exact_children(data: &[u8]) -> Option<Vec<(u32, Option<u32>)>> {
    let mut children = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let rest = &data[pos..];
        if rest.len() < AVP_HEADER_LEN {
            return None;
        }
        let flags = rest[4];
        if flags & AVP_FLAGS_RESERVED != 0 {
            return None;
        }
        let len = (usize::from(rest[5]) << 16) | (usize::from(rest[6]) << 8) | usize::from(rest[7]);
        let has_vendor = flags & AVP_FLAG_VENDOR != 0;
        let header_len = if has_vendor {
            AVP_VENDOR_HEADER_LEN
        } else {
            AVP_HEADER_LEN
        };
        if len < header_len || len > rest.len() {
            return None;
        }
        let padded = len.next_multiple_of(4).min(rest.len());
        if rest[len..padded].iter().any(|&b| b != 0) {
            return None;
        }
        if padded < len.next_multiple_of(4) && padded != len {
            return None;
        }
        children.push((
            be_u32(&rest[0..4]),
            has_vendor.then(|| be_u32(&rest[8..12])),
        ));
        pos += padded;
    }
    (!children.is_empty()).then_some(children)
}

/// Decodes the payload of a dictionary AVP of the given kind; values that
/// do not fit the kind stay raw bytes.
fn decode_known(
    kind: AvpKind,
    code: u32,
    vendor_id: Option<u32>,
    data: &[u8],
    depth: usize,
    base: usize,
) -> AvpValue {
    let raw = || AvpValue::Bytes(data.to_vec());
    match kind {
        AvpKind::OctetString => decode_octet_string(code, vendor_id, data),
        AvpKind::Utf8 => match std::str::from_utf8(data) {
            Ok(s) => AvpValue::Text(s.to_string()),
            Err(_) => raw(),
        },
        AvpKind::Unsigned32 => match <[u8; 4]>::try_from(data) {
            Ok(a) => AvpValue::Unsigned(u64::from(u32::from_be_bytes(a))),
            Err(_) => raw(),
        },
        AvpKind::Unsigned64 => match <[u8; 8]>::try_from(data) {
            Ok(a) => AvpValue::Unsigned(u64::from_be_bytes(a)),
            Err(_) => raw(),
        },
        AvpKind::Integer32 | AvpKind::Enumerated => match <[u8; 4]>::try_from(data) {
            Ok(a) => AvpValue::Integer(i64::from(i32::from_be_bytes(a))),
            Err(_) => raw(),
        },
        AvpKind::Integer64 => match <[u8; 8]>::try_from(data) {
            Ok(a) => AvpValue::Integer(i64::from_be_bytes(a)),
            Err(_) => raw(),
        },
        AvpKind::Time => match <[u8; 4]>::try_from(data) {
            Ok(a) => AvpValue::Time(u32::from_be_bytes(a)),
            Err(_) => raw(),
        },
        AvpKind::Address => decode_address(data).unwrap_or_else(raw),
        AvpKind::Grouped => {
            if depth >= MAX_GROUP_DEPTH {
                return raw();
            }
            match parse_avps(data, depth + 1, base) {
                Ok(children) => AvpValue::Grouped(children),
                Err(_) => raw(),
            }
        }
    }
}

/// OctetString AVPs that carry binary data by specification. They always
/// show as hex, even when the bytes happen to be printable: keys, nonces
/// and authentication vectors (TS 29.229 sections 6.3.7 to 6.3.13), raw
/// IP addresses and prefixes (RFC 7155 Framed-IP-Address and
/// Framed-IPv6-Prefix, TS 29.061 3GPP-SGSN-Address and 3GPP-GGSN-Address),
/// and packed binary fields such as 3GPP-RAT-Type, 3GPP-User-Location-Info,
/// 3GPP-MS-TimeZone, MSISDN and Visited-PLMN-Id (TBCD), ToS-Traffic-Class,
/// Security-Parameter-Index, Flow-Label, CUG-Information and Bearer-Service.
/// Entries are `(code, vendor id)`.
const BINARY_OCTET_STRINGS: &[(u32, Option<u32>)] = &[
    // Base protocol and RFC 7155.
    (8, None),
    (97, None),
    // TS 29.061 and TS 29.212.
    (6, Some(dict::VENDOR_3GPP)),
    (7, Some(dict::VENDOR_3GPP)),
    (21, Some(dict::VENDOR_3GPP)),
    (22, Some(dict::VENDOR_3GPP)),
    (23, Some(dict::VENDOR_3GPP)),
    (1014, Some(dict::VENDOR_3GPP)),
    (1056, Some(dict::VENDOR_3GPP)),
    (1057, Some(dict::VENDOR_3GPP)),
    (1407, Some(dict::VENDOR_3GPP)),
    // TS 29.229 and TS 29.329.
    (609, Some(dict::VENDOR_3GPP)),
    (610, Some(dict::VENDOR_3GPP)),
    (611, Some(dict::VENDOR_3GPP)),
    (625, Some(dict::VENDOR_3GPP)),
    (626, Some(dict::VENDOR_3GPP)),
    (701, Some(dict::VENDOR_3GPP)),
    (721, Some(dict::VENDOR_3GPP)),
    (722, Some(dict::VENDOR_3GPP)),
    // TS 32.299.
    (854, Some(dict::VENDOR_3GPP)),
    (866, Some(dict::VENDOR_3GPP)),
    (2304, Some(dict::VENDOR_3GPP)),
];

/// Framed-IP-Address (RFC 7155): a bare IPv4 or IPv6 address, 4 or 16 bytes,
/// with no address family prefix.
const FRAMED_IP_ADDRESS: u32 = 8;

/// True when the AVP is an OctetString that is binary by specification.
fn is_binary_octet_string(code: u32, vendor_id: Option<u32>) -> bool {
    BINARY_OCTET_STRINGS.contains(&(code, vendor_id))
}

/// The address a bare 4- or 16-byte payload holds.
fn bare_address(data: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(data) {
        return Some(IpAddr::V4(Ipv4Addr::from(v4)));
    }
    <[u8; 16]>::try_from(data)
        .ok()
        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
}

/// Decodes an OctetString AVP: Framed-IP-Address as an address, printable
/// UTF-8 (see [`is_printable`]) as text unless the AVP is binary by
/// specification, anything else as raw bytes.
fn decode_octet_string(code: u32, vendor_id: Option<u32>, data: &[u8]) -> AvpValue {
    if code == FRAMED_IP_ADDRESS && vendor_id.is_none() {
        if let Some(ip) = bare_address(data) {
            return AvpValue::Address(ip);
        }
    }
    if is_binary_octet_string(code, vendor_id) {
        return AvpValue::Bytes(data.to_vec());
    }
    match std::str::from_utf8(data) {
        Ok(text) if is_printable(text) => AvpValue::Text(text.to_string()),
        _ => AvpValue::Bytes(data.to_vec()),
    }
}

/// Decodes an Address AVP: 2 byte family (1 IPv4, 2 IPv6) then the address.
fn decode_address(data: &[u8]) -> Option<AvpValue> {
    let (family, addr) = data.split_at_checked(2)?;
    match (u16::from_be_bytes([family[0], family[1]]), addr.len()) {
        (1, 4) => Some(AvpValue::Address(IpAddr::V4(Ipv4Addr::new(
            addr[0], addr[1], addr[2], addr[3],
        )))),
        (2, 16) => {
            let octets = <[u8; 16]>::try_from(addr).ok()?;
            Some(AvpValue::Address(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

/// Finds the first AVP with the given code and no vendor restriction.
fn find_avp(avps: &[Avp], code: u32) -> Option<&Avp> {
    avps.iter().find(|a| a.code == code)
}

/// Depth-first search for an AVP with the given code.
fn find_avp_deep(avps: &[Avp], code: u32) -> Option<&Avp> {
    for avp in avps {
        if avp.code == code {
            return Some(avp);
        }
        if let AvpValue::Grouped(children) = &avp.value {
            if let Some(found) = find_avp_deep(children, code) {
                return Some(found);
            }
        }
    }
    None
}

/// The text of a charging id AVP; `None` when it is empty.
fn charging_id_text(avp: &Avp) -> Option<String> {
    let text = match &avp.value {
        AvpValue::Text(s) => s.clone(),
        AvpValue::Bytes(b) => match String::from_utf8(b.clone()) {
            Ok(s) => s,
            Err(_) => avp.value.to_string(),
        },
        other => other.to_string(),
    };
    (!text.trim().is_empty()).then_some(text)
}

impl DiameterMessage {
    /// The R (request) flag.
    pub fn is_request(&self) -> bool {
        self.flags & FLAG_REQUEST != 0
    }

    /// The Session-Id value, if present and valid UTF-8.
    pub fn session_id(&self) -> Option<&str> {
        match &find_avp(&self.avps, AVP_SESSION_ID)?.value {
            AvpValue::Text(s) => Some(s),
            _ => None,
        }
    }

    /// The charging identifier: AF-Charging-Identifier (Rx, 3GPP TS 29.214)
    /// at top level, else IMS-Charging-Identifier (TS 32.299) anywhere.
    /// Empty values are ignored, since an empty id would correlate
    /// unrelated sessions.
    pub fn charging_id(&self) -> Option<String> {
        self.avps
            .iter()
            .find(|a| a.code == AVP_AF_CHARGING_IDENTIFIER)
            .and_then(charging_id_text)
            .or_else(|| {
                find_avp_deep(&self.avps, AVP_IMS_CHARGING_IDENTIFIER).and_then(charging_id_text)
            })
    }

    /// The CC-Request-Type of a Credit-Control message (RFC 4006 section
    /// 8.3: 1 initial, 2 update, 3 termination, 4 event), if present.
    pub fn cc_request_type(&self) -> Option<i64> {
        match find_avp(&self.avps, AVP_CC_REQUEST_TYPE).map(|a| &a.value) {
            Some(AvpValue::Integer(kind)) => Some(*kind),
            _ => None,
        }
    }

    /// A short label such as `CCR-I` or `CCA-I 2001`.
    pub fn label(&self) -> String {
        let mut label = match dict::command_abbrev(self.command_code, self.is_request()) {
            Some(abbrev) => abbrev.to_string(),
            None => format!("Cmd {}", self.command_code),
        };
        if let Some(AvpValue::Integer(kind)) =
            find_avp(&self.avps, AVP_CC_REQUEST_TYPE).map(|a| &a.value)
        {
            // RFC 4006 section 8.3: 1 INITIAL, 2 UPDATE, 3 TERMINATION, 4 EVENT.
            let suffix = match kind {
                1 => Some("-I"),
                2 => Some("-U"),
                3 => Some("-T"),
                4 => Some("-E"),
                _ => None,
            };
            label.extend(suffix);
        }
        if !self.is_request() {
            if let Some(code) = self.result_code() {
                label.push_str(&format!(" {code}"));
            }
        }
        label
    }

    /// Result-Code, else Experimental-Result-Code from Experimental-Result.
    pub fn result_code(&self) -> Option<u64> {
        let numeric = |avp: &Avp| match avp.value {
            AvpValue::Unsigned(n) => Some(n),
            _ => None,
        };
        if let Some(n) = find_avp(&self.avps, AVP_RESULT_CODE).and_then(numeric) {
            return Some(n);
        }
        match &find_avp(&self.avps, AVP_EXPERIMENTAL_RESULT)?.value {
            AvpValue::Grouped(children) => {
                find_avp(children, AVP_EXPERIMENTAL_RESULT_CODE).and_then(numeric)
            }
            _ => None,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn plain(code: u32, vendor: Option<u32>, value: AvpValue) -> Avp {
        Avp {
            code,
            flags: 0x40,
            vendor_id: vendor,
            value,
            inferred: false,
        }
    }

    #[test]
    fn decoded_values() {
        let tgpp = Some(dict::VENDOR_3GPP);
        let cases = [
            (
                plain(416, None, AvpValue::Integer(1)),
                "INITIAL_REQUEST (1)",
            ),
            (plain(416, None, AvpValue::Integer(9)), "9"),
            (
                plain(829, tgpp, AvpValue::Integer(1)),
                "TERMINATING_ROLE (1)",
            ),
            (plain(415, None, AvpValue::Unsigned(3)), "3"),
            (
                plain(257, None, AvpValue::Address("::1".parse().unwrap())),
                "::1",
            ),
            (
                plain(55, None, AvpValue::Time(4_002_516_000)),
                "2026-11-01 10:00:00 UTC",
            ),
            (plain(55, None, AvpValue::Time(5)), "5"),
            (plain(25, None, AvpValue::Bytes(b"abc".to_vec())), "abc"),
            (plain(25, None, AvpValue::Bytes(vec![0x61, 0x0a])), "610a"),
            (plain(25, None, AvpValue::Bytes(Vec::new())), ""),
            (plain(264, None, AvpValue::Text("host".into())), "host"),
        ];
        for (avp, want) in cases {
            assert_eq!(avp.decoded_value(), want, "{avp:?}");
        }
    }

    fn avp_bytes(code: u32, flags: u8, vendor: Option<u32>, data: &[u8]) -> Vec<u8> {
        let hdr = if vendor.is_some() { 12 } else { 8 };
        let len = hdr + data.len();
        let mut out = Vec::new();
        out.extend_from_slice(&code.to_be_bytes());
        let flags = if vendor.is_some() {
            flags | 0x80
        } else {
            flags
        };
        out.push(flags);
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
        if let Some(v) = vendor {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn message(flags: u8, command: u32, app: u32, avps: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = avps.concat();
        let len = 20 + body.len();
        let mut out = vec![1];
        out.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
        out.push(flags);
        out.extend_from_slice(&command.to_be_bytes()[1..]);
        out.extend_from_slice(&app.to_be_bytes());
        out.extend_from_slice(&0x11u32.to_be_bytes());
        out.extend_from_slice(&0x22u32.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn u32_avp(code: u32, v: u32) -> Vec<u8> {
        avp_bytes(code, 0x40, None, &v.to_be_bytes())
    }

    fn session(id: &str) -> Vec<u8> {
        avp_bytes(263, 0x40, None, id.as_bytes())
    }

    #[test]
    fn parses_header_and_flat_avps() {
        let m = parse(&message(0x80, 272, 4, &[session("s;1"), u32_avp(416, 1)])).unwrap();
        assert_eq!(m.command_code, 272);
        assert_eq!(m.application_id, 4);
        assert_eq!(m.hop_by_hop, 0x11);
        assert_eq!(m.end_to_end, 0x22);
        assert!(m.is_request());
        assert_eq!(m.session_id(), Some("s;1"));
        assert_eq!(m.label(), "CCR-I");
    }

    #[test]
    fn parses_grouped_and_vendor_avps() {
        let group = [u32_avp(266, 10415), u32_avp(258, 16777216)].concat();
        let m = parse(&message(
            0x80,
            300,
            16777216,
            &[
                avp_bytes(260, 0x40, None, &group),
                avp_bytes(601, 0xC0 & 0x40, Some(10415), b"sip:a@b"),
            ],
        ))
        .unwrap();
        match &m.avps[0].value {
            AvpValue::Grouped(c) => {
                assert_eq!(c.len(), 2);
                assert_eq!(c[0].value, AvpValue::Unsigned(10415));
                assert_eq!(c[0].name(), "Vendor-Id");
            }
            other => panic!("not grouped: {other:?}"),
        }
        assert_eq!(m.avps[1].vendor_id, Some(10415));
        assert!(m.avps[1].vendor_bit());
        assert!(m.avps[1].mandatory());
        assert_eq!(m.avps[1].name(), "Public-Identity");
        assert_eq!(m.avps[1].value, AvpValue::Text("sip:a@b".into()));
        assert_eq!(m.label(), "UAR");
    }

    #[test]
    fn answer_label_includes_result_code() {
        let m = parse(&message(0, 272, 4, &[u32_avp(416, 1), u32_avp(268, 2001)])).unwrap();
        assert_eq!(m.label(), "CCA-I 2001");
    }

    #[test]
    fn answer_label_uses_experimental_result_code() {
        let group = [u32_avp(266, 10415), u32_avp(298, 5001)].concat();
        let m = parse(&message(
            0,
            300,
            16777216,
            &[avp_bytes(297, 0x40, None, &group)],
        ))
        .unwrap();
        assert_eq!(m.label(), "UAA 5001");
    }

    #[test]
    fn charging_id_from_rx() {
        let m = parse(&message(
            0x80,
            265,
            16777236,
            &[avp_bytes(505, 0xC0, Some(10415), b"abc")],
        ))
        .unwrap();
        assert_eq!(m.charging_id(), Some("abc".to_string()));
    }

    #[test]
    fn empty_charging_id_is_none_and_falls_back() {
        let empty_rx = avp_bytes(505, 0xC0, Some(10415), b"");
        let m = parse(&message(
            0x80,
            265,
            16777236,
            std::slice::from_ref(&empty_rx),
        ))
        .unwrap();
        assert_eq!(m.charging_id(), None);
        let empty_ro = avp_bytes(841, 0xC0, Some(10415), b"");
        let m = parse(&message(0x80, 272, 4, &[empty_ro])).unwrap();
        assert_eq!(m.charging_id(), None);
        let ims = avp_bytes(841, 0xC0, Some(10415), b"icid-2");
        let m = parse(&message(0x80, 272, 4, &[empty_rx, ims])).unwrap();
        assert_eq!(m.charging_id(), Some("icid-2".to_string()));
    }

    #[test]
    fn charging_id_invalid_utf8_is_hex() {
        let m = parse(&message(
            0x80,
            265,
            16777236,
            &[avp_bytes(505, 0xC0, Some(10415), &[0xff, 0x01])],
        ))
        .unwrap();
        assert_eq!(m.charging_id(), Some("ff01".to_string()));
    }

    #[test]
    fn charging_id_from_ims_charging_identifier_nested() {
        let ims = avp_bytes(841, 0xC0, Some(10415), b"icid-1");
        let ims_info = avp_bytes(876, 0xC0, Some(10415), &ims);
        let svc = avp_bytes(873, 0xC0, Some(10415), &ims_info);
        let m = parse(&message(0x80, 272, 4, &[svc])).unwrap();
        assert_eq!(m.charging_id(), Some("icid-1".to_string()));
    }

    #[test]
    fn avp_past_end_is_error() {
        let mut bytes = message(0x80, 272, 4, &[session("abcd")]);
        // Inflate the AVP length beyond the message.
        bytes[20 + 7] = 0xF0;
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn truncated_and_short_inputs_are_errors() {
        assert!(parse(&[]).is_err());
        assert!(parse(&[1, 0, 0, 20]).is_err());
        let mut bytes = message(0x80, 272, 4, &[session("abcd")]);
        bytes.truncate(bytes.len() - 2);
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn avp_length_below_header_is_error() {
        let mut bytes = message(0x80, 272, 4, &[session("abcd")]);
        bytes[20 + 7] = 4;
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn unknown_avp_name() {
        let m = parse(&message(
            0x80,
            272,
            4,
            &[
                avp_bytes(99999, 0x00, Some(1), &[1, 2]),
                avp_bytes(99998, 0x00, None, &[1, 2]),
            ],
        ))
        .unwrap();
        assert_eq!(m.avps[0].name(), "AVP 99999/1");
        assert_eq!(m.avps[1].name(), "AVP 99998");
        assert_eq!(m.avps[0].value, AvpValue::Bytes(vec![1, 2]));
    }

    #[test]
    fn decodes_address_time_integer() {
        let mut v4 = vec![0, 1];
        v4.extend_from_slice(&[10, 0, 0, 1]);
        let mut v6 = vec![0, 2];
        v6.extend_from_slice(&[0; 15]);
        v6.push(1);
        let m = parse(&message(
            0x80,
            257,
            0,
            &[
                avp_bytes(257, 0x40, None, &v4),
                avp_bytes(257, 0x40, None, &v6),
                avp_bytes(257, 0x40, None, &[0, 3, 1]),
                u32_avp(55, 3_913_056_000),
                avp_bytes(861, 0xC0, Some(10415), &(-5i32).to_be_bytes()),
                avp_bytes(268, 0x40, None, &[1, 2]),
            ],
        ))
        .unwrap();
        assert_eq!(m.avps[0].value.to_string(), "10.0.0.1");
        assert_eq!(m.avps[1].value.to_string(), "::1");
        assert_eq!(m.avps[2].value, AvpValue::Bytes(vec![0, 3, 1]));
        assert_eq!(m.avps[3].value, AvpValue::Time(3_913_056_000));
        assert_eq!(m.avps[3].value.to_string(), "2024-01-01T00:00:00Z");
        assert_eq!(m.avps[4].value, AvpValue::Integer(-5));
        assert_eq!(m.avps[5].value, AvpValue::Bytes(vec![1, 2]));
    }

    #[test]
    fn invalid_utf8_falls_back_to_bytes() {
        let m = parse(&message(
            0x80,
            272,
            4,
            &[avp_bytes(263, 0x40, None, &[0xff, 0xfe])],
        ))
        .unwrap();
        assert_eq!(m.avps[0].value, AvpValue::Bytes(vec![0xff, 0xfe]));
        assert_eq!(m.session_id(), None);
    }

    #[test]
    fn bytes_display_truncates_after_64() {
        assert_eq!(AvpValue::Bytes(vec![0xab, 0x01]).to_string(), "ab01");
        let long = AvpValue::Bytes(vec![0xaa; 70]).to_string();
        assert_eq!(long, format!("{}...", "aa".repeat(64)));
    }

    #[test]
    fn bad_nested_group_falls_back_to_bytes() {
        let bad = vec![0, 0, 1, 0x08, 0x40, 0, 0, 0xff, 0];
        let m = parse(&message(0x80, 272, 4, &[avp_bytes(260, 0x40, None, &bad)])).unwrap();
        assert_eq!(m.avps[0].value, AvpValue::Bytes(bad));
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        let mut data = u32_avp(266, 1);
        for _ in 0..200 {
            data = avp_bytes(260, 0x40, None, &data);
        }
        let m = parse(&message(0x80, 272, 4, &[data])).unwrap();
        let mut depth = 0;
        let mut cur = &m.avps;
        while let Some(AvpValue::Grouped(c)) = cur.first().map(|a| &a.value) {
            depth += 1;
            cur = c;
        }
        assert!(depth <= 17, "depth {depth}");
    }

    /// A vendor AVP code the dictionary does not know.
    const UNKNOWN_CODE: u32 = 99_990;
    const UNKNOWN_VENDOR: Option<u32> = Some(99);

    fn single(avp: Vec<u8>) -> Avp {
        parse(&message(0x80, 272, 4, &[avp]))
            .unwrap()
            .avps
            .remove(0)
    }

    #[test]
    fn unknown_avp_with_avp_payload_is_inferred_grouped() {
        let children = [u32_avp(266, 10415), session("abcd")].concat();
        let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &children));
        assert!(avp.inferred);
        assert_eq!(avp.name(), "AVP 99990/99 (inferred)");
        match &avp.value {
            AvpValue::Grouped(c) => {
                assert_eq!(c.len(), 2);
                assert_eq!(c[0].value, AvpValue::Unsigned(10415));
                assert_eq!(c[1].value, AvpValue::Text("abcd".into()));
                assert!(!c[0].inferred);
            }
            other => panic!("not grouped: {other:?}"),
        }
    }

    #[test]
    fn inferred_groups_nest() {
        let inner = avp_bytes(UNKNOWN_CODE + 1, 0, UNKNOWN_VENDOR, &u32_avp(266, 7));
        let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &inner));
        let AvpValue::Grouped(c) = &avp.value else {
            panic!("not grouped: {avp:?}");
        };
        assert!(c[0].inferred);
        assert!(matches!(c[0].value, AvpValue::Grouped(_)));
    }

    #[test]
    fn known_grouped_avp_is_not_inferred() {
        let avp = single(avp_bytes(260, 0x40, None, &u32_avp(266, 1)));
        assert!(!avp.inferred);
        assert_eq!(avp.name(), "Vendor-Specific-Application-Id");
    }

    #[test]
    fn unknown_children_of_known_group_are_decoded() {
        let child = avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &u32_avp(266, 3));
        let avp = single(avp_bytes(873, 0xC0, Some(10415), &child));
        let AvpValue::Grouped(c) = &avp.value else {
            panic!("not grouped: {avp:?}");
        };
        assert!(c[0].inferred);
    }

    #[test]
    fn short_payload_is_inferred_only_with_known_child() {
        // 8 bytes: one AVP header with an empty payload.
        let unknown_child = avp_bytes(UNKNOWN_CODE + 2, 0, None, &[]);
        assert_eq!(unknown_child.len(), 8);
        let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &unknown_child));
        assert!(!avp.inferred);
        assert_eq!(avp.value, AvpValue::Bytes(unknown_child));
        // 12 bytes, still short, but the child is a dictionary AVP.
        let known_child = u32_avp(266, 1);
        assert_eq!(known_child.len(), 12);
        let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &known_child));
        assert!(avp.inferred);
    }

    #[test]
    fn inference_rejects_inexact_payloads() {
        // Length one byte past the end of the payload.
        let mut overrun = u32_avp(266, 1);
        overrun[7] = 13;
        // Trailing bytes after the last child.
        let mut trailing = [u32_avp(266, 1), session("abcd")].concat();
        trailing.extend_from_slice(&[0, 0, 0, 0]);
        // Non-zero padding after a 3 byte child.
        let mut bad_pad = [session("abc"), u32_avp(266, 1)].concat();
        bad_pad[11] = 0x55;
        // Reserved flag bits set.
        let mut reserved = [u32_avp(266, 1), session("abcd")].concat();
        reserved[4] |= 0x01;
        // V flag set but the length cannot hold the vendor id.
        let mut short_vendor = [u32_avp(266, 1), session("abcd")].concat();
        short_vendor[4] |= 0x80;
        short_vendor[7] = 8;
        for payload in [overrun, trailing, bad_pad, reserved, short_vendor] {
            let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &payload));
            assert!(!avp.inferred, "{payload:02x?}");
            assert!(matches!(avp.value, AvpValue::Bytes(_)), "{payload:02x?}");
        }
    }

    #[test]
    fn inference_stops_at_max_depth() {
        let mut data = u32_avp(266, 1);
        for _ in 0..40 {
            data = avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, &data);
        }
        let m = parse(&message(0x80, 272, 4, &[data])).unwrap();
        let mut depth = 0;
        let mut cur = &m.avps;
        while let Some(AvpValue::Grouped(c)) = cur.first().map(|a| &a.value) {
            depth += 1;
            cur = c;
        }
        assert!(depth <= MAX_GROUP_DEPTH + 1, "depth {depth}");
        assert!(matches!(cur[0].value, AvpValue::Bytes(_)));
    }

    #[test]
    fn unknown_printable_payload_is_text() {
        let avp = single(avp_bytes(UNKNOWN_CODE, 0, UNKNOWN_VENDOR, b"sip:a@b\r\n"));
        assert!(!avp.inferred);
        assert_eq!(avp.value, AvpValue::Text("sip:a@b\r\n".into()));
        let avp = single(avp_bytes(
            UNKNOWN_CODE,
            0,
            UNKNOWN_VENDOR,
            &[0x01, 0x02, 0x03],
        ));
        assert_eq!(avp.value, AvpValue::Bytes(vec![1, 2, 3]));
    }

    #[test]
    fn enumerated_display_names_the_value() {
        let avp = single(avp_bytes(614, 0xC0, Some(10415), &1u32.to_be_bytes()));
        assert_eq!(avp.display_value(), "REGISTRATION (1)");
        let avp = single(u32_avp(268, 2001));
        assert_eq!(avp.display_value(), "2001");
    }

    #[test]
    fn integer64_is_decoded() {
        let avp = single(avp_bytes(447, 0x40, None, &(-7i64).to_be_bytes()));
        assert_eq!(avp.value, AvpValue::Integer(-7));
    }

    #[test]
    fn user_data_xml_is_text() {
        let xml = b"<?xml version=\"1.0\"?>\n<IMSSubscription/>\n";
        let avp = single(avp_bytes(606, 0xC0, Some(10415), xml));
        assert_eq!(
            avp.value,
            AvpValue::Text(String::from_utf8(xml.to_vec()).unwrap())
        );
    }

    #[test]
    fn label_for_unknown_command() {
        let m = parse(&message(0x80, 9999, 0, &[])).unwrap();
        assert_eq!(m.label(), "Cmd 9999");
    }

    // ---- OctetString text decoding ----

    #[test]
    fn printable_octet_string_is_text() {
        let tgpp = Some(dict::VENDOR_3GPP);
        let text = "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=1234";
        let avp = single(avp_bytes(1263, 0xc0, tgpp, text.as_bytes()));
        assert_eq!(avp.value, AvpValue::Text(text.into()));
        let avp = single(avp_bytes(505, 0xc0, tgpp, b"icid-1"));
        assert_eq!(avp.display_value(), "icid-1");
    }

    #[test]
    fn octet_string_text_allows_tab_cr_lf_only() {
        let tgpp = Some(dict::VENDOR_3GPP);
        let avp = single(avp_bytes(1263, 0xc0, tgpp, b"a\tb\r\nc"));
        assert_eq!(avp.value, AvpValue::Text("a\tb\r\nc".into()));
        for bad in [&b"a\x00b"[..], b"a\x1bb", b"\xff\xfe", b""] {
            let avp = single(avp_bytes(1263, 0xc0, tgpp, bad));
            assert_eq!(avp.value, AvpValue::Bytes(bad.to_vec()), "{bad:?}");
        }
    }

    #[test]
    fn binary_octet_strings_stay_hex_even_when_printable() {
        let tgpp = Some(dict::VENDOR_3GPP);
        for code in [609, 610, 611, 625, 626] {
            let avp = single(avp_bytes(code, 0xc0, tgpp, b"0123456789abcdef"));
            assert_eq!(
                avp.value,
                AvpValue::Bytes(b"0123456789abcdef".to_vec()),
                "{code}"
            );
            assert_eq!(avp.decoded_value(), "30313233343536373839616263646566");
        }
        let framed_ip = single(avp_bytes(8, 0x40, None, b"ABCD"));
        assert_eq!(
            framed_ip.display_value(),
            "65.66.67.68",
            "an address, never text"
        );
    }

    #[test]
    fn long_text_is_never_cut_and_long_hex_is() {
        let tgpp = Some(dict::VENDOR_3GPP);
        let text = "x".repeat(300);
        let avp = single(avp_bytes(1263, 0xc0, tgpp, text.as_bytes()));
        assert_eq!(avp.display_value(), text);
        let avp = single(avp_bytes(609, 0xc0, tgpp, &[b'a'; 100]));
        assert_eq!(avp.display_value(), format!("{}...", "61".repeat(64)));
    }

    // ---- Golden messages per command ----

    const VENDOR: u32 = dict::VENDOR_3GPP;

    /// A mandatory base AVP.
    fn base(code: u32, data: &[u8]) -> Vec<u8> {
        avp_bytes(code, 0x40, None, data)
    }

    /// A mandatory 3GPP vendor AVP.
    fn tgpp(code: u32, data: &[u8]) -> Vec<u8> {
        avp_bytes(code, 0xc0, Some(VENDOR), data)
    }

    /// A mandatory base grouped AVP.
    fn base_group(code: u32, children: &[Vec<u8>]) -> Vec<u8> {
        base(code, &children.concat())
    }

    /// A mandatory 3GPP grouped AVP.
    fn tgpp_group(code: u32, children: &[Vec<u8>]) -> Vec<u8> {
        tgpp(code, &children.concat())
    }

    /// A message with the given flags, command and application id.
    fn golden(flags: u8, command: u32, app: u32, avps: &[Vec<u8>]) -> DiameterMessage {
        parse(&message(flags, command, app, avps)).unwrap()
    }

    /// Asserts every AVP is in the dictionary, none is inferred, and every
    /// grouped AVP of the dictionary decoded as a group, at every depth.
    fn assert_all_named(avps: &[Avp]) {
        for avp in avps {
            let def = dict::avp(avp.code, avp.vendor_id)
                .unwrap_or_else(|| panic!("unknown AVP {} {:?}", avp.code, avp.vendor_id));
            assert!(!avp.inferred, "{}", avp.name());
            match &avp.value {
                AvpValue::Grouped(children) => assert_all_named(children),
                _ => assert_ne!(def.kind, dict::AvpKind::Grouped, "{}", avp.name()),
            }
        }
    }

    /// Asserts the rendered message pane text of `msg`.
    fn assert_golden(msg: &DiameterMessage, want: &[&str]) {
        assert_all_named(&msg.avps);
        let mut text = want.join("\n");
        text.push('\n');
        assert_eq!(crate::model::diameter_text(msg), text);
    }

    /// Rx request AVPs shared by the Rx messages.
    fn rx_head(origin: &str) -> Vec<Vec<u8>> {
        vec![
            base(263, b"ingress.ims.example.com;1;2"),
            base(258, &16_777_236u32.to_be_bytes()),
            base(264, origin.as_bytes()),
            base(296, b"ims.example.com"),
        ]
    }

    const RX_HEAD_TEXT: [&str; 4] = [
        "  Session-Id [M] = ingress.ims.example.com;1;2",
        "  Auth-Application-Id [M] = 16777236",
        "  Origin-Host [M] = ingress.ims.example.com",
        "  Origin-Realm [M] = ims.example.com",
    ];

    #[test]
    fn golden_aar() {
        let mut avps = rx_head("ingress.ims.example.com");
        avps.extend([
            base(283, b"policy.example.com"),
            base_group(
                443,
                &[
                    base(450, &2u32.to_be_bytes()),
                    base(444, b"sip:alice@ims.example.com"),
                ],
            ),
            base(8, &[10, 0, 0, 1]),
            tgpp_group(
                517,
                &[
                    tgpp(518, &1u32.to_be_bytes()),
                    tgpp_group(
                        519,
                        &[
                            tgpp(509, &1u32.to_be_bytes()),
                            tgpp(507, b"permit out 17 from 10.0.0.1 49170 to 10.0.0.2 49172"),
                            tgpp(511, &2u32.to_be_bytes()),
                        ],
                    ),
                    tgpp(520, &0u32.to_be_bytes()),
                    tgpp(515, &64_000u32.to_be_bytes()),
                    tgpp(516, &64_000u32.to_be_bytes()),
                ],
            ),
            tgpp(505, b"icid-value-1"),
            tgpp(513, &1u32.to_be_bytes()),
            tgpp(513, &2u32.to_be_bytes()),
        ]);
        let msg = golden(0xc0, 265, 16_777_236, &avps);
        let mut want = vec!["AAR  app=16777236 hbh=0x00000011 e2e=0x00000022 flags=RP"];
        want.extend(RX_HEAD_TEXT);
        want.extend([
            "  Destination-Realm [M] = policy.example.com",
            "  Subscription-Id [M]:",
            "    Subscription-Id-Type [M] = END_USER_SIP_URI (2)",
            "    Subscription-Id-Data [M] = sip:alice@ims.example.com",
            "  Framed-IP-Address [M] = 10.0.0.1",
            "  Media-Component-Description [VM]:",
            "    Media-Component-Number [VM] = 1",
            "    Media-Sub-Component [VM]:",
            "      Flow-Number [VM] = 1",
            "      Flow-Description [VM] = permit out 17 from 10.0.0.1 49170 to 10.0.0.2 49172",
            "      Flow-Status [VM] = ENABLED (2)",
            "    Media-Type [VM] = AUDIO (0)",
            "    Max-Requested-Bandwidth-DL [VM] = 64000",
            "    Max-Requested-Bandwidth-UL [VM] = 64000",
            "  AF-Charging-Identifier [VM] = icid-value-1",
            "  Specific-Action [VM] = CHARGING_CORRELATION_EXCHANGE (1)",
            "  Specific-Action [VM] = INDICATION_OF_LOSS_OF_BEARER (2)",
        ]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_aaa() {
        let mut avps = rx_head("policy.example.com");
        avps.insert(2, base(268, &2001u32.to_be_bytes()));
        let msg = golden(0x40, 265, 16_777_236, &avps);
        assert_eq!(msg.label(), "AAA 2001");
        assert_golden(
            &msg,
            &[
                "AAA 2001  app=16777236 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = ingress.ims.example.com;1;2",
                "  Auth-Application-Id [M] = 16777236",
                "  Result-Code [M] = 2001",
                "  Origin-Host [M] = policy.example.com",
                "  Origin-Realm [M] = ims.example.com",
            ],
        );
    }

    /// Cx request AVPs shared by the Cx messages.
    fn cx_head() -> Vec<Vec<u8>> {
        vec![
            base(263, b"relay.ims.example.com;1;2"),
            base_group(
                260,
                &[
                    base(266, &VENDOR.to_be_bytes()),
                    base(258, &16_777_216u32.to_be_bytes()),
                ],
            ),
            base(277, &1u32.to_be_bytes()),
            base(264, b"relay.ims.example.com"),
            base(296, b"ims.example.com"),
            base(283, b"db.ims.example.com"),
        ]
    }

    const CX_HEAD_TEXT: [&str; 8] = [
        "  Session-Id [M] = relay.ims.example.com;1;2",
        "  Vendor-Specific-Application-Id [M]:",
        "    Vendor-Id [M] = 10415",
        "    Auth-Application-Id [M] = 16777216",
        "  Auth-Session-State [M] = NO_STATE_MAINTAINED (1)",
        "  Origin-Host [M] = relay.ims.example.com",
        "  Origin-Realm [M] = ims.example.com",
        "  Destination-Realm [M] = db.ims.example.com",
    ];

    #[test]
    fn golden_uar() {
        let mut avps = cx_head();
        avps.extend([
            base(1, b"alice@ims.example.com"),
            tgpp(601, b"sip:alice@ims.example.com"),
            tgpp(600, b"ims.example.com"),
            tgpp(623, &0u32.to_be_bytes()),
        ]);
        let msg = golden(0xc0, 300, 16_777_216, &avps);
        let mut want = vec!["UAR  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=RP"];
        want.extend(CX_HEAD_TEXT);
        want.extend([
            "  User-Name [M] = alice@ims.example.com",
            "  Public-Identity [VM] = sip:alice@ims.example.com",
            "  Visited-Network-Identifier [VM] = ims.example.com",
            "  User-Authorization-Type [VM] = REGISTRATION (0)",
        ]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_uaa() {
        let msg = golden(
            0x40,
            300,
            16_777_216,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base_group(
                    297,
                    &[
                        base(266, &VENDOR.to_be_bytes()),
                        base(298, &2001u32.to_be_bytes()),
                    ],
                ),
                base(264, b"db.ims.example.com"),
                base(296, b"ims.example.com"),
                tgpp_group(
                    603,
                    &[
                        tgpp(604, &1u32.to_be_bytes()),
                        tgpp(605, &2u32.to_be_bytes()),
                        tgpp(602, b"sip:relay1.ims.example.com:6060"),
                    ],
                ),
            ],
        );
        assert_eq!(msg.label(), "UAA 2001");
        assert_golden(
            &msg,
            &[
                "UAA 2001  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = relay.ims.example.com;1;2",
                "  Experimental-Result [M]:",
                "    Vendor-Id [M] = 10415",
                "    Experimental-Result-Code [M] = 2001",
                "  Origin-Host [M] = db.ims.example.com",
                "  Origin-Realm [M] = ims.example.com",
                "  Server-Capabilities [VM]:",
                "    Mandatory-Capability [VM] = 1",
                "    Optional-Capability [VM] = 2",
                "    Server-Name [VM] = sip:relay1.ims.example.com:6060",
            ],
        );
    }

    #[test]
    fn golden_sar() {
        let mut avps = cx_head();
        avps.extend([
            base(1, b"alice@ims.example.com"),
            tgpp(601, b"sip:alice@ims.example.com"),
            tgpp(602, b"sip:relay1.ims.example.com:6060"),
            tgpp(614, &1u32.to_be_bytes()),
            tgpp(624, &0u32.to_be_bytes()),
        ]);
        let msg = golden(0xc0, 301, 16_777_216, &avps);
        let mut want = vec!["SAR  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=RP"];
        want.extend(CX_HEAD_TEXT);
        want.extend([
            "  User-Name [M] = alice@ims.example.com",
            "  Public-Identity [VM] = sip:alice@ims.example.com",
            "  Server-Name [VM] = sip:relay1.ims.example.com:6060",
            "  Server-Assignment-Type [VM] = REGISTRATION (1)",
            "  User-Data-Already-Available [VM] = USER_DATA_NOT_AVAILABLE (0)",
        ]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_saa() {
        let xml = "<?xml version=\"1.0\"?>\n<IMSSubscription/>";
        let msg = golden(
            0x40,
            301,
            16_777_216,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(268, &2001u32.to_be_bytes()),
                tgpp(606, xml.as_bytes()),
                tgpp_group(618, &[tgpp(621, b"aaa://acct.ims.example.com:3868")]),
            ],
        );
        assert_golden(
            &msg,
            &[
                "SAA 2001  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = relay.ims.example.com;1;2",
                "  Result-Code [M] = 2001",
                "  User-Data [VM] = <?xml version=\"1.0\"?>",
                "<IMSSubscription/>",
                "  Charging-Information [VM]:",
                "    Primary-Charging-Collection-Function-Name [VM] = aaa://acct.ims.example.com:3868",
            ],
        );
    }

    #[test]
    fn golden_mar() {
        let mut avps = cx_head();
        avps.extend([
            base(1, b"alice@ims.example.com"),
            tgpp(601, b"sip:alice@ims.example.com"),
            tgpp(607, &1u32.to_be_bytes()),
            tgpp_group(612, &[tgpp(608, b"Digest-AKAv1-MD5")]),
            tgpp(602, b"sip:relay1.ims.example.com:6060"),
        ]);
        let msg = golden(0xc0, 303, 16_777_216, &avps);
        let mut want = vec!["MAR  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=RP"];
        want.extend(CX_HEAD_TEXT);
        want.extend([
            "  User-Name [M] = alice@ims.example.com",
            "  Public-Identity [VM] = sip:alice@ims.example.com",
            "  SIP-Number-Auth-Items [VM] = 1",
            "  SIP-Auth-Data-Item [VM]:",
            "    SIP-Authentication-Scheme [VM] = Digest-AKAv1-MD5",
            "  Server-Name [VM] = sip:relay1.ims.example.com:6060",
        ]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_maa() {
        let msg = golden(
            0x40,
            303,
            16_777_216,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(268, &2001u32.to_be_bytes()),
                base(1, b"alice@ims.example.com"),
                tgpp(607, &1u32.to_be_bytes()),
                tgpp_group(
                    612,
                    &[
                        tgpp(613, &1u32.to_be_bytes()),
                        tgpp(608, b"Digest-AKAv1-MD5"),
                        tgpp(609, b"0123456789abcdef"),
                        tgpp(610, b"01234567"),
                        tgpp(625, b"fedcba9876543210"),
                        tgpp(626, b"0123456789ABCDEF"),
                    ],
                ),
            ],
        );
        assert_golden(
            &msg,
            &[
                "MAA 2001  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = relay.ims.example.com;1;2",
                "  Result-Code [M] = 2001",
                "  User-Name [M] = alice@ims.example.com",
                "  SIP-Number-Auth-Items [VM] = 1",
                "  SIP-Auth-Data-Item [VM]:",
                "    SIP-Item-Number [VM] = 1",
                "    SIP-Authentication-Scheme [VM] = Digest-AKAv1-MD5",
                "    SIP-Authenticate [VM] = 30313233343536373839616263646566",
                "    SIP-Authorization [VM] = 3031323334353637",
                "    Confidentiality-Key [VM] = 66656463626139383736353433323130",
                "    Integrity-Key [VM] = 30313233343536373839414243444546",
            ],
        );
    }

    #[test]
    fn golden_lir() {
        let mut avps = cx_head();
        avps.extend([
            base(1, b"alice@ims.example.com"),
            tgpp(601, b"sip:alice@ims.example.com"),
            tgpp(633, &0u32.to_be_bytes()),
        ]);
        let msg = golden(0xc0, 302, 16_777_216, &avps);
        let mut want = vec!["LIR  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=RP"];
        want.extend(CX_HEAD_TEXT);
        want.extend([
            "  User-Name [M] = alice@ims.example.com",
            "  Public-Identity [VM] = sip:alice@ims.example.com",
            "  Originating-Request [VM] = ORIGINATING (0)",
        ]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_lia() {
        let msg = golden(
            0x40,
            302,
            16_777_216,
            &[
                base(263, b"router.ims.example.com;1;2"),
                base_group(
                    297,
                    &[
                        base(266, &VENDOR.to_be_bytes()),
                        base(298, &2001u32.to_be_bytes()),
                    ],
                ),
                tgpp(602, b"sip:relay1.ims.example.com:6060"),
            ],
        );
        assert_golden(
            &msg,
            &[
                "LIA 2001  app=16777216 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = router.ims.example.com;1;2",
                "  Experimental-Result [M]:",
                "    Vendor-Id [M] = 10415",
                "    Experimental-Result-Code [M] = 2001",
                "  Server-Name [VM] = sip:relay1.ims.example.com:6060",
            ],
        );
    }

    /// The IMS-Information of a call, as sent in Ro and Rf.
    fn ims_information() -> Vec<u8> {
        tgpp_group(
            876,
            &[
                tgpp_group(823, &[tgpp(824, b"INVITE")]),
                tgpp(829, &1u32.to_be_bytes()),
                tgpp(830, b"call-1@10.0.0.1"),
                tgpp(831, b"sip:alice@ims.example.com"),
                tgpp(832, b"sip:bob@ims.example.com"),
                tgpp(841, b"icid-value-1"),
                tgpp(1263, b"3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=234150999999999"),
            ],
        )
    }

    const IMS_INFORMATION_TEXT: [&str; 11] = [
        "  Service-Information [VM]:",
        "    IMS-Information [VM]:",
        "      Event-Type [VM]:",
        "        SIP-Method [VM] = INVITE",
        "      Role-Of-Node [VM] = TERMINATING_ROLE (1)",
        "      User-Session-Id [VM] = call-1@10.0.0.1",
        "      Calling-Party-Address [VM] = sip:alice@ims.example.com",
        "      Called-Party-Address [VM] = sip:bob@ims.example.com",
        "      IMS-Charging-Identifier [VM] = icid-value-1",
        "      Access-Network-Information [VM] = 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=234150999999999",
        "",
    ];

    #[test]
    fn golden_ccr() {
        let msg = golden(
            0xc0,
            272,
            4,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(258, &4u32.to_be_bytes()),
                base(264, b"relay.ims.example.com"),
                base(296, b"ims.example.com"),
                base(283, b"billing.example.com"),
                base(416, &1u32.to_be_bytes()),
                base(415, &0u32.to_be_bytes()),
                base_group(
                    443,
                    &[
                        base(450, &2u32.to_be_bytes()),
                        base(444, b"sip:alice@ims.example.com"),
                    ],
                ),
                base_group(
                    456,
                    &[
                        base_group(437, &[base(420, &60u32.to_be_bytes())]),
                        base_group(446, &[base(420, &30u32.to_be_bytes())]),
                    ],
                ),
                tgpp_group(873, &[ims_information()]),
            ],
        );
        assert_eq!(msg.label(), "CCR-I");
        let mut want = vec![
            "CCR-I  app=4 hbh=0x00000011 e2e=0x00000022 flags=RP",
            "  Session-Id [M] = relay.ims.example.com;1;2",
            "  Auth-Application-Id [M] = 4",
            "  Origin-Host [M] = relay.ims.example.com",
            "  Origin-Realm [M] = ims.example.com",
            "  Destination-Realm [M] = billing.example.com",
            "  CC-Request-Type [M] = INITIAL_REQUEST (1)",
            "  CC-Request-Number [M] = 0",
            "  Subscription-Id [M]:",
            "    Subscription-Id-Type [M] = END_USER_SIP_URI (2)",
            "    Subscription-Id-Data [M] = sip:alice@ims.example.com",
            "  Multiple-Services-Credit-Control [M]:",
            "    Requested-Service-Unit [M]:",
            "      CC-Time [M] = 60",
            "    Used-Service-Unit [M]:",
            "      CC-Time [M] = 30",
        ];
        want.extend(&IMS_INFORMATION_TEXT[..10]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_cca() {
        let msg = golden(
            0x40,
            272,
            4,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(268, &2001u32.to_be_bytes()),
                base(264, b"billing.example.com"),
                base(296, b"example.com"),
                base(416, &1u32.to_be_bytes()),
                base(415, &0u32.to_be_bytes()),
                base_group(456, &[base_group(431, &[base(420, &60u32.to_be_bytes())])]),
            ],
        );
        assert_eq!(msg.label(), "CCA-I 2001");
        assert_golden(
            &msg,
            &[
                "CCA-I 2001  app=4 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = relay.ims.example.com;1;2",
                "  Result-Code [M] = 2001",
                "  Origin-Host [M] = billing.example.com",
                "  Origin-Realm [M] = example.com",
                "  CC-Request-Type [M] = INITIAL_REQUEST (1)",
                "  CC-Request-Number [M] = 0",
                "  Multiple-Services-Credit-Control [M]:",
                "    Granted-Service-Unit [M]:",
                "      CC-Time [M] = 60",
            ],
        );
    }

    #[test]
    fn golden_acr() {
        let msg = golden(
            0xc0,
            271,
            3,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(264, b"relay.ims.example.com"),
                base(296, b"ims.example.com"),
                base(283, b"acct.example.com"),
                base(480, &2u32.to_be_bytes()),
                base(485, &0u32.to_be_bytes()),
                base(259, &3u32.to_be_bytes()),
                tgpp_group(873, &[ims_information()]),
            ],
        );
        assert_eq!(msg.label(), "ACR");
        let mut want = vec![
            "ACR  app=3 hbh=0x00000011 e2e=0x00000022 flags=RP",
            "  Session-Id [M] = relay.ims.example.com;1;2",
            "  Origin-Host [M] = relay.ims.example.com",
            "  Origin-Realm [M] = ims.example.com",
            "  Destination-Realm [M] = acct.example.com",
            "  Accounting-Record-Type [M] = START_RECORD (2)",
            "  Accounting-Record-Number [M] = 0",
            "  Acct-Application-Id [M] = 3",
        ];
        want.extend(&IMS_INFORMATION_TEXT[..10]);
        assert_golden(&msg, &want);
    }

    #[test]
    fn golden_aca() {
        let msg = golden(
            0x40,
            271,
            3,
            &[
                base(263, b"relay.ims.example.com;1;2"),
                base(268, &2001u32.to_be_bytes()),
                base(264, b"acct.example.com"),
                base(296, b"example.com"),
                base(480, &2u32.to_be_bytes()),
                base(485, &0u32.to_be_bytes()),
            ],
        );
        assert_golden(
            &msg,
            &[
                "ACA 2001  app=3 hbh=0x00000011 e2e=0x00000022 flags=P",
                "  Session-Id [M] = relay.ims.example.com;1;2",
                "  Result-Code [M] = 2001",
                "  Origin-Host [M] = acct.example.com",
                "  Origin-Realm [M] = example.com",
                "  Accounting-Record-Type [M] = START_RECORD (2)",
                "  Accounting-Record-Number [M] = 0",
            ],
        );
    }

    #[test]
    fn framed_ip_address_shows_as_an_ip() {
        let avp = single(avp_bytes(8, 0x40, None, &[10, 0, 0, 1]));
        assert_eq!(avp.value, AvpValue::Address("10.0.0.1".parse().unwrap()));
        let v6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let avp = single(avp_bytes(8, 0x40, None, &v6));
        assert_eq!(avp.value, AvpValue::Address("2001:db8::1".parse().unwrap()));
        let avp = single(avp_bytes(8, 0x40, None, &[1, 2, 3]));
        assert_eq!(avp.value, AvpValue::Bytes(vec![1, 2, 3]));
    }
}
