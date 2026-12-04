//! SIP message parsing (RFC 3261).

use thiserror::Error;

const SIP_VERSION: &str = "SIP/2.0";

/// Errors from [`parse`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SipError {
    /// The message has no bytes before the end of input.
    #[error("empty message")]
    Empty,
    /// The start line is neither a request line nor a status line.
    #[error("malformed start line")]
    BadStartLine,
    /// The status code is not a three digit number.
    #[error("invalid status code")]
    BadStatusCode,
    /// A header line has no colon or an empty name.
    #[error("malformed header line")]
    BadHeader,
    /// The start line or a header contains bytes that are not UTF-8.
    #[error("start line or header is not valid UTF-8")]
    NotUtf8,
    /// The blank line that ends the headers is missing.
    #[error("missing blank line after headers")]
    MissingBlankLine,
    /// The Content-Length value is not a number.
    #[error("invalid Content-Length")]
    BadContentLength,
    /// Fewer body bytes are present than Content-Length announces.
    #[error("body truncated: expected {expected} bytes, got {actual}")]
    TruncatedBody { expected: usize, actual: usize },
}

/// First line of a SIP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    /// A request line such as `INVITE sip:b@x SIP/2.0`.
    Request { method: String, uri: String },
    /// A status line such as `SIP/2.0 183 Session Progress`.
    Response { code: u16, reason: String },
}

/// One header field. `name` is canonical: compact forms are expanded and
/// every other name is kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// A parsed SIP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipMessage {
    pub start: StartLine,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

/// Compact header forms (RFC 3261 section 7.3.3) and their full names.
const COMPACT_FORMS: [(&str, &str); 15] = [
    ("i", "Call-ID"),
    ("m", "Contact"),
    ("e", "Content-Encoding"),
    ("l", "Content-Length"),
    ("c", "Content-Type"),
    ("f", "From"),
    ("s", "Subject"),
    ("k", "Supported"),
    ("t", "To"),
    ("v", "Via"),
    ("o", "Event"),
    ("r", "Refer-To"),
    ("b", "Referred-By"),
    ("u", "Allow-Events"),
    ("x", "Session-Expires"),
];

fn canonical_name(name: &str) -> String {
    COMPACT_FORMS
        .iter()
        .find(|(compact, _)| compact.eq_ignore_ascii_case(name))
        .map_or_else(|| name.to_string(), |(_, full)| (*full).to_string())
}

fn parse_start_line(line: &str) -> Result<StartLine, SipError> {
    if let Some(rest) = line.strip_prefix(SIP_VERSION) {
        let rest = rest.strip_prefix(' ').ok_or(SipError::BadStartLine)?;
        let (code, reason) = rest.split_once(' ').unwrap_or((rest, ""));
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SipError::BadStatusCode);
        }
        let code = code.parse().map_err(|_| SipError::BadStatusCode)?;
        return Ok(StartLine::Response {
            code,
            reason: reason.trim().to_string(),
        });
    }
    let mut parts = line.split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(method), Some(uri), Some(SIP_VERSION), None)
            if !method.is_empty() && !uri.is_empty() =>
        {
            Ok(StartLine::Request {
                method: method.to_string(),
                uri: uri.to_string(),
            })
        }
        _ => Err(SipError::BadStartLine),
    }
}

fn parse_header_line(line: &str) -> Result<Header, SipError> {
    let (name, value) = line.split_once(':').ok_or(SipError::BadHeader)?;
    let name = name.trim();
    if name.is_empty() {
        return Err(SipError::BadHeader);
    }
    Ok(Header {
        name: canonical_name(name),
        value: value.trim().to_string(),
    })
}

/// Parses one complete SIP message. Line endings may be CRLF or bare LF and
/// continuation lines are unfolded (RFC 3261 section 7.3.1). Empty lines
/// before the start line are ignored (RFC 3261 section 7.5).
pub fn parse(bytes: &[u8]) -> Result<SipMessage, SipError> {
    let leading = bytes
        .iter()
        .take_while(|&&b| b == b'\r' || b == b'\n')
        .count();
    let bytes = &bytes[leading..];
    if bytes.is_empty() {
        return Err(SipError::Empty);
    }
    let mut pos = 0;
    let mut start = None;
    let mut headers: Vec<Header> = Vec::new();
    let mut raw_lines: Vec<String> = Vec::new();
    let mut found_blank = false;

    while pos < bytes.len() {
        let end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| pos + i);
        let mut line = &bytes[pos..end];
        pos = (end + 1).min(bytes.len());
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        if line.is_empty() {
            found_blank = true;
            break;
        }
        let text = std::str::from_utf8(line).map_err(|_| SipError::NotUtf8)?;
        if start.is_none() {
            start = Some(parse_start_line(text)?);
        } else if text.starts_with([' ', '\t']) {
            // Continuation line: join to the previous header value.
            let last = raw_lines.last_mut().ok_or(SipError::BadHeader)?;
            last.push(' ');
            last.push_str(text.trim());
        } else {
            raw_lines.push(text.to_string());
        }
    }
    let start = start.ok_or(SipError::Empty)?;
    if !found_blank {
        return Err(SipError::MissingBlankLine);
    }
    for line in &raw_lines {
        headers.push(parse_header_line(line)?);
    }

    let rest = &bytes[pos..];
    let length = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Content-Length"))
        .map(|h| {
            h.value
                .parse::<usize>()
                .map_err(|_| SipError::BadContentLength)
        })
        .transpose()?;
    let body = match length {
        Some(expected) if rest.len() < expected => {
            return Err(SipError::TruncatedBody {
                expected,
                actual: rest.len(),
            });
        }
        Some(expected) => &rest[..expected],
        None => rest,
    };
    Ok(SipMessage {
        start,
        headers,
        body: body.to_vec(),
    })
}

impl SipMessage {
    /// First header with this name, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// All headers with this name, in message order.
    pub fn headers_named(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
            .collect()
    }

    /// The Call-ID header value.
    pub fn call_id(&self) -> Option<&str> {
        self.header("Call-ID")
    }

    /// The `icid-value` parameter of P-Charging-Vector (3GPP TS 24.229),
    /// with surrounding quotes removed. An empty value is `None`, since an
    /// empty id would correlate unrelated calls.
    pub fn icid(&self) -> Option<String> {
        self.headers_named("P-Charging-Vector")
            .into_iter()
            .flat_map(|v| v.split(';'))
            .filter_map(|param| param.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("icid-value"))
            .map(|(_, value)| value.trim().trim_matches('"').trim().to_string())
            .filter(|value| !value.is_empty())
    }

    /// The Session-ID header value without its parameters; `None` when
    /// absent or empty.
    pub fn session_id_header(&self) -> Option<&str> {
        self.header("Session-ID")
            .map(|v| v.split(';').next().unwrap_or(v).trim())
            .filter(|value| !value.is_empty())
    }

    /// `"INVITE"` for requests, `"183 Session Progress"` for responses.
    pub fn label(&self) -> String {
        match &self.start {
            StartLine::Request { method, .. } => method.clone(),
            StartLine::Response { code, reason } if reason.is_empty() => code.to_string(),
            StartLine::Response { code, reason } => format!("{code} {reason}"),
        }
    }

    /// True for a request, false for a response.
    pub fn is_request(&self) -> bool {
        matches!(self.start, StartLine::Request { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> SipMessage {
        parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn parses_request_and_compact_headers() {
        let m = p("INVITE sip:b@x SIP/2.0\r\ni: abc\r\nv: SIP/2.0/UDP h\r\nl: 0\r\n\r\n");
        assert_eq!(
            m.start,
            StartLine::Request {
                method: "INVITE".into(),
                uri: "sip:b@x".into()
            }
        );
        assert!(m.is_request());
        assert_eq!(m.call_id(), Some("abc"));
        let names: Vec<&str> = m.headers.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["Call-ID", "Via", "Content-Length"]);
        assert_eq!(m.label(), "INVITE");
    }

    #[test]
    fn all_compact_forms_expand() {
        let pairs = [
            ("i", "Call-ID"),
            ("m", "Contact"),
            ("e", "Content-Encoding"),
            ("l", "Content-Length"),
            ("c", "Content-Type"),
            ("f", "From"),
            ("s", "Subject"),
            ("k", "Supported"),
            ("t", "To"),
            ("v", "Via"),
            ("o", "Event"),
            ("r", "Refer-To"),
            ("b", "Referred-By"),
            ("u", "Allow-Events"),
            ("x", "Session-Expires"),
        ];
        for (c, full) in pairs {
            let m = p(&format!("OPTIONS sip:a SIP/2.0\r\n{c}: 0\r\n\r\n"));
            assert_eq!(m.headers[0].name, full);
        }
        let m = p("OPTIONS sip:a SIP/2.0\r\nX-Custom: 1\r\n\r\n");
        assert_eq!(m.headers[0].name, "X-Custom");
    }

    #[test]
    fn parses_response_label() {
        let m = p("SIP/2.0 183 Session Progress\r\nCall-ID: a\r\n\r\n");
        assert!(!m.is_request());
        assert_eq!(m.label(), "183 Session Progress");
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let m = p("OPTIONS sip:a SIP/2.0\r\nCALL-ID: x\r\nVia: a\r\nvia: b\r\n\r\n");
        assert_eq!(m.header("call-id"), Some("x"));
        assert_eq!(m.headers_named("VIA"), ["a", "b"]);
        assert_eq!(m.header("missing"), None);
    }

    #[test]
    fn extracts_icid() {
        let m = p("OPTIONS sip:a SIP/2.0\r\nP-Charging-Vector: icid-value=\"3f2a\";orig-ioi=ims.example\r\n\r\n");
        assert_eq!(m.icid().as_deref(), Some("3f2a"));
        let m = p("OPTIONS sip:a SIP/2.0\r\nP-Charging-Vector: ICID-VALUE=3f2a\r\n\r\n");
        assert_eq!(m.icid().as_deref(), Some("3f2a"));
        let m = p("OPTIONS sip:a SIP/2.0\r\nP-Charging-Vector: orig-ioi=x;icid-value=9\r\n\r\n");
        assert_eq!(m.icid().as_deref(), Some("9"));
        let m = p("OPTIONS sip:a SIP/2.0\r\n\r\n");
        assert_eq!(m.icid(), None);
    }

    #[test]
    fn session_id_header_strips_params() {
        let m = p("OPTIONS sip:a SIP/2.0\r\nSession-ID: abc123;remote=def\r\n\r\n");
        assert_eq!(m.session_id_header(), Some("abc123"));
    }

    #[test]
    fn empty_icid_and_session_id_are_none() {
        let m = p("OPTIONS sip:a SIP/2.0\r\nP-Charging-Vector: icid-value=\"\";orig-ioi=x\r\nSession-ID: ;remote=def\r\n\r\n");
        assert_eq!(m.icid(), None);
        assert_eq!(m.session_id_header(), None);
        let m = p("OPTIONS sip:a SIP/2.0\r\nP-Charging-Vector: icid-value=\r\nSession-ID:\r\n\r\n");
        assert_eq!(m.icid(), None);
        assert_eq!(m.session_id_header(), None);
    }

    #[test]
    fn truncated_body_is_error() {
        let r = parse(b"MESSAGE sip:a SIP/2.0\r\nContent-Length: 50\r\n\r\n0123456789");
        assert!(r.is_err());
    }

    #[test]
    fn content_length_limits_body_and_absent_takes_rest() {
        let m = p("MESSAGE sip:a SIP/2.0\r\nContent-Length: 3\r\n\r\nabcdef");
        assert_eq!(m.body, b"abc");
        let m = p("MESSAGE sip:a SIP/2.0\r\n\r\nabcdef");
        assert_eq!(m.body, b"abcdef");
    }

    #[test]
    fn folding_and_bare_lf() {
        let m = p("OPTIONS sip:a SIP/2.0\nSubject: hello\n  world\n\tagain\nCall-ID:  z  \n\nbody");
        assert_eq!(m.header("subject"), Some("hello world again"));
        assert_eq!(m.call_id(), Some("z"));
        assert_eq!(m.body, b"body");
    }

    #[test]
    fn malformed_inputs_are_errors() {
        assert!(parse(b"").is_err());
        assert!(parse(b"garbage\r\n\r\n").is_err());
        assert!(parse(b"SIP/2.0 abc OK\r\n\r\n").is_err());
        assert!(parse(b"INVITE sip:a SIP/2.0\r\nnocolon\r\n\r\n").is_err());
        assert!(parse(b"INVITE sip:a SIP/2.0\r\nX: \xff\r\n\r\n").is_err());
        assert!(parse(b"INVITE sip:a SIP/2.0\r\nCall-ID: a\r\n").is_err());
    }

    #[test]
    fn leading_empty_lines_are_ignored() {
        let m = p("\r\n\r\nINVITE sip:a SIP/2.0\r\nCall-ID: x\r\n\r\n");
        assert_eq!(m.call_id(), Some("x"));
        let m = p("\nSIP/2.0 200 OK\nCall-ID: y\n\n");
        assert_eq!(m.label(), "200 OK");
        assert_eq!(parse(b"\r\n\r\n"), Err(SipError::Empty));
    }

    #[test]
    fn response_without_reason() {
        let m = p("SIP/2.0 200\r\n\r\n");
        assert_eq!(m.label(), "200");
    }
}
