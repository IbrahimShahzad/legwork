//! SDP body splitting (RFC 4566).

/// A named group of SDP lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpSection {
    /// `"session"` or `"m=<media>"`.
    pub name: String,
    /// Lines of the section in order, without line terminators.
    pub lines: Vec<String>,
}

/// Splits an SDP body into the session section and one section per media.
pub fn sections(body: &str) -> Vec<SdpSection> {
    let mut out = vec![SdpSection {
        name: "session".to_string(),
        lines: Vec::new(),
    }];
    for line in body.lines().filter(|l| !l.is_empty()) {
        if let Some(media) = line.strip_prefix("m=") {
            let kind = media.split_whitespace().next().unwrap_or("");
            out.push(SdpSection {
                name: format!("m={kind}"),
                lines: Vec::new(),
            });
        }
        if let Some(section) = out.last_mut() {
            section.lines.push(line.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdp_sections_split_on_media() {
        let body = "v=0\r\no=- 1 1 IN IP4 1.1.1.1\r\ns=-\r\nc=IN IP4 1.1.1.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\nm=video 4002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
        let s = sections(body);
        let names: Vec<&str> = s.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["session", "m=audio", "m=video"]);
        assert_eq!(s[0].lines.len(), 5);
        assert_eq!(
            s[1].lines,
            ["m=audio 4000 RTP/AVP 0", "a=rtpmap:0 PCMU/8000"]
        );
    }

    #[test]
    fn handles_bare_lf_and_empty() {
        let s = sections("v=0\nm=audio 1 RTP/AVP 0\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].name, "m=audio");
        let e = sections("");
        assert_eq!(e.len(), 1);
        assert!(e[0].lines.is_empty());
    }
}
