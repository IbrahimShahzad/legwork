//! Word-level comparison of two field values, so the Diff screen can color
//! only the part of a changed value that actually differs.
//!
//! Values are split into words and the SIP punctuation between them
//! (`;`, `,`, `:`, `<`, `>`, `=`, `@`, spaces and the like), so a changed tag,
//! port or parameter is marked on its own rather than the whole header.

/// A piece of a value and whether it differs from the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub text: String,
    pub changed: bool,
}

/// Longest value, in tokens, that is compared word by word; beyond it the
/// whole value is marked changed, keeping the comparison table small.
const MAX_TOKENS: usize = 512;

/// Splits `a` and `b` into segments, marking the words that are not part of
/// their longest common subsequence.
pub fn compare(a: &str, b: &str) -> (Vec<Segment>, Vec<Segment>) {
    let (ta, tb) = (tokens(a), tokens(b));
    if ta.len() > MAX_TOKENS || tb.len() > MAX_TOKENS {
        return (whole(a, a != b), whole(b, a != b));
    }
    let (keep_a, keep_b) = common(&ta, &tb);
    (segments(&ta, &keep_a), segments(&tb, &keep_b))
}

fn whole(text: &str, changed: bool) -> Vec<Segment> {
    if text.is_empty() {
        return Vec::new();
    }
    vec![Segment {
        text: text.to_string(),
        changed,
    }]
}

/// Word runs and single separator characters, in order.
fn tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, ch) in text.char_indices() {
        if ch.is_alphanumeric() || matches!(ch, '.' | '-' | '_' | '+' | '%' | '!' | '~' | '*') {
            start.get_or_insert(i);
            continue;
        }
        if let Some(s) = start.take() {
            out.push(&text[s..i]);
        }
        out.push(&text[i..i + ch.len_utf8()]);
    }
    if let Some(s) = start {
        out.push(&text[s..]);
    }
    out
}

/// Which tokens of each side belong to a longest common subsequence.
fn common(a: &[&str], b: &[&str]) -> (Vec<bool>, Vec<bool>) {
    let (n, m) = (a.len(), b.len());
    // lcs[i][j]: length of the LCS of a[i..] and b[j..].
    let mut lcs = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut keep_a, mut keep_b) = (vec![false; n], vec![false; m]);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            keep_a[i] = true;
            keep_b[j] = true;
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    (keep_a, keep_b)
}

/// Joins neighbouring tokens with the same changed flag into segments.
fn segments(tokens: &[&str], keep: &[bool]) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    for (token, kept) in tokens.iter().zip(keep) {
        let changed = !kept;
        match out.last_mut() {
            Some(last) if last.changed == changed => last.text.push_str(token),
            _ => out.push(Segment {
                text: (*token).to_string(),
                changed,
            }),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(segments: &[Segment]) -> Vec<&str> {
        segments
            .iter()
            .filter(|s| s.changed)
            .map(|s| s.text.as_str())
            .collect()
    }

    fn joined(segments: &[Segment]) -> String {
        segments.iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn only_the_differing_parameter_is_marked() {
        let (a, b) = compare(
            "<sip:+493012345@ims.example.org>;tag=abc",
            "<sip:+493012345@ims.example.org>;tag=xyz",
        );
        assert_eq!(changed(&a), vec!["abc"]);
        assert_eq!(changed(&b), vec!["xyz"]);
    }

    #[test]
    fn segments_rebuild_the_original_values() {
        let (va, vb) = (
            "SIP/2.0/UDP 10.0.0.1:5060;branch=z9",
            "SIP/2.0/TCP 10.0.0.2:5060",
        );
        let (a, b) = compare(va, vb);
        assert_eq!(joined(&a), va);
        assert_eq!(joined(&b), vb);
        assert_eq!(changed(&a), vec!["UDP", "10.0.0.1", ";branch=z9"]);
        assert_eq!(changed(&b), vec!["TCP", "10.0.0.2"]);
    }

    #[test]
    fn inserted_words_are_marked_only_on_the_side_that_has_them() {
        let (a, b) = compare("100rel, timer", "100rel, precondition, timer");
        assert!(changed(&a).is_empty());
        assert_eq!(changed(&b), vec!["precondition, "]);
    }

    #[test]
    fn identical_and_empty_values() {
        let (a, b) = compare("same value", "same value");
        assert!(changed(&a).is_empty() && changed(&b).is_empty());
        let (a, b) = compare("", "x");
        assert!(a.is_empty());
        assert_eq!(changed(&b), vec!["x"]);
    }

    #[test]
    fn non_ascii_text_is_split_on_character_boundaries() {
        let (a, b) = compare("caf\u{e9};x=1", "caf\u{e9};x=2");
        assert_eq!(changed(&a), vec!["1"]);
        assert_eq!(changed(&b), vec!["2"]);
    }

    #[test]
    fn very_long_values_are_marked_whole() {
        let long_a = "a;".repeat(MAX_TOKENS);
        let (a, b) = compare(&long_a, "b");
        assert_eq!(a.len(), 1);
        assert!(a[0].changed && b[0].changed);
    }
}
