//! Fuzzy matcher with fzf query syntax, used by the file picker.
//!
//! Terms are separated by spaces and ANDed. A leading `'` makes a term an
//! exact substring, `^` anchors it to the start, a trailing `$` anchors it to
//! the end and a leading `!` excludes candidates that contain it. Any other
//! term is a fuzzy subsequence match. Matching is case-insensitive unless the
//! term contains an upper-case letter (smart case).

/// How a single term is matched against the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Characters appear in order, with gaps allowed.
    Fuzzy,
    /// Contiguous substring.
    Exact,
    /// Substring at the start of the candidate.
    Prefix,
    /// Substring at the end of the candidate.
    Suffix,
    /// The whole candidate.
    Equal,
}

/// One parsed query term.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Term {
    /// Term characters with operators removed.
    chars: Vec<char>,
    /// Match style.
    kind: Kind,
    /// True when candidates matching the term are rejected.
    negated: bool,
    /// True when the term contains an upper-case letter.
    case_sensitive: bool,
}

/// A parsed query: a list of ANDed terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// The terms, all of which must match.
    terms: Vec<Term>,
}

/// Score of a match together with the matched character indexes.
pub type Match = (i64, Vec<usize>);

/// Base score for every matched character.
const SCORE_MATCH: i64 = 16;
/// Bonus for a character that directly follows the previous matched one.
const BONUS_CONSECUTIVE: i64 = 10;
/// Bonus for a character at the start of a segment or word.
const BONUS_BOUNDARY: i64 = 8;
/// Bonus for a lower-case to upper-case transition.
const BONUS_CAMEL: i64 = 6;
/// Penalty for opening a gap between matched characters.
const PENALTY_GAP_START: i64 = 6;
/// Penalty for each further skipped character in a gap.
const PENALTY_GAP_EXTENSION: i64 = 2;
/// Sentinel for an unreachable dynamic programming cell.
const UNREACHABLE: i64 = i64::MIN / 2;

/// Parses a query string into terms. Blank terms and bare operators are dropped.
pub fn parse(query: &str) -> Query {
    let terms = query.split_whitespace().filter_map(parse_term).collect();
    Query { terms }
}

/// Parses one whitespace-free token, or returns `None` when nothing is left.
fn parse_term(token: &str) -> Option<Term> {
    let (negated, rest) = match token.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mut kind, rest) = if let Some(rest) = rest.strip_prefix('\'') {
        (Kind::Exact, rest)
    } else if let Some(rest) = rest.strip_prefix('^') {
        (Kind::Prefix, rest)
    } else {
        (Kind::Fuzzy, rest)
    };
    let rest = match rest.strip_suffix('$') {
        Some(rest) => {
            kind = if kind == Kind::Prefix {
                Kind::Equal
            } else {
                Kind::Suffix
            };
            rest
        }
        None => rest,
    };
    if rest.is_empty() {
        return None;
    }
    if negated && kind == Kind::Fuzzy {
        kind = Kind::Exact;
    }
    Some(Term {
        chars: rest.chars().collect(),
        kind,
        negated,
        case_sensitive: rest.chars().any(char::is_uppercase),
    })
}

/// Scores a candidate against a query, returning the total score and the
/// matched character positions, or `None` when any term fails.
///
/// An empty query matches everything with score 0 and no positions.
pub fn score(query: &Query, candidate: &str) -> Option<Match> {
    let cand: Vec<char> = candidate.chars().collect();
    let mut total = 0;
    let mut positions = Vec::new();
    for term in &query.terms {
        let found = match_term(term, &cand);
        if term.negated {
            if found.is_some() {
                return None;
            }
            continue;
        }
        let (term_score, term_positions) = found?;
        total += term_score - cand.len() as i64;
        positions.extend(term_positions);
    }
    positions.sort_unstable();
    positions.dedup();
    Some((total, positions))
}

/// Matches one term against the candidate characters.
fn match_term(term: &Term, cand: &[char]) -> Option<Match> {
    let hay = fold_all(cand, term.case_sensitive);
    let needle = fold_all(&term.chars, term.case_sensitive);
    match term.kind {
        Kind::Fuzzy => fuzzy_match(&needle, &hay, cand),
        Kind::Exact => exact_match(&needle, &hay, cand),
        Kind::Prefix => anchored_match(&needle, &hay, cand, 0),
        Kind::Suffix => {
            let start = hay.len().checked_sub(needle.len())?;
            anchored_match(&needle, &hay, cand, start)
        }
        Kind::Equal => {
            if needle.len() != hay.len() {
                return None;
            }
            anchored_match(&needle, &hay, cand, 0)
        }
    }
}

/// Lower-cases characters unless the match is case sensitive.
fn fold_all(chars: &[char], case_sensitive: bool) -> Vec<char> {
    if case_sensitive {
        return chars.to_vec();
    }
    chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect()
}

/// Returns true for characters that start a new word after them.
fn is_separator(c: char) -> bool {
    matches!(c, '/' | '_' | '-' | '.' | ' ')
}

/// Bonus for matching the character at `idx`, based on what precedes it.
fn position_bonus(cand: &[char], idx: usize) -> i64 {
    let Some(prev) = idx.checked_sub(1).map(|p| cand[p]) else {
        return BONUS_BOUNDARY;
    };
    if is_separator(prev) {
        return BONUS_BOUNDARY;
    }
    if prev.is_lowercase() && cand[idx].is_uppercase() {
        return BONUS_CAMEL;
    }
    0
}

/// Scores a contiguous run of `len` characters starting at `start`.
fn run_score(cand: &[char], start: usize, len: usize) -> i64 {
    len as i64 * SCORE_MATCH + (len as i64 - 1) * BONUS_CONSECUTIVE + position_bonus(cand, start)
}

/// Builds a match result for a contiguous run.
fn run_match(cand: &[char], start: usize, len: usize) -> Match {
    (run_score(cand, start, len), (start..start + len).collect())
}

/// Finds the best-scoring substring occurrence.
fn exact_match(needle: &[char], hay: &[char], cand: &[char]) -> Option<Match> {
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .filter(|&s| hay[s..s + needle.len()] == *needle)
        .map(|s| run_match(cand, s, needle.len()))
        .max_by_key(|(score, _)| *score)
}

/// Matches the needle at one fixed start offset.
fn anchored_match(needle: &[char], hay: &[char], cand: &[char], start: usize) -> Option<Match> {
    let end = start + needle.len();
    if end > hay.len() || hay[start..end] != *needle {
        return None;
    }
    Some(run_match(cand, start, needle.len()))
}

/// Fuzzy subsequence match found by dynamic programming in
/// O(needle * hay) time, then backtracked to recover positions.
fn fuzzy_match(needle: &[char], hay: &[char], cand: &[char]) -> Option<Match> {
    let (m, n) = (needle.len(), hay.len());
    if m > n {
        return None;
    }
    let bonus: Vec<i64> = (0..n).map(|j| position_bonus(cand, j)).collect();
    let mut dp = vec![vec![UNREACHABLE; n]; m];
    let mut parent = vec![vec![usize::MAX; n]; m];
    for j in 0..n {
        if hay[j] == needle[0] {
            dp[0][j] = SCORE_MATCH + bonus[j];
        }
    }
    for (i, &ch) in needle.iter().enumerate().skip(1) {
        fill_row(i, ch, hay, &bonus, &mut dp, &mut parent);
    }
    let (end, best) = (0..n)
        .map(|j| (j, dp[m - 1][j]))
        .max_by_key(|&(j, s)| (s, std::cmp::Reverse(j)))?;
    if best <= UNREACHABLE / 2 {
        return None;
    }
    Some((best, backtrack(&parent, m, end)))
}

/// Fills row `i` of the table from row `i - 1`, tracking the best gapped
/// predecessor incrementally so the row costs O(hay).
fn fill_row(
    i: usize,
    ch: char,
    hay: &[char],
    bonus: &[i64],
    dp: &mut [Vec<i64>],
    parent: &mut [Vec<usize>],
) {
    let mut gap_best = UNREACHABLE;
    let mut gap_from = usize::MAX;
    for j in 1..hay.len() {
        gap_best = gap_best.saturating_sub(PENALTY_GAP_EXTENSION);
        if j >= 2 {
            let open = dp[i - 1][j - 2] - PENALTY_GAP_START;
            if open > gap_best {
                gap_best = open;
                gap_from = j - 2;
            }
        }
        if hay[j] != ch {
            continue;
        }
        let consecutive = dp[i - 1][j - 1] + BONUS_CONSECUTIVE;
        let (prev_score, prev_idx) = if consecutive >= gap_best {
            (consecutive, j - 1)
        } else {
            (gap_best, gap_from)
        };
        if prev_score <= UNREACHABLE / 2 {
            continue;
        }
        dp[i][j] = prev_score + SCORE_MATCH + bonus[j];
        parent[i][j] = prev_idx;
    }
}

/// Walks the parent links from the last matched character back to the first.
fn backtrack(parent: &[Vec<usize>], m: usize, end: usize) -> Vec<usize> {
    let mut positions = vec![0; m];
    let mut j = end;
    for i in (0..m).rev() {
        positions[i] = j;
        if i > 0 {
            j = parent[i][j];
        }
    }
    positions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(q: &str, c: &str) -> Option<Match> {
        score(&parse(q), c)
    }

    fn hit(q: &str, c: &str) -> bool {
        s(q, c).is_some()
    }

    #[test]
    fn empty_query_matches_all_with_zero() {
        assert_eq!(s("", "anything"), Some((0, vec![])));
        assert_eq!(s("   ", "x"), Some((0, vec![])));
    }

    #[test]
    fn fuzzy_is_subsequence() {
        assert!(hit("rap", "relay.pcapng"));
        assert!(!hit("yar", "relay.xx"));
        assert!(!hit("zzz", "relay"));
        assert!(!hit("abcd", "abc"));
    }

    #[test]
    fn exact_operator() {
        assert!(hit("'cap", "relay.pcapng"));
        assert!(!hit("'rap", "relay.pcapng"));
    }

    #[test]
    fn prefix_operator() {
        assert!(hit("^sip", "sipp/a.pcap"));
        assert!(!hit("^ipp", "sipp/a.pcap"));
    }

    #[test]
    fn suffix_operator() {
        assert!(hit("pcap$", "sipp/a.pcap"));
        assert!(!hit("pcap$", "sipp/a.pcapng"));
    }

    #[test]
    fn prefix_and_suffix_is_equality() {
        assert!(hit("^a.pcap$", "a.pcap"));
        assert!(!hit("^a.pcap$", "xa.pcap"));
    }

    #[test]
    fn exclude_operator() {
        assert!(!hit("!relay", "sipp/relay.pcap"));
        assert!(hit("!router", "sipp/relay.pcap"));
        assert!(!hit("!^sipp", "sipp/relay.pcap"));
        assert!(hit("!^relay", "sipp/relay.pcap"));
        assert!(!hit("!pcap$", "sipp/relay.pcap"));
    }

    #[test]
    fn exclude_alone_matches_with_zero_score_and_no_positions() {
        assert_eq!(s("!zzz", "abc"), Some((0, vec![])));
    }

    #[test]
    fn terms_are_anded() {
        assert!(hit("sipp pcap$", "sipp/a.pcap"));
        assert!(!hit("sipp pcap$", "sipp/a.txt"));
        assert!(!hit("sipp !a.pcap", "sipp/a.pcap"));
    }

    #[test]
    fn smart_case() {
        assert!(hit("sipp", "SIPP/a"));
        assert!(hit("Sipp", "Sipp/a"));
        assert!(!hit("Sipp", "sipp/a"));
        assert!(!hit("'Sip", "sipp"));
    }

    #[test]
    fn ranking_prefers_consecutive_over_scattered() {
        let good = s("sipp", "sipp/relay.pcapng").unwrap().0;
        let bad = s("sipp", "a/s/i/p/p.pcap").unwrap().0;
        assert!(good > bad, "{good} <= {bad}");
    }

    #[test]
    fn ranking_prefers_word_start() {
        let start = s("re", "x/relay").unwrap().0;
        let mid = s("re", "xxre").unwrap().0;
        assert!(start > mid);
    }

    #[test]
    fn ranking_prefers_camel_boundary() {
        let camel = s("b", "fooBar").unwrap().0;
        let plain = s("b", "foobar").unwrap().0;
        assert!(camel > plain);
    }

    #[test]
    fn shorter_candidate_wins_tie() {
        let short = s("ab", "ab").unwrap().0;
        let long = s("ab", "ab_long").unwrap().0;
        assert!(short > long);
    }

    #[test]
    fn positions_for_fuzzy() {
        assert_eq!(s("re", "relay").unwrap().1, vec![0, 1]);
        assert_eq!(s("pc", "a/p_cap").unwrap().1, vec![2, 4]);
    }

    #[test]
    fn positions_prefer_boundaries() {
        assert_eq!(s("sp", "xs/sp").unwrap().1, vec![3, 4]);
    }

    #[test]
    fn positions_for_exact_prefix_suffix() {
        assert_eq!(s("'cap", "a.pcap").unwrap().1, vec![3, 4, 5]);
        assert_eq!(s("^a.", "a.pcap").unwrap().1, vec![0, 1]);
        assert_eq!(s("cap$", "a.pcap").unwrap().1, vec![3, 4, 5]);
    }

    #[test]
    fn positions_merge_across_terms() {
        assert_eq!(s("a pc", "a.pcap").unwrap().1, vec![0, 2, 3]);
    }

    #[test]
    fn positions_are_char_indexes() {
        assert_eq!(s("b", "éb").unwrap().1, vec![1]);
    }

    #[test]
    fn bare_operators_are_ignored() {
        assert_eq!(s("! ^ '", "abc"), Some((0, vec![])));
    }
}
