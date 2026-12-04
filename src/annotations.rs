//! Notes, highlights and labelled ranges on the Call Flow, saved per
//! capture at `<data>/notes/<capture hash>.json`.
//!
//! Every annotation names its message by fingerprint: the SHA-256 of the
//! message's raw bytes, numbered by occurrence when several messages have
//! the same bytes (`<sha>`, then `<sha>#2`, `<sha>#3` in store order), so a
//! retransmission keeps annotations of its own. The fingerprints are
//! computed once when the store is built and cached on each Flow row. They
//! do not depend on the decode settings, so annotations survive a re-decode;
//! an annotation whose message is absent from the current decode is kept on
//! disk and shows again when the message comes back.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::app::Flow;
use crate::calls::{capture_hash, CallsError};

/// Background color of a highlighted row or range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Highlight {
    /// The first color of the `m` cycle.
    Red,
    /// The second color of the `m` cycle.
    Green,
    /// The third color of the `m` cycle.
    Blue,
}

impl Highlight {
    /// The color after `current` in the `m` cycle: none, red, green, blue,
    /// then none again.
    pub fn next(current: Option<Highlight>) -> Option<Highlight> {
        match current {
            None => Some(Highlight::Red),
            Some(Highlight::Red) => Some(Highlight::Green),
            Some(Highlight::Green) => Some(Highlight::Blue),
            Some(Highlight::Blue) => None,
        }
    }
}

/// A labelled run of consecutive Flow rows, from the message `from` down to
/// the message `to` (both fingerprints, `from` shown first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// Fingerprint of the message on the first row.
    pub from: String,
    /// Fingerprint of the message on the last row.
    pub to: String,
    /// The label drawn after `┌`; may be empty.
    pub label: String,
    /// Color of every row of the range, set with `m` inside it.
    #[serde(default)]
    pub highlight: Option<Highlight>,
}

/// Every annotation of one capture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotations {
    /// Note text by message fingerprint.
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
    /// Highlight by message fingerprint.
    #[serde(default)]
    pub highlights: BTreeMap<String, Highlight>,
    /// Labelled ranges, in the order they were made; where they overlap,
    /// the earlier one is drawn.
    #[serde(default)]
    pub ranges: Vec<Range>,
}

/// What the annotation popup is typing for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnotationTarget {
    /// The note of the message with this fingerprint.
    Note(String),
    /// The label of a new range between two messages, in the order they
    /// were picked.
    Range {
        /// Fingerprint of the message picked with the first `v`.
        from: String,
        /// Fingerprint of the message picked with the second `v`.
        to: String,
    },
}

/// The note or range label popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationForm {
    /// What the typed text becomes.
    pub target: AnnotationTarget,
    /// The text being typed.
    pub input: String,
}

/// What `x` removed at a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removed {
    /// The message's note and highlight.
    Message,
    /// The range with this label.
    Range(String),
    /// There was nothing to remove at the row.
    Nothing,
}

/// Where `path` names the notes of a capture: `<data_dir>/notes/<hash>.json`.
pub fn notes_path(data_dir: &Path, hash: &str) -> PathBuf {
    data_dir.join("notes").join(format!("{hash}.json"))
}

/// Fingerprint of a message: lowercase hex SHA-256 of its raw bytes.
pub fn fingerprint(raw: &[u8]) -> String {
    capture_hash(raw)
}

/// Fingerprints of messages in store order, numbered by occurrence among
/// identical bytes: the first copy is `<sha>`, later copies `<sha>#2`,
/// `<sha>#3` and so on, so each copy keeps its own annotations.
pub fn numbered_fingerprints<'a>(raws: impl IntoIterator<Item = &'a [u8]>) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    raws.into_iter()
        .map(|raw| {
            let sha = fingerprint(raw);
            let count = seen.entry(sha.clone()).or_insert(0);
            *count += 1;
            match *count {
                1 => sha,
                n => format!("{sha}#{n}"),
            }
        })
        .collect()
}

/// Fingerprints of the rows of `flow`, in row order, as cached on each row
/// when the flow was built. An empty fingerprint matches nothing.
pub fn flow_fingerprints(flow: &Flow) -> Vec<String> {
    flow.rows
        .iter()
        .map(|row| row.fingerprint.clone())
        .collect()
}

/// Row position of the message `fp` in `fps`; an empty fingerprint never
/// matches.
fn position(fps: &[String], fp: &str) -> Option<usize> {
    if fp.is_empty() {
        return None;
    }
    fps.iter().position(|f| f == fp)
}

/// First and last row of `range` in `fps`, or `None` when either end is
/// absent from the flow.
fn span(fps: &[String], range: &Range) -> Option<(usize, usize)> {
    let a = position(fps, &range.from)?;
    let b = position(fps, &range.to)?;
    Some((a.min(b), a.max(b)))
}

impl Annotations {
    /// Reads annotations from `path`. A missing file gives none.
    pub fn load(path: &Path) -> Result<Annotations, CallsError> {
        match fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Annotations::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes annotations to `path` atomically, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<(), CallsError> {
        crate::settings::write_atomic(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    /// Whether there is nothing to draw or save.
    pub fn is_empty(&self) -> bool {
        self.notes.is_empty() && self.highlights.is_empty() && self.ranges.is_empty()
    }

    /// Sets the note of `fp`; blank text removes it.
    pub fn set_note(&mut self, fp: &str, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            self.notes.remove(fp);
            return;
        }
        self.notes.insert(fp.to_string(), text.to_string());
    }

    /// Adds a range between the rows of `a` and `b`, ordered by their row
    /// positions in `fps`.
    pub fn add_range(&mut self, fps: &[String], a: &str, b: &str, label: &str) {
        let swap = matches!(
            (position(fps, a), position(fps, b)),
            (Some(pa), Some(pb)) if pb < pa
        );
        let (from, to) = if swap { (b, a) } else { (a, b) };
        self.ranges.push(Range {
            from: from.to_string(),
            to: to.to_string(),
            label: label.trim().to_string(),
            highlight: None,
        });
    }

    /// Cycles the highlight at `row`: of the range holding the row when
    /// there is one, else of the row's message. Returns the new color.
    pub fn cycle_at(&mut self, fps: &[String], row: usize) -> Option<Highlight> {
        if let Some(i) = self.range_at(fps, row) {
            let range = &mut self.ranges[i];
            range.highlight = Highlight::next(range.highlight);
            return range.highlight;
        }
        let fp = fps.get(row).filter(|fp| !fp.is_empty())?;
        let next = Highlight::next(self.highlights.get(fp).copied());
        match next {
            Some(color) => self.highlights.insert(fp.clone(), color),
            None => self.highlights.remove(fp),
        };
        next
    }

    /// Removes the note and highlight of the message at `row`, or when it
    /// has neither, the range holding the row.
    pub fn remove_at(&mut self, fps: &[String], row: usize) -> Removed {
        let Some(fp) = fps.get(row).filter(|fp| !fp.is_empty()) else {
            return Removed::Nothing;
        };
        let note = self.notes.remove(fp).is_some();
        let highlight = self.highlights.remove(fp).is_some();
        if note || highlight {
            return Removed::Message;
        }
        match self.range_at(fps, row) {
            Some(i) => Removed::Range(self.ranges.remove(i).label),
            None => Removed::Nothing,
        }
    }

    /// Index of the first range holding `row`, if any.
    pub fn range_at(&self, fps: &[String], row: usize) -> Option<usize> {
        self.ranges
            .iter()
            .position(|r| span(fps, r).is_some_and(|(lo, hi)| (lo..=hi).contains(&row)))
    }

    /// What the ladder draws at each row of a flow whose rows have the
    /// fingerprints `fps`.
    ///
    /// Each row shows the first range holding it; where ranges overlap, a
    /// later range shows only on the rows no earlier range holds.
    pub fn decorate(&self, fps: &[String]) -> Vec<RowDecor> {
        let spans: Vec<Option<(usize, usize)>> = self.ranges.iter().map(|r| span(fps, r)).collect();
        fps.iter()
            .enumerate()
            .map(|(i, fp)| {
                let covering = spans
                    .iter()
                    .position(|s| s.is_some_and(|(lo, hi)| (lo..=hi).contains(&i)));
                self.row_decor(fp, i, covering.map(|r| (&self.ranges[r], spans[r])))
            })
            .collect()
    }

    /// The decoration of row `i` with fingerprint `fp`, held by `range`
    /// (with its span) when given.
    fn row_decor(
        &self,
        fp: &str,
        i: usize,
        range: Option<(&Range, Option<(usize, usize)>)>,
    ) -> RowDecor {
        let own = self.highlights.get(fp).copied();
        let range_row = range.and_then(|(r, s)| {
            let (lo, hi) = s?;
            Some(RangeRow {
                first: i == lo,
                last: i == hi,
                label: r.label.clone(),
            })
        });
        RowDecor {
            note: self.notes.get(fp).cloned(),
            highlight: own.or(range.and_then(|(r, _)| r.highlight)),
            range: range_row,
        }
    }
}

/// Where a row sits in the range drawn beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeRow {
    /// The row opens the range: `┌ label` is drawn above it.
    pub first: bool,
    /// The row closes the range: `└` is drawn below it.
    pub last: bool,
    /// The range's label, drawn after `┌` on the first row.
    pub label: String,
}

/// The annotations the ladder draws for one row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowDecor {
    /// The message's note, drawn on a line under the row.
    pub note: Option<String>,
    /// The message's own highlight, else that of the range holding it.
    pub highlight: Option<Highlight>,
    /// Where the row sits in the range drawn beside it, if any.
    pub range: Option<RangeRow>,
}

/// The outcome of loading the notes of a capture.
pub struct Loaded {
    pub annotations: Annotations,
    /// False when a corrupt file could not be moved aside, so saving would
    /// overwrite it.
    pub saving: bool,
    /// Why the file was not loaded, for the status line.
    pub status: Option<String>,
}

/// Loads the notes at `path`. An unreadable file is renamed to
/// `<hash>.json.corrupt` and the capture opens without notes; if the rename
/// fails, saving is disabled so the file is never overwritten.
pub fn load_or_recover(path: &Path) -> Loaded {
    let error = match Annotations::load(path) {
        Ok(annotations) => {
            return Loaded {
                annotations,
                saving: true,
                status: None,
            }
        }
        Err(e) => e,
    };
    let corrupt = path.with_extension("json.corrupt");
    let (saving, outcome) = match fs::rename(path, &corrupt) {
        Ok(()) => (true, format!("moved to {}", corrupt.display())),
        Err(e) => (
            false,
            format!("cannot move it aside ({e}), notes will not be saved this session"),
        ),
    };
    Loaded {
        annotations: Annotations::default(),
        saving,
        status: Some(format!(
            "notes file {} unreadable ({error}), opened without notes; {outcome}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{App, Popup, Screen, StatusKind};
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tempfile::TempDir;

    fn fps(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn highlight_cycles_through_red_green_blue_and_off() {
        assert_eq!(Highlight::next(None), Some(Highlight::Red));
        assert_eq!(
            Highlight::next(Some(Highlight::Red)),
            Some(Highlight::Green)
        );
        assert_eq!(
            Highlight::next(Some(Highlight::Green)),
            Some(Highlight::Blue)
        );
        assert_eq!(Highlight::next(Some(Highlight::Blue)), None);
    }

    #[test]
    fn fingerprint_is_sha256_hex_of_the_raw_bytes() {
        assert_eq!(
            fingerprint(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn notes_live_under_the_data_dir_by_hash() {
        assert_eq!(
            notes_path(Path::new("/d"), "abc"),
            PathBuf::from("/d/notes/abc.json")
        );
    }

    #[test]
    fn blank_note_removes_it() {
        let mut a = Annotations::default();
        a.set_note("m", "hello");
        assert_eq!(a.notes.get("m").map(String::as_str), Some("hello"));
        a.set_note("m", "  ");
        assert!(a.notes.is_empty());
    }

    #[test]
    fn range_is_stored_in_row_order() {
        let rows = fps(&["a", "b", "c"]);
        let mut a = Annotations::default();
        a.add_range(&rows, "c", "a", "setup");
        assert_eq!(
            a.ranges,
            vec![Range {
                from: "a".into(),
                to: "c".into(),
                label: "setup".into(),
                highlight: None,
            }]
        );
        assert_eq!(a.range_at(&rows, 1), Some(0));
    }

    #[test]
    fn decorate_marks_notes_highlights_and_range_ends() {
        let rows = fps(&["a", "b", "c", "d"]);
        let mut a = Annotations::default();
        a.set_note("b", "late");
        a.highlights.insert("a".into(), Highlight::Green);
        a.add_range(&rows, "b", "c", "re-INVITE");
        a.ranges[0].highlight = Some(Highlight::Blue);
        let d = a.decorate(&rows);
        assert_eq!(d.len(), 4);
        assert_eq!(d[0].highlight, Some(Highlight::Green));
        assert_eq!(d[0].range, None);
        assert_eq!(d[1].note.as_deref(), Some("late"));
        assert_eq!(d[1].highlight, Some(Highlight::Blue));
        let first = d[1].range.as_ref().unwrap();
        assert!(first.first && !first.last);
        assert_eq!(first.label, "re-INVITE");
        let last = d[2].range.as_ref().unwrap();
        assert!(!last.first && last.last);
        assert_eq!(d[3], RowDecor::default());
    }

    #[test]
    fn range_with_an_absent_end_is_not_drawn() {
        let rows = fps(&["a", "b"]);
        let mut a = Annotations::default();
        a.ranges.push(Range {
            from: "a".into(),
            to: "gone".into(),
            label: "x".into(),
            highlight: None,
        });
        assert!(a.decorate(&rows).iter().all(|d| d.range.is_none()));
        assert_eq!(a.range_at(&rows, 0), None);
    }

    #[test]
    fn m_inside_a_range_colors_the_range() {
        let rows = fps(&["a", "b", "c"]);
        let mut a = Annotations::default();
        a.add_range(&rows, "a", "b", "");
        assert_eq!(a.cycle_at(&rows, 1), Some(Highlight::Red));
        assert_eq!(a.ranges[0].highlight, Some(Highlight::Red));
        assert!(a.highlights.is_empty());
        assert_eq!(a.cycle_at(&rows, 2), Some(Highlight::Red));
        assert_eq!(a.highlights.get("c"), Some(&Highlight::Red));
    }

    #[test]
    fn x_removes_message_annotations_then_the_range() {
        let rows = fps(&["a", "b"]);
        let mut a = Annotations::default();
        a.add_range(&rows, "a", "b", "call");
        a.set_note("a", "n");
        a.highlights.insert("a".into(), Highlight::Red);
        assert_eq!(a.remove_at(&rows, 0), Removed::Message);
        assert!(a.notes.is_empty() && a.highlights.is_empty());
        assert_eq!(a.remove_at(&rows, 0), Removed::Range("call".into()));
        assert!(a.ranges.is_empty());
        assert_eq!(a.remove_at(&rows, 0), Removed::Nothing);
    }

    #[test]
    fn file_without_ranges_loads_and_round_trips() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("n.json");
        assert_eq!(Annotations::load(&path).unwrap(), Annotations::default());
        fs::write(&path, r#"{"notes":{"m":"hi"}}"#).unwrap();
        let a = Annotations::load(&path).unwrap();
        assert_eq!(a.notes.get("m").map(String::as_str), Some("hi"));
        let mut b = a.clone();
        b.highlights.insert("m".into(), Highlight::Blue);
        b.add_range(&fps(&["m"]), "m", "m", "one");
        let saved = dir.path().join("sub/n.json");
        b.save(&saved).unwrap();
        assert_eq!(Annotations::load(&saved).unwrap(), b);
        let text = fs::read_to_string(&saved).unwrap();
        assert!(text.contains("\"blue\""), "{text}");
    }

    #[test]
    fn failed_save_leaves_the_old_file_intact() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("n.json");
        fs::write(&path, b"old").unwrap();
        fs::create_dir(dir.path().join("n.json.tmp")).unwrap();
        assert!(Annotations::default().save(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn corrupt_file_is_moved_aside() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("h.json");
        fs::write(&path, "not json").unwrap();
        let loaded = load_or_recover(&path);
        assert_eq!(loaded.annotations, Annotations::default());
        assert!(loaded.saving);
        assert!(loaded.status.unwrap().contains("unreadable"));
        assert!(dir.path().join("h.json.corrupt").exists());
    }

    // App-level behaviour of the Flow keys.

    const INVITE: &str =
        "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                          To: <sip:bob@b.example.com>\r\nCall-ID: n1@host\r\nCSeq: 1 INVITE\r\n\
                          Content-Length: 0\r\n\r\n";
    const RINGING: &str = "SIP/2.0 180 Ringing\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                           To: <sip:bob@b.example.com>;tag=2\r\nCall-ID: n1@host\r\nCSeq: 1 INVITE\r\n\
                           Content-Length: 0\r\n\r\n";
    const OK: &str = "SIP/2.0 200 OK\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                      To: <sip:bob@b.example.com>;tag=2\r\nCall-ID: n1@host\r\nCSeq: 1 INVITE\r\n\
                      Content-Length: 0\r\n\r\n";

    /// A data dir and a three-message capture.
    struct Env {
        dir: TempDir,
    }

    impl Env {
        fn new() -> Env {
            Env::with(&[(1.0, INVITE), (2.0, RINGING), (3.0, OK)])
        }

        /// The INVITE sent twice with the same bytes (a retransmission),
        /// then 180 and 200.
        fn retransmitted() -> Env {
            Env::with(&[(1.0, INVITE), (1.6, INVITE), (2.0, RINGING), (3.0, OK)])
        }

        /// A capture of `messages`: the INVITE from 10.0.0.1, the
        /// responses back.
        fn with(messages: &[(f64, &str)]) -> Env {
            let dir = TempDir::new().unwrap();
            let packets: Vec<(f64, Vec<u8>)> = messages
                .iter()
                .map(|&(ts, text)| {
                    let (src, dst) = match text.starts_with("SIP/2.0") {
                        true => ("10.0.0.2:5060", "10.0.0.1:5060"),
                        false => ("10.0.0.1:5060", "10.0.0.2:5060"),
                    };
                    (ts, udp_v4(src, dst, text.as_bytes()))
                })
                .collect();
            fs::write(dir.path().join("c.pcap"), pcap_bytes(1, &packets)).unwrap();
            Env { dir }
        }

        fn data(&self) -> PathBuf {
            self.dir.path().join("data")
        }

        /// A fresh app on the capture's Call Flow.
        fn flow(&self) -> App {
            let mut app = App::new(self.data(), self.dir.path().into());
            app.open_capture(&self.dir.path().join("c.pcap")).unwrap();
            press(&mut app, KeyCode::Enter);
            assert_eq!(app.tab().screen, Screen::Flow);
            app
        }

        fn file(&self, app: &App) -> PathBuf {
            notes_path(&self.data(), &app.tab().session().unwrap().hash)
        }

        fn saved(&self, app: &App) -> Annotations {
            Annotations::load(&self.file(app)).unwrap()
        }
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    fn ctrl(app: &mut App, c: char) {
        app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn type_str(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn row_fps(app: &App) -> Vec<String> {
        flow_fingerprints(app.tab().flow.as_ref().unwrap())
    }

    #[test]
    fn flow_fingerprints_hash_each_row_message() {
        let env = Env::new();
        let app = env.flow();
        let rows = row_fps(&app);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], fingerprint(INVITE.as_bytes()));
    }

    #[test]
    fn identical_bytes_are_numbered_by_occurrence() {
        let (a, b) = (fingerprint(b"a"), fingerprint(b"b"));
        let raws: [&[u8]; 4] = [b"a", b"b", b"a", b"a"];
        assert_eq!(
            numbered_fingerprints(raws),
            vec![a.clone(), b, format!("{a}#2"), format!("{a}#3")]
        );
    }

    #[test]
    fn a_retransmission_has_its_own_fingerprint() {
        let env = Env::retransmitted();
        let app = env.flow();
        let fps = app.flow_fingerprints();
        let invite = fingerprint(INVITE.as_bytes());
        assert_eq!(fps.len(), 4);
        assert_eq!(fps[0], invite);
        assert_eq!(fps[1], format!("{invite}#2"));
    }

    #[test]
    fn a_note_on_a_retransmitted_invite_stays_on_that_row() {
        let env = Env::retransmitted();
        let mut app = env.flow();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "again");
        press(&mut app, KeyCode::Enter);
        let notes: Vec<Option<String>> = app
            .tab()
            .annotations()
            .unwrap()
            .decorate(&app.flow_fingerprints())
            .into_iter()
            .map(|d| d.note)
            .collect();
        assert_eq!(notes, vec![None, Some("again".to_string()), None, None]);
        let reopened = env.flow();
        let notes = reopened
            .tab()
            .annotations()
            .unwrap()
            .decorate(&reopened.flow_fingerprints());
        assert_eq!(notes[0].note, None);
        assert_eq!(notes[1].note.as_deref(), Some("again"));
    }

    #[test]
    fn m_and_x_on_one_copy_leave_the_other_alone() {
        let env = Env::retransmitted();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Char('m'));
        let colors = |app: &App| -> Vec<Option<Highlight>> {
            app.tab()
                .annotations()
                .unwrap()
                .decorate(&app.flow_fingerprints())
                .into_iter()
                .map(|d| d.highlight)
                .collect()
        };
        assert_eq!(
            colors(&app),
            vec![Some(Highlight::Red), Some(Highlight::Green), None, None]
        );
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(colors(&app), vec![Some(Highlight::Red), None, None, None]);
    }

    #[test]
    fn range_ends_on_a_retransmission_resolve_to_its_row() {
        let env = Env::retransmitted();
        let mut app = env.flow();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('v'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('v'));
        type_str(&mut app, "retry");
        press(&mut app, KeyCode::Enter);
        let rows: Vec<Option<(bool, bool)>> = app
            .tab()
            .annotations()
            .unwrap()
            .decorate(&app.flow_fingerprints())
            .into_iter()
            .map(|d| d.range.map(|r| (r.first, r.last)))
            .collect();
        assert_eq!(
            rows,
            vec![None, Some((true, false)), Some((false, true)), None]
        );
    }

    #[test]
    fn a_adds_edits_and_removes_a_note() {
        let env = Env::new();
        let mut app = env.flow();
        let fp = row_fps(&app)[0].clone();
        press(&mut app, KeyCode::Char('a'));
        assert_eq!(app.popup, Popup::Annotation);
        type_str(&mut app, "hx?");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(
            env.saved(&app).notes.get(&fp).map(String::as_str),
            Some("hx?")
        );

        press(&mut app, KeyCode::Char('a'));
        assert_eq!(app.annotation_form.as_ref().unwrap().input, "hx?");
        ctrl(&mut app, 'u');
        type_str(&mut app, "late 180");
        press(&mut app, KeyCode::Enter);
        assert_eq!(
            app.tab()
                .annotations()
                .unwrap()
                .notes
                .get(&fp)
                .map(String::as_str),
            Some("late 180")
        );

        press(&mut app, KeyCode::Char('a'));
        ctrl(&mut app, 'u');
        press(&mut app, KeyCode::Enter);
        assert!(app.tab().annotations().unwrap().notes.is_empty());
        assert!(env.saved(&app).notes.is_empty());
    }

    #[test]
    fn esc_closes_the_note_popup_without_saving() {
        let env = Env::new();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "draft");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert!(app.tab().annotations().unwrap().notes.is_empty());
    }

    #[test]
    fn m_cycles_the_cursor_message_highlight() {
        let env = Env::new();
        let mut app = env.flow();
        let fp = row_fps(&app)[0].clone();
        for want in [
            Some(Highlight::Red),
            Some(Highlight::Green),
            Some(Highlight::Blue),
            None,
        ] {
            press(&mut app, KeyCode::Char('m'));
            assert_eq!(
                app.tab()
                    .annotations()
                    .unwrap()
                    .highlights
                    .get(&fp)
                    .copied(),
                want
            );
            assert_eq!(env.saved(&app).highlights.get(&fp).copied(), want);
        }
    }

    #[test]
    fn v_twice_asks_for_a_label_and_saves_the_range() {
        let env = Env::new();
        let mut app = env.flow();
        let rows = row_fps(&app);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('v'));
        let status = app.status.clone().unwrap();
        assert_eq!(
            status.text,
            "range starts here \u{b7} move and press v again \u{b7} esc cancel"
        );
        assert_eq!(status.kind, StatusKind::Info);
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Char('v'));
        assert_eq!(app.popup, Popup::Annotation);
        type_str(&mut app, "ringing");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let want = vec![Range {
            from: rows[1].clone(),
            to: rows[2].clone(),
            label: "ringing".into(),
            highlight: None,
        }];
        assert_eq!(app.tab().annotations().unwrap().ranges, want);
        assert_eq!(env.saved(&app).ranges, want);
        assert_eq!(app.tab().range_start, None);
    }

    #[test]
    fn esc_cancels_a_started_range_and_stays_on_the_flow() {
        let env = Env::new();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('v'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().range_start, None);
        assert_eq!(app.status.as_ref().unwrap().text, "range cancelled");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn m_inside_a_range_colors_the_whole_range_in_the_app() {
        let env = Env::new();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('v'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('v'));
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('m'));
        assert_eq!(
            app.tab().annotations().unwrap().ranges[0].highlight,
            Some(Highlight::Red)
        );
        assert!(app.tab().annotations().unwrap().highlights.is_empty());
    }

    #[test]
    fn x_removes_at_the_cursor_and_says_what() {
        let env = Env::new();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.status.as_ref().unwrap().text, "nothing to remove here");
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Char('x'));
        assert!(app.tab().annotations().unwrap().highlights.is_empty());
        assert!(env.saved(&app).highlights.is_empty());
    }

    #[test]
    fn annotations_reload_with_the_capture() {
        let env = Env::new();
        let mut app = env.flow();
        let fp = row_fps(&app)[1].clone();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "kept");
        press(&mut app, KeyCode::Enter);
        let again = env.flow();
        assert_eq!(
            again
                .tab()
                .annotations()
                .unwrap()
                .notes
                .get(&fp)
                .map(String::as_str),
            Some("kept")
        );
    }

    #[test]
    fn annotation_of_an_absent_message_stays_on_disk() {
        let env = Env::new();
        let probe = env.flow();
        let path = env.file(&probe);
        let mut stored = Annotations::default();
        stored.set_note("feedface", "from an older decode");
        stored.save(&path).unwrap();

        let mut app = env.flow();
        press(&mut app, KeyCode::Char('m'));
        let saved = env.saved(&app);
        assert_eq!(
            saved.notes.get("feedface").map(String::as_str),
            Some("from an older decode")
        );
        assert_eq!(saved.highlights.len(), 1);
    }

    #[test]
    fn annotations_survive_a_redecode_that_drops_their_message() {
        let env = Env::new();
        let mut app = env.flow();
        press(&mut app, KeyCode::Char('m'));
        press(&mut app, KeyCode::Esc);
        let mut settings = app.settings.clone();
        settings.sip_ports.clear();
        settings.sip_ports.insert(5070);
        app.apply_settings(settings).unwrap();
        assert_eq!(app.tab().annotations().unwrap().highlights.len(), 1);
        assert_eq!(env.saved(&app).highlights.len(), 1);
    }
}
