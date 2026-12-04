//! The Open picker popup: a fuzzy search over the capture files below a
//! folder, recent captures first.
//!
//! The folder is walked once when the popup opens (and again when `ctrl-o`
//! changes it), bounded in depth and entry count; every key press after
//! that only re-scores the kept candidates.
//!
//! When the query looks like a path the picker browses instead: it lists
//! one level of the folder the query names, subfolders first, and filters
//! by the text after the last `/`.

use std::cell::Cell;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{draw_hints, Hint};
use super::keys::{OPEN_PICKER_KEYS, OPEN_PICKER_KEYS_NO_FZF};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{move_cursor, App};
use crate::fuzzy;

/// Deepest folder level walked below the start folder.
pub const MAX_DEPTH: usize = 6;

/// Most directory entries looked at in one walk.
pub const MAX_ENTRIES: usize = 20_000;

/// Folders never walked into.
const SKIPPED_DIRS: [&str; 3] = [".git", "node_modules", "target"];

/// Capture file extensions the loader reads, compared case-insensitively.
const CAPTURE_EXTENSIONS: [&str; 3] = ["pcap", "pcapng", "cap"];

/// Extension of a compressed capture, listed but not opened.
const GZIP_EXTENSION: &str = "gz";

/// Most entries read from one browsed folder.
pub const BROWSE_MAX_ENTRIES: usize = 5_000;

/// Title of the popup.
const TITLE: &str = "o \u{b7} Open capture (fuzzy)";

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 104;

/// Height of the popup, borders included; clipped to the screen.
const POPUP_HEIGHT: u16 = 28;

/// Lines of the popup besides the result list: query, folder, blank, two
/// note lines, three key lines.
const FIXED_LINES: u16 = 8;

/// Drawn after the query, where the next typed character goes.
const QUERY_CURSOR: &str = "\u{258f}";

/// Drawn before the row under the cursor.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Takes the place of the cursor glyph on the other rows.
const NO_CURSOR: &str = "  ";

/// Drawn before a selected row.
const SELECTED_GLYPH: &str = "\u{25cf} ";

/// Takes the place of the selected glyph on the other rows.
const NOT_SELECTED: &str = "  ";

/// Marks a recently opened capture.
const RECENT_TAG: &str = "  recent";

/// Marks a compressed capture.
const GZIP_TAG: &str = "  gzip, not supported";

/// Shown after the folder while only recent captures are listed.
const RECENT_ONLY_TAG: &str = " \u{b7} recent only";

/// The muted note under the list, in two lines so it fits 80 columns.
const NOTE: [&str; 2] = [
    "built-in fuzzy match, fzf syntax: 'exact ^prefix suffix$ !exclude",
    "ctrl-f only shown when fzf is installed",
];

/// Hints on the first and on the second key line; the rest go on the third.
/// Three lines keep every hint whole at 80 columns.
const KEY_LINE_SIZES: [usize; 2] = [4, 3];

/// Whether `path` names a capture the loader reads.
pub fn is_capture_name(path: &Path) -> bool {
    has_capture_extension(path.extension())
}

/// Whether `path` names a gzip-compressed capture, such as `a.pcap.gz`.
pub fn is_gzip_capture(path: &Path) -> bool {
    let gz = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(GZIP_EXTENSION));
    gz && path
        .file_stem()
        .is_some_and(|stem| has_capture_extension(Path::new(stem).extension()))
}

/// Whether `ext` is one of [`CAPTURE_EXTENSIONS`].
fn has_capture_extension(ext: Option<&std::ffi::OsStr>) -> bool {
    ext.and_then(|e| e.to_str()).is_some_and(|ext| {
        CAPTURE_EXTENSIONS
            .iter()
            .any(|c| c.eq_ignore_ascii_case(ext))
    })
}

/// Capture files (plain and gzip) in `root` and up to [`MAX_DEPTH`] folder
/// levels below it, sorted. Skips [`SKIPPED_DIRS`], does not follow links
/// to folders and stops after [`MAX_ENTRIES`] directory entries.
pub fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in listing.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                found.sort();
                return found;
            }
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && depth < MAX_DEPTH && !is_skipped(&path) {
                pending.push((path, depth + 1));
            } else if !is_dir && (is_capture_name(&path) || is_gzip_capture(&path)) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Whether the folder `path` is one of [`SKIPPED_DIRS`].
fn is_skipped(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| SKIPPED_DIRS.contains(&n))
}

/// One file the picker offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The file.
    pub path: PathBuf,
    /// What the list shows and the query matches: the path below the
    /// folder, or the whole path for a file elsewhere.
    pub label: String,
    /// Whether the file is one of the recent captures.
    pub recent: bool,
    /// Whether the loader can open it (gzip captures cannot).
    pub supported: bool,
    /// Whether the row is a folder (browsing only).
    pub is_dir: bool,
}

/// What a browsed folder looked like when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browse {
    /// The folder listed.
    pub dir: PathBuf,
    /// Why the folder could not be read, when it could not.
    pub error: Option<String>,
}

impl Candidate {
    /// A candidate for `path`, labelled relative to `root` when below it.
    fn new(root: &Path, path: PathBuf, recent: bool) -> Self {
        let label = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let supported = !is_gzip_capture(&path);
        Candidate {
            path,
            label,
            recent,
            supported,
            is_dir: false,
        }
    }
}

/// The recent captures, then the files walked below `root` that are not
/// recent.
pub fn candidates(root: &Path, recent: &[PathBuf], walked: Vec<PathBuf>) -> Vec<Candidate> {
    let recent_set: HashSet<&PathBuf> = recent.iter().collect();
    let mut list: Vec<Candidate> = recent
        .iter()
        .map(|p| Candidate::new(root, p.clone(), true))
        .collect();
    list.extend(
        walked
            .into_iter()
            .filter(|p| !recent_set.contains(p))
            .map(|p| Candidate::new(root, p, false)),
    );
    list
}

/// Whether `query` is typed as a path: `/...`, `~`, `~/...`, `./...`,
/// `../...`, or anything with a `/`.
fn looks_like_path(query: &str) -> bool {
    query == "~" || query.contains('/')
}

/// The folder a path-like `query` lists: the part up to the last `/`,
/// with `~/` expanded to `home` and a relative path resolved against
/// `root`. `None` when the query is not a path or `~` cannot be expanded.
fn browse_target(query: &str, root: &Path, home: Option<&Path>) -> Option<PathBuf> {
    if !looks_like_path(query) {
        return None;
    }
    let folder = match query.rsplit_once('/') {
        Some((head, _)) => format!("{head}/"),
        None => "~/".to_string(),
    };
    let path = match folder.strip_prefix("~/") {
        Some(rest) => home?.join(rest),
        None => root.join(&folder),
    };
    Some(normalise(&path))
}

/// One level of `dir`: subfolders first, then capture files (gzip ones
/// included), each sorted by name, at most [`BROWSE_MAX_ENTRIES`] entries
/// read. The second value is the error text when `dir` cannot be read.
fn list_folder(dir: &Path) -> (Vec<Candidate>, Option<String>) {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(e) => return (Vec::new(), Some(e.to_string())),
    };
    let mut folders = Vec::new();
    let mut files = Vec::new();
    for entry in listing.take(BROWSE_MAX_ENTRIES).flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let is_dir = match entry.file_type() {
            Ok(t) if t.is_symlink() => path.is_dir(),
            Ok(t) => t.is_dir(),
            Err(_) => false,
        };
        if is_dir {
            folders.push((name, path));
        } else if is_capture_name(&path) || is_gzip_capture(&path) {
            files.push((name, path));
        }
    }
    folders.sort_by_cached_key(|(name, _)| name.to_lowercase());
    files.sort_by_cached_key(|(name, _)| name.to_lowercase());
    let mut rows: Vec<Candidate> = folders
        .into_iter()
        .map(|(name, path)| Candidate {
            path,
            label: format!("{name}/"),
            recent: false,
            supported: true,
            is_dir: true,
        })
        .collect();
    rows.extend(
        files
            .into_iter()
            .map(|(_, path)| Candidate::new(dir, path, false)),
    );
    (rows, None)
}

/// A candidate the query matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Index into [`OpenPicker::candidates`].
    pub candidate: usize,
    /// Character positions of the label the query matched.
    pub positions: Vec<usize>,
}

/// What a key did to the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerOutcome {
    /// Keep the picker open.
    Stay,
    /// Close the picker.
    Close,
    /// Open these captures: one opens directly, several are merged.
    Open(Vec<PathBuf>),
    /// Like `Open`, in a new tab.
    OpenInNewTab(Vec<PathBuf>),
    /// The cursor file cannot be opened (a gzip capture).
    Unsupported(PathBuf),
    /// Hand these candidate labels to fzf.
    RunFzf(Vec<String>),
}

/// The Open picker popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPicker {
    /// The folder walked; labels are relative to it.
    pub root: PathBuf,
    /// The recent captures when the picker opened, newest first.
    pub recent: Vec<PathBuf>,
    /// Every file offered.
    pub candidates: Vec<Candidate>,
    /// The query as typed.
    pub query: String,
    /// Whether only recent captures are listed; toggled with `ctrl-r`.
    pub recent_only: bool,
    /// Selected candidates, as indexes into `candidates`, in the order
    /// they were selected.
    pub selected: Vec<usize>,
    /// Index into `hits`.
    pub cursor: usize,
    /// The candidates the query matches, best first.
    pub hits: Vec<Hit>,
    /// First hit drawn; drawing moves it just enough to keep the cursor
    /// in view.
    pub scroll: Cell<usize>,
    /// The home folder `~/` expands to.
    pub home: Option<PathBuf>,
    /// The folder being browsed, when the query is a path.
    pub browse: Option<Browse>,
    /// The candidates of the plain view, restored when the query stops
    /// being a path.
    plain: Vec<Candidate>,
    /// How many of `candidates` are listed; the rest are selected files
    /// carried over from another folder.
    listed: usize,
}

impl OpenPicker {
    /// A picker on the capture files below `root`, `recent` first.
    pub fn new(root: PathBuf, recent: &[PathBuf]) -> Self {
        let walked = walk(&root);
        let plain = candidates(&root, recent, walked);
        let mut picker = OpenPicker {
            listed: plain.len(),
            candidates: plain.clone(),
            plain,
            root,
            recent: recent.to_vec(),
            query: String::new(),
            recent_only: false,
            selected: Vec::new(),
            cursor: 0,
            hits: Vec::new(),
            scroll: Cell::new(0),
            home: dirs::home_dir(),
            browse: None,
        };
        picker.refresh();
        picker
    }

    /// Re-scores the listed candidates against the filter text and keeps
    /// the cursor in the list. Ties keep the candidate order, so recent
    /// captures (or folders, when browsing) stay first.
    fn refresh(&mut self) {
        let filter = self.filter_text().to_string();
        let query = fuzzy::parse(&filter);
        let browsing = self.browse.is_some();
        let show_hidden = filter.starts_with('.');
        let mut scored: Vec<(i64, Hit)> = self
            .candidates
            .iter()
            .take(self.listed)
            .enumerate()
            .filter(|(_, c)| browsing || !self.recent_only || c.recent)
            .filter(|(_, c)| !browsing || show_hidden || !c.label.starts_with('.'))
            .filter_map(|(i, c)| {
                let (score, positions) = fuzzy::score(&query, &c.label)?;
                Some((
                    score,
                    Hit {
                        candidate: i,
                        positions,
                    },
                ))
            })
            .collect();
        scored.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
        self.hits = scored.into_iter().map(|(_, hit)| hit).collect();
        self.cursor = self.cursor.min(self.hits.len().saturating_sub(1));
    }

    /// The part of the query the candidates are matched against: all of
    /// it, or the text after the last `/` while browsing.
    fn filter_text(&self) -> &str {
        if self.browse.is_none() {
            return &self.query;
        }
        self.query.rsplit_once('/').map_or("", |(_, last)| last)
    }

    /// Follows the query after an edit: lists the folder it names when it
    /// looks like a path, goes back to the plain view when it does not,
    /// then re-scores.
    fn sync_query(&mut self) {
        match browse_target(&self.query, &self.root, self.home.as_deref()) {
            Some(dir) => self.browse_to(dir),
            None => self.leave_browse(),
        }
        self.refresh();
    }

    /// Lists `dir`, unless it is the folder already listed.
    fn browse_to(&mut self, dir: PathBuf) {
        if self.browse.as_ref().is_some_and(|b| b.dir == dir) {
            return;
        }
        let (listing, error) = list_folder(&dir);
        self.set_candidates(listing);
        self.browse = Some(Browse { dir, error });
        self.cursor = 0;
    }

    /// Goes back to the plain view, when browsing.
    fn leave_browse(&mut self) {
        if self.browse.take().is_none() {
            return;
        }
        let plain = self.plain.clone();
        self.set_candidates(plain);
        self.cursor = 0;
    }

    /// Replaces the listed candidates. Selected files that the new list
    /// lacks stay selected, kept after the listed ones.
    fn set_candidates(&mut self, listed: Vec<Candidate>) {
        let kept: Vec<Candidate> = self
            .selected
            .iter()
            .filter_map(|&i| self.candidates.get(i).cloned())
            .collect();
        let count = listed.len();
        let mut all = listed;
        let mut selected = Vec::with_capacity(kept.len());
        for file in kept {
            match all[..count].iter().position(|c| c.path == file.path) {
                Some(at) => selected.push(at),
                None => {
                    all.push(file);
                    selected.push(all.len() - 1);
                }
            }
        }
        self.candidates = all;
        self.listed = count;
        self.selected = selected;
    }

    /// The candidate under the cursor, if any.
    pub fn cursor_candidate(&self) -> Option<&Candidate> {
        let hit = self.hits.get(self.cursor)?;
        self.candidates.get(hit.candidate)
    }

    /// Whether candidate `index` is selected.
    pub fn is_selected(&self, index: usize) -> bool {
        self.selected.contains(&index)
    }

    /// Applies one key. `fzf` tells whether `ctrl-f` may hand off to fzf.
    pub fn key(&mut self, key: KeyEvent, fzf: bool) -> PickerOutcome {
        if move_cursor(&mut self.cursor, self.hits.len(), key) {
            return PickerOutcome::Stay;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return self.control_key(key.code, fzf);
        }
        match key.code {
            KeyCode::Esc => return PickerOutcome::Close,
            KeyCode::Enter => return self.enter(),
            KeyCode::Tab => self.complete(),
            KeyCode::Null => self.toggle_selected(),
            KeyCode::Backspace => {
                self.query.pop();
                self.sync_query();
            }
            KeyCode::Char(c) => {
                self.query.push(c);
                self.sync_query();
            }
            _ => {}
        }
        PickerOutcome::Stay
    }

    /// `ctrl-space` (or the NUL key some terminals send) picks a file for a
    /// merge, `ctrl-r` toggles recent only, `ctrl-o` changes the folder,
    /// `ctrl-f` hands the list to fzf when it is installed, `ctrl-t` opens
    /// like enter in a new tab.
    fn control_key(&mut self, code: KeyCode, fzf: bool) -> PickerOutcome {
        match code {
            KeyCode::Char(' ') | KeyCode::Null => self.toggle_selected(),
            KeyCode::Char('t') => {
                return match self.enter() {
                    PickerOutcome::Open(paths) => PickerOutcome::OpenInNewTab(paths),
                    other => other,
                }
            }
            KeyCode::Char('r') => {
                self.recent_only = !self.recent_only;
                self.cursor = 0;
                self.refresh();
            }
            KeyCode::Char('o') => self.change_folder(),
            KeyCode::Char('f') if fzf => return PickerOutcome::RunFzf(self.fzf_candidates()),
            _ => {}
        }
        PickerOutcome::Stay
    }

    /// On a folder row, goes into the folder and stays. Otherwise the
    /// selected captures, or else the one under the cursor.
    fn enter(&mut self) -> PickerOutcome {
        if self.cursor_candidate().is_some_and(|c| c.is_dir) {
            self.descend();
            return PickerOutcome::Stay;
        }
        if !self.selected.is_empty() {
            let paths = self
                .selected
                .iter()
                .filter_map(|&i| self.candidates.get(i))
                .map(|c| c.path.clone())
                .collect();
            return PickerOutcome::Open(paths);
        }
        match self.cursor_candidate() {
            None => PickerOutcome::Stay,
            Some(c) if !c.supported => PickerOutcome::Unsupported(c.path.clone()),
            Some(c) => PickerOutcome::Open(vec![c.path.clone()]),
        }
    }

    /// Rewrites the query to the folder under the cursor followed by `/`,
    /// keeping the folder part as typed (`~`, relative or absolute).
    fn descend(&mut self) {
        let Some(label) = self.cursor_candidate().map(|c| c.label.clone()) else {
            return;
        };
        self.query = format!("{}{label}", self.typed_folder());
        self.sync_query();
    }

    /// The folder part of the query as typed, up to and including the last
    /// `/` (`~` counts as `~/`); empty for a plain query.
    fn typed_folder(&self) -> String {
        match self.query.rsplit_once('/') {
            Some((head, _)) => format!("{head}/"),
            None if self.query == "~" => "~/".to_string(),
            None => String::new(),
        }
    }

    /// Tab completion, like a shell. Browsing a path: extends the last
    /// segment to the longest common prefix of the entries whose names start
    /// with it (case-insensitive); when that adds nothing, replaces the
    /// segment with the highlighted entry. A plain query is replaced by the
    /// highlighted entry's path. Does nothing without a highlighted entry.
    fn complete(&mut self) {
        if self.browse.is_none() {
            let Some(path) = self.cursor_candidate().map(|c| c.path.clone()) else {
                return;
            };
            self.query = path.display().to_string();
            self.sync_query();
            return;
        }
        let segment = self.filter_text().to_string();
        let common = self.common_prefix(&segment);
        let completion = if common.chars().count() > segment.chars().count() {
            common
        } else {
            match self.cursor_candidate() {
                Some(c) => c.label.clone(),
                None => return,
            }
        };
        self.query = format!("{}{completion}", self.typed_folder());
        self.sync_query();
    }

    /// The longest prefix, in the spelling of the first entry, shared by the
    /// listed entries whose names start with `segment` (case-insensitive).
    /// Hidden entries count only when `segment` starts with a dot. Empty
    /// when nothing starts with `segment`.
    fn common_prefix(&self, segment: &str) -> String {
        let wanted = segment.to_lowercase();
        let mut names = self.candidates[..self.listed]
            .iter()
            .map(|c| c.label.as_str())
            .filter(|name| segment.starts_with('.') || !name.starts_with('.'))
            .filter(|name| name.to_lowercase().starts_with(&wanted));
        let Some(first) = names.next() else {
            return String::new();
        };
        let mut common: Vec<char> = first.chars().collect();
        for name in names {
            let shared = common
                .iter()
                .zip(name.chars())
                .take_while(|(a, b)| a.to_lowercase().eq(b.to_lowercase()))
                .count();
            common.truncate(shared);
        }
        common.into_iter().collect()
    }

    /// Selects or unselects the cursor candidate and moves to the next row.
    /// Unsupported files cannot be selected.
    fn toggle_selected(&mut self) {
        let Some(hit) = self.hits.get(self.cursor) else {
            return;
        };
        let index = hit.candidate;
        if !self.candidates[index].supported || self.candidates[index].is_dir {
            return;
        }
        match self.selected.iter().position(|&i| i == index) {
            Some(at) => {
                self.selected.remove(at);
            }
            None => self.selected.push(index),
        }
        move_cursor(
            &mut self.cursor,
            self.hits.len(),
            KeyEvent::from(KeyCode::Down),
        );
    }

    /// Walks a new folder: the one the query names (absolute, `~/`, or
    /// below the current folder), else the parent of the current one. The
    /// query and the selection are cleared.
    fn change_folder(&mut self) {
        let target = self
            .query_folder()
            .or_else(|| self.root.parent().map(Path::to_path_buf));
        let Some(target) = target else {
            return;
        };
        *self = OpenPicker::new(normalise(&target), &self.recent);
    }

    /// The folder the query names, if it names one.
    fn query_folder(&self) -> Option<PathBuf> {
        let text = self.query.trim();
        if text.is_empty() {
            return None;
        }
        let path = match text.strip_prefix("~/") {
            Some(rest) => dirs::home_dir()?.join(rest),
            None => self.root.join(text),
        };
        path.is_dir().then_some(path)
    }

    /// Labels of the supported candidates in view (recent only honoured,
    /// the query not), for fzf to filter itself.
    pub fn fzf_candidates(&self) -> Vec<String> {
        self.candidates
            .iter()
            .take(self.listed)
            .filter(|c| c.supported && !c.is_dir && (!self.recent_only || c.recent))
            .map(|c| c.label.clone())
            .collect()
    }

    /// Selects the candidates whose labels fzf printed, replacing the
    /// selection, clears the query and puts the cursor on the first of
    /// them. Returns how many were selected; with none, nothing changes.
    pub fn select_labels(&mut self, labels: &[String]) -> usize {
        let picked: Vec<usize> = labels
            .iter()
            .filter_map(|l| {
                self.candidates
                    .iter()
                    .take(self.listed)
                    .position(|c| c.supported && !c.is_dir && &c.label == l)
            })
            .collect();
        if picked.is_empty() {
            return 0;
        }
        self.selected = picked;
        self.query.clear();
        self.sync_query();
        let first = self.selected[0];
        self.cursor = self
            .hits
            .iter()
            .position(|h| h.candidate == first)
            .unwrap_or(0);
        self.selected.len()
    }
}

/// Draws the Open picker popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(picker) = app.open_picker.as_ref() else {
        return;
    };
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, POPUP_HEIGHT);
    if inner.height < FIXED_LINES {
        return;
    }
    let row = |n: u16| Rect {
        y: inner.y + n,
        height: 1,
        ..inner
    };
    draw_query(frame, row(0), picker);
    draw_folder(frame, row(1), picker);
    let list_area = Rect {
        y: inner.y + 2,
        height: inner.height - FIXED_LINES,
        ..inner
    };
    draw_list(frame, list_area, picker);
    let muted = Style::new().fg(theme::MUTED);
    for (i, note) in NOTE.iter().enumerate() {
        frame.render_widget(Line::styled(*note, muted), row(inner.height - 5 + i as u16));
    }
    let hints = picker_hints(app.fzf_available);
    let (first, rest) = hints.split_at(KEY_LINE_SIZES[0].min(hints.len()));
    let (second, third) = rest.split_at(KEY_LINE_SIZES[1].min(rest.len()));
    draw_hints(frame, row(inner.height - 3), first);
    draw_hints(frame, row(inner.height - 2), second);
    draw_key_line(frame, inner, third);
}

/// The picker's keys: `ctrl-f` only when fzf is installed.
pub fn picker_hints(fzf: bool) -> &'static [Hint] {
    match fzf {
        true => OPEN_PICKER_KEYS,
        false => OPEN_PICKER_KEYS_NO_FZF,
    }
}

/// The query with its amber cursor, the result count at the right.
fn draw_query(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let line = Line::from(vec![
        Span::raw(picker.query.clone()),
        Span::styled(QUERY_CURSOR, Style::new().fg(theme::CURSOR)),
    ]);
    frame.render_widget(line, area);
    let count = format!("{}/{}", picker.hits.len(), picker.listed);
    let width = (count.chars().count() as u16).min(area.width);
    let right = Rect {
        x: area.x + area.width - width,
        width,
        ..area
    };
    frame.render_widget(Line::styled(count, Style::new().fg(theme::MUTED)), right);
}

/// The folder listed (the one walked, or the one browsed) and, when it
/// cannot be read, why; plain view also says when only recent captures
/// are listed.
fn draw_folder(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let (text, color) = match &picker.browse {
        Some(Browse {
            dir,
            error: Some(error),
        }) => (
            format!("{}: cannot read ({error})", dir.display()),
            theme::ERROR,
        ),
        Some(Browse { dir, .. }) => (format!("in {}", dir.display()), theme::MUTED),
        None => {
            let mut text = format!("in {}", picker.root.display());
            if picker.recent_only {
                text.push_str(RECENT_ONLY_TAG);
            }
            (text, theme::MUTED)
        }
    };
    frame.render_widget(Line::styled(text, Style::new().fg(color)), area);
}

/// The matching files, the cursor row kept in view.
/// Only the rows in view are built.
fn draw_list(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let rows = usize::from(area.height);
    let first = window_start(picker.scroll.get(), picker.cursor, rows, picker.hits.len());
    picker.scroll.set(first);
    let lines: Vec<Line> = picker
        .hits
        .iter()
        .enumerate()
        .skip(first)
        .take(rows)
        .map(|(row, hit)| hit_line(picker, hit, row == picker.cursor))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

/// First row of a `rows`-high window over `len` rows that shows `cursor`,
/// moved as little as possible from `scroll`.
pub fn window_start(scroll: usize, cursor: usize, rows: usize, len: usize) -> usize {
    if rows == 0 {
        return 0;
    }
    let last_start = len.saturating_sub(rows);
    let start = scroll.min(last_start);
    if cursor < start {
        return cursor;
    }
    if cursor >= start + rows {
        return cursor + 1 - rows;
    }
    start
}

/// `path` with links and `..` resolved; when it cannot be resolved on
/// disk, `.` and `..` are folded without touching the file system.
pub fn normalise(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| lexical_normalise(path))
}

/// Folds `.` and `..` components of `path` without touching the file
/// system; `..` above the root stays at the root.
fn lexical_normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push(part);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// One result row: cursor and selection glyphs, the label with its matched
/// letters amber and bold, and the recent or gzip tag.
fn hit_line(picker: &OpenPicker, hit: &Hit, is_cursor: bool) -> Line<'static> {
    let candidate = &picker.candidates[hit.candidate];
    let muted = Style::new().fg(theme::MUTED);
    let base = match (candidate.supported, candidate.is_dir, is_cursor) {
        (false, _, _) => muted,
        (true, true, true) => Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
        (true, true, false) => Style::new().fg(theme::HEADING),
        (true, false, true) => Style::new().add_modifier(Modifier::BOLD),
        (true, false, false) => Style::new(),
    };
    let matched = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let glyph = if is_cursor { CURSOR_GLYPH } else { NO_CURSOR };
    let mark = match picker.is_selected(hit.candidate) {
        true => SELECTED_GLYPH,
        false => NOT_SELECTED,
    };
    let mut spans = vec![
        Span::styled(glyph, Style::new().fg(theme::CURSOR)),
        Span::styled(mark, Style::new().fg(theme::CURSOR)),
    ];
    for (i, c) in candidate.label.chars().enumerate() {
        let style = match hit.positions.contains(&i) {
            true => matched,
            false => base,
        };
        spans.push(Span::styled(c.to_string(), style));
    }
    if candidate.recent {
        spans.push(Span::styled(RECENT_TAG, muted));
    }
    if !candidate.supported {
        spans.push(Span::styled(GZIP_TAG, muted));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn touch(root: &Path, rel: &str) -> PathBuf {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"x").unwrap();
        path
    }

    fn labels(picker: &OpenPicker) -> Vec<&str> {
        picker
            .hits
            .iter()
            .map(|h| picker.candidates[h.candidate].label.as_str())
            .collect()
    }

    fn press(picker: &mut OpenPicker, code: KeyCode) -> PickerOutcome {
        picker.key(KeyEvent::from(code), false)
    }

    fn ctrl(picker: &mut OpenPicker, c: char, fzf: bool) -> PickerOutcome {
        picker.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL), fzf)
    }

    fn pick(picker: &mut OpenPicker) {
        picker.key(
            KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL),
            false,
        );
    }

    fn type_str(picker: &mut OpenPicker, text: &str) {
        for c in text.chars() {
            press(picker, KeyCode::Char(c));
        }
    }

    #[test]
    fn walk_lists_captures_below_and_skips_noise() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "a.pcap");
        touch(root, "sub/b.PCAPNG");
        touch(root, "sub/deeper/c.cap");
        touch(root, "z.pcap.gz");
        touch(root, "notes.txt");
        touch(root, "archive.gz");
        touch(root, ".git/x.pcap");
        touch(root, "node_modules/x.pcap");
        touch(root, "target/x.pcap");
        let picker = OpenPicker::new(root.to_path_buf(), &[]);
        assert_eq!(
            labels(&picker),
            vec!["a.pcap", "sub/b.PCAPNG", "sub/deeper/c.cap", "z.pcap.gz"]
        );
        let gz = &picker.candidates[3];
        assert!(!gz.supported);
        assert!(picker.candidates[..3].iter().all(|c| c.supported));
    }

    #[test]
    fn walk_stops_below_the_maximum_depth() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let deep = |levels: usize| {
            let folders: Vec<&str> = std::iter::repeat_n("d", levels).collect();
            format!("{}/x{levels}.pcap", folders.join("/"))
        };
        touch(root, &deep(MAX_DEPTH));
        touch(root, &deep(MAX_DEPTH + 1));
        let found = walk(root);
        assert_eq!(found, vec![root.join(deep(MAX_DEPTH))]);
    }

    #[test]
    fn recent_captures_come_first_once_and_marked() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = touch(root, "a.pcap");
        let b = touch(root, "b.pcap");
        let elsewhere = PathBuf::from("/elsewhere/r.pcap");
        let picker = OpenPicker::new(root.to_path_buf(), &[b.clone(), elsewhere.clone()]);
        assert_eq!(
            labels(&picker),
            vec!["b.pcap", "/elsewhere/r.pcap", "a.pcap"]
        );
        assert!(picker.candidates[0].recent && picker.candidates[1].recent);
        assert!(!picker.candidates[2].recent);
        assert_eq!(picker.candidates[2].path, a);
    }

    #[test]
    fn typing_filters_and_reports_highlight_positions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "alpha/invite.pcap");
        touch(root, "beta/register.pcap");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        type_str(&mut picker, "reg");
        assert_eq!(labels(&picker), vec!["beta/register.pcap"]);
        assert_eq!(picker.hits[0].positions, vec![5, 6, 7]);
        press(&mut picker, KeyCode::Backspace);
        press(&mut picker, KeyCode::Backspace);
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.hits.len(), 2);
        type_str(&mut picker, "!alpha");
        assert_eq!(labels(&picker), vec!["beta/register.pcap"]);
    }

    #[test]
    fn question_mark_and_letters_are_query_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut picker = OpenPicker::new(dir.path().to_path_buf(), &[]);
        type_str(&mut picker, "?q s");
        assert_eq!(picker.query, "?q s");
    }

    #[test]
    fn ctrl_space_selects_moves_down_and_unselects() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = touch(root, "a.pcap");
        let b = touch(root, "b.pcap");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        pick(&mut picker);
        assert_eq!(picker.cursor, 1);
        pick(&mut picker);
        assert_eq!(picker.selected, vec![0, 1]);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![a, b.clone()])
        );
        press(&mut picker, KeyCode::Home);
        pick(&mut picker);
        assert_eq!(picker.selected, vec![1]);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![b])
        );
    }

    #[test]
    fn enter_opens_the_cursor_file_and_refuses_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = touch(root, "a.pcap");
        let gz = touch(root, "b.pcap.gz");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![a])
        );
        press(&mut picker, KeyCode::Down);
        pick(&mut picker);
        assert!(picker.selected.is_empty());
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Unsupported(gz)
        );
        assert_eq!(press(&mut picker, KeyCode::Esc), PickerOutcome::Close);
    }

    #[test]
    fn enter_on_an_empty_list_stays() {
        let dir = tempfile::tempdir().unwrap();
        let mut picker = OpenPicker::new(dir.path().to_path_buf(), &[]);
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
    }

    #[test]
    fn ctrl_r_lists_recent_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "a.pcap");
        let b = touch(root, "b.pcap");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[b]);
        assert_eq!(picker.hits.len(), 2);
        ctrl(&mut picker, 'r', false);
        assert!(picker.recent_only);
        assert_eq!(labels(&picker), vec!["b.pcap"]);
        ctrl(&mut picker, 'r', false);
        assert_eq!(picker.hits.len(), 2);
    }

    #[test]
    fn ctrl_o_walks_the_typed_folder_or_the_parent() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "top.pcap");
        touch(&root, "sub/inner.pcap");
        let mut picker = OpenPicker::new(root.clone(), &[]);
        type_str(&mut picker, "sub");
        ctrl(&mut picker, 'o', false);
        assert_eq!(picker.root, root.join("sub"));
        assert_eq!(picker.query, "");
        assert_eq!(labels(&picker), vec!["inner.pcap"]);
        ctrl(&mut picker, 'o', false);
        assert_eq!(picker.root, root);
        assert_eq!(labels(&picker), vec!["sub/inner.pcap", "top.pcap"]);
    }

    #[test]
    fn ctrl_f_runs_fzf_only_when_installed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "a.pcap");
        touch(root, "b.pcap.gz");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        assert_eq!(ctrl(&mut picker, 'f', false), PickerOutcome::Stay);
        assert_eq!(
            ctrl(&mut picker, 'f', true),
            PickerOutcome::RunFzf(vec!["a.pcap".to_string()])
        );
    }

    #[test]
    fn fzf_labels_become_the_selection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "a.pcap");
        touch(root, "b.pcap");
        touch(root, "c.pcap");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        type_str(&mut picker, "a");
        let picked = vec!["c.pcap".to_string(), "b.pcap".to_string()];
        assert_eq!(picker.select_labels(&picked), 2);
        assert_eq!(picker.selected, vec![2, 1]);
        assert_eq!(picker.query, "");
        assert_eq!(picker.cursor, 2);
        assert_eq!(picker.select_labels(&[]), 0);
        assert_eq!(picker.selected, vec![2, 1]);
    }

    #[test]
    fn ctrl_o_with_dot_dot_goes_up_without_dot_dot_in_labels() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "top.pcap");
        touch(&root, "sub/inner.pcap");
        let mut picker = OpenPicker::new(root.join("sub"), &[]);
        type_str(&mut picker, "../sub/..");
        ctrl(&mut picker, 'o', false);
        assert_eq!(picker.root, root);
        assert_eq!(labels(&picker), vec!["sub/inner.pcap", "top.pcap"]);
        assert!(picker.candidates.iter().all(|c| !c.label.contains("..")));
    }

    #[test]
    fn lexical_normalise_folds_dots() {
        assert_eq!(
            lexical_normalise(Path::new("/a/b/../c/./d")),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(lexical_normalise(Path::new("/..")), PathBuf::from("/"));
        assert_eq!(
            normalise(Path::new("/no/such/x/../y")),
            PathBuf::from("/no/such/y")
        );
    }

    #[test]
    fn window_moves_only_to_keep_the_cursor_in_view() {
        assert_eq!(window_start(0, 3, 5, 20), 0);
        assert_eq!(window_start(0, 7, 5, 20), 3);
        // Moving up inside the window keeps it.
        assert_eq!(window_start(3, 5, 5, 20), 3);
        assert_eq!(window_start(3, 2, 5, 20), 2);
        // A shrunk list pulls the window back.
        assert_eq!(window_start(10, 1, 5, 4), 0);
        assert_eq!(window_start(4, 0, 0, 20), 0);
    }

    #[test]
    fn hints_show_ctrl_f_only_with_fzf() {
        let has_f = |fzf| picker_hints(fzf).iter().any(|h| h.key == "ctrl-f");
        assert!(has_f(true));
        assert!(!has_f(false));
    }

    fn render(app: &App) -> Buffer {
        render_sized(app, 110, 20)
    }

    fn render_sized(app: &App, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, f.area(), app)).unwrap();
        terminal.backend().buffer().clone()
    }

    fn text(buf: &Buffer) -> String {
        let width = buf.area.width as usize;
        buf.content
            .chunks(width)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn find(buf: &Buffer, needle: &str) -> (u16, u16) {
        let width = buf.area.width as usize;
        for (y, row) in buf.content.chunks(width).enumerate() {
            let line: String = row.iter().map(|c| c.symbol()).collect();
            if let Some(byte) = line.find(needle) {
                let x = line[..byte].chars().count();
                return (x as u16, y as u16);
            }
        }
        panic!("{needle:?} not drawn");
    }

    #[test]
    fn render_shows_query_count_rows_and_key_lines() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        touch(caps.path(), "beta/register.pcap");
        touch(caps.path(), "alpha/invite.pcap");
        touch(caps.path(), "old.pcap.gz");
        let mut app = App::new(data.path().into(), caps.path().into());
        let picker = app.open_picker.as_mut().unwrap();
        pick(picker);
        for c in "pcap".chars() {
            picker.key(KeyEvent::from(KeyCode::Char(c)), false);
        }
        let buf = render(&app);
        let all = text(&buf);
        assert!(all.contains(TITLE), "{all}");
        assert!(all.contains("pcap\u{258f}"), "{all}");
        assert!(all.contains("3/3"), "{all}");
        assert!(all.contains("\u{203a} \u{25cf} alpha/invite.pcap"), "{all}");
        assert!(all.contains("old.pcap.gz  gzip, not supported"), "{all}");
        assert!(all.contains(
            "type to filter \u{b7} \u{2191}\u{2193} ctrl-n/p move \u{b7} tab complete \u{b7} ctrl-space pick"
        ));
        assert!(all.contains(
            "enter open / go in / merge \u{b7} ctrl-t new tab \u{b7} ctrl-r recent only"
        ));
        assert!(all.contains("ctrl-o folder \u{b7} esc close"));
        assert!(!all.contains("ctrl-f fzf"), "{all}");
        assert!(all.contains("built-in fuzzy match, fzf syntax:"), "{all}");

        let (x, y) = find(&buf, "\u{258f}");
        assert_eq!(buf[(x, y)].fg, theme::CURSOR);
        let (x, y) = find(&buf, "invite.pcap");
        let p = &buf[(x + 7, y)];
        assert_eq!(p.symbol(), "p");
        assert_eq!(p.fg, theme::CURSOR);
        assert!(p.modifier.contains(Modifier::BOLD));
        let (x, y) = find(&buf, "old.pcap.gz");
        assert_eq!(buf[(x, y)].fg, theme::MUTED);

        app.fzf_available = true;
        let all = text(&render(&app));
        assert!(all.contains("ctrl-f fzf \u{b7} esc close"), "{all}");
    }

    #[test]
    fn fits_80_columns_with_note_and_key_lines_whole() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        touch(caps.path(), "a.pcap");
        let mut app = App::new(data.path().into(), caps.path().into());
        app.fzf_available = true;
        let all = text(&render_sized(&app, 80, 24));
        assert!(all.contains(NOTE[0]), "{all}");
        assert!(all.contains(NOTE[1]), "{all}");
        assert!(all.contains(
            "type to filter \u{b7} \u{2191}\u{2193} ctrl-n/p move \u{b7} tab complete \u{b7} ctrl-space pick"
        ));
        assert!(all.contains(
            "enter open / go in / merge \u{b7} ctrl-t new tab \u{b7} ctrl-r recent only"
        ));
        assert!(all.contains("ctrl-o folder \u{b7} ctrl-f fzf \u{b7} esc close"));
    }

    #[test]
    fn scrolling_up_does_not_pin_the_cursor_to_the_bottom() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        for i in 0..40 {
            touch(caps.path(), &format!("f{i:02}.pcap"));
        }
        let mut app = App::new(data.path().into(), caps.path().into());
        let cursor_row = |app: &App| find(&render_sized(app, 80, 20), "\u{203a} ").1;
        let picker = app.open_picker.as_mut().unwrap();
        picker.key(KeyEvent::from(KeyCode::End), false);
        let bottom = cursor_row(&app);
        assert!(text(&render_sized(&app, 80, 20)).contains("f39.pcap"));
        let picker = app.open_picker.as_mut().unwrap();
        picker.key(KeyEvent::from(KeyCode::Up), false);
        picker.key(KeyEvent::from(KeyCode::Up), false);
        assert_eq!(cursor_row(&app), bottom - 2);
        assert!(text(&render_sized(&app, 80, 20)).contains("f39.pcap"));
    }

    /// A folder tree: `top.pcap`, `sub/inner.pcap`, `sub/deep/`, `zeta/`,
    /// `alpha.pcap`, `.hidden/x.pcap`, `notes.txt`.
    fn browse_tree() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "top.pcap");
        touch(&root, "alpha.pcap");
        touch(&root, "sub/inner.pcap");
        touch(&root, "sub/deep/d.pcap");
        touch(&root, "zeta/z.pcap");
        touch(&root, ".hidden/x.pcap");
        touch(&root, "notes.txt");
        (dir, root)
    }

    fn start_elsewhere() -> OpenPicker {
        let start = tempfile::tempdir().unwrap();
        let root = normalise(start.path());
        std::mem::forget(start);
        OpenPicker::new(root, &[])
    }

    #[test]
    fn absolute_folder_lists_subfolders_first_then_captures() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/", root.display()));
        assert_eq!(
            labels(&picker),
            vec!["sub/", "zeta/", "alpha.pcap", "top.pcap"]
        );
        assert!(picker.candidates[picker.hits[0].candidate].is_dir);
        assert!(!picker.candidates[picker.hits[2].candidate].is_dir);
    }

    #[test]
    fn text_after_the_last_slash_filters() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/to", root.display()));
        assert_eq!(labels(&picker), vec!["top.pcap"]);
        press(&mut picker, KeyCode::Backspace);
        press(&mut picker, KeyCode::Backspace);
        type_str(&mut picker, "su");
        assert_eq!(labels(&picker), vec!["sub/"]);
    }

    #[test]
    fn hidden_entries_show_only_for_a_dot_filter() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/", root.display()));
        assert!(!labels(&picker).iter().any(|l| l.starts_with('.')));
        type_str(&mut picker, ".h");
        assert_eq!(labels(&picker), vec![".hidden/"]);
    }

    #[test]
    fn enter_on_a_folder_descends_and_stays() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/su", root.display()));
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(picker.query, format!("{}/sub/", root.display()));
        assert_eq!(labels(&picker), vec!["deep/", "inner.pcap"]);
        press(&mut picker, KeyCode::Down);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![root.join("sub/inner.pcap")])
        );
    }

    #[test]
    fn typing_a_slash_after_a_folder_name_goes_in() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/sub/", root.display()));
        assert_eq!(labels(&picker), vec!["deep/", "inner.pcap"]);
    }

    #[test]
    fn backspace_past_a_slash_goes_up() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/sub/", root.display()));
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.query, format!("{}/sub", root.display()));
        assert_eq!(
            labels(&picker),
            vec!["sub/"],
            "the parent is listed, filtered by sub"
        );
    }

    #[test]
    fn tilde_slash_expands_to_the_home_folder() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        picker.home = Some(root.clone());
        type_str(&mut picker, "~/s");
        assert_eq!(labels(&picker), vec!["sub/"]);
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(picker.query, "~/sub/");
        assert_eq!(labels(&picker), vec!["deep/", "inner.pcap"]);
    }

    #[test]
    fn relative_paths_resolve_against_the_picker_folder() {
        let (_keep, root) = browse_tree();
        let mut picker = OpenPicker::new(root.join("sub"), &[]);
        type_str(&mut picker, "./");
        assert_eq!(labels(&picker), vec!["deep/", "inner.pcap"]);
        press(&mut picker, KeyCode::Backspace);
        press(&mut picker, KeyCode::Backspace);
        type_str(&mut picker, "../");
        assert_eq!(
            labels(&picker),
            vec!["sub/", "zeta/", "alpha.pcap", "top.pcap"]
        );
    }

    #[test]
    fn a_missing_folder_shows_its_error_in_the_folder_line() {
        let (_keep, root) = browse_tree();
        let data = tempfile::tempdir().unwrap();
        let mut app = App::new(data.path().into(), root.clone());
        let picker = app.open_picker.as_mut().unwrap();
        type_str(picker, &format!("{}/nope/", root.display()));
        assert!(picker.hits.is_empty());
        let all = text(&render(&app));
        assert!(all.contains("cannot read"), "{all}");
        assert!(all.contains("nope"), "{all}");
    }

    #[test]
    fn a_plain_query_behaves_as_before() {
        let (_keep, root) = browse_tree();
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "inner");
        assert_eq!(labels(&picker), vec!["sub/inner.pcap"]);
        type_str(&mut picker, "/");
        assert!(picker.browse.is_some());
        for _ in 0..6 {
            press(&mut picker, KeyCode::Backspace);
        }
        assert!(picker.browse.is_none());
        assert_eq!(picker.candidates.len(), 6);
    }

    #[test]
    fn ctrl_space_select_across_two_browsed_folders_then_enter_offers_merge() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/", root.display()));
        press(&mut picker, KeyCode::Down);
        press(&mut picker, KeyCode::Down);
        pick(&mut picker);
        assert_eq!(picker.selected.len(), 1);
        type_str(&mut picker, "sub/");
        press(&mut picker, KeyCode::Down);
        pick(&mut picker);
        assert_eq!(picker.selected.len(), 2);
        let expected = vec![root.join("alpha.pcap"), root.join("sub/inner.pcap")];
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(expected.clone())
        );
        assert_eq!(
            ctrl(&mut picker, 't', false),
            PickerOutcome::OpenInNewTab(expected)
        );
    }

    #[test]
    fn gzip_files_in_a_browsed_folder_are_shown_but_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        let gz = touch(&root, "a.pcap.gz");
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/", root.display()));
        assert_eq!(labels(&picker), vec!["a.pcap.gz"]);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Unsupported(gz)
        );
    }

    #[test]
    fn render_marks_folder_rows_with_a_slash_and_the_heading_color() {
        let (_keep, root) = browse_tree();
        let data = tempfile::tempdir().unwrap();
        let mut app = App::new(data.path().into(), root.clone());
        let picker = app.open_picker.as_mut().unwrap();
        type_str(picker, &format!("{}/", root.display()));
        let buf = render(&app);
        let all = text(&buf);
        assert!(all.contains(&format!("in {}", root.display())), "{all}");
        let (x, y) = find(&buf, "zeta/");
        assert_eq!(buf[(x, y)].fg, theme::HEADING);
        let (x, y) = find(&buf, "top.pcap");
        assert_ne!(buf[(x, y)].fg, theme::HEADING);
        assert!(all.contains("enter open / go in"), "{all}");
    }

    /// A folder with two captures sharing the `3rdparty-reg-` prefix.
    fn completion_tree() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "3rdparty-reg-dereg-merged.pcapng");
        touch(&root, "3rdparty-reg-only.pcapng");
        (dir, root)
    }

    #[test]
    fn tab_extends_to_the_common_prefix_then_takes_the_highlighted_name() {
        let (_keep, root) = completion_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/3rd", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/3rdparty-reg-", root.display()));
        press(&mut picker, KeyCode::Tab);
        let highlighted = picker.cursor_candidate().unwrap().label.clone();
        assert_eq!(picker.query, format!("{}/{highlighted}", root.display()));
        assert!(highlighted.starts_with("3rdparty-reg-"));
        assert!(highlighted.ends_with(".pcapng"));
    }

    #[test]
    fn tab_on_a_folder_entry_goes_in_and_lists_it() {
        let (_keep, root) = browse_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/su", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/sub/", root.display()));
        assert_eq!(labels(&picker), vec!["deep/", "inner.pcap"]);
        assert_eq!(picker.browse.as_ref().unwrap().dir, root.join("sub"));
    }

    #[test]
    fn tab_prefix_is_case_insensitive() {
        let (_keep, root) = completion_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/3RD", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/3rdparty-reg-", root.display()));
    }

    #[test]
    fn tab_replaces_a_plain_query_with_the_highlighted_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        let target = touch(&root, "alpha/invite.pcap");
        touch(&root, "beta/register.pcap");
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "invite");
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, target.display().to_string());
        assert_eq!(picker.cursor_candidate().unwrap().path, target);
    }

    #[test]
    fn tab_with_no_matches_does_nothing() {
        let (_keep, root) = completion_tree();
        let mut picker = start_elsewhere();
        type_str(&mut picker, &format!("{}/zzz", root.display()));
        let before = picker.clone();
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker, before);
        let mut plain = start_elsewhere();
        type_str(&mut plain, "qqqq");
        let before = plain.clone();
        press(&mut plain, KeyCode::Tab);
        assert_eq!(plain, before);
    }

    #[test]
    fn ctrl_space_in_both_encodings_picks_and_unpicks_then_enter_merges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a = touch(root, "a.pcap");
        let b = touch(root, "b.pcap");
        let mut picker = OpenPicker::new(root.to_path_buf(), &[]);
        pick(&mut picker);
        assert_eq!(picker.selected, vec![0]);
        assert_eq!(picker.query, "");
        picker.key(KeyEvent::from(KeyCode::Null), false);
        assert_eq!(picker.selected, vec![0, 1]);
        assert_eq!(picker.query, "");
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![a, b])
        );
        press(&mut picker, KeyCode::Home);
        pick(&mut picker);
        assert_eq!(picker.selected, vec![1]);
        picker.key(KeyEvent::new(KeyCode::Null, KeyModifiers::CONTROL), false);
        assert!(picker.selected.is_empty());
    }

    #[test]
    fn key_lines_show_tab_complete_and_ctrl_space_pick() {
        for fzf in [true, false] {
            let keys = picker_hints(fzf);
            assert!(keys
                .iter()
                .any(|h| h.key == "tab" && h.action == "complete"));
            assert!(keys
                .iter()
                .any(|h| h.key == "ctrl-space" && h.action == "pick"));
            assert!(!keys.iter().any(|h| h.action == "select"));
        }
    }
}
