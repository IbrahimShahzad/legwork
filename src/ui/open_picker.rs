//! The Open picker popup, like a file explorer: one folder at a time,
//! `..` first, then folders, then captures.
//!
//! Only the folder shown is read. Typing filters it; a query starting with
//! `/` or `~` lists the folder it names instead, filtered by the text after
//! the last `/`. fzf gets every capture below the current folder, walked
//! only when `ctrl-f` is pressed.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{draw_hints, Hint};
use super::folder::{
    format_date, format_size, is_capture_name, lexical_normalise, list_folder, normalise,
    recent_entries, tilde, walk, Entry, EntryKind,
};
use super::keys::{OPEN_PICKER_KEYS, OPEN_PICKER_KEYS_NO_FZF};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use super::{clip, printable};
use crate::app::{move_cursor, App};
use crate::fuzzy;

/// Title of the popup.
const TITLE: &str = "o \u{b7} Open capture";

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 104;

/// Height of the popup, borders included; clipped to the screen.
const POPUP_HEIGHT: u16 = 28;

/// Lines of the popup besides the result list: folder, filter, a blank
/// line and two key lines.
const FIXED_LINES: u16 = 5;

/// Hints on the first key line; the rest go on the second. Two lines keep
/// every hint whole at 80 columns.
const KEY_LINE_SIZES: [usize; 1] = [5];

/// Shown before the query.
const FILTER_LABEL: &str = "filter: ";

/// Shown on the first line instead of a folder while recent captures are
/// listed.
const RECENT_HEADING: &str = "recent captures";

/// Cells of the size column.
const SIZE_WIDTH: usize = 7;

/// Cells of the date column.
const DATE_WIDTH: usize = 12;

/// Cells between the name and the size, and between the size and the date.
const COLUMN_GAP: &str = "  ";

/// Cells of everything right of the name: gap, size, gap, date, recent tag.
const COLUMNS_WIDTH: u16 =
    (2 * COLUMN_GAP.len() + SIZE_WIDTH + DATE_WIDTH + RECENT_TAG.len()) as u16;

/// Cells of the cursor and pick glyphs before each name.
const GLYPHS_WIDTH: usize = 4;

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

/// Whether `query` is typed as a path: `/...`, `~` or `~/...`.
fn looks_like_path(query: &str) -> bool {
    query.starts_with('/') || query == "~" || query.starts_with("~/")
}

/// The folder a path-like `query` lists: the part up to the last `/`,
/// with `~/` expanded to `home`. `None` when the query is not a path or
/// `~` cannot be expanded.
fn browse_target(query: &str, home: Option<&Path>) -> Option<PathBuf> {
    if !looks_like_path(query) {
        return None;
    }
    let folder = match query.rsplit_once('/') {
        Some((head, _)) => format!("{head}/"),
        None => "~/".to_string(),
    };
    let path = match folder.strip_prefix("~/") {
        Some(rest) => home?.join(rest),
        None => PathBuf::from(folder),
    };
    Some(normalise(&path))
}

/// What the picker lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The current folder, [`OpenPicker::dir`].
    Folder,
    /// The folder a typed path names, while the query is a path.
    Path(PathBuf),
    /// The recent captures.
    Recent,
}

/// A row the filter kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Index into [`OpenPicker::entries`].
    pub entry: usize,
    /// Character positions of the label the filter matched.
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
    /// Hand these labels to fzf.
    RunFzf(Vec<String>),
}

/// The Open picker popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPicker {
    /// The current folder.
    pub dir: PathBuf,
    /// What `entries` lists.
    pub view: View,
    /// The rows of the folder or list shown.
    pub entries: Vec<Entry>,
    /// Why the folder shown could not be read, when it could not.
    pub error: Option<String>,
    /// The recent captures when the picker opened, newest first.
    pub recent: Vec<PathBuf>,
    /// The query as typed.
    pub query: String,
    /// Picked captures, in the order they were picked.
    pub picked: Vec<PathBuf>,
    /// Index into `hits`.
    pub cursor: usize,
    /// The rows the filter keeps, best first.
    pub hits: Vec<Hit>,
    /// First hit drawn; drawing moves it just enough to keep the cursor
    /// in view.
    pub scroll: Cell<usize>,
    /// The home folder `~/` expands to.
    pub home: Option<PathBuf>,
}

impl OpenPicker {
    /// A picker on the folder `dir`, with `.` and `..` folded out so that
    /// up is always the real parent. Only that folder is read.
    pub fn new(dir: PathBuf, recent: &[PathBuf]) -> Self {
        let dir = lexical_normalise(&dir);
        let mut picker = OpenPicker {
            dir: dir.clone(),
            view: View::Folder,
            entries: Vec::new(),
            error: None,
            recent: recent.to_vec(),
            query: String::new(),
            picked: Vec::new(),
            cursor: 0,
            hits: Vec::new(),
            scroll: Cell::new(0),
            home: dirs::home_dir(),
        };
        picker.go_to(dir, None);
        picker
    }

    /// Makes `dir` the current folder and lists it with an empty query.
    /// The cursor goes on `came_from` when it is listed, else on the first
    /// row after `..`.
    fn go_to(&mut self, dir: PathBuf, came_from: Option<&Path>) {
        self.view = View::Folder;
        self.query.clear();
        self.load(&dir);
        self.dir = dir;
        self.refresh();
        self.place_cursor(came_from);
    }

    /// Reads `dir` into `entries` and `error`.
    fn load(&mut self, dir: &Path) {
        let listing = list_folder(dir, &self.recent);
        self.entries = listing.entries;
        self.error = listing.error;
    }

    fn place_cursor(&mut self, came_from: Option<&Path>) {
        let on = |wanted: &dyn Fn(&Entry) -> bool| {
            self.hits
                .iter()
                .position(|h| wanted(&self.entries[h.entry]))
        };
        let came_from = came_from.and_then(|path| on(&|e: &Entry| e.path == path));
        let first_row = on(&|e: &Entry| e.kind != EntryKind::Parent);
        self.cursor = came_from.or(first_row).unwrap_or(0);
    }

    /// The folder whose rows are listed: the typed path's, else `dir`.
    fn shown_dir(&self) -> &Path {
        match &self.view {
            View::Path(folder) => folder,
            View::Folder | View::Recent => &self.dir,
        }
    }

    /// Up one folder from the folder shown, the cursor on the folder left.
    /// The recent list goes back to the current folder instead.
    fn go_up(&mut self) {
        if self.view == View::Recent {
            self.go_to(self.dir.clone(), None);
            return;
        }
        let shown = self.shown_dir().to_path_buf();
        if let Some(parent) = shown.parent() {
            self.go_to(parent.to_path_buf(), Some(&shown));
        }
    }

    /// Shows the recent captures, or goes back to the current folder.
    fn toggle_recent(&mut self) {
        if self.view == View::Recent {
            self.go_to(self.dir.clone(), None);
            return;
        }
        self.view = View::Recent;
        self.query.clear();
        self.entries = recent_entries(&self.recent, self.home.as_deref());
        self.error = None;
        self.cursor = 0;
        self.refresh();
    }

    /// Re-scores the entries against the filter text and keeps the cursor
    /// in the list. Ties keep the listing order.
    fn refresh(&mut self) {
        let query = fuzzy::parse(self.filter_text());
        let mut scored: Vec<(i64, Hit)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.may_show(e))
            .filter_map(|(i, e)| {
                let (score, positions) = fuzzy::score(&query, &e.label)?;
                Some((
                    score,
                    Hit {
                        entry: i,
                        positions,
                    },
                ))
            })
            .collect();
        scored.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
        self.hits = scored.into_iter().map(|(_, hit)| hit).collect();
        self.cursor = self.cursor.min(self.hits.len().saturating_sub(1));
    }

    /// Whether the filter may show `entry` at all: `..` only with an empty
    /// query, hidden entries only for a filter starting with `.`.
    fn may_show(&self, entry: &Entry) -> bool {
        match entry.kind {
            EntryKind::Parent => self.query.is_empty(),
            EntryKind::Folder | EntryKind::Capture => {
                self.filter_text().starts_with('.') || !entry.label.starts_with('.')
            }
        }
    }

    /// The part of the query the entries are matched against: all of it,
    /// or the text after the last `/` of a typed path.
    fn filter_text(&self) -> &str {
        match self.view {
            View::Path(_) => self.query.rsplit_once('/').map_or("", |(_, last)| last),
            View::Folder | View::Recent => &self.query,
        }
    }

    /// Follows the query after an edit: lists the folder a typed path
    /// names, goes back to the current folder when the query stops being
    /// a path, then re-scores and puts the cursor on the best match.
    fn sync_query(&mut self) {
        match browse_target(&self.query, self.home.as_deref()) {
            Some(folder) if self.view != View::Path(folder.clone()) => {
                self.load(&folder);
                self.view = View::Path(folder);
            }
            Some(_) => {}
            None if matches!(self.view, View::Path(_)) => {
                let dir = self.dir.clone();
                self.load(&dir);
                self.view = View::Folder;
            }
            None => {}
        }
        self.refresh();
        self.place_cursor(None);
    }

    /// The entry under the cursor, if any.
    pub fn cursor_entry(&self) -> Option<&Entry> {
        let hit = self.hits.get(self.cursor)?;
        self.entries.get(hit.entry)
    }

    /// Whether the capture `path` is picked.
    pub fn is_picked(&self, path: &Path) -> bool {
        self.picked.iter().any(|p| p == path)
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
            KeyCode::Enter | KeyCode::Right => return self.enter(),
            KeyCode::Left => self.go_up(),
            KeyCode::Tab => self.complete(),
            KeyCode::Char(' ') | KeyCode::Null => self.toggle_picked(),
            KeyCode::Backspace => self.backspace(),
            KeyCode::Char(c) => {
                self.query.push(c);
                self.sync_query();
            }
            _ => {}
        }
        PickerOutcome::Stay
    }

    /// `ctrl-space` (or the NUL key some terminals send) picks, `ctrl-r`
    /// shows the recent captures, `ctrl-f` hands the captures below the
    /// current folder to fzf when it is installed, `ctrl-t` opens like
    /// enter in a new tab.
    fn control_key(&mut self, code: KeyCode, fzf: bool) -> PickerOutcome {
        match code {
            KeyCode::Char(' ') | KeyCode::Null => self.toggle_picked(),
            KeyCode::Char('t') => {
                return match self.enter() {
                    PickerOutcome::Open(paths) => PickerOutcome::OpenInNewTab(paths),
                    other => other,
                }
            }
            KeyCode::Char('r') => self.toggle_recent(),
            KeyCode::Char('f') if fzf => return PickerOutcome::RunFzf(self.fzf_candidates()),
            _ => {}
        }
        PickerOutcome::Stay
    }

    /// Deletes the last query letter; with an empty query goes up.
    fn backspace(&mut self) {
        if self.query.pop().is_none() {
            self.go_up();
            return;
        }
        self.sync_query();
    }

    /// On `..` or a folder, goes there and stays. On a capture, opens the
    /// picked captures, or else that one.
    fn enter(&mut self) -> PickerOutcome {
        let Some(entry) = self.cursor_entry() else {
            return PickerOutcome::Stay;
        };
        let (kind, path) = (entry.kind, entry.path.clone());
        match kind {
            EntryKind::Parent => {
                let left = self.shown_dir().to_path_buf();
                self.go_to(path, Some(&left));
            }
            EntryKind::Folder => self.go_to(path, None),
            EntryKind::Capture if self.picked.is_empty() => return PickerOutcome::Open(vec![path]),
            EntryKind::Capture => return PickerOutcome::Open(self.picked.clone()),
        }
        PickerOutcome::Stay
    }

    /// The folder part of the query as typed, up to and including the last
    /// `/` (`~` counts as `~/`).
    fn typed_folder(&self) -> String {
        match self.query.rsplit_once('/') {
            Some((head, _)) => format!("{head}/"),
            None => "~/".to_string(),
        }
    }

    /// Tab completion of a typed path, like a shell: extends the last
    /// segment to the longest common prefix of the entries whose names
    /// start with it (case-insensitive); when that adds nothing, replaces
    /// the segment with the highlighted entry. Does nothing outside a typed
    /// path or without a highlighted entry.
    fn complete(&mut self) {
        if !matches!(self.view, View::Path(_)) {
            return;
        }
        let segment = self.filter_text().to_string();
        let common = self.common_prefix(&segment);
        let completion = if common.chars().count() > segment.chars().count() {
            common
        } else {
            match self.cursor_entry() {
                Some(e) => e.label.clone(),
                None => return,
            }
        };
        self.query = format!("{}{completion}", self.typed_folder());
        self.sync_query();
    }

    /// The longest prefix, in the spelling of the first entry, shared by the
    /// names that start with `segment` (case-insensitive). Hidden entries
    /// count only when `segment` starts with a dot. Empty when nothing
    /// starts with `segment`.
    fn common_prefix(&self, segment: &str) -> String {
        let wanted = segment.to_lowercase();
        let mut names = self
            .entries
            .iter()
            .filter(|e| e.kind != EntryKind::Parent)
            .map(|e| e.label.as_str())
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

    /// Picks or unpicks the capture under the cursor and moves down.
    /// Folders and `..` cannot be picked.
    fn toggle_picked(&mut self) {
        let Some(entry) = self.cursor_entry() else {
            return;
        };
        if entry.kind != EntryKind::Capture {
            return;
        }
        let path = entry.path.clone();
        match self.picked.iter().position(|p| *p == path) {
            Some(at) => {
                self.picked.remove(at);
            }
            None => self.picked.push(path),
        }
        move_cursor(
            &mut self.cursor,
            self.hits.len(),
            KeyEvent::from(KeyCode::Down),
        );
    }

    /// Every capture below the current folder, labelled relative to it,
    /// for fzf to filter. Walked only now, never when the picker opens.
    pub fn fzf_candidates(&self) -> Vec<String> {
        walk(&self.dir)
            .iter()
            .map(|p| p.strip_prefix(&self.dir).unwrap_or(p).display().to_string())
            .collect()
    }

    /// Picks the captures whose labels fzf printed, in its order, replacing
    /// the picks, and clears the query. Labels that are not captures below
    /// the current folder are skipped. Returns how many were picked; with
    /// none, nothing changes.
    pub fn select_labels(&mut self, labels: &[String]) -> usize {
        let found: Vec<PathBuf> = labels
            .iter()
            .map(|label| self.dir.join(label))
            .filter(|path| path.is_file() && is_capture_name(path))
            .collect();
        if found.is_empty() {
            return 0;
        }
        self.picked = found;
        self.query.clear();
        self.sync_query();
        self.picked.len()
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
    draw_heading(frame, row(0), picker);
    draw_filter(frame, row(1), picker);
    let list_area = Rect {
        y: inner.y + 2,
        height: inner.height - FIXED_LINES,
        ..inner
    };
    draw_list(frame, list_area, picker);
    let hints = picker_hints(app.fzf_available);
    let (first, second) = hints.split_at(KEY_LINE_SIZES[0].min(hints.len()));
    draw_hints(frame, row(inner.height - 2), first);
    draw_key_line(frame, inner, second);
}

/// The picker's keys: `ctrl-f` only when fzf is installed.
pub fn picker_hints(fzf: bool) -> &'static [Hint] {
    match fzf {
        true => OPEN_PICKER_KEYS,
        false => OPEN_PICKER_KEYS_NO_FZF,
    }
}

/// The folder shown (or why it cannot be read, or that recent captures
/// are listed) and, at the right, the hits out of the entries and the
/// picked count.
fn draw_heading(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let count = count_text(picker);
    let count_width = (count.chars().count() as u16).min(area.width);
    let right = Rect {
        x: area.x + area.width - count_width,
        width: count_width,
        ..area
    };
    frame.render_widget(Line::styled(count, Style::new().fg(theme::MUTED)), right);
    let (text, color) = heading_text(picker);
    let room = usize::from(area.width.saturating_sub(count_width + 1));
    frame.render_widget(
        Line::styled(clip(&text, room), Style::new().fg(color)),
        area,
    );
}

/// What the first line says on the left, and in which color.
fn heading_text(picker: &OpenPicker) -> (String, Color) {
    if picker.view == View::Recent {
        return (RECENT_HEADING.to_string(), theme::MUTED);
    }
    let folder = tilde(picker.shown_dir(), picker.home.as_deref());
    match &picker.error {
        Some(error) => (format!("{folder}: cannot read ({error})"), theme::ERROR),
        None => (folder, theme::MUTED),
    }
}

/// `{hits} / {entries}`: the rows the filter keeps out of those it may
/// show, both without `..`; then the picked count when files are picked.
fn count_text(picker: &OpenPicker) -> String {
    let counted = |e: &Entry| e.kind != EntryKind::Parent && picker.may_show(e);
    let hits = picker
        .hits
        .iter()
        .filter(|h| counted(&picker.entries[h.entry]))
        .count();
    let entries = picker.entries.iter().filter(|e| counted(e)).count();
    let mut count = format!("{hits} / {entries}");
    if !picker.picked.is_empty() {
        count.push_str(&format!(" \u{b7} {} picked", picker.picked.len()));
    }
    count
}

/// `filter: `, the query and its amber cursor.
fn draw_filter(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let line = Line::from(vec![
        Span::styled(FILTER_LABEL, Style::new().fg(theme::MUTED)),
        Span::raw(printable(&picker.query).into_owned()),
        Span::styled(QUERY_CURSOR, Style::new().fg(theme::CURSOR)),
    ]);
    frame.render_widget(line, area);
}

/// The rows the filter keeps, the cursor row kept in view: names on the
/// left, size and date in columns on the right. Only the rows in view are
/// built.
fn draw_list(frame: &mut Frame, area: Rect, picker: &OpenPicker) {
    let rows = usize::from(area.height);
    let first = window_start(picker.scroll.get(), picker.cursor, rows, picker.hits.len());
    picker.scroll.set(first);
    let columns_width = COLUMNS_WIDTH.min(area.width);
    let names_area = Rect {
        width: area.width - columns_width,
        ..area
    };
    let columns_area = Rect {
        x: names_area.x + names_area.width,
        width: columns_width,
        ..area
    };
    let name_width = usize::from(names_area.width).saturating_sub(GLYPHS_WIDTH);
    let now = Local::now();
    let shown = || picker.hits.iter().enumerate().skip(first).take(rows);
    let names: Vec<Line> = shown()
        .map(|(row, hit)| hit_line(picker, hit, row == picker.cursor, name_width))
        .collect();
    let columns: Vec<Line> = shown()
        .map(|(_, hit)| columns_line(&picker.entries[hit.entry], now))
        .collect();
    frame.render_widget(Paragraph::new(names), names_area);
    frame.render_widget(Paragraph::new(columns), columns_area);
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

/// The name part of a row: cursor and pick glyphs, then the label cut to
/// `width` cells with its matched letters amber and bold. Folders and `..`
/// use the heading color.
fn hit_line(picker: &OpenPicker, hit: &Hit, is_cursor: bool, width: usize) -> Line<'static> {
    let entry = &picker.entries[hit.entry];
    let is_folder = entry.kind != EntryKind::Capture;
    let base = match (is_folder, is_cursor) {
        (true, true) => Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
        (true, false) => Style::new().fg(theme::HEADING),
        (false, true) => Style::new().add_modifier(Modifier::BOLD),
        (false, false) => Style::new(),
    };
    let matched = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let glyph = if is_cursor { CURSOR_GLYPH } else { NO_CURSOR };
    let mark = match picker.is_picked(&entry.path) {
        true => SELECTED_GLYPH,
        false => NOT_SELECTED,
    };
    let mut spans = vec![
        Span::styled(glyph, Style::new().fg(theme::CURSOR)),
        Span::styled(mark, Style::new().fg(theme::CURSOR)),
    ];
    for (i, c) in clip(&entry.label, width).chars().enumerate() {
        let style = match hit.positions.contains(&i) {
            true => matched,
            false => base,
        };
        spans.push(Span::styled(c.to_string(), style));
    }
    Line::from(spans)
}

/// The columns part of a row: size, date and the recent tag. Folders have
/// no size; `..` has neither.
fn columns_line(entry: &Entry, now: DateTime<Local>) -> Line<'static> {
    let size = entry.size.map(format_size).unwrap_or_default();
    let date = entry
        .modified
        .map(|at| format_date(at.into(), now))
        .unwrap_or_default();
    let tag = if entry.recent { RECENT_TAG } else { "" };
    let text = format!("{COLUMN_GAP}{size:>SIZE_WIDTH$}{COLUMN_GAP}{date:<DATE_WIDTH$}");
    Line::from(vec![
        Span::raw(text),
        Span::styled(tag, Style::new().fg(theme::MUTED)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::folder::{tilde, EntryKind, MAX_DEPTH};
    use chrono::{Local, TimeZone};
    use crossterm::event::KeyEvent;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;
    use tempfile::TempDir;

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
            .map(|h| picker.entries[h.entry].label.as_str())
            .collect()
    }

    fn press(picker: &mut OpenPicker, code: KeyCode) -> PickerOutcome {
        picker.key(KeyEvent::from(code), false)
    }

    fn ctrl(picker: &mut OpenPicker, c: char, fzf: bool) -> PickerOutcome {
        picker.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL), fzf)
    }

    fn type_str(picker: &mut OpenPicker, text: &str) {
        for c in text.chars() {
            press(picker, KeyCode::Char(c));
        }
    }

    fn cursor_label(picker: &OpenPicker) -> &str {
        picker.cursor_entry().map_or("", |e| e.label.as_str())
    }

    /// `a.pcap` and `sub/b.pcap` in a fresh folder.
    fn tree() -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "a.pcap");
        touch(&root, "sub/b.pcap");
        (dir, root)
    }

    /// A picker on an empty folder of its own.
    fn start_elsewhere() -> (TempDir, OpenPicker) {
        let start = tempfile::tempdir().unwrap();
        let picker = OpenPicker::new(normalise(start.path()), &[]);
        (start, picker)
    }

    #[test]
    fn opens_on_one_folder_with_the_cursor_after_the_parent_row() {
        let (_keep, root) = tree();
        let picker = OpenPicker::new(root.clone(), &[]);
        assert_eq!(picker.dir, root);
        assert_eq!(picker.view, View::Folder);
        assert_eq!(labels(&picker), ["..", "sub/", "a.pcap"]);
        assert_eq!(picker.cursor, 1);
        assert_eq!(cursor_label(&picker), "sub/");
    }

    #[test]
    fn typing_filters_only_this_folder_and_hides_the_parent_row() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "b.p");
        assert!(labels(&picker).is_empty(), "{:?}", labels(&picker));
        for _ in 0..3 {
            press(&mut picker, KeyCode::Backspace);
        }
        assert_eq!(labels(&picker), ["..", "sub/", "a.pcap"]);
        type_str(&mut picker, "a.p");
        assert_eq!(labels(&picker), ["a.pcap"]);
        assert_eq!(picker.hits[0].positions, [0, 1, 2]);
    }

    #[test]
    fn editing_the_query_puts_the_cursor_on_the_best_match() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "run1/a.pcap");
        touch(&root, "run2/a.pcap");
        touch(&root, "b.pcap");
        let mut picker = OpenPicker::new(root, &[]);
        press(&mut picker, KeyCode::Down);
        type_str(&mut picker, "ru");
        assert_eq!(labels(&picker), ["run1/", "run2/"]);
        assert_eq!(cursor_label(&picker), "run1/");
        press(&mut picker, KeyCode::Backspace);
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(cursor_label(&picker), "run1/");
    }

    #[test]
    fn a_start_folder_with_dots_is_folded_so_up_goes_up() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.join("sub/./.."), &[]);
        assert_eq!(picker.dir, root);
        press(&mut picker, KeyCode::Left);
        assert_eq!(picker.dir, root.parent().unwrap());
    }

    #[test]
    fn question_mark_and_letters_are_query_text() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "?qso");
        assert_eq!(picker.query, "?qso");
    }

    #[test]
    fn enter_and_right_go_into_a_folder_and_clear_the_query() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.clone(), &[]);
        type_str(&mut picker, "su");
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(picker.dir, root.join("sub"));
        assert_eq!(picker.query, "");
        assert_eq!(labels(&picker), ["..", "b.pcap"]);
        press(&mut picker, KeyCode::Left);
        assert_eq!(cursor_label(&picker), "sub/");
        assert_eq!(press(&mut picker, KeyCode::Right), PickerOutcome::Stay);
        assert_eq!(picker.dir, root.join("sub"));
    }

    #[test]
    fn left_and_backspace_on_an_empty_query_go_up_onto_the_folder_left() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.join("sub"), &[]);
        press(&mut picker, KeyCode::Left);
        assert_eq!(picker.dir, root);
        assert_eq!(cursor_label(&picker), "sub/");
        press(&mut picker, KeyCode::Enter);
        assert_eq!(picker.dir, root.join("sub"));
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.dir, root);
        assert_eq!(cursor_label(&picker), "sub/");
    }

    #[test]
    fn enter_on_the_parent_row_goes_up_onto_the_folder_left() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.join("sub"), &[]);
        press(&mut picker, KeyCode::Home);
        assert_eq!(cursor_label(&picker), "..");
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(picker.dir, root);
        assert_eq!(cursor_label(&picker), "sub/");
    }

    #[test]
    fn backspace_with_text_only_deletes_a_letter() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.join("sub"), &[]);
        type_str(&mut picker, "bq");
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.query, "b");
        assert_eq!(picker.dir, root.join("sub"));
    }

    #[test]
    fn at_the_root_folder_up_does_nothing() {
        let mut picker = OpenPicker::new(PathBuf::from("/"), &[]);
        assert!(picker.entries.iter().all(|e| e.kind != EntryKind::Parent));
        press(&mut picker, KeyCode::Left);
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.dir, PathBuf::from("/"));
    }

    #[test]
    fn an_unreadable_folder_shows_its_error_and_left_still_goes_up() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.join("gone"), &[]);
        assert!(picker.error.is_some());
        assert!(picker.hits.is_empty());
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        press(&mut picker, KeyCode::Left);
        assert_eq!(picker.dir, root);
        assert_eq!(picker.error, None);
        assert_eq!(cursor_label(&picker), "sub/");
    }

    #[test]
    fn enter_opens_the_capture_or_the_picks() {
        let (_keep, root) = tree();
        let gz = touch(&root, "c.pcap.gz");
        let mut picker = OpenPicker::new(root.clone(), &[]);
        assert_eq!(labels(&picker), ["..", "sub/", "a.pcap", "c.pcap.gz"]);
        press(&mut picker, KeyCode::Down);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![root.join("a.pcap")])
        );
        press(&mut picker, KeyCode::Down);
        press(&mut picker, KeyCode::Char(' '));
        assert_eq!(picker.picked, std::slice::from_ref(&gz));
        press(&mut picker, KeyCode::Up);
        assert_eq!(cursor_label(&picker), "a.pcap");
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![gz])
        );
    }

    #[test]
    fn enter_on_an_empty_list_stays() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "zzzz");
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(press(&mut picker, KeyCode::Esc), PickerOutcome::Close);
    }

    #[test]
    fn space_picks_captures_only_and_moves_down() {
        let (_keep, root) = tree();
        let c = touch(&root, "c.pcap");
        let a = root.join("a.pcap");
        let mut picker = OpenPicker::new(root, &[]);
        assert_eq!(cursor_label(&picker), "sub/");
        press(&mut picker, KeyCode::Char(' '));
        assert!(picker.picked.is_empty());
        assert_eq!(cursor_label(&picker), "sub/");
        press(&mut picker, KeyCode::Down);
        press(&mut picker, KeyCode::Char(' '));
        assert_eq!(picker.picked, std::slice::from_ref(&a));
        assert_eq!(cursor_label(&picker), "c.pcap");
        picker.key(
            KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL),
            false,
        );
        assert_eq!(picker.picked, [a.clone(), c.clone()]);
        press(&mut picker, KeyCode::Up);
        press(&mut picker, KeyCode::Null);
        assert_eq!(picker.picked, std::slice::from_ref(&c));
        assert!(picker.is_picked(&c));
        assert!(!picker.is_picked(&a));
    }

    #[test]
    fn picks_survive_moving_between_folders() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.clone(), &[]);
        press(&mut picker, KeyCode::Down);
        press(&mut picker, KeyCode::Char(' '));
        press(&mut picker, KeyCode::Up);
        press(&mut picker, KeyCode::Enter);
        assert_eq!(cursor_label(&picker), "b.pcap");
        press(&mut picker, KeyCode::Char(' '));
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![root.join("a.pcap"), root.join("sub/b.pcap")])
        );
    }

    #[test]
    fn ctrl_t_opens_in_a_new_tab() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.clone(), &[]);
        assert_eq!(ctrl(&mut picker, 't', false), PickerOutcome::Stay);
        assert_eq!(picker.dir, root.join("sub"));
        assert_eq!(
            ctrl(&mut picker, 't', false),
            PickerOutcome::OpenInNewTab(vec![root.join("sub/b.pcap")])
        );
    }

    #[test]
    fn ctrl_r_lists_recent_and_left_or_ctrl_r_goes_back() {
        let (_keep, root) = tree();
        let recent = [root.join("sub/b.pcap"), root.join("a.pcap")];
        let mut picker = OpenPicker::new(root.clone(), &recent);
        picker.home = Some(root.clone());
        ctrl(&mut picker, 'r', false);
        assert_eq!(picker.view, View::Recent);
        assert_eq!(labels(&picker), ["~/sub/b.pcap", "~/a.pcap"]);
        assert_eq!(picker.cursor, 0);
        type_str(&mut picker, "a.p");
        assert_eq!(labels(&picker), ["~/a.pcap"]);
        assert_eq!(
            press(&mut picker, KeyCode::Enter),
            PickerOutcome::Open(vec![root.join("a.pcap")])
        );
        ctrl(&mut picker, 'r', false);
        assert_eq!(picker.view, View::Folder);
        assert_eq!(picker.dir, root);
        assert_eq!(picker.query, "");
        ctrl(&mut picker, 'r', false);
        press(&mut picker, KeyCode::Left);
        assert_eq!(picker.view, View::Folder);
        assert_eq!(picker.dir, root);
        ctrl(&mut picker, 'r', false);
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.view, View::Folder);
        assert_eq!(picker.dir, root);
    }

    #[test]
    fn a_dot_filter_shows_hidden_entries_but_not_the_parent_row() {
        let (_keep, root) = tree();
        touch(&root, ".hidden/x.pcap");
        touch(&root, ".h.pcap");
        let mut picker = OpenPicker::new(root, &[]);
        assert_eq!(labels(&picker), ["..", "sub/", "a.pcap"]);
        type_str(&mut picker, ".");
        let shown = labels(&picker);
        assert!(shown.contains(&".hidden/"), "{shown:?}");
        assert!(shown.contains(&".h.pcap"), "{shown:?}");
        assert!(!shown.contains(&".."), "{shown:?}");
    }

    #[test]
    fn a_query_starting_with_slash_browses_that_folder() {
        let (_keep, root) = tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/s", root.display()));
        assert_eq!(picker.view, View::Path(root.clone()));
        assert_eq!(labels(&picker), ["sub/"]);
        assert_eq!(press(&mut picker, KeyCode::Enter), PickerOutcome::Stay);
        assert_eq!(picker.dir, root.join("sub"));
        assert_eq!(picker.view, View::Folder);
        assert_eq!(picker.query, "");
        assert_eq!(labels(&picker), ["..", "b.pcap"]);
    }

    #[test]
    fn a_query_starting_with_tilde_browses_the_home_folder() {
        let (_keep, root) = tree();
        let (_start, mut picker) = start_elsewhere();
        picker.home = Some(root.clone());
        type_str(&mut picker, "~/s");
        assert_eq!(labels(&picker), ["sub/"]);
        press(&mut picker, KeyCode::Enter);
        assert_eq!(picker.dir, root.join("sub"));
    }

    #[test]
    fn a_query_with_a_slash_inside_is_only_a_filter() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root, &[]);
        type_str(&mut picker, "sub/");
        assert_eq!(picker.view, View::Folder);
        assert_eq!(labels(&picker), ["sub/"]);
    }

    #[test]
    fn backspace_past_a_slash_lists_the_parent_folder() {
        let (_keep, root) = tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/sub/", root.display()));
        assert_eq!(picker.view, View::Path(root.join("sub")));
        press(&mut picker, KeyCode::Backspace);
        assert_eq!(picker.view, View::Path(root.clone()));
        assert_eq!(labels(&picker), ["sub/"]);
    }

    #[test]
    fn a_missing_typed_folder_shows_its_error() {
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, "/no/such/folder/x");
        assert_eq!(picker.view, View::Path(PathBuf::from("/no/such/folder")));
        assert!(picker.error.is_some());
        assert!(picker.hits.is_empty());
    }

    fn completion_tree() -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "3rdparty-reg-dereg-merged.pcapng");
        touch(&root, "3rdparty-reg-only.pcapng");
        touch(&root, "sub/inner.pcap");
        (dir, root)
    }

    #[test]
    fn tab_extends_to_the_common_prefix_then_takes_the_highlighted_name() {
        let (_keep, root) = completion_tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/3rd", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/3rdparty-reg-", root.display()));
        press(&mut picker, KeyCode::Tab);
        let highlighted = cursor_label(&picker).to_string();
        assert_eq!(picker.query, format!("{}/{highlighted}", root.display()));
        assert!(highlighted.starts_with("3rdparty-reg-"));
        assert!(highlighted.ends_with(".pcapng"));
    }

    #[test]
    fn tab_prefix_is_case_insensitive() {
        let (_keep, root) = completion_tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/3RD", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/3rdparty-reg-", root.display()));
    }

    #[test]
    fn tab_on_a_folder_entry_lists_it() {
        let (_keep, root) = completion_tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/su", root.display()));
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker.query, format!("{}/sub/", root.display()));
        assert_eq!(picker.view, View::Path(root.join("sub")));
        assert_eq!(labels(&picker), ["inner.pcap"]);
    }

    #[test]
    fn tab_does_nothing_without_a_match_or_outside_a_typed_path() {
        let (_keep, root) = completion_tree();
        let (_start, mut picker) = start_elsewhere();
        type_str(&mut picker, &format!("{}/zzz", root.display()));
        let before = picker.clone();
        press(&mut picker, KeyCode::Tab);
        assert_eq!(picker, before);
        let mut plain = OpenPicker::new(root, &[]);
        type_str(&mut plain, "3rd");
        let before = plain.clone();
        press(&mut plain, KeyCode::Tab);
        assert_eq!(plain, before);
    }

    #[test]
    fn ctrl_f_offers_every_capture_below_this_folder_only_with_fzf() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root, &[]);
        assert_eq!(ctrl(&mut picker, 'f', false), PickerOutcome::Stay);
        assert_eq!(
            ctrl(&mut picker, 'f', true),
            PickerOutcome::RunFzf(vec!["a.pcap".to_string(), "sub/b.pcap".to_string()])
        );
    }

    #[test]
    fn fzf_labels_become_the_picks() {
        let (_keep, root) = tree();
        let mut picker = OpenPicker::new(root.clone(), &[]);
        type_str(&mut picker, "zz");
        let printed = ["sub/b.pcap", "a.pcap", "nope.pcap"].map(String::from);
        assert_eq!(picker.select_labels(&printed), 2);
        assert_eq!(
            picker.picked,
            [root.join("sub/b.pcap"), root.join("a.pcap")]
        );
        assert_eq!(picker.query, "");
        assert_eq!(picker.select_labels(&["nope.pcap".to_string()]), 0);
        assert_eq!(picker.picked.len(), 2);
    }

    #[test]
    fn opening_reads_one_folder_and_never_walks() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "top.pcap");
        for i in 0..1000 {
            touch(&root, &format!("deep/d{i}.pcap"));
        }
        let levels = ["d"; MAX_DEPTH + 2].join("/");
        touch(&root, &format!("deep/{levels}/x.pcap"));
        let picker = OpenPicker::new(root, &[]);
        assert_eq!(labels(&picker), ["..", "deep/", "top.pcap"]);
        assert_eq!(picker.entries.len(), 3);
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

    /// An app whose open picker lists `dir`, with `recent` and fzf as given.
    fn picker_app(dir: &Path, recent: &[PathBuf], fzf: bool) -> (TempDir, App) {
        let data = tempfile::tempdir().unwrap();
        let mut app = App::new(data.path().into(), dir.into());
        app.open_picker = Some(OpenPicker::new(dir.into(), recent));
        app.fzf_available = fzf;
        (data, app)
    }

    fn picker_of(app: &mut App) -> &mut OpenPicker {
        app.open_picker.as_mut().unwrap()
    }

    /// Sets the modified time of `path` to a fixed day of `year`.
    fn set_modified(path: &Path, year: i32) {
        let at = Local.with_ymd_and_hms(year, 11, 28, 14, 2, 0).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(at.into())
            .unwrap();
    }

    /// The text of the drawn row `y`.
    fn row_text(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width)
            .map(|x| buf[(x, y)].symbol().to_string())
            .collect()
    }

    /// The column where `needle` starts on row `y`.
    fn x_in_row(buf: &Buffer, y: u16, needle: &str) -> usize {
        let row = row_text(buf, y);
        let byte = row
            .find(needle)
            .unwrap_or_else(|| panic!("{needle:?} not in {row:?}"));
        row[..byte].chars().count()
    }

    fn hint_texts(fzf: bool) -> Vec<String> {
        picker_hints(fzf)
            .iter()
            .map(|h| format!("{} {}", h.key, h.action))
            .collect()
    }

    /// A folder with a.pcap of 2000 bytes and the folder sub/.
    fn sized_tree() -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        std::fs::write(root.join("a.pcap"), vec![0u8; 2000]).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        (dir, root)
    }

    #[test]
    fn render_shows_folder_filter_count_rows_and_two_key_lines() {
        let (_keep, root) = sized_tree();
        let (_data, mut app) = picker_app(&root, &[root.join("a.pcap")], true);
        let buf = render_sized(&app, 104, 30);
        let out = text(&buf);
        assert!(out.contains("o \u{b7} Open capture"), "{out}");
        assert!(!out.contains("fuzzy"), "{out}");
        assert!(
            out.contains(&tilde(&root, dirs::home_dir().as_deref())),
            "{out}"
        );
        assert!(out.contains("filter: "), "{out}");
        assert!(out.contains("sub/"), "{out}");
        assert!(out.contains("1.9 KB"), "{out}");
        assert!(out.contains("recent"), "{out}");
        for hint in hint_texts(true) {
            assert!(out.contains(&hint), "{hint:?} in {out}");
        }
        let first = find(&buf, "type to filter").1;
        assert_eq!(find(&buf, "tab complete").1, first + 1);
        assert_eq!(find(&buf, "\u{2190} up").1, first);
        press(picker_of(&mut app), KeyCode::End);
        press(picker_of(&mut app), KeyCode::Char(' '));
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains("\u{203a} \u{25cf} a.pcap"), "{out}");
        type_str(picker_of(&mut app), "a");
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains("1 / 2"), "{out}");
    }

    #[test]
    fn the_size_and_date_columns_line_up_on_every_row() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        let long = format!("{}.pcap", "l".repeat(115));
        for name in ["a.pcap", long.as_str(), "c\u{7}d.pcap"] {
            set_modified(&touch(&root, name), 2025);
        }
        let (_data, app) = picker_app(&root, &[], false);
        let buf = render_sized(&app, 104, 30);
        let out = text(&buf);
        assert!(out.contains("c\u{fffd}d.pcap"), "{out}");
        let dates: Vec<usize> = ["a.pcap", "lll", "c\u{fffd}d.pcap"]
            .iter()
            .map(|name| x_in_row(&buf, find(&buf, name).1, "Nov 28  2025"))
            .collect();
        assert_eq!(dates[0], dates[1], "{out}");
        assert_eq!(dates[0], dates[2], "{out}");
        let long_row = row_text(&buf, find(&buf, "lll").1);
        assert!(long_row.contains("l\u{2026}"), "{long_row}");
    }

    #[test]
    fn the_picked_count_shows_next_to_the_hits() {
        let (_keep, root) = tree();
        touch(&root, "c.pcap");
        let (_data, mut app) = picker_app(&root, &[], false);
        let picker = picker_of(&mut app);
        while cursor_label(picker) != "a.pcap" {
            press(picker, KeyCode::Down);
        }
        press(picker, KeyCode::Char(' '));
        press(picker, KeyCode::Char(' '));
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains("3 / 3 \u{b7} 2 picked"), "{out}");
    }

    #[test]
    fn the_count_leaves_out_hidden_entries_until_a_dot_filter() {
        let dir = tempfile::tempdir().unwrap();
        let root = normalise(dir.path());
        touch(&root, "a.pcap");
        touch(&root, ".hidden.pcap");
        touch(&root, ".git/x");
        let (_data, mut app) = picker_app(&root, &[], false);
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains("1 / 1"), "{out}");
        type_str(picker_of(&mut app), ".");
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains(".hidden.pcap"), "{out}");
        assert!(out.contains("3 / 3"), "{out}");
    }

    #[test]
    fn an_unreadable_folder_shows_its_error_in_red() {
        let (_data, app) = picker_app(Path::new("/no/such/folder"), &[], false);
        let buf = render_sized(&app, 104, 30);
        let (x, y) = find(&buf, "/no/such/folder: cannot read (");
        assert_eq!(buf[(x, y)].fg, theme::ERROR);
    }

    #[test]
    fn recent_view_says_recent_captures() {
        let (_keep, root) = tree();
        let (_data, mut app) = picker_app(&root, &[root.join("a.pcap")], false);
        ctrl(picker_of(&mut app), 'r', false);
        let out = text(&render_sized(&app, 104, 30));
        assert!(out.contains("recent captures"), "{out}");
    }

    #[test]
    fn fits_80_columns_with_both_key_lines_whole() {
        let (_keep, root) = sized_tree();
        for fzf in [true, false] {
            let (_data, app) = picker_app(&root, &[], fzf);
            let buf = render_sized(&app, 80, 24);
            let out = text(&buf);
            for hint in hint_texts(fzf) {
                assert!(out.contains(&hint), "{hint:?} in {out}");
            }
            let first = find(&buf, "type to filter").1;
            assert_eq!(find(&buf, "esc close").1, first + 1, "{out}");
        }
    }
}
