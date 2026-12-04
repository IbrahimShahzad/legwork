//! The Export popup (`e` on the Call Flow): the ladder as an SVG file,
//! with its title, file name, folder, what to include, the look and which
//! messages, over a text preview of the first ladder lines.
//!
//! The folder is picked in a small folder list inside the popup: the
//! current folder's subfolders, narrowed by the Open picker's fuzzy match
//! as you type.

use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::keys::{EXPORT_EDIT_KEYS, EXPORT_FOLDER_KEYS, EXPORT_KEYS};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::annotations::Annotations;
use crate::app::{move_cursor, App, Flow};
use crate::export::svg::{ladder_svg, row_label, selected_rows, SvgOptions};

/// Title of the popup.
const TITLE: &str = "e \u{b7} Export SVG with preview";
/// Title of the popup while picking the folder.
const FOLDER_TITLE: &str = "e \u{b7} Export \u{203a} Folder";
/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 80;
/// Cells the two borders take across the popup, in width or in height.
const BORDER_CELLS: u16 = 2;
/// Shown in the popup when the file exists, before a second save
/// replaces it.
pub const REPLACE_NOTICE: &str = "file exists \u{b7} enter again to replace";
/// The home folder prefix the Export folder setting expands.
const HOME_PREFIX: &str = "~/";
/// Lines of the popup besides the form rows and the preview: the blank line
/// and `Preview` heading, the blank line and key line under it, and the
/// borders.
const CHROME_LINES: u16 = 4 + BORDER_CELLS;
/// Ladder lines the preview shows at most.
const PREVIEW_LINES: usize = 8;
/// Folders the folder list shows at once.
const FOLDER_ROWS: usize = 14;
/// Columns of the field name column.
const LABEL_WIDTH: usize = 10;
/// The text cursor after a field being typed.
const TEXT_CURSOR: &str = "_";
/// Drawn before the row under the cursor.
const CURSOR_GLYPH: &str = "\u{203a} ";
/// Takes the place of the cursor glyph on the other rows.
const NO_CURSOR: &str = "  ";
/// Extension of the exported file.
const SVG_EXTENSION: &str = "svg";
/// Separates the parts of the default title.
const TITLE_JOIN: &str = " \u{b7} ";
/// Joins the names of merged captures.
const CAPTURE_JOIN: &str = " + ";
/// First row of the folder list: picks the folder shown.
const USE_FOLDER: &str = "[use this folder]";
/// Second row of the folder list: the parent folder.
const PARENT: &str = "..";

/// The Include toggles, in display order.
const INCLUDES: [&str; 9] = [
    "notes",
    "highlights",
    "ranges",
    "times",
    "numbers",
    "response methods",
    "addresses",
    "legs",
    "message pane",
];

/// Row of the Title field.
const ROW_TITLE: usize = 0;
/// Row of the File field.
const ROW_FILE: usize = 1;
/// Row of the Folder field.
const ROW_FOLDER: usize = 2;
/// Row of the first Include toggle.
const ROW_FIRST_INCLUDE: usize = 3;
/// Row of the Look radio.
const ROW_LOOK: usize = ROW_FIRST_INCLUDE + INCLUDES.len();
/// Row of the Messages radio.
const ROW_MESSAGES: usize = ROW_LOOK + 1;
/// Rows of the form.
const ROWS: usize = ROW_MESSAGES + 1;

/// What a key did to the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportOutcome {
    /// Keep the popup open.
    Stay,
    /// Close without saving.
    Cancel,
    /// Save the file; with `copy`, also copy its path.
    Save {
        /// Also copy the path written.
        copy: bool,
    },
}

/// The folder list of the Folder field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderPicker {
    /// The folder listed.
    pub dir: PathBuf,
    /// Names of its subfolders, sorted.
    pub folders: Vec<String>,
    /// Typed text narrowing `folders`.
    pub query: String,
    /// Row under the cursor in [`FolderPicker::rows`].
    pub cursor: usize,
}

/// What a key did to the folder list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PickOutcome {
    /// Keep the list open.
    Stay,
    /// Close the list, keeping the folder as it was.
    Cancel,
    /// Close the list with this folder chosen.
    Chosen(PathBuf),
}

impl FolderPicker {
    /// Lists the subfolders of `dir`; an unreadable folder lists none.
    pub fn new(dir: PathBuf) -> Self {
        let mut folders: Vec<String> = std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        folders.sort();
        Self {
            dir,
            folders,
            query: String::new(),
            cursor: 0,
        }
    }

    /// The rows shown: use this folder, the parent, then the subfolders
    /// that match the query, best first.
    pub fn rows(&self) -> Vec<String> {
        let query = crate::fuzzy::parse(&self.query);
        let mut hits: Vec<(i64, &String)> = self
            .folders
            .iter()
            .filter_map(|f| crate::fuzzy::score(&query, f).map(|(score, _)| (score, f)))
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let mut rows = vec![USE_FOLDER.to_string(), PARENT.to_string()];
        rows.extend(hits.into_iter().map(|(_, f)| f.clone()));
        rows
    }

    /// Applies a key: typing narrows, enter picks or opens a folder, esc
    /// goes back to the form.
    fn key(&mut self, key: KeyEvent) -> PickOutcome {
        let rows = self.rows();
        if move_cursor(&mut self.cursor, rows.len(), key) {
            return PickOutcome::Stay;
        }
        match key.code {
            KeyCode::Esc => PickOutcome::Cancel,
            KeyCode::Enter => self.enter(&rows),
            KeyCode::Backspace => {
                self.query.pop();
                self.cursor = 0;
                PickOutcome::Stay
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.query.push(c);
                self.cursor = 0;
                PickOutcome::Stay
            }
            _ => PickOutcome::Stay,
        }
    }

    /// Enter on the cursor row: picks this folder, or lists the parent or
    /// the chosen subfolder.
    fn enter(&mut self, rows: &[String]) -> PickOutcome {
        let next = match self.cursor {
            0 => return PickOutcome::Chosen(self.dir.clone()),
            1 => match self.dir.parent() {
                Some(parent) => parent.to_path_buf(),
                None => return PickOutcome::Stay,
            },
            i => match rows.get(i) {
                Some(name) => self.dir.join(name),
                None => return PickOutcome::Stay,
            },
        };
        *self = FolderPicker::new(next);
        PickOutcome::Stay
    }
}

/// The Export popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportForm {
    /// Title drawn at the top of the picture.
    pub title: String,
    /// File name, without folder.
    pub file: String,
    /// Folder the file is saved in.
    pub folder: PathBuf,
    /// What the picture shows, with the flow's fingerprints, leg colors and
    /// the cursor message for the pane.
    pub opts: SvgOptions,
    /// Ranges of the flow that have rows in it: index into
    /// `Annotations::ranges` and label.
    pub ranges: Vec<(usize, String)>,
    /// Messages choice: 0 the whole call, `i` the range `ranges[i - 1]`.
    pub messages: usize,
    /// Row under the cursor.
    pub focus: usize,
    /// The folder list, while the Folder field is being picked.
    pub picker: Option<FolderPicker>,
    /// Why the last save failed, shown in the popup.
    pub error: Option<String>,
    /// Title or File is being typed; enter or esc ends it.
    pub editing: bool,
    /// A warning shown in amber, such as [`REPLACE_NOTICE`].
    pub notice: Option<String>,
    /// The next save may replace an existing file; any other key takes it
    /// back.
    pub replace: bool,
}

/// `path` with a leading `~/` replaced by the home folder.
pub fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix(HOME_PREFIX), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// The file names of `paths` joined with ` + `.
fn capture_name(paths: &[PathBuf]) -> String {
    let names: Vec<String> = paths
        .iter()
        .filter_map(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    names.join(CAPTURE_JOIN)
}

/// The file stem of the first capture, `capture` when it has none.
fn capture_stem(paths: &[PathBuf]) -> String {
    paths.first().and_then(|p| p.file_stem()).map_or_else(
        || "capture".to_string(),
        |s| s.to_string_lossy().into_owned(),
    )
}

/// Stored color of each leg of `flow`, by key index.
fn leg_colors(app: &App, flow: &Flow) -> Vec<Option<u8>> {
    let legs = flow.rows.iter().map(|r| r.key_index + 1).max().unwrap_or(0);
    let mut colors = vec![None; legs];
    let Some(session) = app.tab().session() else {
        return colors;
    };
    let store = &session.store;
    for row in &flow.rows {
        if let Some(slot) = colors.get_mut(row.key_index) {
            *slot = slot.or_else(|| store.color(&row.key));
        }
    }
    colors
}

/// The ranges of `annotations` with rows in `flow`.
fn flow_ranges(flow: &Flow, opts: &SvgOptions, annotations: &Annotations) -> Vec<(usize, String)> {
    annotations
        .ranges
        .iter()
        .enumerate()
        .filter(|(i, _)| {
            let one = SvgOptions {
                range: Some(*i),
                ..opts.clone()
            };
            !selected_rows(flow, &one, annotations).is_empty()
        })
        .map(|(i, r)| (i, r.label.clone()))
        .collect()
}

/// The form for the open flow, with its defaults: title `<first label> ·
/// <capture>`, file `<capture>-call-<n>.svg`, the Settings export folder or
/// else the capture's folder. `None` without a flow or capture.
pub fn form(app: &App) -> Option<ExportForm> {
    let flow = app.tab().flow.as_ref()?;
    let session = app.tab().session()?;
    let capture = capture_name(&session.paths);
    let first = flow.rows.first().map_or("", |r| r.label.as_str());
    let title = if first.is_empty() {
        capture.clone()
    } else {
        format!("{first}{TITLE_JOIN}{capture}")
    };
    let configured = app.settings.export_dir.as_deref();
    let folder = configured
        .map(|d| expand_home(&d.to_string_lossy()))
        .unwrap_or_else(|| {
            session
                .paths
                .first()
                .and_then(|p| p.parent())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        });
    let opts = SvgOptions {
        capture,
        fingerprints: app.flow_fingerprints(),
        leg_colors: leg_colors(app, flow),
        pane_text: app
            .current_message()
            .map(|m| m.display_text())
            .unwrap_or_default(),
        ..SvgOptions::default()
    };
    Some(ExportForm {
        title,
        file: format!(
            "{}-call-{}.{SVG_EXTENSION}",
            capture_stem(&session.paths),
            flow.call + 1
        ),
        folder,
        ranges: flow_ranges(flow, &opts, &*app.tab().annotations()?),
        opts,
        messages: 0,
        focus: ROW_TITLE,
        picker: None,
        error: None,
        editing: false,
        notice: None,
        replace: false,
    })
}

impl ExportForm {
    /// The path the file is saved at.
    pub fn path(&self) -> PathBuf {
        self.folder.join(&self.file)
    }

    /// The Include toggle at `i` of [`INCLUDES`].
    fn include(&mut self, i: usize) -> Option<&mut bool> {
        let o = &mut self.opts;
        Some(match i {
            0 => &mut o.notes,
            1 => &mut o.highlights,
            2 => &mut o.ranges,
            3 => &mut o.times,
            4 => &mut o.numbers,
            5 => &mut o.response_methods,
            6 => &mut o.addresses,
            7 => &mut o.legs,
            8 => &mut o.message_pane,
            _ => return None,
        })
    }

    /// Whether the Include toggle at `i` is on.
    fn included(&self, i: usize) -> bool {
        let o = &self.opts;
        [
            o.notes,
            o.highlights,
            o.ranges,
            o.times,
            o.numbers,
            o.response_methods,
            o.addresses,
            o.legs,
            o.message_pane,
        ]
        .get(i)
        .copied()
        .unwrap_or(false)
    }

    /// Moves the Messages choice one step and sets the range to draw.
    fn step_messages(&mut self, forward: bool) {
        let choices = self.ranges.len() + 1;
        self.messages = match forward {
            true => (self.messages + 1) % choices,
            false => (self.messages + choices - 1) % choices,
        };
        self.opts.range = match self.messages {
            0 => None,
            i => self.ranges.get(i - 1).map(|(index, _)| *index),
        };
    }

    /// The text field under the cursor, if it is one.
    fn text_field(&mut self) -> Option<&mut String> {
        match self.focus {
            ROW_TITLE => Some(&mut self.title),
            ROW_FILE => Some(&mut self.file),
            _ => None,
        }
    }

    /// Applies one key. Enter on Title or File starts typing it, and enter
    /// or esc ends that; `y` saves and copies the path. Space flips a
    /// toggle, space or the side arrows change a radio, enter on Folder
    /// lists folders, enter elsewhere saves. A key that does not save takes
    /// back a pending replace.
    pub fn key(&mut self, key: KeyEvent) -> ExportOutcome {
        let replace = std::mem::take(&mut self.replace);
        self.notice = None;
        if let Some(picker) = self.picker.as_mut() {
            match picker.key(key) {
                PickOutcome::Stay => {}
                PickOutcome::Cancel => self.picker = None,
                PickOutcome::Chosen(dir) => {
                    self.folder = dir;
                    self.picker = None;
                }
            }
            return ExportOutcome::Stay;
        }
        if self.editing {
            self.type_key(key);
            return ExportOutcome::Stay;
        }
        if move_cursor(&mut self.focus, ROWS, key) {
            return ExportOutcome::Stay;
        }
        let outcome = match key.code {
            KeyCode::Char('y') => ExportOutcome::Save { copy: true },
            KeyCode::Esc => ExportOutcome::Cancel,
            KeyCode::Enter if matches!(self.focus, ROW_TITLE | ROW_FILE) => {
                self.editing = true;
                ExportOutcome::Stay
            }
            KeyCode::Enter if self.focus == ROW_FOLDER => {
                self.picker = Some(FolderPicker::new(self.folder.clone()));
                ExportOutcome::Stay
            }
            KeyCode::Enter => ExportOutcome::Save { copy: false },
            _ => {
                self.edit(key);
                ExportOutcome::Stay
            }
        };
        if matches!(outcome, ExportOutcome::Save { .. }) {
            self.replace = replace;
        }
        outcome
    }

    /// A key while Title or File is typed.
    fn type_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            self.editing = false;
            return;
        }
        let Some(text) = self.text_field() else {
            self.editing = false;
            return;
        };
        match key.code {
            KeyCode::Char(c) if !ctrl => text.push(c),
            KeyCode::Backspace => {
                text.pop();
            }
            _ => {}
        }
    }

    /// Toggles and radios.
    fn edit(&mut self, key: KeyEvent) {
        let forward = !matches!(key.code, KeyCode::Left);
        let changes = matches!(
            key.code,
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right
        );
        match self.focus {
            ROW_LOOK if changes => self.opts.dark = !self.opts.dark,
            ROW_MESSAGES if changes => self.step_messages(forward),
            i if key.code == KeyCode::Char(' ') => {
                if let Some(flag) = i
                    .checked_sub(ROW_FIRST_INCLUDE)
                    .and_then(|i| self.include(i))
                {
                    *flag = !*flag;
                }
            }
            _ => {}
        }
    }
}

/// The flow narrowed to the rows the form exports, labelled as the picture
/// labels them (whole-call numbers, retransmission mark, request methods).
/// The label already carries the mark, so the row's flag is cleared to keep
/// the ladder from drawing it twice.
fn exported_flow(flow: &Flow, form: &ExportForm, annotations: &Annotations) -> Flow {
    let rows = selected_rows(flow, &form.opts, annotations)
        .into_iter()
        .map(|i| {
            let mut row = flow.rows[i].clone();
            row.label = row_label(&row, i, &form.opts);
            row.retransmission = false;
            row
        })
        .collect();
    Flow {
        rows,
        ..flow.clone()
    }
}

/// The first ladder lines of what the form exports, as plain text.
pub fn preview(app: &App, form: &ExportForm) -> Vec<String> {
    let (Some(flow), Some(annotations)) = (&app.tab().flow, app.tab().annotations()) else {
        return Vec::new();
    };
    let shown = exported_flow(flow, form, &annotations);
    super::flow::flow_text(&shown)
        .lines()
        .take(PREVIEW_LINES)
        .map(str::to_string)
        .collect()
}

/// The SVG picture the form describes, of the open flow.
pub fn svg(app: &App, form: &ExportForm) -> Option<String> {
    let flow = app.tab().flow.as_ref()?;
    let annotations = app.tab().annotations()?;
    Some(ladder_svg(flow, &form.opts, &annotations, &form.title))
}

/// Why a file name cannot be saved, if it cannot.
fn bad_file_name(name: &str) -> Option<String> {
    if name.trim().is_empty() {
        return Some("file name is empty".to_string());
    }
    if name.contains(std::path::MAIN_SEPARATOR) || name.contains('/') {
        return Some(format!("file name must not hold a folder: {name}"));
    }
    None
}

/// Writes the picture to the form's folder and returns the path written.
pub fn save(app: &App, form: &ExportForm) -> Result<PathBuf, String> {
    if let Some(why) = bad_file_name(&form.file) {
        return Err(why);
    }
    let svg = svg(app, form).ok_or_else(|| "no call flow open".to_string())?;
    let path = form.path();
    std::fs::write(&path, svg).map_err(|e| format!("cannot save {}: {e}", path.display()))?;
    Ok(path)
}

/// One form row: the cursor glyph, a label column and the value.
fn field_line(label: &str, value: Vec<Span<'static>>, cursor: bool) -> Line<'static> {
    let style = if cursor {
        theme::cursor_style()
    } else {
        Style::new()
    };
    let glyph = if cursor { CURSOR_GLYPH } else { NO_CURSOR };
    let mut spans = vec![
        Span::styled(glyph, style),
        Span::styled(format!("{label:<LABEL_WIDTH$}"), style),
    ];
    spans.extend(value);
    Line::from(spans)
}

/// A radio choice: `(•) text` when picked, `( ) text` otherwise.
fn radio(text: &str, picked: bool) -> Span<'static> {
    let mark = if picked { "(\u{2022})" } else { "( )" };
    Span::raw(format!("{mark} {text}  "))
}

/// A text value, with the text cursor when it is being typed.
fn text_value(text: &str, typing: bool) -> Vec<Span<'static>> {
    let mut spans = vec![Span::raw(text.to_string())];
    if typing {
        spans.push(Span::styled(
            TEXT_CURSOR,
            Style::new().add_modifier(Modifier::SLOW_BLINK),
        ));
    }
    spans
}

/// The rows of the form.
fn form_lines(form: &ExportForm) -> Vec<Line<'static>> {
    let muted = Style::new().fg(theme::MUTED);
    let at = |row: usize| form.focus == row;
    let mut lines = vec![
        field_line(
            "Title",
            text_value(&form.title, form.editing && at(ROW_TITLE)),
            at(ROW_TITLE),
        ),
        field_line(
            "File",
            text_value(&form.file, form.editing && at(ROW_FILE)),
            at(ROW_FILE),
        ),
        field_line(
            "Folder",
            vec![
                Span::raw(form.folder.display().to_string()),
                Span::styled("  enter: pick", muted),
            ],
            at(ROW_FOLDER),
        ),
    ];
    for (i, name) in INCLUDES.iter().enumerate() {
        let label = if i == 0 { "Include" } else { "" };
        let mark = if form.included(i) { "[x]" } else { "[ ]" };
        let row = ROW_FIRST_INCLUDE + i;
        lines.push(field_line(
            label,
            vec![Span::raw(format!("{mark} {name}"))],
            at(row),
        ));
    }
    lines.push(field_line(
        "Look",
        vec![
            radio("light", !form.opts.dark),
            radio("dark", form.opts.dark),
        ],
        at(ROW_LOOK),
    ));
    let range = match form.messages {
        0 => form.ranges.first().map(|(_, l)| l.as_str()),
        i => form.ranges.get(i - 1).map(|(_, l)| l.as_str()),
    };
    let one = match range {
        Some(label) => format!("one range: {label}"),
        None => "one range: none".to_string(),
    };
    lines.push(field_line(
        "Messages",
        vec![
            radio("whole call", form.messages == 0),
            radio(&one, form.messages > 0),
        ],
        at(ROW_MESSAGES),
    ));
    lines
}

/// Draws the folder list in the popup.
fn draw_picker(frame: &mut Frame, area: Rect, picker: &FolderPicker) {
    let rows = picker.rows();
    let height = (FOLDER_ROWS as u16) + 4 + BORDER_CELLS;
    let inner = frame_popup(frame, area, FOLDER_TITLE, POPUP_WIDTH, height);
    let first = (picker.cursor + 1).saturating_sub(FOLDER_ROWS);
    let mut lines = vec![
        Line::styled(
            picker.dir.display().to_string(),
            Style::new().fg(theme::MUTED),
        ),
        Line::from(vec![
            Span::styled("> ", Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(picker.query.clone()),
            Span::styled(TEXT_CURSOR, Style::new().add_modifier(Modifier::SLOW_BLINK)),
        ]),
    ];
    lines.extend(
        rows.iter()
            .enumerate()
            .skip(first)
            .take(FOLDER_ROWS)
            .map(|(i, r)| {
                let cursor = i == picker.cursor;
                let glyph = if cursor { CURSOR_GLYPH } else { NO_CURSOR };
                let style = if cursor {
                    theme::cursor_style()
                } else {
                    Style::new()
                };
                Line::styled(format!("{glyph}{r}"), style)
            }),
    );
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, EXPORT_FOLDER_KEYS);
}

/// Draws the Export popup over `area`. The preview takes the rows left
/// over, so the form and key line stay whole down to 24 rows.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(form) = &app.export_form else {
        return;
    };
    if let Some(picker) = &form.picker {
        draw_picker(frame, area, picker);
        return;
    }
    let mut lines = form_lines(form);
    if let Some(notice) = &form.notice {
        lines.push(Line::styled(notice.clone(), Style::new().fg(theme::CURSOR)));
    }
    if let Some(error) = &form.error {
        lines.push(Line::styled(error.clone(), Style::new().fg(theme::ERROR)));
    }
    let used = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let room = usize::from(
        area.height
            .saturating_sub(used.saturating_add(CHROME_LINES)),
    );
    if room > 0 {
        lines.push(Line::default());
        lines.push(Line::styled(
            "Preview",
            Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
        ));
        let muted = Style::new().fg(theme::MUTED);
        lines.extend(
            preview(app, form)
                .into_iter()
                .take(room)
                .map(|l| Line::styled(l, muted)),
        );
    }
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(2 + BORDER_CELLS);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    frame.render_widget(Paragraph::new(lines), inner);
    let keys = if form.editing {
        EXPORT_EDIT_KEYS
    } else {
        EXPORT_KEYS
    };
    draw_key_line(frame, inner, keys);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{Popup, Screen, StatusKind};
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use crate::ui::draw as draw_all;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    /// An app on the Call Flow of a REGISTER and its 401 in `c.pcap`.
    fn flow_app(dir: &tempfile::TempDir) -> App {
        let register = "REGISTER sip:ims.test SIP/2.0\r\nFrom: <sip:alice@ims.test>;tag=1\r\n\
                        To: <sip:alice@ims.test>\r\nCall-ID: r1@host\r\nCSeq: 1 REGISTER\r\n\
                        Content-Length: 0\r\n\r\n";
        let challenge = "SIP/2.0 401 Unauthorized\r\nFrom: <sip:alice@ims.test>;tag=1\r\n\
                         To: <sip:alice@ims.test>;tag=2\r\nCall-ID: r1@host\r\nCSeq: 1 REGISTER\r\n\
                         Content-Length: 0\r\n\r\n";
        let path = dir.path().join("c.pcap");
        let packets = vec![
            (
                1.0,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", register.as_bytes()),
            ),
            (
                1.1,
                udp_v4("10.0.0.2:5060", "10.0.0.1:5060", challenge.as_bytes()),
            ),
        ];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(dir.path().join("data"), dir.path().into());
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        app
    }

    fn open(app: &mut App) -> &ExportForm {
        press(app, KeyCode::Char('e'));
        assert_eq!(app.popup, Popup::Export);
        app.export_form.as_ref().unwrap()
    }

    fn render(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw_all(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        buf.content
            .chunks(usize::from(w))
            .map(|r| r.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn form_defaults_name_the_first_label_capture_and_call() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        let fingerprints = app.flow_fingerprints();
        let pane_text = app.current_message().unwrap().display_text();
        let form = open(&mut app);
        assert_eq!(form.title, "REGISTER \u{b7} c.pcap");
        assert_eq!(form.file, "c-call-1.svg");
        assert_eq!(
            std::fs::canonicalize(&form.folder).unwrap(),
            std::fs::canonicalize(dir.path()).unwrap()
        );
        assert_eq!(
            form.opts,
            SvgOptions {
                capture: "c.pcap".to_string(),
                fingerprints,
                leg_colors: vec![None],
                pane_text,
                ..SvgOptions::default()
            }
        );
    }

    #[test]
    fn settings_export_folder_is_the_default_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        let mut settings = app.settings.clone();
        settings.export_dir = Some(PathBuf::from("/srv/ladders"));
        app.apply_settings(settings).unwrap();
        assert_eq!(open(&mut app).folder, PathBuf::from("/srv/ladders"));
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn bare_form() -> ExportForm {
        ExportForm {
            title: String::new(),
            file: "x.svg".to_string(),
            folder: PathBuf::from("."),
            opts: SvgOptions::default(),
            ranges: vec![(2, "auth".to_string())],
            messages: 0,
            focus: ROW_TITLE,
            picker: None,
            error: None,
            editing: false,
            notice: None,
            replace: false,
        }
    }

    #[test]
    fn enter_edits_title_and_file_and_y_always_saves_with_copy() {
        let mut f = bare_form();
        assert_eq!(
            f.key(key(KeyCode::Char('y'))),
            ExportOutcome::Save { copy: true }
        );
        assert_eq!(f.key(key(KeyCode::Enter)), ExportOutcome::Stay);
        assert!(f.editing);
        f.key(key(KeyCode::Char('y')));
        f.key(key(KeyCode::Down));
        assert_eq!((f.title.as_str(), f.focus), ("y", ROW_TITLE));
        assert_eq!(f.key(key(KeyCode::Esc)), ExportOutcome::Stay);
        assert!(!f.editing);
        f.focus = ROW_FILE;
        f.key(key(KeyCode::Enter));
        f.key(key(KeyCode::Backspace));
        f.key(key(KeyCode::Enter));
        assert_eq!((f.file.as_str(), f.editing), ("x.sv", false));
        f.focus = ROW_FIRST_INCLUDE;
        assert_eq!(
            f.key(key(KeyCode::Enter)),
            ExportOutcome::Save { copy: false }
        );
        assert_eq!(f.key(key(KeyCode::Esc)), ExportOutcome::Cancel);
    }

    #[test]
    fn key_line_changes_while_editing() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        press(&mut app, KeyCode::Enter);
        let screen = render(&app, 100, 40);
        assert!(screen.contains("enter done"), "{screen}");
        assert!(!screen.contains("save + copy path"));
    }

    /// Moves the popup cursor off the text fields, onto the first toggle.
    fn to_toggles(app: &mut App) {
        for _ in 0..ROW_FIRST_INCLUDE {
            press(app, KeyCode::Down);
        }
    }

    #[test]
    fn an_existing_file_is_replaced_only_on_a_second_save() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        let path = dir.path().join("c-call-1.svg");
        std::fs::write(&path, "old").unwrap();
        open(&mut app);
        to_toggles(&mut app);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Export);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        let form = app.export_form.as_ref().unwrap();
        assert_eq!(form.notice.as_deref(), Some(REPLACE_NOTICE));
        assert!(app
            .status
            .as_ref()
            .is_none_or(|s| s.kind != StatusKind::Error));
        assert!(render(&app, 100, 40).contains(REPLACE_NOTICE));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("<svg"));
        assert_eq!(
            app.status.unwrap().text,
            format!("replaced {}", path.display())
        );
    }

    #[test]
    fn any_other_key_takes_back_the_replace() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        std::fs::write(dir.path().join("c-call-1.svg"), "old").unwrap();
        open(&mut app);
        to_toggles(&mut app);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        assert!(app.export_form.as_ref().unwrap().notice.is_none());
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Export);
    }

    #[test]
    fn popup_fits_80_by_24() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        let screen = render(&app, 80, 24);
        let lines: Vec<&str> = screen.lines().collect();
        for label in [
            "Title ",
            "File ",
            "Folder ",
            "[x] notes",
            "[ ] message pane",
            "Look ",
            "whole call",
            "enter save",
        ] {
            let line = lines.iter().find(|l| l.contains(label));
            let line = line.unwrap_or_else(|| panic!("missing {label:?} in\n{screen}"));
            assert!(line.contains('\u{2502}'), "{label:?} not inside the popup");
        }
        assert!(
            screen.contains('\u{256f}'),
            "bottom border missing\n{screen}"
        );
    }

    #[test]
    fn range_preview_keeps_whole_call_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        let fps = app.flow_fingerprints();
        app.tab()
            .record_ref()
            .unwrap()
            .borrow_mut()
            .annotations
            .ranges
            .push(crate::annotations::Range {
                from: fps[1].clone(),
                to: fps[1].clone(),
                label: "challenge".to_string(),
                highlight: None,
            });
        open(&mut app);
        app.export_form.as_mut().unwrap().focus = ROW_MESSAGES;
        press(&mut app, KeyCode::Char(' '));
        let form = app.export_form.as_ref().unwrap();
        let preview = preview(&app, form).join("\n");
        assert!(preview.contains("2. 401"), "{preview}");
        assert!(!preview.contains("REGISTER    "), "{preview}");
        assert!(!preview.contains("1. "), "{preview}");
    }

    #[test]
    fn preview_marks_a_retransmission_once_like_the_svg() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        app.tab_mut().flow.as_mut().unwrap().rows[1].retransmission = true;
        open(&mut app);
        let form = app.export_form.as_ref().unwrap();
        let preview = preview(&app, form).join("\n");
        assert!(preview.contains("2. \u{21bb} 401"), "{preview}");
        assert_eq!(preview.matches('\u{21bb}').count(), 1, "{preview}");
    }

    #[test]
    fn space_flips_toggles_and_radios() {
        let mut f = bare_form();
        f.focus = ROW_FIRST_INCLUDE;
        f.key(key(KeyCode::Char(' ')));
        assert!(!f.opts.notes);
        f.focus = ROW_FIRST_INCLUDE + 8;
        f.key(key(KeyCode::Char(' ')));
        assert!(f.opts.message_pane);
        f.focus = ROW_LOOK;
        f.key(key(KeyCode::Right));
        assert!(f.opts.dark);
        f.focus = ROW_MESSAGES;
        f.key(key(KeyCode::Char(' ')));
        assert_eq!((f.messages, f.opts.range), (1, Some(2)));
        f.key(key(KeyCode::Left));
        assert_eq!((f.messages, f.opts.range), (0, None));
    }

    #[test]
    fn enter_saves_the_svg_in_the_chosen_folder() {
        let dir = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        app.export_form.as_mut().unwrap().folder = out.path().to_path_buf();
        to_toggles(&mut app);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let path = out.path().join("c-call-1.svg");
        let svg = std::fs::read_to_string(&path).unwrap();
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains(">2. 401 Unauthorized (REGISTER)</text>"));
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, format!("saved {}", path.display()));
    }

    #[test]
    fn y_saves_and_copies_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('y'));
        let path = dir.path().join("c-call-1.svg");
        assert!(path.exists());
        assert_eq!(app.take_clipboard(), Some(path.display().to_string()));
        assert!(app.status.unwrap().text.ends_with("copied path"));
    }

    #[test]
    fn failed_save_keeps_the_popup_with_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        app.export_form.as_mut().unwrap().folder = dir.path().join("missing");
        to_toggles(&mut app);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Export);
        assert!(app.export_form.as_ref().unwrap().error.is_some());
        assert_eq!(app.status.unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn folder_picker_opens_filters_and_picks_a_subfolder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("ladders")).unwrap();
        std::fs::create_dir(dir.path().join("other")).unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert!(app.export_form.as_ref().unwrap().picker.is_some());
        type_text(&mut app, "ladd");
        let rows = app
            .export_form
            .as_ref()
            .unwrap()
            .picker
            .as_ref()
            .unwrap()
            .rows();
        assert_eq!(rows, vec![USE_FOLDER, PARENT, "ladders"]);
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        let form = app.export_form.as_ref().unwrap();
        assert!(form.picker.is_none());
        assert!(form.folder.ends_with("ladders"));
    }

    #[test]
    fn popup_shows_fields_and_a_preview_of_the_ladder() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        open(&mut app);
        let screen = render(&app, 100, 40);
        for text in [
            "e \u{b7} Export SVG with preview",
            "Title     REGISTER \u{b7} c.pcap",
            "File      c-call-1.svg",
            "[x] notes",
            "[ ] message pane",
            "(\u{2022}) light",
            "(\u{2022}) whole call",
            "Preview",
            "10.0.0.1",
            "401 Unauthorized",
            "save + copy path",
        ] {
            assert!(screen.contains(text), "missing {text:?} in\n{screen}");
        }
    }

    #[test]
    fn e_is_listed_among_the_flow_keys() {
        assert!(crate::ui::keys::keys_for(Screen::Flow)
            .iter()
            .any(|h| h.key == "e" && h.action == "export"));
    }

    #[test]
    fn export_folder_is_typed_in_the_settings_menu() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_app(&dir);
        press(&mut app, KeyCode::Char('s'));
        while app.settings_form.menu < crate::app::MENU_EXPORT_DIR_ROW {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "/srv/out");
        assert!(render(&app, 100, 30).contains("Export folder: /srv/out"));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.settings.export_dir, Some(PathBuf::from("/srv/out")));
        let saved =
            crate::settings::DecodeSettings::load(&dir.path().join("data/settings.json")).unwrap();
        assert_eq!(saved.export_dir, Some(PathBuf::from("/srv/out")));
        assert!(render(&app, 100, 30).contains("Export folder   /srv/out"));
        press(&mut app, KeyCode::Enter);
        for _ in 0.."/srv/out".len() {
            press(&mut app, KeyCode::Backspace);
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.settings.export_dir, None);
        assert!(render(&app, 100, 30).contains("Export folder   capture folder"));
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "~/ladders");
        press(&mut app, KeyCode::Enter);
        assert_eq!(
            app.settings.export_dir,
            Some(dirs::home_dir().unwrap().join("ladders"))
        );
    }
}
