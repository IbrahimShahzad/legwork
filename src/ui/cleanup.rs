//! The Clean up popup: one capture that holds several capture points
//! (pcapng interfaces, or packets seen at two MAC and TTL vantage points)
//! is merged again with options chosen here.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::flow::RETRANSMISSION_MARK;
use super::keys::CLEANUP_KEYS;
use super::merge::{
    clock_time, column_width, grouped, heading_line, note_line, offset_text, pointer, row_style,
    toggle_line, BORDER_CELLS, COLUMN_GAP, DUPLICATES_HEADING, INPUT_CURSOR, KEY_LINE_ROWS,
    MAX_CAPTURE_WIDTH, MAX_HOST_WIDTH, NO_CURSOR, NO_TIME, RESULT_HEADING,
};
use super::popup::{draw_key_line, frame_popup};
use super::{clip, theme};
use crate::app::{move_cursor, App};
use crate::merge::{report_refs, split_capture_refs, MergeOptions, MergeReport};
use crate::model::{HostNames, Message};

/// Title of the popup.
const TITLE: &str = "Clean up";

/// Width of the popup, borders included, wide enough for the whole key
/// line.
const POPUP_WIDTH: u16 = 106;

/// Heading of the sources section.
const SOURCES_HEADING: &str = "Sources in this file";

/// Toggle rows under the sources: drop duplicates, align clocks, hide
/// retransmissions.
const TOGGLE_ROWS: usize = 3;

/// Dry-run reports kept: one per drop and align state.
const REPORT_STATES: usize = 4;

/// Shown for a source whose packets share no MAC and TTL.
const MIXED_LABEL: &str = "other packets";

/// Shown for a capture with one capture point.
const SINGLE_LABEL: &str = "this capture";

/// What a key did to the popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcome {
    /// The popup stays open.
    Stay,
    /// Re-open the capture with [`CleanupForm::options`].
    Apply,
    /// Leave the capture as it is.
    Close,
}

/// How the capture points of the file were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// One source per pcapng interface.
    Interface,
    /// One source per MAC and TTL pair of packets seen twice.
    MacTtl,
    /// The file has one capture point.
    Single,
}

/// What the table shows about one capture point.
#[derive(Debug, Clone, PartialEq)]
struct SourceInfo {
    /// How the source is named: its interface or its MAC and TTL.
    label: String,
    /// Timestamp of its first message, when it has one.
    first_ts: Option<f64>,
}

/// State of the Clean up popup. It keeps per-source labels and first times
/// and the cached dry runs, never the decoded messages, so a toggle picks a
/// report without reading the file again.
#[derive(Debug, Clone)]
pub struct CleanupForm {
    /// The capture being cleaned up.
    pub path: PathBuf,
    /// SHA-256 hex of the file as it was read for the dry run.
    pub hash: String,
    /// The options the capture re-opens with; `captured_on` holds one host
    /// per source.
    pub opts: MergeOptions,
    /// What the dry run with `opts` did.
    pub report: MergeReport,
    /// The dry-run reports for every drop and align state, so a toggle
    /// picks one instead of running the merge again.
    reports: [MergeReport; REPORT_STATES],
    /// Row under the cursor: a source, then the three toggles.
    pub cursor: usize,
    /// The host being typed for the source under the cursor.
    pub editing: Option<String>,
    /// How the sources were found.
    kind: SourceKind,
    /// Label and first time of each capture point.
    info: Vec<SourceInfo>,
}

/// How the capture points of `sources` were found.
fn source_kind(sources: &[Vec<&Message>]) -> SourceKind {
    if sources.len() < 2 {
        return SourceKind::Single;
    }
    let mut files: Vec<(u16, u32)> = sources
        .iter()
        .filter_map(|s| s.first())
        .map(|m| (m.source, m.interface))
        .collect();
    files.sort_unstable();
    files.dedup();
    match files.len() > 1 {
        true => SourceKind::Interface,
        false => SourceKind::MacTtl,
    }
}

/// The MAC and TTL of a message as text; `-` for what is missing.
fn vantage_text(m: &Message) -> String {
    let mac = m.src_mac.map_or("-".to_string(), |mac| {
        mac.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    });
    let ttl = m.ttl.map_or("-".to_string(), |t| t.to_string());
    format!("mac {mac} ttl {ttl}")
}

/// The label of one capture point of the given `kind`.
fn source_label(kind: SourceKind, messages: &[&Message]) -> String {
    let Some(first) = messages.first() else {
        return SINGLE_LABEL.to_string();
    };
    match kind {
        SourceKind::Single => SINGLE_LABEL.to_string(),
        SourceKind::Interface => format!("interface {}", first.interface),
        SourceKind::MacTtl => {
            let same = messages
                .iter()
                .all(|m| (m.src_mac, m.ttl) == (first.src_mac, first.ttl));
            match same {
                true => vantage_text(first),
                false => MIXED_LABEL.to_string(),
            }
        }
    }
}

/// One host per source: `kept` when it names every source, else the
/// capture's guessed host with `-<n>` after the first source.
fn source_hosts(kept: &[String], guess: &str, count: usize) -> Vec<String> {
    if kept.len() == count {
        return kept.to_vec();
    }
    (0..count)
        .map(|i| match i {
            0 => guess.to_string(),
            n => format!("{guess}-{}", n + 1),
        })
        .collect()
}

impl CleanupForm {
    /// A form for the capture at `path` with its `hash`, decoded
    /// `messages` and DNS `hosts`, starting from the options `opts` the
    /// capture is open with. The dry runs are done over borrowed messages;
    /// none is cloned or kept.
    pub fn new(
        path: PathBuf,
        hash: String,
        messages: &[Message],
        hosts: &HostNames,
        opts: &MergeOptions,
    ) -> Self {
        let guess = super::merge::guess_host(&path, messages, hosts);
        let sources = split_capture_refs(messages);
        let kind = source_kind(&sources);
        let info = sources
            .iter()
            .map(|s| SourceInfo {
                label: source_label(kind, s),
                first_ts: s.first().map(|m| m.ts),
            })
            .collect();
        let opts = MergeOptions {
            captured_on: source_hosts(&opts.captured_on, &guess, sources.len()),
            ..opts.clone()
        };
        let reports = dry_runs(&sources, &opts);
        let report = reports[report_index(&opts)].clone();
        Self {
            path,
            hash,
            opts,
            report,
            reports,
            cursor: 0,
            editing: None,
            kind,
            info,
        }
    }

    /// The options the capture re-opens with.
    pub fn options(&self) -> MergeOptions {
        self.opts.clone()
    }

    /// How the sources were found.
    pub fn kind(&self) -> SourceKind {
        self.kind
    }

    /// The label of each source.
    pub fn source_labels(&self) -> Vec<&str> {
        self.info.iter().map(|i| i.label.as_str()).collect()
    }

    /// File name of the capture.
    pub fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Number of sources.
    fn count(&self) -> usize {
        self.info.len()
    }

    /// Row of the drop-duplicates toggle.
    fn drop_row(&self) -> usize {
        self.count()
    }

    /// Row of the align-clocks toggle.
    fn align_row(&self) -> usize {
        self.count() + 1
    }

    /// Row of the hide-retransmissions toggle.
    fn hide_row(&self) -> usize {
        self.count() + 2
    }

    /// Duplicates removed from the view: none when dropping is off.
    fn dropped(&self) -> usize {
        match self.opts.drop_duplicates {
            true => self.report.duplicates,
            false => 0,
        }
    }

    /// Messages in the cleaned view.
    pub fn total(&self) -> usize {
        let all: usize = self.report.per_source.iter().sum();
        all - self.dropped()
    }

    /// The result line: `<total> packets in one view · <a> + <b> − <n>
    /// duplicates`.
    pub fn result_line(&self) -> String {
        let parts: Vec<String> = self.report.per_source.iter().map(|n| grouped(*n)).collect();
        format!(
            "{} packets in one view \u{b7} {} \u{2212} {} duplicates",
            grouped(self.total()),
            parts.join(" + "),
            grouped(self.dropped())
        )
    }

    /// The line about retransmissions under the result; `None` when there
    /// are none.
    fn retransmission_line(&self) -> Option<String> {
        let n = self.report.retransmissions;
        if n == 0 {
            return None;
        }
        let shown = match self.opts.keep_retransmissions_visible {
            true => format!("marked {RETRANSMISSION_MARK} in the flow"),
            false => "hidden from the flow".to_string(),
        };
        Some(format!("{n} SIP retransmissions {shown}"))
    }

    /// Applies one key press.
    pub fn key(&mut self, key: KeyEvent) -> CleanupOutcome {
        if self.editing.is_some() {
            self.edit_key(key);
            return CleanupOutcome::Stay;
        }
        match key.code {
            KeyCode::Esc => CleanupOutcome::Close,
            KeyCode::Enter => CleanupOutcome::Apply,
            KeyCode::Char('e') => {
                self.start_edit();
                CleanupOutcome::Stay
            }
            KeyCode::Char(' ') => {
                self.toggle();
                CleanupOutcome::Stay
            }
            _ => {
                let rows = self.count() + TOGGLE_ROWS;
                move_cursor(&mut self.cursor, rows, key);
                CleanupOutcome::Stay
            }
        }
    }

    /// Starts typing the host of the source under the cursor.
    fn start_edit(&mut self) {
        let Some(host) = self.opts.captured_on.get(self.cursor) else {
            return;
        };
        self.editing = Some(host.clone());
    }

    /// Routes a key to the host being typed.
    fn edit_key(&mut self, key: KeyEvent) {
        let Some(input) = self.editing.as_mut() else {
            return;
        };
        match key.code {
            KeyCode::Esc => self.editing = None,
            KeyCode::Enter => self.commit_edit(),
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => input.clear(),
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => input.push(c),
            _ => {}
        }
    }

    /// Stores the typed host for the source under the cursor.
    fn commit_edit(&mut self) {
        let Some(input) = self.editing.take() else {
            return;
        };
        if let Some(host) = self.opts.captured_on.get_mut(self.cursor) {
            *host = input.trim().to_string();
        }
    }

    /// Flips the toggle under the cursor and redoes the dry run.
    fn toggle(&mut self) {
        match self.cursor {
            row if row == self.drop_row() => self.opts.drop_duplicates ^= true,
            row if row == self.align_row() => self.opts.align_clocks ^= true,
            row if row == self.hide_row() => self.opts.keep_retransmissions_visible ^= true,
            _ => return,
        }
        self.report = self.reports[report_index(&self.opts)].clone();
    }
}

/// Position in the cached reports of the drop and align state of `opts`.
fn report_index(opts: &MergeOptions) -> usize {
    usize::from(!opts.drop_duplicates) * 2 + usize::from(!opts.align_clocks)
}

/// The reports of `sources` for every drop and align state, in
/// [`report_index`] order, without cloning any message.
fn dry_runs(sources: &[Vec<&Message>], opts: &MergeOptions) -> [MergeReport; REPORT_STATES] {
    std::array::from_fn(|at| {
        let state = MergeOptions {
            drop_duplicates: at / 2 == 0,
            align_clocks: at % 2 == 0,
            ..opts.clone()
        };
        report_refs(sources, &state)
    })
}

/// Column widths of the sources table.
struct Widths {
    /// Source label column.
    source: usize,
    /// Captured-on column.
    host: usize,
    /// Packet count column.
    packets: usize,
}

/// Widths that fit every row of `form`.
fn widths(form: &CleanupForm) -> Widths {
    let packets: Vec<String> = form.report.per_source.iter().map(|n| grouped(*n)).collect();
    Widths {
        source: column_width(
            form.info.iter().map(|i| i.label.as_str()),
            "source".len(),
            MAX_CAPTURE_WIDTH,
        ),
        host: column_width(
            form.opts.captured_on.iter().map(String::as_str),
            "captured on".len(),
            MAX_HOST_WIDTH,
        ),
        packets: column_width(
            packets.iter().map(String::as_str),
            "packets".len(),
            usize::MAX,
        ),
    }
}

/// The table header.
fn header_line(w: &Widths) -> Line<'static> {
    let gap = " ".repeat(COLUMN_GAP);
    Line::styled(
        format!(
            "{NO_CURSOR}{:<sw$}{gap}{:<hw$}{gap}{:>pw$}{gap}{:<8}{gap}clock offset",
            "source",
            "captured on",
            "packets",
            "time",
            sw = w.source,
            hw = w.host,
            pw = w.packets,
        ),
        Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
    )
}

/// The host cell of row `at`: the input while it is being edited.
fn host_cell(form: &CleanupForm, at: usize, width: usize) -> String {
    match (&form.editing, form.cursor == at) {
        (Some(input), true) => format!("{input}{INPUT_CURSOR}"),
        _ => clip(&form.opts.captured_on[at], width),
    }
}

/// One table row.
fn source_line(form: &CleanupForm, at: usize, w: &Widths) -> Line<'static> {
    let selected = form.cursor == at;
    let gap = " ".repeat(COLUMN_GAP);
    let time = form.info[at]
        .first_ts
        .map_or(NO_TIME.to_string(), clock_time);
    let offset = form.report.offsets_ms.get(at).copied().flatten();
    let text = format!(
        "{}{:<sw$}{gap}{:<hw$}{gap}{:>pw$}{gap}{time:<8}{gap}{}",
        pointer(selected),
        clip(&form.info[at].label, w.source),
        host_cell(form, at, w.host),
        grouped(form.report.per_source[at]),
        offset_text(at, offset, form.opts.align_clocks),
        sw = w.source,
        hw = w.host,
        pw = w.packets,
    );
    Line::styled(text, row_style(selected))
}

/// The muted note on how the sources were found.
fn kind_note(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Interface => "found by capture interface: each pcapng interface is one source",
        SourceKind::MacTtl => {
            "no interface blocks: found by the source MAC and TTL of packets seen at two points"
        }
        SourceKind::Single => "one capture point found: nothing to merge or align",
    }
}

/// The lines of the sources section.
fn source_lines(form: &CleanupForm) -> Vec<Line<'static>> {
    let w = widths(form);
    let mut lines = vec![heading_line(SOURCES_HEADING), header_line(&w)];
    lines.extend((0..form.count()).map(|at| source_line(form, at, &w)));
    lines.push(note_line(kind_note(form.kind).to_string()));
    lines.push(note_line(
        "type e to name the host each source was captured on".to_string(),
    ));
    lines
}

/// The lines of the duplicates section.
fn duplicate_lines(form: &CleanupForm) -> Vec<Line<'static>> {
    let opts = &form.opts;
    vec![
        heading_line(DUPLICATES_HEADING),
        toggle_line(
            form.cursor == form.drop_row(),
            opts.drop_duplicates,
            "drop packets seen twice",
        ),
        note_line(format!(
            "same bytes between the same addresses within {} ms",
            opts.window_ms
        )),
        note_line(format!(
            "found {} duplicates \u{b7} keep the copy from first seen",
            form.report.duplicates
        )),
        toggle_line(
            form.cursor == form.align_row(),
            opts.align_clocks,
            "align clocks between sources",
        ),
        toggle_line(
            form.cursor == form.hide_row(),
            !opts.keep_retransmissions_visible,
            "hide SIP retransmissions",
        ),
        note_line(format!(
            "a UDP SIP message repeated unchanged after T1 (500 ms, RFC 3261 17.1.1.1) is marked {RETRANSMISSION_MARK}; found {}",
            form.report.retransmissions
        )),
    ]
}

/// The popup body, one line per row.
fn content_lines(form: &CleanupForm) -> Vec<Line<'static>> {
    let mut lines = source_lines(form);
    lines.push(Line::default());
    lines.extend(duplicate_lines(form));
    lines.push(Line::default());
    lines.push(heading_line(RESULT_HEADING));
    lines.push(Line::raw(format!("{NO_CURSOR}{}", form.result_line())));
    if let Some(line) = form.retransmission_line() {
        lines.push(Line::raw(format!("{NO_CURSOR}{line}")));
    }
    lines
}

/// Draws the popup for `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &CleanupForm) {
    let lines = content_lines(form);
    let wanted = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let height = wanted
        .saturating_add(KEY_LINE_ROWS + BORDER_CELLS)
        .min(area.height);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, CLEANUP_KEYS);
}

/// Draws the Clean up popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.cleanup_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::{pcap_bytes, pcapng_bytes_multi, udp_v4};
    use crate::model::load_capture;
    use crate::settings::DecodeSettings;
    use crossterm::event::{KeyCode, KeyEvent};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;
    use std::path::PathBuf;

    const TTL_OFFSET: usize = 22;

    fn options_frame(id: &str) -> Vec<u8> {
        let text = format!("OPTIONS sip:x SIP/2.0\r\nCall-ID: {id}\r\nContent-Length: 0\r\n\r\n");
        udp_v4("10.0.0.1:5060", "10.0.0.2:5060", text.as_bytes())
    }

    fn form_for(cap: &[u8], opts: &MergeOptions) -> CleanupForm {
        let decoded = load_capture(cap, &DecodeSettings::default()).unwrap();
        CleanupForm::new(
            PathBuf::from("/c/edge.pcapng"),
            "h".into(),
            &decoded.messages,
            &decoded.hosts,
            opts,
        )
    }

    /// Two interfaces seeing one shared packet; interface 1 also has its own.
    fn by_interface() -> CleanupForm {
        let shared = options_frame("shared");
        let cap = pcapng_bytes_multi(
            &[1, 1],
            &[
                (0, 1.0, shared.clone()),
                (1, 1.01, shared),
                (1, 2.0, options_frame("own")),
            ],
        );
        form_for(&cap, &MergeOptions::default())
    }

    /// A plain pcap with one packet seen at two TTLs.
    fn by_mac_ttl() -> CleanupForm {
        let first = options_frame("twice");
        let mut second = first.clone();
        second[TTL_OFFSET] = 60;
        let cap = pcap_bytes(1, &[(1.0, first), (1.01, second)]);
        form_for(&cap, &MergeOptions::default())
    }

    fn press(form: &mut CleanupForm, code: KeyCode) -> CleanupOutcome {
        form.key(KeyEvent::from(code))
    }

    fn text(buf: &Buffer) -> String {
        let width = buf.area.width as usize;
        buf.content
            .chunks(width)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn sources_are_found_per_interface() {
        let f = by_interface();
        assert_eq!(f.source_labels(), vec!["interface 0", "interface 1"]);
        assert_eq!(f.kind(), SourceKind::Interface);
        assert_eq!(f.report.per_source, vec![1, 2]);
        assert_eq!(f.report.duplicates, 1);
    }

    #[test]
    fn the_form_keeps_counts_but_no_decoded_message() {
        let f = by_interface();
        let shown = format!("{f:?}");
        assert!(!shown.contains("payload"), "{shown}");
        assert_eq!(f.count(), 2);
        assert_eq!(f.info[1].first_ts, Some(1.01));
        assert_eq!(f.reports[report_index(&f.opts)], f.report);
    }

    #[test]
    fn sources_are_found_per_mac_and_ttl_for_a_plain_pcap() {
        let f = by_mac_ttl();
        assert_eq!(f.kind(), SourceKind::MacTtl);
        assert_eq!(f.source_labels().len(), 2);
        assert!(f.source_labels()[0].contains("ttl 60"));
        assert_eq!(f.report.duplicates, 1);
    }

    #[test]
    fn one_capture_point_is_a_single_source() {
        let cap = pcap_bytes(1, &[(1.0, options_frame("a"))]);
        let f = form_for(&cap, &MergeOptions::default());
        assert_eq!(f.kind(), SourceKind::Single);
        assert_eq!(f.report.per_source, vec![1]);
    }

    #[test]
    fn toggles_and_hosts_feed_the_options() {
        let mut f = by_interface();
        press(&mut f, KeyCode::Char('e'));
        for c in "-x".chars() {
            press(&mut f, KeyCode::Char(c));
        }
        press(&mut f, KeyCode::Enter);
        assert!(f.options().captured_on[0].ends_with("-x"));
        press(&mut f, KeyCode::End);
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.options().keep_retransmissions_visible);
        press(&mut f, KeyCode::Up);
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.options().align_clocks);
        press(&mut f, KeyCode::Up);
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.options().drop_duplicates);
        assert_eq!(
            f.result_line(),
            "3 packets in one view \u{b7} 1 + 2 \u{2212} 0 duplicates"
        );
    }

    #[test]
    fn enter_applies_and_esc_keeps_as_is() {
        let mut f = by_interface();
        assert_eq!(press(&mut f, KeyCode::Enter), CleanupOutcome::Apply);
        assert_eq!(press(&mut f, KeyCode::Esc), CleanupOutcome::Close);
    }

    #[test]
    fn render_shows_sources_duplicates_result_and_keys() {
        let f = by_interface();
        let mut terminal = Terminal::new(TestBackend::new(120, 34)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        let shown = text(terminal.backend().buffer());
        for needle in [
            "Clean up",
            "Sources in this file",
            "interface 0",
            "captured on",
            "clock offset",
            "Duplicates",
            "[x] drop packets seen twice",
            "found 1 duplicates \u{b7} keep the copy from first seen",
            "[x] align clocks between sources",
            "[ ] hide SIP retransmissions",
            "T1",
            "Result",
            "2 packets in one view \u{b7} 1 + 2 \u{2212} 1 duplicates",
            "edit host",
            "apply",
            "keep as is",
            "also under s \u{203a} Capture cleanup",
        ] {
            assert!(shown.contains(needle), "{needle:?} missing in\n{shown}");
        }
    }
}
