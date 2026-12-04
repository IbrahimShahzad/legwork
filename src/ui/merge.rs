//! The Merge popup: set hosts, duplicates and clock alignment before
//! several captures open as one view.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::keys::MERGE_KEYS;
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{move_cursor, App};
use crate::merge::{report, MergeOptions, MergeReport};
use crate::model::{Decoded, HostNames, Message};

/// Title of the popup.
const TITLE: &str = "Open \u{203a} Merge captures";

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 84;

/// Cells the two borders take across the popup, in width or in height.
pub(super) const BORDER_CELLS: u16 = 2;

/// Drawn before the row under the cursor.
pub(super) const CURSOR_GLYPH: &str = "\u{203a} ";

/// Takes the place of the cursor glyph on the other rows.
pub(super) const NO_CURSOR: &str = "  ";

/// The text cursor after the host being edited.
pub(super) const INPUT_CURSOR: &str = "\u{258f}";

/// Columns between the table columns.
pub(super) const COLUMN_GAP: usize = 2;

/// Widest the capture column grows, in cells.
pub(super) const MAX_CAPTURE_WIDTH: usize = 28;

/// Widest the captured-on column grows, in cells.
pub(super) const MAX_HOST_WIDTH: usize = 20;

/// Stands for a capture without any packet in the time column.
pub(super) const NO_TIME: &str = "-";

/// File stems that say nothing about the host the capture came from.
const GENERIC_STEMS: [&str; 9] = [
    "capture", "trace", "dump", "tcpdump", "pcap", "packets", "out", "test", "any",
];

/// Seconds in a day.
const SECS_PER_DAY: u64 = 86_400;

/// Seconds in an hour.
const SECS_PER_HOUR: u64 = 3_600;

/// Seconds in a minute.
const SECS_PER_MINUTE: u64 = 60;

/// Rows the key line takes under the content.
pub(super) const KEY_LINE_ROWS: u16 = 1;

/// Loopback addresses every capture may carry, named in the local section.
const LOOPBACK_ADDRESSES: &str = "127.0.0.1, ::1";

/// Heading of the loopback section.
const LOCAL_HEADING: &str = "Local addresses stay apart";

/// Heading of the duplicates section.
pub(super) const DUPLICATES_HEADING: &str = "Duplicates";

/// Heading of the result section.
pub(super) const RESULT_HEADING: &str = "Result";

/// What a key did to the popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// The popup stays open.
    Stay,
    /// Merge with [`MergeForm::options`].
    Open,
    /// Return to the picker.
    Back,
}

/// What the table shows about one capture.
#[derive(Debug, Clone, PartialEq)]
struct SourceInfo {
    /// File name of the capture.
    file: String,
    /// Timestamp of its first message, when it has one.
    first_ts: Option<f64>,
}

/// State of the Merge popup. It keeps per-capture counts, names and first
/// times and the cached dry runs, never the decoded messages, so a toggle
/// picks a report without reading any file again.
#[derive(Debug, Clone)]
pub struct MergeForm {
    /// The picked captures, in picking order.
    pub paths: Vec<PathBuf>,
    /// SHA-256 hex of each file as it was read for the dry run.
    pub hashes: Vec<String>,
    /// The options the merge opens with; `captured_on` holds the hosts.
    pub opts: MergeOptions,
    /// What the dry run with `opts` did.
    pub report: MergeReport,
    /// The failure of the last attempt to merge, shown in red until the
    /// next key.
    pub error: Option<String>,
    /// The dry-run reports with clocks aligned and not aligned; they are
    /// all the options can change, the drop toggle leaves them as they are.
    reports: [MergeReport; 2],
    /// Row under the cursor: a capture, then the two toggles.
    pub cursor: usize,
    /// The host being typed for the capture under the cursor.
    pub editing: Option<String>,
    /// Name and first time of each capture.
    info: Vec<SourceInfo>,
}

/// The host a capture was most likely taken on: its file stem, or for a
/// generic stem the DNS name most often seen for a sender in the capture.
pub fn guess_host(path: &Path, messages: &[Message], hosts: &HostNames) -> String {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !is_generic(&stem) {
        return stem;
    }
    most_frequent_name(messages, hosts).unwrap_or(stem)
}

/// Whether `stem` is empty, digits only or one of [`GENERIC_STEMS`], with
/// any trailing digits ignored (`capture-01`).
fn is_generic(stem: &str) -> bool {
    let letters: String = stem
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    let name = letters.trim_end_matches(|c: char| c.is_ascii_digit());
    name.is_empty() || GENERIC_STEMS.contains(&name)
}

/// The DNS name of the sender address that appears most often as a source
/// in `messages`; the first name alphabetically on a tie.
fn most_frequent_name(messages: &[Message], hosts: &HostNames) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for m in messages {
        if let Some(name) = hosts.get(&m.src.ip()) {
            *counts.entry(name.as_str()).or_default() += 1;
        }
    }
    let mut best: Option<(&str, usize)> = None;
    for (name, count) in counts {
        if best.is_none_or(|(_, top)| count > top) {
            best = Some((name, count));
        }
    }
    best.map(|(name, _)| name.to_string())
}

/// `HH:MM:SS` of `ts` (seconds since the epoch) in UTC.
pub(super) fn clock_time(ts: f64) -> String {
    let secs = ts.max(0.0) as u64 % SECS_PER_DAY;
    format!(
        "{:02}:{:02}:{:02}",
        secs / SECS_PER_HOUR,
        secs % SECS_PER_HOUR / SECS_PER_MINUTE,
        secs % SECS_PER_MINUTE
    )
}

/// The clock offset cell of capture `at`: the reference reads `0 ms`; an
/// estimate says whether it is applied; a capture sharing no packet with
/// the reference stays at `0 ms`.
pub(super) fn offset_text(at: usize, offset: Option<i64>, aligned: bool) -> String {
    if at == 0 {
        return "0 ms".to_string();
    }
    match (offset, aligned) {
        (None, _) => "0 ms (no shared packets)".to_string(),
        (Some(ms), true) => format!("{ms:+} ms (estimated)"),
        (Some(ms), false) => format!("{ms:+} ms (not applied)"),
    }
}

/// `n` with the thousands separated by commas.
pub(super) fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl MergeForm {
    /// A form for `paths` with their `hashes` and decoded captures, hosts
    /// guessed and the default options. The dry runs are done and the
    /// decoded messages dropped.
    pub fn new(paths: Vec<PathBuf>, hashes: Vec<String>, decoded: Vec<Decoded>) -> Self {
        let hosts: Vec<String> = paths
            .iter()
            .zip(&decoded)
            .map(|(path, d)| guess_host(path, &d.messages, &d.hosts))
            .collect();
        let info = paths
            .iter()
            .zip(&decoded)
            .map(|(path, d)| SourceInfo {
                file: path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                first_ts: d.messages.first().map(|m| m.ts),
            })
            .collect();
        let sources: Vec<Vec<Message>> = decoded.into_iter().map(|d| d.messages).collect();
        let opts = MergeOptions {
            captured_on: hosts,
            ..MergeOptions::default()
        };
        let with = |align_clocks| {
            report(
                &sources,
                &MergeOptions {
                    align_clocks,
                    ..opts.clone()
                },
            )
        };
        let reports = [with(true), with(false)];
        let report = reports[usize::from(!opts.align_clocks)].clone();
        Self {
            paths,
            hashes,
            opts,
            report,
            error: None,
            reports,
            cursor: 0,
            editing: None,
            info,
        }
    }

    /// The options the merge opens with.
    pub fn options(&self) -> MergeOptions {
        self.opts.clone()
    }

    /// Number of captures.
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

    /// Messages in the merged view.
    pub fn total(&self) -> usize {
        let all: usize = self.report.per_source.iter().sum();
        all - self.dropped()
    }

    /// Duplicates removed from the view: none when dropping is off.
    fn dropped(&self) -> usize {
        match self.opts.drop_duplicates {
            true => self.report.duplicates,
            false => 0,
        }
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

    /// Applies one key press.
    pub fn key(&mut self, key: KeyEvent) -> MergeOutcome {
        self.error = None;
        if self.editing.is_some() {
            self.edit_key(key);
            return MergeOutcome::Stay;
        }
        match key.code {
            KeyCode::Esc => MergeOutcome::Back,
            KeyCode::Enter => MergeOutcome::Open,
            KeyCode::Char('e') => {
                self.start_edit();
                MergeOutcome::Stay
            }
            KeyCode::Char(' ') => {
                self.toggle();
                MergeOutcome::Stay
            }
            _ => {
                let rows = self.count() + 2;
                move_cursor(&mut self.cursor, rows, key);
                MergeOutcome::Stay
            }
        }
    }

    /// Starts typing the host of the capture under the cursor.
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

    /// Stores the typed host for the capture under the cursor.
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
            _ => return,
        }
        self.report = self.reports[usize::from(!self.opts.align_clocks)].clone();
    }
}

/// The widest of `texts` in cells, at least `min`, at most `max`.
pub(super) fn column_width<'a>(
    texts: impl Iterator<Item = &'a str>,
    min: usize,
    max: usize,
) -> usize {
    texts
        .map(|t| t.chars().count())
        .fold(min, usize::max)
        .min(max)
}

/// Shortens `text` to `width` cells, ending in an ellipsis when cut.
pub(super) fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}\u{2026}")
}

/// A section heading.
pub(super) fn heading_line(title: &str) -> Line<'static> {
    Line::styled(
        format!("{NO_CURSOR}{title}"),
        Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
    )
}

/// A muted line indented under a row.
pub(super) fn note_line(text: String) -> Line<'static> {
    Line::styled(
        format!("{NO_CURSOR}    {text}"),
        Style::new().fg(theme::MUTED),
    )
}

/// The style of a row: the cursor style on the selected one.
pub(super) fn row_style(selected: bool) -> Style {
    match selected {
        true => theme::cursor_style(),
        false => Style::new(),
    }
}

/// The pointer drawn before a row.
pub(super) fn pointer(selected: bool) -> &'static str {
    match selected {
        true => CURSOR_GLYPH,
        false => NO_CURSOR,
    }
}

/// Column widths of the capture table.
struct Widths {
    /// Capture file name column.
    capture: usize,
    /// Captured-on column.
    host: usize,
    /// Packet count column.
    packets: usize,
}

/// Widths that fit every row of `form`.
fn widths(form: &MergeForm) -> Widths {
    let packets: Vec<String> = form.report.per_source.iter().map(|n| grouped(*n)).collect();
    Widths {
        capture: column_width(
            form.info.iter().map(|i| i.file.as_str()),
            "capture".len(),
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
            "{NO_CURSOR}{:<cw$}{gap}{:<hw$}{gap}{:>pw$}{gap}{:<10}{gap}clock offset",
            "capture",
            "captured on",
            "packets",
            "time (UTC)",
            cw = w.capture,
            hw = w.host,
            pw = w.packets,
        ),
        Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
    )
}

/// The host cell of row `at`: the input while it is being edited.
fn host_cell(form: &MergeForm, at: usize, width: usize) -> String {
    match (&form.editing, form.cursor == at) {
        (Some(input), true) => format!("{input}{INPUT_CURSOR}"),
        _ => clip(&form.opts.captured_on[at], width),
    }
}

/// One table row.
fn source_line(form: &MergeForm, at: usize, w: &Widths) -> Line<'static> {
    let selected = form.cursor == at;
    let gap = " ".repeat(COLUMN_GAP);
    let time = form.info[at]
        .first_ts
        .map_or(NO_TIME.to_string(), clock_time);
    let offset = offset_text(
        at,
        form.report.offsets_ms.get(at).copied().flatten(),
        form.opts.align_clocks,
    );
    let text = format!(
        "{}{:<cw$}{gap}{:<hw$}{gap}{:>pw$}{gap}{time:<10}{gap}{offset}",
        pointer(selected),
        clip(&form.info[at].file, w.capture),
        host_cell(form, at, w.host),
        grouped(form.report.per_source[at]),
        cw = w.capture,
        hw = w.host,
        pw = w.packets,
    );
    Line::styled(text, row_style(selected))
}

/// The lines of the local addresses section, one per capture.
fn local_lines(form: &MergeForm) -> Vec<Line<'static>> {
    let mut lines = vec![heading_line(LOCAL_HEADING)];
    for (info, host) in form.info.iter().zip(&form.opts.captured_on) {
        let target = match host.is_empty() {
            true => "no host".to_string(),
            false => host.clone(),
        };
        lines.push(note_line(format!(
            "{LOOPBACK_ADDRESSES} in {} \u{2192} {target}",
            info.file
        )));
    }
    lines
}

/// One toggle row.
pub(super) fn toggle_line(selected: bool, on: bool, label: &str) -> Line<'static> {
    let mark = if on { "[x]" } else { "[ ]" };
    Line::styled(
        format!("{}{mark} {label}", pointer(selected)),
        row_style(selected),
    )
}

/// The lines of the duplicates section.
fn duplicate_lines(form: &MergeForm) -> Vec<Line<'static>> {
    vec![
        heading_line(DUPLICATES_HEADING),
        toggle_line(
            form.cursor == form.drop_row(),
            form.opts.drop_duplicates,
            "drop packets seen in both captures",
        ),
        note_line(format!(
            "same bytes between the same addresses within {} ms; found {} duplicates",
            form.opts.window_ms, form.report.duplicates
        )),
        toggle_line(
            form.cursor == form.align_row(),
            form.opts.align_clocks,
            "align clocks using the duplicates",
        ),
        note_line("shifts each capture by the median gap of the shared packets".to_string()),
    ]
}

/// The popup body, one line per row.
fn content_lines(form: &MergeForm) -> Vec<Line<'static>> {
    let w = widths(form);
    let mut lines = vec![header_line(&w)];
    lines.extend((0..form.count()).map(|at| source_line(form, at, &w)));
    lines.push(Line::default());
    lines.extend(local_lines(form));
    lines.push(Line::default());
    lines.extend(duplicate_lines(form));
    lines.push(Line::default());
    lines.push(heading_line(RESULT_HEADING));
    lines.push(Line::raw(format!("{NO_CURSOR}{}", form.result_line())));
    if let Some(error) = &form.error {
        lines.push(Line::default());
        lines.push(Line::styled(
            format!("{NO_CURSOR}{error}"),
            Style::new().fg(theme::ERROR),
        ));
    }
    lines
}

/// Draws the popup for `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &MergeForm) {
    let lines = content_lines(form);
    let wanted = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let height = wanted
        .saturating_add(KEY_LINE_ROWS + BORDER_CELLS)
        .min(area.height);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, MERGE_KEYS);
}

/// Draws the Merge popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.merge_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Payload, Stats};
    use crate::net::Transport;
    use crate::sip;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;
    use std::net::IpAddr;

    fn msg(source: u16, ts: f64, cseq: u32, src: &str) -> Message {
        let text = format!("OPTIONS sip:x SIP/2.0\r\nCall-ID: c1\r\nCSeq: {cseq} OPTIONS\r\n\r\n");
        Message {
            id: 0,
            ts,
            src: src.parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.into_bytes(),
            source,
            capture_point: source,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
        }
    }

    fn decoded(messages: Vec<Message>, hosts: &[(&str, &str)]) -> Decoded {
        Decoded {
            messages,
            stats: Stats::default(),
            hosts: hosts
                .iter()
                .map(|(ip, name)| (ip.parse::<IpAddr>().unwrap(), name.to_string()))
                .collect(),
        }
    }

    /// Two captures sharing one packet; the second also has its own.
    fn form() -> MergeForm {
        let a = decoded(vec![msg(0, 1000.000, 1, "10.0.0.1:5060")], &[]);
        let b = decoded(
            vec![
                msg(1, 1000.010, 1, "10.0.0.1:5060"),
                msg(1, 1002.000, 2, "10.0.0.1:5060"),
            ],
            &[],
        );
        MergeForm::new(
            vec!["/c/relay.pcapng".into(), "/c/svc-0.pcapng".into()],
            vec!["ha".into(), "hb".into()],
            vec![a, b],
        )
    }

    fn press(form: &mut MergeForm, code: KeyCode) -> MergeOutcome {
        form.key(KeyEvent::from(code))
    }

    #[test]
    fn hosts_are_guessed_from_the_file_stem() {
        let f = form();
        assert_eq!(f.opts.captured_on, vec!["relay", "svc-0"]);
    }

    #[test]
    fn a_generic_stem_falls_back_to_the_most_frequent_dns_name() {
        let messages = vec![
            msg(0, 1.0, 1, "10.0.0.7:5060"),
            msg(0, 2.0, 2, "10.0.0.8:5060"),
            msg(0, 3.0, 3, "10.0.0.8:5060"),
        ];
        let hosts: HostNames = [
            ("10.0.0.7".parse().unwrap(), "ingress".to_string()),
            ("10.0.0.8".parse().unwrap(), "relay".to_string()),
        ]
        .into();
        for stem in ["capture", "trace", "12345", "Capture-01"] {
            let path = PathBuf::from(format!("/c/{stem}.pcap"));
            assert_eq!(guess_host(&path, &messages, &hosts), "relay", "{stem}");
        }
        let path = PathBuf::from("/c/capture.pcap");
        assert_eq!(guess_host(&path, &messages, &HostNames::new()), "capture");
    }

    #[test]
    fn a_named_stem_is_kept_even_with_dns_names() {
        let messages = vec![msg(0, 1.0, 1, "10.0.0.7:5060")];
        let hosts: HostNames = [("10.0.0.7".parse().unwrap(), "ingress".to_string())].into();
        let path = PathBuf::from("/c/relay.pcapng");
        assert_eq!(guess_host(&path, &messages, &hosts), "relay");
    }

    #[test]
    fn the_dry_run_fills_counts_offsets_and_duplicates() {
        let f = form();
        assert_eq!(f.report.per_source, vec![1, 2]);
        assert_eq!(f.report.duplicates, 1);
        assert_eq!(f.report.offsets_ms[0], Some(0));
        assert!(f.report.offsets_ms[1].is_some());
        assert_eq!(f.reports[0], f.report);
        assert_eq!(f.reports[0].duplicates, f.reports[1].duplicates);
        assert_eq!(
            f.result_line(),
            "2 packets in one view \u{b7} 1 + 2 \u{2212} 1 duplicates"
        );
    }

    #[test]
    fn the_form_keeps_counts_but_no_decoded_message() {
        let f = form();
        let shown = format!("{f:?}");
        assert!(!shown.contains("payload"), "{shown}");
        assert_eq!(f.count(), 2);
        assert_eq!(f.report.per_source, vec![1, 2]);
        assert_eq!(f.info[1].first_ts, Some(1000.010));
    }

    #[test]
    fn e_edits_the_host_of_the_row_and_enter_keeps_it() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char('e'));
        assert_eq!(f.editing.as_deref(), Some("svc-0"));
        f.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in "svc-1".chars() {
            press(&mut f, KeyCode::Char(c));
        }
        press(&mut f, KeyCode::Backspace);
        press(&mut f, KeyCode::Char('2'));
        assert_eq!(press(&mut f, KeyCode::Enter), MergeOutcome::Stay);
        assert_eq!(f.editing, None);
        assert_eq!(f.opts.captured_on, vec!["relay", "svc-2"]);
    }

    #[test]
    fn esc_while_editing_cancels_the_edit_only() {
        let mut f = form();
        press(&mut f, KeyCode::Char('e'));
        press(&mut f, KeyCode::Char('x'));
        assert_eq!(press(&mut f, KeyCode::Esc), MergeOutcome::Stay);
        assert_eq!(f.editing, None);
        assert_eq!(f.opts.captured_on[0], "relay");
    }

    #[test]
    fn e_on_a_toggle_row_does_nothing() {
        let mut f = form();
        press(&mut f, KeyCode::End);
        press(&mut f, KeyCode::Char('e'));
        assert_eq!(f.editing, None);
    }

    #[test]
    fn toggles_update_the_result_line() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Down);
        assert_eq!(f.cursor, f.drop_row());
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.opts.drop_duplicates);
        assert_eq!(
            f.result_line(),
            "3 packets in one view \u{b7} 1 + 2 \u{2212} 0 duplicates"
        );
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.opts.align_clocks);
        press(&mut f, KeyCode::Up);
        press(&mut f, KeyCode::Char(' '));
        assert!(f.opts.drop_duplicates);
        assert_eq!(f.total(), 2);
    }

    #[test]
    fn space_on_a_capture_row_changes_nothing() {
        let mut f = form();
        press(&mut f, KeyCode::Char(' '));
        assert!(f.opts.drop_duplicates && f.opts.align_clocks);
    }

    #[test]
    fn enter_opens_and_esc_goes_back() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Enter), MergeOutcome::Open);
        assert_eq!(press(&mut f, KeyCode::Esc), MergeOutcome::Back);
    }

    #[test]
    fn offset_texts_say_whether_they_apply() {
        assert_eq!(offset_text(0, Some(0), true), "0 ms");
        assert_eq!(offset_text(0, Some(0), false), "0 ms");
        assert_eq!(offset_text(1, Some(-10), true), "-10 ms (estimated)");
        assert_eq!(offset_text(1, Some(12), true), "+12 ms (estimated)");
        assert_eq!(offset_text(1, Some(12), false), "+12 ms (not applied)");
        assert_eq!(offset_text(1, None, true), "0 ms (no shared packets)");
        assert_eq!(offset_text(1, None, false), "0 ms (no shared packets)");
    }

    #[test]
    fn toggling_align_swaps_the_cached_report_and_the_offset_text() {
        let mut f = form();
        let on = f.report.clone();
        press(&mut f, KeyCode::End);
        press(&mut f, KeyCode::Char(' '));
        assert!(!f.opts.align_clocks);
        assert_eq!(f.report, f.reports[1]);
        assert_eq!(f.report.offsets_ms, on.offsets_ms);
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        let shown = text(terminal.backend().buffer());
        assert!(shown.contains("(not applied)"), "{shown}");
        assert!(shown.contains("time (UTC)"), "{shown}");
    }

    #[test]
    fn an_error_shows_in_red_and_clears_on_the_next_key() {
        let mut f = form();
        f.error = Some("b.pcap changed on disk".to_string());
        let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        let buf = terminal.backend().buffer();
        assert!(text(buf).contains("b.pcap changed on disk"));
        let red = buf
            .content
            .iter()
            .any(|c| c.fg == theme::ERROR && c.symbol() == "c");
        assert!(red);
        press(&mut f, KeyCode::Down);
        assert_eq!(f.error, None);
    }

    #[test]
    fn groups_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn clock_time_is_utc_of_day() {
        assert_eq!(clock_time(3_661.9), "01:01:01");
        assert_eq!(clock_time(86_400.0 + 5.0), "00:00:05");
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
    fn render_shows_table_sections_result_and_keys() {
        let f = form();
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        let shown = text(terminal.backend().buffer());
        assert!(shown.contains("(estimated)"), "{shown}");
        for needle in [
            "Open \u{203a} Merge captures",
            "capture",
            "captured on",
            "packets",
            "clock offset",
            "relay.pcapng",
            "svc-0",
            "Local addresses stay apart",
            "127.0.0.1, ::1 in relay.pcapng \u{2192} relay",
            "[x] drop packets seen in both captures",
            "found 1 duplicates",
            "[x] align clocks using the duplicates",
            "2 packets in one view \u{b7} 1 + 2 \u{2212} 1 duplicates",
            "move",
            "edit host",
            "toggle",
            "merge",
            "back to picker",
        ] {
            assert!(shown.contains(needle), "{needle:?} missing in\n{shown}");
        }
    }

    #[test]
    fn render_shows_the_input_line_while_editing() {
        let mut f = form();
        press(&mut f, KeyCode::Char('e'));
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        assert!(text(terminal.backend().buffer()).contains("relay\u{258f}"));
    }

    #[test]
    fn the_whole_key_line_fits_an_80_column_terminal() {
        let f = form();
        let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
        terminal.draw(|fr| draw_form(fr, fr.area(), &f)).unwrap();
        assert!(text(terminal.backend().buffer()).contains("esc back to picker"));
    }
}
