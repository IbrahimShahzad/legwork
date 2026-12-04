//! The Show messages popup: which SIP methods and responses, Diameter
//! commands and DNS answers the ladder shows.

use std::collections::{BTreeMap, BTreeSet};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::{printable, theme};
use crate::app::{move_cursor, App};
use crate::filter::{MessageFilter, DIAMETER_GROUPS, SIP_METHODS};
use crate::model::{Message, Payload};
use crate::sip::StartLine;

/// Title of the popup.
const TITLE: &str = "Show messages";

/// Width of the popup, borders included: two columns and the gap, wide
/// enough for the whole key line.
const POPUP_WIDTH: u16 = 94;

/// Columns between the SIP and the Diameter column.
const COLUMN_GAP: u16 = 2;

/// Cells the two borders take across the popup, in width or in height.
const BORDER_CELLS: u16 = 2;

/// Heading of the SIP column.
const SIP_HEADING: &str = "SIP";

/// Heading of the DNS row.
const OTHER_HEADING: &str = "Other";

/// Label of the DNS row.
const DNS_LABEL: &str = "DNS (NAPTR, SRV, A, AAAA)";

/// Drawn before the cursor row.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Drawn before a folded row with children.
const FOLDED_GLYPH: &str = "\u{25b8} ";

/// Drawn before an unfolded row with children.
const UNFOLDED_GLYPH: &str = "\u{25be} ";

/// Takes the place of the fold glyph on a top-level row without children.
const NO_FOLD: &str = "  ";

/// Cells kept free after the count, before the column's edge.
const RIGHT_MARGIN: usize = 1;

/// Indent of a child row under its parent.
const CHILD_INDENT: &str = "    ";

/// The blinking text cursor after the search being typed.
const TEXT_CURSOR: &str = "_";

/// What the boxes and greys mean, shown muted under the columns.
const LEGEND: &str =
    "[x] shown \u{b7} [ ] hidden \u{b7} [~] some responses hidden \u{b7} grey: not in this capture";

/// The popup's key line.
const HINTS: [Hint; 7] = [
    hint("space", "toggle"),
    hint("l \u{2192}", "expand"),
    hint("h \u{2190}", "collapse"),
    hint("/", "search"),
    hint("a", "show all"),
    hint("enter", "apply"),
    hint("esc", "cancel"),
];

/// How many decoded messages there are of each kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageCounts {
    /// SIP requests by method, upper case.
    pub requests: BTreeMap<String, usize>,
    /// SIP responses by CSeq method and status code: the reason phrase of
    /// the first one seen and how many there are.
    pub responses: BTreeMap<(String, u16), (String, usize)>,
    /// Diameter requests by command code.
    pub commands: BTreeMap<u32, usize>,
    /// Diameter answers by command code and result code.
    pub answers: BTreeMap<(u32, Option<u64>), usize>,
    /// DNS messages, queries and responses.
    pub dns: usize,
    /// Every decoded message.
    pub total: usize,
}

impl MessageCounts {
    /// Counts `messages` by kind.
    pub fn from_messages(messages: &[Message]) -> Self {
        let mut counts = Self {
            total: messages.len(),
            ..Self::default()
        };
        for m in messages {
            counts.add(m);
        }
        counts
    }

    /// Counts one message.
    fn add(&mut self, m: &Message) {
        match &m.payload {
            Payload::Diameter(d) if d.is_request() => {
                *self.commands.entry(d.command_code).or_default() += 1;
            }
            Payload::Diameter(d) => {
                *self
                    .answers
                    .entry((d.command_code, d.result_code()))
                    .or_default() += 1;
            }
            Payload::Sip(s) => match &s.start {
                StartLine::Request { method, .. } => {
                    *self
                        .requests
                        .entry(method.to_ascii_uppercase())
                        .or_default() += 1;
                }
                StartLine::Response { code, reason } => {
                    let key = (cseq_method(s.header("CSeq")), *code);
                    let entry = self
                        .responses
                        .entry(key)
                        .or_insert_with(|| (reason.clone(), 0));
                    entry.1 += 1;
                }
            },
            Payload::Dns(_) => self.dns += 1,
        }
    }

    /// Requests of `method` plus all their responses.
    fn method_total(&self, method: &str) -> usize {
        let responses: usize = self
            .responses
            .iter()
            .filter(|((m, _), _)| m == method)
            .map(|(_, (_, n))| n)
            .sum();
        self.requests.get(method).copied().unwrap_or(0) + responses
    }

    /// Requests of `code` plus all their answers.
    fn command_total(&self, code: u32) -> usize {
        let answers: usize = self
            .answers
            .iter()
            .filter(|((c, _), _)| *c == code)
            .map(|(_, n)| n)
            .sum();
        self.commands.get(&code).copied().unwrap_or(0) + answers
    }

    /// How many messages `filter` can show or hide: every counted message,
    /// less the DNS messages while DNS is off.
    fn shown_total(&self, filter: &MessageFilter) -> usize {
        match filter.show_dns {
            true => self.total,
            false => self.total.saturating_sub(self.dns),
        }
    }

    /// How many of the counted messages `filter` hides. DNS messages are
    /// left out: while DNS is off they are not counted at all, see
    /// [`MessageCounts::shown_total`].
    fn hidden_by(&self, filter: &MessageFilter) -> usize {
        let methods: usize = filter
            .hidden_methods
            .iter()
            .map(|m| self.method_total(m))
            .sum();
        let responses: usize = filter
            .hidden_responses
            .iter()
            .filter(|(m, _)| !filter.hidden_methods.contains(m))
            .filter_map(|key| self.responses.get(key))
            .map(|(_, n)| n)
            .sum();
        let commands: usize = filter
            .hidden_commands
            .iter()
            .map(|c| self.command_total(*c))
            .sum();
        methods + responses + commands
    }
}

/// The method of a CSeq header value (`2 REGISTER`), upper case; empty when
/// the header is missing or malformed.
fn cseq_method(cseq: Option<&str>) -> String {
    cseq.and_then(|v| v.split_whitespace().nth(1))
        .map(str::to_ascii_uppercase)
        .unwrap_or_default()
}

/// One row the cursor can rest on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entry {
    /// A SIP method with its requests and responses.
    Method(String),
    /// The requests of a SIP method. They cannot be hidden on their own, so
    /// toggling them toggles the method.
    Request(String),
    /// The responses of a SIP method with one status code.
    Response(String, u16),
    /// DNS answers.
    Dns,
    /// A Diameter command with its requests and answers.
    Command(u32),
    /// The requests of a Diameter command; toggling toggles the command.
    CommandRequest(u32),
    /// The answers of a Diameter command with one result code; toggling
    /// toggles the command.
    Answer(u32, Option<u64>),
}

impl Entry {
    /// The row this one is listed under, if it is a child.
    fn parent(&self) -> Option<Entry> {
        match self {
            Entry::Request(m) | Entry::Response(m, _) => Some(Entry::Method(m.clone())),
            Entry::CommandRequest(c) | Entry::Answer(c, _) => Some(Entry::Command(*c)),
            Entry::Method(_) | Entry::Dns | Entry::Command(_) => None,
        }
    }

    /// Whether the row unfolds into children.
    fn has_children(&self) -> bool {
        matches!(self, Entry::Method(_) | Entry::Command(_))
    }
}

/// The box drawn before a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// `[x]`: shown.
    Shown,
    /// `[ ]`: hidden.
    Hidden,
    /// `[~]`: the method shows but some of its responses are hidden.
    Some,
}

impl Mark {
    /// The box as drawn.
    fn glyph(self) -> &'static str {
        match self {
            Mark::Shown => "[x]",
            Mark::Hidden => "[ ]",
            Mark::Some => "[~]",
        }
    }
}

/// One line of a column.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Row {
    /// A section title such as `SIP` or `Diameter`; the cursor skips it.
    Heading(&'static str),
    /// An empty line between sections; the cursor skips it.
    Blank,
    /// A row the cursor can rest on.
    Entry(Entry),
}

/// What a key did to the popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOutcome {
    /// Keep the popup open.
    Stay,
    /// Apply the draft and close.
    Apply,
    /// Drop the draft and close.
    Cancel,
}

/// The Show messages popup state: an editable copy of the message filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterForm {
    /// The filter as edited; applied on enter.
    pub draft: MessageFilter,
    /// Messages of each kind in the open capture.
    pub counts: MessageCounts,
    /// Rows unfolded with `→`.
    pub expanded: BTreeSet<Entry>,
    /// Index into [`FilterForm::entries`].
    pub cursor: usize,
    /// Text the rows are narrowed to; empty shows every row.
    pub search: String,
    /// Whether keys are typed into `search`.
    pub searching: bool,
    /// Whether the popup was opened from the Settings menu, and returns there.
    pub from_settings: bool,
}

impl FilterForm {
    /// A popup on `draft`, cursor on the first method, everything folded.
    pub fn new(draft: MessageFilter, counts: MessageCounts, from_settings: bool) -> Self {
        Self {
            draft,
            counts,
            expanded: BTreeSet::new(),
            cursor: 0,
            search: String::new(),
            searching: false,
            from_settings,
        }
    }

    /// The status codes listed under `method`: those seen and those hidden.
    fn response_codes(&self, method: &str) -> BTreeSet<u16> {
        let seen = self.counts.responses.keys().filter(|(m, _)| m == method);
        let hidden = self
            .draft
            .hidden_responses
            .iter()
            .filter(|(m, _)| m == method);
        seen.chain(hidden).map(|(_, code)| *code).collect()
    }

    /// The children of `entry`, in display order.
    fn children(&self, entry: &Entry) -> Vec<Entry> {
        match entry {
            Entry::Method(m) => std::iter::once(Entry::Request(m.clone()))
                .chain(
                    self.response_codes(m)
                        .into_iter()
                        .map(|code| Entry::Response(m.clone(), code)),
                )
                .collect(),
            Entry::Command(c) => std::iter::once(Entry::CommandRequest(*c))
                .chain(
                    self.counts
                        .answers
                        .keys()
                        .filter(|(code, _)| code == c)
                        .map(|(_, result)| Entry::Answer(*c, *result)),
                )
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The text of `entry`'s row, such as `INVITE`, `100 Trying`, `CCA 2001`.
    pub fn label(&self, entry: &Entry) -> String {
        match entry {
            Entry::Method(m) | Entry::Request(m) => m.clone(),
            Entry::Response(m, code) => match self.counts.responses.get(&(m.clone(), *code)) {
                Some((reason, _)) if !reason.is_empty() => format!("{code} {reason}"),
                _ => code.to_string(),
            },
            Entry::Dns => DNS_LABEL.to_string(),
            Entry::Command(c) => command_pair(*c).to_string(),
            Entry::CommandRequest(c) => command_half(*c, false).to_string(),
            Entry::Answer(c, Some(result)) => format!("{} {result}", command_half(*c, true)),
            Entry::Answer(c, None) => command_half(*c, true).to_string(),
        }
    }

    /// How many messages of the capture `entry` covers.
    pub fn count(&self, entry: &Entry) -> usize {
        let c = &self.counts;
        match entry {
            Entry::Method(m) => c.method_total(m),
            Entry::Request(m) => c.requests.get(m).copied().unwrap_or(0),
            Entry::Response(m, code) => c.responses.get(&(m.clone(), *code)).map_or(0, |r| r.1),
            Entry::Dns => c.dns,
            Entry::Command(code) => c.command_total(*code),
            Entry::CommandRequest(code) => c.commands.get(code).copied().unwrap_or(0),
            Entry::Answer(code, result) => c.answers.get(&(*code, *result)).copied().unwrap_or(0),
        }
    }

    /// The box of `entry` under the draft.
    pub fn mark(&self, entry: &Entry) -> Mark {
        let f = &self.draft;
        let shown = |hidden: bool| if hidden { Mark::Hidden } else { Mark::Shown };
        match entry {
            Entry::Method(m) if f.hidden_methods.contains(m) => Mark::Hidden,
            Entry::Method(m) if f.hidden_responses.iter().any(|(rm, _)| rm == m) => Mark::Some,
            Entry::Method(_) => Mark::Shown,
            Entry::Request(m) => shown(f.hidden_methods.contains(m)),
            Entry::Response(m, code) => shown(
                f.hidden_methods.contains(m) || f.hidden_responses.contains(&(m.clone(), *code)),
            ),
            Entry::Dns => shown(!f.show_dns),
            Entry::Command(c) | Entry::CommandRequest(c) | Entry::Answer(c, _) => {
                shown(f.hidden_commands.contains(c))
            }
        }
    }

    /// Whether `entry`'s label contains the search text, ignoring case.
    fn matches(&self, entry: &Entry) -> bool {
        let query = self.search.to_lowercase();
        self.label(entry).to_lowercase().contains(&query)
    }

    /// `parent` and the children shown under it, or nothing when the search
    /// leaves none of them. A matching parent unfolds only when expanded; a
    /// parent that does not match shows the children that do.
    fn family(&self, parent: Entry) -> Vec<Entry> {
        let expanded = self.expanded.contains(&parent);
        let children = self.children(&parent);
        if self.search.is_empty() || self.matches(&parent) {
            let mut rows = vec![parent];
            if expanded {
                rows.extend(children);
            }
            return rows;
        }
        let matching: Vec<Entry> = children.into_iter().filter(|c| self.matches(c)).collect();
        if matching.is_empty() {
            return Vec::new();
        }
        std::iter::once(parent).chain(matching).collect()
    }

    /// The left column: SIP methods, then the DNS row.
    fn sip_rows(&self) -> Vec<Row> {
        let methods: Vec<Entry> = SIP_METHODS
            .iter()
            .flat_map(|m| self.family(Entry::Method((*m).to_string())))
            .collect();
        let mut rows = Vec::new();
        push_section(&mut rows, SIP_HEADING, methods);
        let dns = if self.matches(&Entry::Dns) {
            vec![Entry::Dns]
        } else {
            Vec::new()
        };
        push_section(&mut rows, OTHER_HEADING, dns);
        rows
    }

    /// The right column: one section per Diameter interface.
    fn diameter_rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for (title, commands) in DIAMETER_GROUPS {
            let entries: Vec<Entry> = commands
                .iter()
                .flat_map(|(code, _)| self.family(Entry::Command(*code)))
                .collect();
            push_section(&mut rows, title, entries);
        }
        rows
    }

    /// Every row the cursor can rest on: the SIP column, then the Diameter
    /// column.
    pub fn entries(&self) -> Vec<Entry> {
        self.sip_rows()
            .into_iter()
            .chain(self.diameter_rows())
            .filter_map(|row| match row {
                Row::Entry(e) => Some(e),
                _ => None,
            })
            .collect()
    }

    /// The entry under the cursor.
    fn current(&self) -> Option<Entry> {
        self.entries().into_iter().nth(self.cursor)
    }

    /// Puts the cursor on `entry`, or keeps it inside the list.
    fn settle_cursor(&mut self, entry: Option<&Entry>) {
        let entries = self.entries();
        if let Some(at) = entry.and_then(|e| entries.iter().position(|x| x == e)) {
            self.cursor = at;
            return;
        }
        self.cursor = self.cursor.min(entries.len().saturating_sub(1));
    }

    /// Flips `entry` in the draft.
    fn toggle(&mut self, entry: &Entry) {
        match entry {
            Entry::Method(m) | Entry::Request(m) => self.toggle_method(m),
            Entry::Response(m, code) => self.toggle_response(m, *code),
            Entry::Dns => self.draft.show_dns = !self.draft.show_dns,
            Entry::Command(c) | Entry::CommandRequest(c) | Entry::Answer(c, _) => {
                if !self.draft.hidden_commands.remove(c) {
                    self.draft.hidden_commands.insert(*c);
                }
            }
        }
    }

    /// Hides a shown or partly shown method, or shows a hidden one; either
    /// way every response of it follows.
    fn toggle_method(&mut self, method: &str) {
        let hide = !self.draft.hidden_methods.contains(method);
        self.draft.hidden_responses.retain(|(m, _)| m != method);
        if hide {
            self.draft.hidden_methods.insert(method.to_string());
        } else {
            self.draft.hidden_methods.remove(method);
        }
    }

    /// Flips one response. On a hidden method it shows the method with
    /// only this response, so the other responses stay hidden.
    fn toggle_response(&mut self, method: &str, code: u16) {
        let codes = self.response_codes(method);
        if self.draft.hidden_methods.remove(method) {
            let others = codes.into_iter().filter(|c| *c != code);
            self.draft
                .hidden_responses
                .extend(others.map(|c| (method.to_string(), c)));
            return;
        }
        let key = (method.to_string(), code);
        if !self.draft.hidden_responses.remove(&key) {
            self.draft.hidden_responses.insert(key);
        }
    }

    /// Shows every message kind, DNS included.
    fn show_all(&mut self) {
        self.draft.hidden_methods.clear();
        self.draft.hidden_responses.clear();
        self.draft.hidden_commands.clear();
        self.draft.show_dns = true;
    }

    /// Unfolds the cursor row when it has children.
    fn expand(&mut self) {
        if let Some(entry) = self.current().filter(Entry::has_children) {
            self.expanded.insert(entry);
        }
    }

    /// Folds the cursor row, or the row it is listed under, and moves the
    /// cursor onto the folded row.
    fn collapse(&mut self) {
        let Some(entry) = self.current() else {
            return;
        };
        let parent = entry.parent().unwrap_or(entry);
        self.expanded.remove(&parent);
        self.settle_cursor(Some(&parent));
    }

    /// Applies one key: see the popup's key line. While searching,
    /// characters are typed into the search, enter keeps it and esc clears
    /// it.
    pub fn key(&mut self, key: KeyEvent) -> FilterOutcome {
        let len = self.entries().len();
        if move_cursor(&mut self.cursor, len, key) {
            return FilterOutcome::Stay;
        }
        if self.searching {
            self.search_key(key);
            return FilterOutcome::Stay;
        }
        match key.code {
            KeyCode::Char(' ') => {
                if let Some(entry) = self.current() {
                    self.toggle(&entry);
                }
            }
            KeyCode::Right => self.expand(),
            KeyCode::Left => self.collapse(),
            KeyCode::Char('/') => self.searching = true,
            KeyCode::Char('a') => self.show_all(),
            KeyCode::Enter => return FilterOutcome::Apply,
            KeyCode::Esc => return FilterOutcome::Cancel,
            _ => {}
        }
        FilterOutcome::Stay
    }

    /// A key while the search is typed.
    fn search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char(_) if key.modifiers.contains(KeyModifiers::CONTROL) => return,
            KeyCode::Char(c) => self.search.push(c),
            KeyCode::Backspace => {
                self.search.pop();
            }
            KeyCode::Enter => {
                self.searching = false;
                return;
            }
            KeyCode::Esc => {
                self.search.clear();
                self.searching = false;
            }
            _ => return,
        }
        self.cursor = 0;
    }

    /// `hiding <n> of <m> messages: <names>`, the names left out when
    /// nothing is hidden.
    pub fn summary(&self) -> String {
        let hidden = self.counts.hidden_by(&self.draft);
        let total = self.counts.shown_total(&self.draft);
        let head = format!("hiding {hidden} of {total} messages");
        match self.draft.summary().strip_suffix(" hidden") {
            Some(names) => format!("{head}: {names}"),
            None => head,
        }
    }
}

/// Appends a heading and its `entries`, after a blank line when the column
/// already has rows; nothing when `entries` is empty.
fn push_section(rows: &mut Vec<Row>, heading: &'static str, entries: Vec<Entry>) {
    if entries.is_empty() {
        return;
    }
    if !rows.is_empty() {
        rows.push(Row::Blank);
    }
    rows.push(Row::Heading(heading));
    rows.extend(entries.into_iter().map(Row::Entry));
}

/// `CCR/CCA` for a known command code, `Cmd <code>` otherwise.
fn command_pair(code: u32) -> String {
    DIAMETER_GROUPS
        .iter()
        .flat_map(|(_, commands)| commands.iter())
        .find(|(c, _)| *c == code)
        .map_or_else(|| format!("Cmd {code}"), |(_, name)| (*name).to_string())
}

/// The request (`CCR`) or answer (`CCA`) half of a command's name.
fn command_half(code: u32, answer: bool) -> String {
    let pair = command_pair(code);
    match pair.split_once('/') {
        Some((request, answer_name)) => if answer { answer_name } else { request }.to_string(),
        None => pair,
    }
}

/// Converts a count to rows, saturating.
fn rows(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// One drawn line of a column, `width` cells wide.
fn row_line(form: &FilterForm, row: &Row, cursor: Option<&Entry>, width: usize) -> Line<'static> {
    let entry = match row {
        Row::Blank => return Line::default(),
        Row::Heading(title) => {
            return Line::styled(
                format!("  {title}"),
                Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
            )
        }
        Row::Entry(entry) => entry,
    };
    let selected = cursor == Some(entry);
    let count = form.count(entry);
    let pointer = if selected { CURSOR_GLYPH } else { "  " };
    let indent = if entry.parent().is_some() {
        CHILD_INDENT
    } else {
        ""
    };
    let fold = match entry.has_children() {
        true if form.expanded.contains(entry) => UNFOLDED_GLYPH,
        true => FOLDED_GLYPH,
        // A top-level row without children keeps its box under the others.
        false if indent.is_empty() => NO_FOLD,
        false => "",
    };
    let text = format!(
        "{pointer}{indent}{fold}{} {}",
        form.mark(entry).glyph(),
        printable(&form.label(entry))
    );
    let count_text = count.to_string();
    let used = text.chars().count() + count_text.len();
    let pad = width.saturating_sub(used + RIGHT_MARGIN).max(1);
    let (text_style, count_style) = match (selected, count) {
        (true, _) => (theme::cursor_style(), theme::cursor_style()),
        (false, 0) => (Style::new().fg(theme::FAINT), Style::new().fg(theme::FAINT)),
        (false, _) => (Style::new(), Style::new().fg(theme::MUTED)),
    };
    Line::from(vec![
        Span::styled(text, text_style),
        Span::raw(" ".repeat(pad)),
        Span::styled(count_text, count_style),
    ])
}

/// Draws one column into `area`, scrolled so the cursor row shows.
fn draw_column(frame: &mut Frame, area: Rect, form: &FilterForm, column: &[Row]) {
    let cursor = form.current();
    let width = usize::from(area.width);
    let at = column
        .iter()
        .position(|r| matches!((r, cursor.as_ref()), (Row::Entry(e), Some(c)) if e == c));
    let first = at.map_or(0, |i| (i + 1).saturating_sub(usize::from(area.height)));
    let lines: Vec<Line> = column
        .iter()
        .skip(first)
        .take(usize::from(area.height))
        .map(|row| row_line(form, row, cursor.as_ref(), width))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

/// The lines under the columns, above the key line: the search, the
/// summary and the legend, after a blank line.
fn footer_lines(form: &FilterForm) -> Vec<Line<'static>> {
    let muted = Style::new().fg(theme::MUTED);
    let mut lines = vec![Line::default()];
    if form.searching || !form.search.is_empty() {
        let mut spans = vec![
            Span::styled("/ ", Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(form.search.clone()),
        ];
        if form.searching {
            spans.push(Span::styled(
                TEXT_CURSOR,
                Style::new().add_modifier(Modifier::SLOW_BLINK),
            ));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::raw(form.summary()));
    lines.push(Line::styled(LEGEND, muted));
    lines
}

/// Draws the popup for `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &FilterForm) {
    let sip = form.sip_rows();
    let diameter = form.diameter_rows();
    let footer = footer_lines(form);
    let key_line = 1;
    let body_rows = rows(sip.len().max(diameter.len()));
    let height = body_rows
        .saturating_add(rows(footer.len()) + key_line)
        .saturating_add(BORDER_CELLS);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    let below = (rows(footer.len()) + key_line).min(inner.height);
    let body = inner.height - below;
    let column_width = inner.width.saturating_sub(COLUMN_GAP) / 2;
    let left = Rect {
        width: column_width,
        height: body,
        ..inner
    };
    let right = Rect {
        x: inner.x + column_width + COLUMN_GAP,
        ..left
    };
    draw_column(frame, left, form, &sip);
    draw_column(frame, right, form, &diameter);
    let footer_area = Rect {
        y: inner.y + body,
        height: below.saturating_sub(key_line),
        ..inner
    };
    frame.render_widget(Paragraph::new(footer), footer_area);
    draw_key_line(frame, inner, &HINTS);
}

/// Draws the Show messages popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.filter_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diameter::{Avp, AvpValue, DiameterMessage};
    use crate::model::{Message, Payload};
    use crate::net::Transport;
    use crate::sip;
    use crossterm::event::{KeyCode, KeyEvent};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn sip_message(text: &str) -> Message {
        Message {
            id: 0,
            ts: 0.0,
            src: "10.0.0.1:5060".parse().unwrap(),
            dst: "10.0.0.2:5060".parse().unwrap(),
            transport: Transport::Udp,
            payload: Payload::Sip(sip::parse(text.as_bytes()).unwrap()),
            raw: text.as_bytes().to_vec(),
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
        }
    }

    fn request(method: &str) -> Message {
        sip_message(&format!(
            "{method} sip:b@x SIP/2.0\r\nCSeq: 1 {method}\r\nCall-ID: c\r\n\r\n"
        ))
    }

    fn response(code: u16, reason: &str, method: &str) -> Message {
        sip_message(&format!(
            "SIP/2.0 {code} {reason}\r\nCSeq: 1 {method}\r\nCall-ID: c\r\n\r\n"
        ))
    }

    fn diameter(command_code: u32, result: Option<u64>) -> Message {
        let avps = result
            .map(|code| Avp {
                code: 268,
                flags: 0x40,
                vendor_id: None,
                value: AvpValue::Unsigned(code),
                inferred: false,
            })
            .into_iter()
            .collect();
        Message {
            id: 0,
            ts: 0.0,
            src: "10.0.0.1:3868".parse().unwrap(),
            dst: "10.0.0.2:3868".parse().unwrap(),
            transport: Transport::Tcp,
            payload: Payload::Diameter(DiameterMessage {
                version: 1,
                flags: if result.is_none() { 0x80 } else { 0 },
                command_code,
                application_id: 0,
                hop_by_hop: 1,
                end_to_end: 1,
                avps,
            }),
            raw: Vec::new(),
            source: 0,
            capture_point: 0,
            interface: 0,
            src_mac: None,
            ttl: None,
            pkt_type: None,
            ip_id: None,
            retransmission: false,
        }
    }

    /// REGISTER with 401 and 200, an INVITE with 100 Trying, and a CCR
    /// answered with 2001.
    fn messages() -> Vec<Message> {
        vec![
            request("REGISTER"),
            response(401, "Unauthorized", "REGISTER"),
            request("REGISTER"),
            response(200, "OK", "REGISTER"),
            request("INVITE"),
            response(100, "Trying", "INVITE"),
            diameter(272, None),
            diameter(272, Some(2001)),
        ]
    }

    fn form() -> FilterForm {
        FilterForm::new(
            MessageFilter::default(),
            MessageCounts::from_messages(&messages()),
            false,
        )
    }

    fn press(form: &mut FilterForm, code: KeyCode) -> FilterOutcome {
        form.key(KeyEvent::from(code))
    }

    /// Moves the cursor to `entry`.
    fn go_to(form: &mut FilterForm, entry: &Entry) {
        let at = form.entries().iter().position(|e| e == entry).unwrap();
        form.cursor = at;
    }

    fn method(m: &str) -> Entry {
        Entry::Method(m.to_string())
    }

    fn sip_response(m: &str, code: u16) -> Entry {
        Entry::Response(m.to_string(), code)
    }

    #[test]
    fn dns_messages_are_counted_and_hidden_until_shown() {
        let mut dns = request("INVITE");
        dns.payload = Payload::Dns(crate::dns::DnsSummary {
            id: 1,
            response: true,
            rcode: 0,
            questions: Vec::new(),
            answers: Vec::new(),
        });
        let mut all = messages();
        all.push(dns.clone());
        all.push(dns);
        let c = MessageCounts::from_messages(&all);
        assert_eq!(c.dns, 2);
        assert_eq!(c.total, 10);
        assert_eq!(c.hidden_by(&MessageFilter::default()), 0);
        assert_eq!(c.shown_total(&MessageFilter::default()), 8);
        let shown = MessageFilter {
            show_dns: true,
            ..MessageFilter::default()
        };
        assert_eq!(c.hidden_by(&shown), 0);
        assert_eq!(c.shown_total(&shown), 10);
    }

    #[test]
    fn dns_left_out_of_the_summary_while_show_dns_is_off() {
        let mut dns = request("INVITE");
        dns.payload = Payload::Dns(crate::dns::DnsSummary {
            id: 1,
            response: true,
            rcode: 0,
            questions: Vec::new(),
            answers: Vec::new(),
        });
        let mut all = messages();
        all.push(dns);
        let counts = MessageCounts::from_messages(&all);
        let mut f = FilterForm::new(MessageFilter::default(), counts, false);
        assert_eq!(f.summary(), "hiding 0 of 8 messages");
        f.draft.show_dns = true;
        assert_eq!(f.summary(), "hiding 0 of 9 messages");
    }

    #[test]
    fn counts_group_responses_by_method_and_answers_by_result_code() {
        let c = MessageCounts::from_messages(&messages());
        assert_eq!(c.total, 8);
        assert_eq!(c.requests.get("REGISTER"), Some(&2));
        assert_eq!(
            c.responses.get(&("REGISTER".to_string(), 401)),
            Some(&("Unauthorized".to_string(), 1))
        );
        assert_eq!(c.commands.get(&272), Some(&1));
        assert_eq!(c.answers.get(&(272, Some(2001))), Some(&1));
        assert_eq!(c.dns, 0);
        let f = form();
        assert_eq!(f.count(&method("REGISTER")), 4);
        assert_eq!(f.count(&Entry::Command(272)), 2);
        assert_eq!(f.count(&method("BYE")), 0);
    }

    #[test]
    fn opens_on_the_given_filter_with_the_cursor_on_the_first_method() {
        let mut filter = MessageFilter::default();
        filter.hidden_methods.insert("OPTIONS".to_string());
        let f = FilterForm::new(filter.clone(), MessageCounts::default(), true);
        assert_eq!(f.draft, filter);
        assert!(f.from_settings);
        assert_eq!(f.entries()[f.cursor], method("INVITE"));
        assert_eq!(f.mark(&method("OPTIONS")), Mark::Hidden);
    }

    #[test]
    fn space_on_a_method_toggles_it_and_its_responses() {
        let mut f = form();
        f.draft
            .hidden_responses
            .insert(("REGISTER".to_string(), 401));
        go_to(&mut f, &method("REGISTER"));
        assert_eq!(f.mark(&method("REGISTER")), Mark::Some);
        press(&mut f, KeyCode::Char(' '));
        assert!(f.draft.hidden_methods.contains("REGISTER"));
        assert!(f.draft.hidden_responses.is_empty());
        assert_eq!(f.mark(&method("REGISTER")), Mark::Hidden);
        assert_eq!(f.mark(&sip_response("REGISTER", 200)), Mark::Hidden);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(f.draft, MessageFilter::default());
        assert_eq!(f.mark(&sip_response("REGISTER", 200)), Mark::Shown);
    }

    #[test]
    fn space_on_a_response_marks_its_method_partly_hidden() {
        let mut f = form();
        go_to(&mut f, &method("REGISTER"));
        press(&mut f, KeyCode::Right);
        go_to(&mut f, &sip_response("REGISTER", 401));
        press(&mut f, KeyCode::Char(' '));
        assert!(f
            .draft
            .hidden_responses
            .contains(&("REGISTER".to_string(), 401)));
        assert_eq!(f.mark(&sip_response("REGISTER", 401)), Mark::Hidden);
        assert_eq!(f.mark(&method("REGISTER")), Mark::Some);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(f.mark(&method("REGISTER")), Mark::Shown);
    }

    #[test]
    fn showing_one_response_of_a_hidden_method_keeps_the_others_hidden() {
        let mut f = form();
        f.draft.hidden_methods.insert("REGISTER".to_string());
        go_to(&mut f, &method("REGISTER"));
        press(&mut f, KeyCode::Right);
        go_to(&mut f, &sip_response("REGISTER", 200));
        press(&mut f, KeyCode::Char(' '));
        assert!(f.draft.hidden_methods.is_empty());
        assert_eq!(
            f.draft.hidden_responses,
            [("REGISTER".to_string(), 401)].into()
        );
        assert_eq!(f.mark(&method("REGISTER")), Mark::Some);
    }

    #[test]
    fn right_expands_and_left_collapses() {
        let mut f = form();
        let before = f.entries().len();
        go_to(&mut f, &method("REGISTER"));
        press(&mut f, KeyCode::Right);
        let entries = f.entries();
        assert_eq!(entries.len(), before + 3);
        let at = entries
            .iter()
            .position(|e| *e == method("REGISTER"))
            .unwrap();
        assert_eq!(
            entries[at + 1..at + 4],
            [
                Entry::Request("REGISTER".to_string()),
                sip_response("REGISTER", 200),
                sip_response("REGISTER", 401),
            ]
        );
        go_to(&mut f, &sip_response("REGISTER", 401));
        press(&mut f, KeyCode::Left);
        assert_eq!(f.entries().len(), before);
        assert_eq!(f.entries()[f.cursor], method("REGISTER"));
    }

    #[test]
    fn expanded_command_lists_request_and_answers_by_result_code() {
        let mut f = form();
        go_to(&mut f, &Entry::Command(272));
        press(&mut f, KeyCode::Right);
        let entries = f.entries();
        let at = entries
            .iter()
            .position(|e| *e == Entry::Command(272))
            .unwrap();
        assert_eq!(
            entries[at + 1..at + 3],
            [Entry::CommandRequest(272), Entry::Answer(272, Some(2001))]
        );
        assert_eq!(f.label(&Entry::Answer(272, Some(2001))), "CCA 2001");
        assert_eq!(f.label(&Entry::CommandRequest(272)), "CCR");
        assert_eq!(f.label(&sip_response("REGISTER", 401)), "401 Unauthorized");
    }

    #[test]
    fn slash_filters_rows_by_text() {
        let mut f = form();
        press(&mut f, KeyCode::Char('/'));
        for c in "tryi".chars() {
            press(&mut f, KeyCode::Char(c));
        }
        assert_eq!(
            f.entries(),
            vec![method("INVITE"), sip_response("INVITE", 100)]
        );
        press(&mut f, KeyCode::Enter);
        assert!(!f.searching);
        assert_eq!(f.search, "tryi");
        press(&mut f, KeyCode::Char('/'));
        press(&mut f, KeyCode::Esc);
        assert_eq!(f.search, "");
        assert!(f.entries().len() > 2);
    }

    #[test]
    fn search_matching_a_method_does_not_unfold_it() {
        let mut f = form();
        press(&mut f, KeyCode::Char('/'));
        for c in "regis".chars() {
            press(&mut f, KeyCode::Char(c));
        }
        assert_eq!(f.entries(), vec![method("REGISTER")]);
    }

    #[test]
    fn a_shows_everything() {
        let mut f = form();
        f.draft.hidden_methods.insert("OPTIONS".to_string());
        f.draft.hidden_responses.insert(("INVITE".to_string(), 100));
        f.draft.hidden_commands.insert(280);
        press(&mut f, KeyCode::Char('a'));
        assert!(f.draft.hidden_methods.is_empty());
        assert!(f.draft.hidden_responses.is_empty());
        assert!(f.draft.hidden_commands.is_empty());
        assert!(f.draft.show_dns);
    }

    #[test]
    fn enter_applies_and_esc_cancels() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Down), FilterOutcome::Stay);
        assert_eq!(press(&mut f, KeyCode::Enter), FilterOutcome::Apply);
        assert_eq!(press(&mut f, KeyCode::Esc), FilterOutcome::Cancel);
    }

    #[test]
    fn space_toggles_commands_and_dns() {
        let mut f = form();
        go_to(&mut f, &Entry::Command(280));
        press(&mut f, KeyCode::Char(' '));
        assert!(f.draft.hidden_commands.contains(&280));
        assert_eq!(f.mark(&Entry::Command(280)), Mark::Hidden);
        go_to(&mut f, &Entry::Dns);
        assert_eq!(f.mark(&Entry::Dns), Mark::Hidden);
        press(&mut f, KeyCode::Char(' '));
        assert!(f.draft.show_dns);
    }

    #[test]
    fn summary_names_the_hidden_messages() {
        let mut f = form();
        assert_eq!(f.summary(), "hiding 0 of 8 messages");
        f.draft.hidden_methods.insert("REGISTER".to_string());
        f.draft.hidden_responses.insert(("INVITE".to_string(), 100));
        assert_eq!(f.summary(), "hiding 5 of 8 messages: REGISTER, 100 Trying");
    }

    fn render(f: &FilterForm, width: u16, height: u16) -> Buffer {
        let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
        t.draw(|frame| draw_form(frame, frame.area(), f)).unwrap();
        t.backend().buffer().clone()
    }

    fn lines(buf: &Buffer) -> Vec<String> {
        let width = usize::from(buf.area.width);
        buf.content
            .chunks(width)
            .map(|r| r.iter().map(|c| c.symbol()).collect())
            .collect()
    }

    /// The cell where `needle` starts.
    fn find(buf: &Buffer, needle: &str) -> (u16, u16) {
        for (y, line) in lines(buf).iter().enumerate() {
            if let Some(byte) = line.find(needle) {
                let x = line[..byte].chars().count();
                return (x as u16, y as u16);
            }
        }
        panic!("{needle:?} not drawn");
    }

    #[test]
    fn draws_both_columns_legend_keys_and_summary() {
        let buf = render(&form(), 120, 40);
        let out = lines(&buf).join("\n");
        for needle in [
            "Show messages",
            "SIP",
            "\u{203a} \u{25b8} [x] INVITE",
            "\u{25b8} [x] REGISTER",
            "Other",
            "[ ] DNS (NAPTR, SRV, A, AAAA)",
            "Diameter base",
            "Cx, Dx",
            "Gx, Ro",
            "\u{25b8} [x] CCR/CCA",
            "[x] shown \u{b7} [ ] hidden \u{b7} [~] some responses hidden \u{b7} grey: not in this capture",
            "space toggle \u{b7} l \u{2192} expand \u{b7} h \u{2190} collapse \u{b7} / search \u{b7} a show all \u{b7} enter apply \u{b7} esc cancel",
            "hiding 0 of 8 messages",
        ] {
            assert!(out.contains(needle), "{needle:?} in\n{out}");
        }
        let (sip_x, sip_y) = find(&buf, "INVITE");
        let (dia_x, dia_y) = find(&buf, "CER/CEA");
        assert_eq!(sip_y, dia_y);
        assert!(dia_x > sip_x + 30, "{sip_x} {dia_x}");
        let register = lines(&buf)[usize::from(find(&buf, "REGISTER").1)].clone();
        assert!(register.contains(" 4 "), "{register}");
    }

    #[test]
    fn zero_count_rows_are_grey() {
        let buf = render(&form(), 120, 40);
        let (x, y) = find(&buf, "BYE");
        assert_eq!(buf[(x, y)].fg, theme::FAINT);
        let (x, y) = find(&buf, "REGISTER");
        assert_ne!(buf[(x, y)].fg, theme::FAINT);
        let (x, y) = find(&buf, "DNS (");
        assert_eq!(buf[(x, y)].fg, theme::FAINT);
    }

    #[test]
    fn expanded_rows_show_partial_marks_and_responses() {
        let mut f = form();
        f.draft
            .hidden_responses
            .insert(("REGISTER".to_string(), 401));
        go_to(&mut f, &method("REGISTER"));
        press(&mut f, KeyCode::Right);
        let out = lines(&render(&f, 120, 40)).join("\n");
        assert!(out.contains("\u{25be} [~] REGISTER"), "{out}");
        assert!(out.contains("[ ] 401 Unauthorized"), "{out}");
        assert!(out.contains("[x] 200 OK"), "{out}");
    }
}
