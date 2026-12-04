//! The Components popup: which lanes the ladder focuses on.

use std::collections::HashMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{lane_rank, move_cursor, App};
use crate::filter::{ComponentFilter, Mode, Others};

/// Title of the popup.
const TITLE: &str = "c \u{b7} Components";

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 84;

/// Cells the two borders take across the popup, in width or in height.
const BORDER_CELLS: u16 = 2;

/// Drawn before the row or radio under the cursor.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Takes the place of the cursor glyph on the other rows.
const NO_CURSOR: &str = "  ";

/// Columns between the name, address and count columns.
const COLUMN_GAP: usize = 2;

/// Narrowest the name column is drawn.
const MIN_NAME_WIDTH: usize = 9;

/// Heading of the name column.
const NAME_HEADING: &str = "Component";

/// Heading of the address column.
const ADDRESS_HEADING: &str = "Addresses";

/// Heading of the count column.
const COUNT_HEADING: &str = "Messages";

/// Heading of the section that picks the mode.
const MODE_HEADING: &str = "Show messages";

/// Heading of the section that picks what happens to unchecked lanes.
const OTHERS_HEADING: &str = "Unchecked components";

/// The two mode radios, in the order of [`Mode`]'s variants.
const MODE_LABELS: [&str; 2] = [
    "in and out of a checked component",
    "only between checked components",
];

/// The two radios of the unchecked lanes, in the order of [`Others`]'s
/// variants.
const OTHERS_LABELS: [&str; 2] = ["fold into one \"other\" lane", "keep their own lanes"];

/// Lines of the popup besides the component rows: header, blank, two
/// sections of a heading and two radios each with a blank between, blank,
/// preview, key line.
const FIXED_LINES: u16 = 12;

/// Name of the lane that stands for the folded components in the preview.
const OTHER_LANE: &str = "other";

/// Stands for an empty lane list in the preview.
const NO_LANES: &str = "none";

/// The popup's key line.
const HINTS: [Hint; 6] = [
    hint("space", "check"),
    hint("a", "all"),
    hint("i", "invert"),
    hint("tab", "next section"),
    hint("enter", "apply"),
    hint("esc", "cancel"),
];

/// One lane of the capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentRow {
    /// The lane name as the ladder would draw it.
    pub name: String,
    /// The addresses that fall in this lane.
    pub addresses: Vec<String>,
    /// How many messages have this lane at one end or both.
    pub count: usize,
}

/// The part of the popup keys act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// The list of lanes.
    Components,
    /// The mode radios.
    Mode,
    /// The unchecked-lanes radios.
    Others,
}

impl Section {
    /// The section after this one, wrapping.
    fn next(self) -> Self {
        match self {
            Section::Components => Section::Mode,
            Section::Mode => Section::Others,
            Section::Others => Section::Components,
        }
    }

    /// The section before this one, wrapping.
    fn previous(self) -> Self {
        match self {
            Section::Components => Section::Others,
            Section::Mode => Section::Components,
            Section::Others => Section::Mode,
        }
    }
}

/// What a key did to the popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentsOutcome {
    /// Keep the popup open.
    Stay,
    /// Apply the draft and close.
    Apply,
    /// Drop the draft and close.
    Cancel,
}

/// How many messages the draft keeps and which lanes they draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// Messages the draft keeps.
    pub kept: usize,
    /// Messages in the scope.
    pub total: usize,
    /// Lane names of the kept messages, the folded lane last.
    pub lanes: Vec<String>,
}

/// The messages in scope from one lane to another, lanes given as indexes
/// into [`ComponentsForm::lanes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanePair {
    /// Index of the sender's lane.
    pub from: usize,
    /// Index of the receiver's lane.
    pub to: usize,
    /// Messages in scope with this sender and receiver.
    pub count: usize,
}

/// The Components popup state: an editable copy of the components filter.
///
/// The messages in scope are collapsed once, when the popup opens, into
/// distinct lane pairs with a count. The preview runs on every key press,
/// so it costs one pass over the distinct pairs (at most lanes squared,
/// usually a few dozen) rather than one over every message of the capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentsForm {
    /// Every lane of the capture.
    pub rows: Vec<ComponentRow>,
    /// Lane names of the scope, in order of first appearance; indexed by
    /// [`LanePair`].
    pub lanes: Vec<String>,
    /// Distinct sender and receiver lanes of the messages in scope, in order
    /// of first appearance.
    pub pairs: Vec<LanePair>,
    /// Messages in scope.
    pub total: usize,
    /// Whether the scope is the open call rather than the whole capture.
    pub in_call: bool,
    /// The filter as edited; applied on enter.
    pub draft: ComponentFilter,
    /// The section keys act on.
    pub section: Section,
    /// Index into `rows` while the lane list has the focus.
    pub cursor: usize,
    /// Index of the radio under the cursor while a radio section has it.
    pub radio: usize,
    /// The saved lane order the preview lists lanes by.
    preferred: Vec<String>,
}

impl ComponentsForm {
    /// A popup on `draft`, focus and cursor on the first lane. `pairs` holds
    /// the sender and receiver lane names of each message in scope; they are
    /// collapsed here into distinct [`LanePair`]s.
    pub fn new(
        rows: Vec<ComponentRow>,
        pairs: Vec<(String, String)>,
        in_call: bool,
        draft: ComponentFilter,
    ) -> Self {
        let (lanes, pairs, total) = collapse(pairs);
        Self {
            rows,
            lanes,
            pairs,
            total,
            in_call,
            draft,
            section: Section::Components,
            cursor: 0,
            radio: 0,
            preferred: Vec::new(),
        }
    }

    /// The same popup with the preview listing lanes in the saved lane
    /// order `preferred`: see [`crate::app::lane_rank`].
    pub fn with_lane_order(mut self, preferred: &[String]) -> Self {
        self.preferred = preferred.to_vec();
        self
    }

    /// What the draft keeps of the scope, from the collapsed pairs.
    pub fn preview(&self) -> Preview {
        let checked: Vec<bool> = self
            .lanes
            .iter()
            .map(|n| self.draft.checked.contains(n))
            .collect();
        let shows = |p: &&LanePair| {
            if !self.draft.active() {
                return true;
            }
            let (a, b) = (checked[p.from], checked[p.to]);
            match self.draft.mode {
                Mode::Touching => a || b,
                Mode::Between => a && b,
            }
        };
        let folds = self.draft.active() && self.draft.others == Others::Fold;
        let mut seen = vec![false; self.lanes.len()];
        let mut lanes: Vec<String> = Vec::new();
        let mut folded = false;
        let mut kept = 0;
        for p in self.pairs.iter().filter(shows) {
            kept += p.count;
            for lane in [p.from, p.to] {
                if folds && !checked[lane] {
                    folded = true;
                } else if !seen[lane] {
                    seen[lane] = true;
                    lanes.push(self.lanes[lane].clone());
                }
            }
        }
        lanes.sort_by_key(|name| lane_rank(&self.preferred, name));
        if folded {
            lanes.push(OTHER_LANE.to_string());
        }
        Preview {
            kept,
            total: self.total,
            lanes,
        }
    }

    /// The whole preview line, lane list unclipped.
    pub fn preview_text(&self) -> String {
        self.preview_line(usize::MAX)
    }

    /// The preview line in at most `width` cells. Only the lane list is
    /// clipped, with an ellipsis, so the counts always show; `none` stands
    /// for an empty lane list.
    pub fn preview_line(&self, width: usize) -> String {
        let p = self.preview();
        let scope = if self.in_call {
            "in this call"
        } else {
            "in this capture"
        };
        let head = format!(
            "Keeps {} of {} messages {scope} \u{b7} lanes: ",
            p.kept, p.total
        );
        let lanes = match p.lanes.is_empty() {
            true => NO_LANES.to_string(),
            false => p.lanes.join(", "),
        };
        let room = width.saturating_sub(head.chars().count());
        format!("{head}{}", clip(&lanes, room))
    }

    /// Applies one key press.
    pub fn key(&mut self, key: KeyEvent) -> ComponentsOutcome {
        match key.code {
            KeyCode::Enter => return ComponentsOutcome::Apply,
            KeyCode::Esc => return ComponentsOutcome::Cancel,
            KeyCode::Tab => self.focus(self.section.next()),
            KeyCode::BackTab => self.focus(self.section.previous()),
            KeyCode::Char(_) if key.modifiers.contains(KeyModifiers::CONTROL) => {}
            _ => match self.section {
                Section::Components => self.lane_key(key),
                Section::Mode | Section::Others => self.radio_key(key),
            },
        }
        ComponentsOutcome::Stay
    }

    /// Moves the focus to `section`, the radio cursor on the picked radio.
    fn focus(&mut self, section: Section) {
        self.section = section;
        self.radio = match section {
            Section::Components => 0,
            Section::Mode => usize::from(self.draft.mode == Mode::Between),
            Section::Others => usize::from(self.draft.others == Others::Keep),
        };
    }

    /// A key while the lane list has the focus.
    fn lane_key(&mut self, key: KeyEvent) {
        if move_cursor(&mut self.cursor, self.rows.len(), key) {
            return;
        }
        match key.code {
            KeyCode::Char(' ') => self.toggle_current(),
            KeyCode::Char('a') => {
                self.draft.checked = self.rows.iter().map(|r| r.name.clone()).collect();
            }
            KeyCode::Char('i') => self.invert(),
            _ => {}
        }
    }

    /// Checks the lane under the cursor, or unchecks it.
    fn toggle_current(&mut self) {
        let Some(row) = self.rows.get(self.cursor) else {
            return;
        };
        if !self.draft.checked.remove(&row.name) {
            self.draft.checked.insert(row.name.clone());
        }
    }

    /// Checks the unchecked lanes and unchecks the checked ones.
    fn invert(&mut self) {
        self.draft.checked = self
            .rows
            .iter()
            .filter(|r| !self.draft.checked.contains(&r.name))
            .map(|r| r.name.clone())
            .collect();
    }

    /// A key while a radio section has the focus: arrows move between the
    /// two radios, space picks the one under the cursor.
    fn radio_key(&mut self, key: KeyEvent) {
        if move_cursor(&mut self.radio, 2, key) {
            return;
        }
        if key.code != KeyCode::Char(' ') {
            return;
        }
        let second = self.radio == 1;
        match self.section {
            Section::Mode => {
                self.draft.mode = if second {
                    Mode::Between
                } else {
                    Mode::Touching
                };
            }
            Section::Others => {
                self.draft.others = if second { Others::Keep } else { Others::Fold };
            }
            Section::Components => {}
        }
    }
}

/// Collapses the sender and receiver lane names of each message into the
/// lane names in order of first appearance, the distinct pairs of their
/// indexes with a count, and the number of messages.
fn collapse(
    pairs: impl IntoIterator<Item = (String, String)>,
) -> (Vec<String>, Vec<LanePair>, usize) {
    let mut lanes: Vec<String> = Vec::new();
    let mut lane_at: HashMap<String, usize> = HashMap::new();
    let mut collapsed: Vec<LanePair> = Vec::new();
    let mut pair_at: HashMap<(usize, usize), usize> = HashMap::new();
    let mut total = 0;
    for (from, to) in pairs {
        total += 1;
        let mut index = |name: String| {
            *lane_at.entry(name).or_insert_with_key(|name| {
                lanes.push(name.clone());
                lanes.len() - 1
            })
        };
        let (from, to) = (index(from), index(to));
        let at = *pair_at.entry((from, to)).or_insert_with(|| {
            collapsed.push(LanePair { from, to, count: 0 });
            collapsed.len() - 1
        });
        collapsed[at].count += 1;
    }
    (lanes, collapsed, total)
}

/// Converts a count to rows, saturating.
fn rows(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// The widest of `texts` in cells, at least `min`.
pub(super) fn widest<'a>(texts: impl Iterator<Item = &'a str>, min: usize) -> usize {
    texts.map(|t| t.chars().count()).fold(min, usize::max)
}

/// Shortens `text` to `width` cells, ending in an ellipsis when cut.
pub(super) fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}\u{2026}")
}

/// The first and last row of the lane list to draw so the cursor shows in
/// `visible` rows.
pub(super) fn window(cursor: usize, len: usize, visible: usize) -> (usize, usize) {
    let first = (cursor + 1).saturating_sub(visible);
    (first, (first + visible).min(len))
}

/// The header line over the lane list.
fn header_line(name_width: usize, address_width: usize) -> Line<'static> {
    let text = format!(
        "{NO_CURSOR}    {NAME_HEADING:<name_width$}{gap}{ADDRESS_HEADING:<address_width$}{gap}{COUNT_HEADING}",
        gap = " ".repeat(COLUMN_GAP),
    );
    Line::styled(
        text,
        Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
    )
}

/// One line of the lane list.
fn lane_line(
    form: &ComponentsForm,
    at: usize,
    name_width: usize,
    address_width: usize,
) -> Line<'static> {
    let row = &form.rows[at];
    let selected = form.section == Section::Components && form.cursor == at;
    let pointer = if selected { CURSOR_GLYPH } else { NO_CURSOR };
    let mark = if form.draft.checked.contains(&row.name) {
        "[x]"
    } else {
        "[ ]"
    };
    let gap = " ".repeat(COLUMN_GAP);
    let name = format!("{pointer}{mark} {:<name_width$}{gap}", row.name);
    let addresses = clip(&row.addresses.join(", "), address_width);
    let rest = format!("{addresses:<address_width$}{gap}{}", row.count);
    let (name_style, rest_style) = match selected {
        true => (theme::cursor_style(), theme::cursor_style()),
        false => (Style::new(), Style::new().fg(theme::MUTED)),
    };
    Line::from(vec![
        Span::styled(name, name_style),
        Span::styled(rest, rest_style),
    ])
}

/// A section heading.
fn heading_line(title: &str) -> Line<'static> {
    Line::styled(
        format!("{NO_CURSOR}{title}"),
        Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
    )
}

/// The two radios of one section; `picked` is the one that is set.
fn radio_lines(
    form: &ComponentsForm,
    section: Section,
    labels: [&str; 2],
    picked: usize,
) -> Vec<Line<'static>> {
    labels
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let selected = form.section == section && form.radio == i;
            let pointer = if selected { CURSOR_GLYPH } else { NO_CURSOR };
            let dot = if picked == i { "\u{2022}" } else { " " };
            let style = if selected {
                theme::cursor_style()
            } else {
                Style::new()
            };
            Line::styled(format!("{pointer}({dot}) {label}"), style)
        })
        .collect()
}

/// Draws the popup for `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &ComponentsForm) {
    let wanted = rows(form.rows.len()).saturating_add(FIXED_LINES + BORDER_CELLS);
    let height = wanted.min(area.height);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    let visible = usize::from(inner.height.saturating_sub(FIXED_LINES)).max(1);
    let name_width = widest(form.rows.iter().map(|r| r.name.as_str()), MIN_NAME_WIDTH);
    let count_width = COUNT_HEADING.len();
    let fixed = NO_CURSOR.len() + "[x] ".len() + name_width + 2 * COLUMN_GAP + count_width;
    let address_width = widest(
        form.rows
            .iter()
            .map(|r| r.addresses.join(", "))
            .collect::<Vec<_>>()
            .iter()
            .map(String::as_str),
        ADDRESS_HEADING.len(),
    )
    .min(
        usize::from(inner.width)
            .saturating_sub(fixed)
            .max(ADDRESS_HEADING.len()),
    );
    let (first, end) = window(form.cursor, form.rows.len(), visible);
    let mut lines = vec![header_line(name_width, address_width)];
    lines.extend((first..end).map(|at| lane_line(form, at, name_width, address_width)));
    lines.push(Line::default());
    lines.push(heading_line(MODE_HEADING));
    lines.extend(radio_lines(
        form,
        Section::Mode,
        MODE_LABELS,
        usize::from(form.draft.mode == Mode::Between),
    ));
    lines.push(Line::default());
    lines.push(heading_line(OTHERS_HEADING));
    lines.extend(radio_lines(
        form,
        Section::Others,
        OTHERS_LABELS,
        usize::from(form.draft.others == Others::Keep),
    ));
    lines.push(Line::default());
    lines.push(Line::raw(form.preview_line(usize::from(inner.width))));
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &HINTS);
}

/// Draws the Components popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.components_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn row(name: &str, address: &str, count: usize) -> ComponentRow {
        ComponentRow {
            name: name.to_string(),
            addresses: vec![address.to_string()],
            count,
        }
    }

    fn pair(a: &str, b: &str) -> (String, String) {
        (a.to_string(), b.to_string())
    }

    /// Four lanes in a chain: ingress, relay, router, db.
    fn form() -> ComponentsForm {
        ComponentsForm::new(
            vec![
                row("ingress", "10.0.0.1", 1),
                row("relay", "10.0.0.2", 3),
                row("router", "10.0.0.3", 2),
                row("db", "10.0.0.4", 1),
            ],
            vec![
                pair("ingress", "relay"),
                pair("relay", "router"),
                pair("router", "db"),
                pair("relay", "router"),
            ],
            true,
            ComponentFilter::default(),
        )
    }

    fn press(f: &mut ComponentsForm, code: KeyCode) -> ComponentsOutcome {
        f.key(KeyEvent::from(code))
    }

    fn checked(f: &ComponentsForm) -> Vec<&str> {
        f.draft.checked.iter().map(String::as_str).collect()
    }

    #[test]
    fn space_checks_and_unchecks_the_lane_under_the_cursor() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(checked(&f), vec!["relay"]);
        press(&mut f, KeyCode::Char(' '));
        assert!(checked(&f).is_empty());
    }

    #[test]
    fn a_checks_every_lane() {
        let mut f = form();
        press(&mut f, KeyCode::Char('a'));
        assert_eq!(checked(&f), vec!["db", "ingress", "relay", "router"]);
    }

    #[test]
    fn i_inverts_the_checked_lanes() {
        let mut f = form();
        press(&mut f, KeyCode::Char(' '));
        press(&mut f, KeyCode::Char('i'));
        assert_eq!(checked(&f), vec!["db", "relay", "router"]);
    }

    #[test]
    fn tab_cycles_the_three_sections() {
        let mut f = form();
        assert_eq!(f.section, Section::Components);
        press(&mut f, KeyCode::Tab);
        assert_eq!(f.section, Section::Mode);
        press(&mut f, KeyCode::Tab);
        assert_eq!(f.section, Section::Others);
        press(&mut f, KeyCode::Tab);
        assert_eq!(f.section, Section::Components);
        press(&mut f, KeyCode::BackTab);
        assert_eq!(f.section, Section::Others);
    }

    #[test]
    fn space_picks_a_radio_of_the_focused_section() {
        let mut f = form();
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(f.draft.mode, Mode::Between);
        press(&mut f, KeyCode::Up);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(f.draft.mode, Mode::Touching);
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        assert_eq!(f.draft.others, Others::Keep);
        assert!(checked(&f).is_empty());
    }

    #[test]
    fn entering_a_radio_section_starts_on_the_picked_radio() {
        let mut f = form();
        f.draft.mode = Mode::Between;
        press(&mut f, KeyCode::Tab);
        assert_eq!(f.radio, 1);
    }

    #[test]
    fn a_and_i_work_only_in_the_lane_list() {
        let mut f = form();
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Char('a'));
        assert!(checked(&f).is_empty());
    }

    #[test]
    fn preview_counts_follow_the_draft() {
        let mut f = form();
        assert_eq!(
            f.preview(),
            Preview {
                kept: 4,
                total: 4,
                lanes: vec!["ingress", "relay", "router", "db"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
            }
        );
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        let p = f.preview();
        assert_eq!((p.kept, p.total), (3, 4));
        assert_eq!(p.lanes, vec!["relay", "other"]);
    }

    #[test]
    fn preview_lanes_follow_the_saved_order_with_the_folded_lane_last() {
        let preferred = vec!["db".to_string(), "relay".to_string()];
        let mut f = form().with_lane_order(&preferred);
        assert_eq!(f.preview().lanes, vec!["db", "relay", "ingress", "router"]);
        f.draft.checked.insert("relay".to_string());
        f.draft.checked.insert("router".to_string());
        f.draft.mode = Mode::Touching;
        assert_eq!(f.preview().lanes, vec!["relay", "router", "other"]);
    }

    #[test]
    fn preview_names_the_folded_lane_last_and_obeys_mode() {
        let mut f = form();
        f.draft.checked.insert("router".to_string());
        f.draft.mode = Mode::Touching;
        assert_eq!(f.preview().lanes, vec!["router", "other"]);
        f.draft.others = Others::Keep;
        assert_eq!(f.preview().lanes, vec!["relay", "router", "db"]);
        f.draft.checked.insert("db".to_string());
        f.draft.mode = Mode::Between;
        let p = f.preview();
        assert_eq!(p.kept, 1);
        assert_eq!(p.lanes, vec!["router", "db"]);
    }

    #[test]
    fn preview_text_names_the_scope() {
        let mut f = form();
        assert_eq!(
            f.preview_text(),
            "Keeps 4 of 4 messages in this call \u{b7} lanes: ingress, relay, router, db"
        );
        f.in_call = false;
        assert!(f.preview_text().contains("in this capture"));
    }

    #[test]
    fn preview_works_from_collapsed_pairs() {
        let mut f = form();
        assert_eq!(f.lanes, vec!["ingress", "relay", "router", "db"]);
        assert_eq!(
            f.pairs,
            vec![
                LanePair {
                    from: 0,
                    to: 1,
                    count: 1
                },
                LanePair {
                    from: 1,
                    to: 2,
                    count: 2
                },
                LanePair {
                    from: 2,
                    to: 3,
                    count: 1
                },
            ]
        );
        f.draft.checked.insert("router".to_string());
        f.draft.mode = Mode::Between;
        f.draft.checked.insert("relay".to_string());
        let p = f.preview();
        assert_eq!((p.kept, p.total), (2, 4));
        assert_eq!(p.lanes, vec!["relay", "router"]);
    }

    #[test]
    fn preview_says_none_when_no_lane_is_kept() {
        let mut f = form();
        f.draft.checked.insert("ingress".to_string());
        f.draft.mode = Mode::Between;
        assert_eq!(
            f.preview_text(),
            "Keeps 0 of 4 messages in this call \u{b7} lanes: none"
        );
    }

    #[test]
    fn preview_clips_the_lane_list_and_keeps_the_counts() {
        let f = form();
        let line = f.preview_line(50);
        assert_eq!(line.chars().count(), 50);
        assert!(
            line.starts_with("Keeps 4 of 4 messages in this call \u{b7} lanes: ingre"),
            "{line}"
        );
        assert!(line.ends_with('\u{2026}'), "{line}");
        let narrow = f.preview_line(10);
        assert!(narrow.starts_with("Keeps 4 of 4 messages"), "{narrow}");
    }

    #[test]
    fn a_narrow_popup_still_shows_the_preview_counts() {
        let mut f = form();
        for (i, r) in f.rows.iter_mut().enumerate() {
            r.name = format!("component-with-a-long-name-{i}");
        }
        let names: Vec<String> = f.rows.iter().map(|r| r.name.clone()).collect();
        f.lanes = names;
        let out = text(&render(&f, 70, 30));
        assert!(out.contains("Keeps 4 of 4 messages in this call"), "{out}");
        assert!(out.contains('\u{2026}'), "{out}");
    }

    #[test]
    fn enter_applies_and_esc_cancels() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Enter), ComponentsOutcome::Apply);
        assert_eq!(press(&mut f, KeyCode::Esc), ComponentsOutcome::Cancel);
        assert_eq!(press(&mut f, KeyCode::Char('x')), ComponentsOutcome::Stay);
    }

    #[test]
    fn control_keys_are_not_commands() {
        let mut f = form();
        f.key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL));
        assert!(checked(&f).is_empty());
    }

    fn render(f: &ComponentsForm, width: u16, height: u16) -> Buffer {
        let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
        t.draw(|frame| draw_form(frame, frame.area(), f)).unwrap();
        t.backend().buffer().clone()
    }

    fn text(buf: &Buffer) -> String {
        let width = usize::from(buf.area.width);
        buf.content
            .chunks(width)
            .map(|r| r.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn draws_rows_sections_preview_and_keys() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Char(' '));
        let out = text(&render(&f, 100, 30));
        for needle in [
            "c \u{b7} Components",
            "Component",
            "Addresses",
            "Messages",
            "  [ ] ingress",
            "\u{203a} [x] relay",
            "10.0.0.2",
            "Show messages",
            "(\u{2022}) in and out of a checked component",
            "( ) only between checked components",
            "Unchecked components",
            "(\u{2022}) fold into one \"other\" lane",
            "( ) keep their own lanes",
            "Keeps 3 of 4 messages in this call \u{b7} lanes: relay, other",
            "space check \u{b7} a all \u{b7} i invert \u{b7} tab next section \u{b7} enter apply \u{b7} esc cancel",
        ] {
            assert!(out.contains(needle), "{needle:?} in\n{out}");
        }
    }

    #[test]
    fn the_cursor_glyph_moves_to_the_focused_radio() {
        let mut f = form();
        press(&mut f, KeyCode::Tab);
        press(&mut f, KeyCode::Down);
        let out = text(&render(&f, 100, 30));
        assert!(out.contains("\u{203a} ( ) only between"), "{out}");
        assert!(!out.contains("\u{203a} [ ] ingress"), "{out}");
    }

    #[test]
    fn a_small_terminal_keeps_the_cursor_row_visible() {
        let mut f = form();
        press(&mut f, KeyCode::End);
        let out = text(&render(&f, 100, 17));
        assert!(out.contains("\u{203a} [ ] db"), "{out}");
    }
}
