//! The Call List screen: one row per key, grouped by cluster and call.
//!
//! A `Group` column, first in the table, labels how rows belong together:
//! `● A` marks the keys of a linked call, `○ A link?` the calls that can be
//! linked, and ungrouped rows stay blank. Below the table a legend explains
//! the marks and a "Can link with" box lists the other calls of the cursor's
//! cluster.

use std::collections::HashMap;

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph};
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::draw_key_line;
use super::{printable, theme};
use crate::app::{App, CallRow, Shares};
use crate::calls::Store;

/// The legend under the table, shown only when some group exists.
const LEGEND: &str = "\u{25cf} linked  \u{25cb} can be linked (space to pick, L to link)";
/// Marks a row of a linked call.
const LINKED_DOT: char = '\u{25cf}';
/// Marks a row of a call that can be linked.
const SUGGESTED_DOT: char = '\u{25cb}';
/// Text after the letter of a suggested row, when there is room.
const LINK_HINT: &str = " link?";
/// Width of the Group column with the link hint: dot, space, two letters,
/// the hint and the gap.
const GROUP_WIDE_WIDTH: u16 = 11;
/// Width of the Group column without the hint: dot, space, two letters and
/// the gap; also fits the title.
const GROUP_NARROW_WIDTH: u16 = 6;
/// Letters in the alphabet, for group labels.
const ALPHABET_LEN: usize = 26;
/// Narrowest State column still worth showing.
const STATE_MIN_WIDTH: u16 = 10;
/// Border lines of the "Can link with" box.
const BOX_BORDERS: u16 = 2;
/// Characters of a correlation id value kept in a candidate reason.
const REASON_ID_CHARS: usize = 8;
/// Characters of the other call's Call-ID or Session-Id kept in a candidate
/// reason.
const PARTNER_CHARS: usize = 20;
/// Marks a cut text.
const ELLIPSIS: char = '\u{2026}';
/// Title of the box listing the link candidates.
const CANDIDATES_TITLE: &str = "Can link with";

/// Key line of the "Can link with" box.
const CANDIDATE_HINTS: [Hint; 3] = [
    hint("L", "link all"),
    hint("space", "pick some, then L"),
    hint("enter", "open without linking"),
];

/// A table column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Group,
    Time,
    CallId,
    FromTag,
    Kind,
    Route,
    Msgs,
    Shares,
    State,
}

/// Every column in display order with its title and width; a width
/// includes the one-cell gap before the next column. State takes what is
/// left of the line.
const COLUMNS: [(Column, &str, u16); 9] = [
    (Column::Group, "Group", GROUP_WIDE_WIDTH),
    (Column::Time, "Time", 14),
    (Column::CallId, "Call-ID / Session-Id", 30),
    (Column::FromTag, "From-tag", 11),
    (Column::Kind, "Kind", 10),
    (Column::Route, "From \u{2192} To", 22),
    (Column::Msgs, "Msgs", 6),
    (Column::Shares, "Shares", 24),
    (Column::State, "State", STATE_MIN_WIDTH),
];

/// Columns given up, in this order, when the line is too narrow.
const DROP_ORDER: [Column; 4] = [Column::State, Column::Shares, Column::Msgs, Column::Route];

/// Cells needed by `columns`; the last needs no gap.
fn needed_width(columns: &[(Column, &str, u16)]) -> u16 {
    let total: u16 = columns.iter().map(|c| c.2).sum();
    total.saturating_sub(1)
}

/// The columns that fit in `width` cells. The Group column gives up its
/// link hint first, then columns drop in [`DROP_ORDER`]; the group letter
/// stays.
fn visible_columns(width: u16) -> Vec<(Column, &'static str, u16)> {
    let mut columns = COLUMNS.to_vec();
    if needed_width(&columns) > width {
        columns[0].2 = GROUP_NARROW_WIDTH;
    }
    for drop in DROP_ORDER {
        if needed_width(&columns) <= width {
            break;
        }
        columns.retain(|c| c.0 != drop);
    }
    columns
}

/// `text` cut or padded to exactly `width` cells; a cut text ends in `…`.
fn fit(text: &str, width: usize) -> String {
    let text = printable(text);
    let text = text.as_ref();
    let count = text.chars().count();
    if count <= width {
        return format!("{text:<width$}");
    }
    if width == 0 {
        return String::new();
    }
    let mut cut: String = text.chars().take(width - 1).collect();
    cut.push(ELLIPSIS);
    cut
}

/// The Call-ID or Session-Id of a key, without its `sip:` or `dia:` prefix.
fn key_value(key: &str) -> &str {
    key.split_once(':').map_or(key, |(_, value)| value)
}

/// The first `max` characters of `text`, ending in `…` when cut.
fn shorten(text: &str, max: usize) -> String {
    let text = printable(text);
    let text = text.as_ref();
    let mut short: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        short.push(ELLIPSIS);
    }
    short
}

/// Letters of group `index`: A to Z, then AA, AB and on.
fn group_label(index: usize) -> String {
    let mut n = index + 1;
    let mut letters = Vec::new();
    while n > 0 {
        n -= 1;
        letters.push(char::from(b'A' + (n % ALPHABET_LEN) as u8));
        n /= ALPHABET_LEN;
    }
    letters.iter().rev().collect()
}

/// What makes rows one group: a linked call, or a cluster of calls that
/// could be linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum GroupKey {
    Call(usize),
    Cluster(usize),
}

/// The group of one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Group {
    /// Order of first appearance; picks the letter and the color.
    index: usize,
    /// True for a linked call, false for a suggestion.
    linked: bool,
}

impl Group {
    /// Letters shown for the group.
    fn label(&self) -> String {
        group_label(self.index)
    }

    /// Dot shown for the group.
    fn dot(&self) -> char {
        if self.linked {
            LINKED_DOT
        } else {
            SUGGESTED_DOT
        }
    }

    /// Color of the group, from the leg palette by group index.
    fn color(&self) -> Color {
        theme::leg_color(None, self.index)
    }
}

/// The groups of the visible rows, by `CallRow::idx`. A linked row takes
/// its linked call even when its cluster also holds suggestions.
fn row_groups(app: &App) -> HashMap<usize, Group> {
    let mut seen: HashMap<GroupKey, usize> = HashMap::new();
    let mut out = HashMap::new();
    for row in app.call_rows() {
        let shared = app
            .clusters()
            .get(row.cluster)
            .is_some_and(|c| c.calls.len() > 1);
        let key = if row.linked {
            GroupKey::Call(row.call)
        } else if shared {
            GroupKey::Cluster(row.cluster)
        } else {
            continue;
        };
        let next = seen.len();
        let index = *seen.entry(key).or_insert(next);
        out.insert(
            row.idx,
            Group {
                index,
                linked: row.linked,
            },
        );
    }
    out
}

/// What the renderer needs besides the rows.
struct ListContext<'a> {
    app: &'a App,
    /// Group of each row, by row index.
    groups: HashMap<usize, Group>,
    store: Option<&'a Store>,
    /// The highlighted row, if any.
    cursor: Option<&'a CallRow>,
}

impl ListContext<'_> {
    /// Leg color of a row: its key's stored color, else the palette entry.
    fn leg_color(&self, row: &CallRow) -> Color {
        let stored = self.store.and_then(|s| s.color(&row.key));
        theme::leg_color(stored, row.leg)
    }

    /// Color of a cluster: the leg color of its first call's first key.
    fn cluster_color(&self, cluster: usize) -> Color {
        let first_key = self
            .app
            .clusters()
            .get(cluster)
            .and_then(|c| c.calls.first())
            .and_then(|&id| self.app.calls().get(id))
            .and_then(|call| call.keys.first());
        let stored = first_key.and_then(|k| self.store.and_then(|s| s.color(k)));
        theme::leg_color(stored, 0)
    }

    /// True for a row of another call in the cursor's cluster.
    fn is_candidate(&self, row: &CallRow) -> bool {
        self.cursor
            .is_some_and(|c| c.cluster == row.cluster && c.call != row.call)
    }

    /// Base style of a row's text columns.
    fn row_style(&self, row: &CallRow) -> Style {
        let is_cursor = self.cursor.is_some_and(|c| c.idx == row.idx);
        let style = if is_cursor {
            theme::cursor_style()
        } else if self.is_candidate(row) {
            Style::new().fg(theme::CURSOR)
        } else {
            Style::new()
        };
        if self.app.is_picked(row) {
            return style.bg(theme::mark_background());
        }
        style
    }

    /// The Group cell of a row, `cells` wide including the gap after it.
    fn group_cell(&self, row: &CallRow, cells: u16, base: Style) -> Vec<Span<'static>> {
        let width = usize::from(cells);
        let Some(group) = self.groups.get(&row.idx) else {
            return vec![Span::styled(" ".repeat(width), base)];
        };
        let mark = format!("{} {}", group.dot(), group.label());
        let mut used = mark.chars().count();
        let color = base.fg(group.color());
        let style = if group.linked {
            color.add_modifier(Modifier::BOLD)
        } else {
            color.remove_modifier(Modifier::BOLD)
        };
        let mut spans = vec![Span::styled(mark, style)];
        let hint_fits = used + LINK_HINT.chars().count() < width;
        if !group.linked && hint_fits {
            let muted = base.fg(theme::MUTED).remove_modifier(Modifier::BOLD);
            spans.push(Span::styled(LINK_HINT, muted));
            used += LINK_HINT.chars().count();
        }
        spans.push(Span::styled(" ".repeat(width.saturating_sub(used)), base));
        spans
    }

    /// Shares text of a row and its color, like the gutter's.
    fn shares(&self, row: &CallRow) -> (String, Option<Color>) {
        match &row.shares {
            Shares::None => (String::new(), None),
            Shares::Linked(id) => (format!("= {id}"), Some(self.leg_color(row))),
            Shares::Manual => ("= manual".to_string(), Some(self.leg_color(row))),
            Shares::Suggested(id) => (
                format!("\u{2248} {id}"),
                Some(self.cluster_color(row.cluster)),
            ),
        }
    }

    /// Text and style of one cell.
    fn cell(&self, row: &CallRow, column: Column, base: Style) -> (String, Style) {
        match column {
            Column::Group => (String::new(), base),
            Column::Time => (row.time.clone(), base),
            Column::CallId => (key_value(&row.key).to_string(), base),
            Column::FromTag => (row.from_tag.clone(), base),
            Column::Kind => (row.kind.clone(), base),
            Column::Route => (row.route.clone(), base),
            Column::Msgs => (row.msgs.to_string(), base),
            Column::Shares => {
                let (text, color) = self.shares(row);
                (text, color.map_or(base, |c| base.fg(c)))
            }
            Column::State if row.failed => (row.state.clone(), base.fg(theme::FAILURE)),
            Column::State => (row.state.clone(), base),
        }
    }

    /// One table line for `row`.
    fn line(&self, row: &CallRow, columns: &[(Column, &str, u16)], width: u16) -> Line<'static> {
        let base = self.row_style(row);
        let mut spans = Vec::new();
        let mut x = 0;
        for (i, &(column, _, w)) in columns.iter().enumerate() {
            let is_last = i + 1 == columns.len();
            let cells = if is_last { width.saturating_sub(x) } else { w };
            if column == Column::Group {
                spans.extend(self.group_cell(row, cells, base));
                x += cells;
                continue;
            }
            let (text, style) = self.cell(row, column, base);
            let room = usize::from(cells.saturating_sub(u16::from(!is_last)));
            let gap = if is_last { "" } else { " " };
            spans.push(Span::styled(format!("{}{gap}", fit(&text, room)), style));
            x += cells;
        }
        Line::from(spans)
    }
}

/// The header line: the column titles.
fn header(columns: &[(Column, &str, u16)]) -> Line<'static> {
    let style = Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD);
    let mut text = String::new();
    for (_, title, width) in columns {
        text.push_str(&fit(title, usize::from(*width)));
    }
    Line::styled(text.trim_end().to_string(), style)
}

/// The call a candidate key shares its correlation id with.
#[derive(Debug, Clone, Copy)]
enum Partner<'a> {
    /// The cursor's call.
    ThisCall,
    /// Another key of the cursor's cluster.
    Key(&'a str),
}

/// Why `key` belongs with the cursor's call, from the correlation id `id`
/// (`icid:<v>`, `sid:<v>` or `<rule name>:<v>`) it shares with `partner`:
/// the header or AVP that carries it in the key's messages, or the rule
/// that derived it.
fn candidate_reason(key: &str, id: &str, partner: Partner) -> String {
    let (kind, value) = id.split_once(':').unwrap_or(("", id));
    let short = shorten(value, REASON_ID_CHARS);
    let other = match partner {
        Partner::ThisCall => "this call".to_string(),
        Partner::Key(p) => shorten(key_value(p), PARTNER_CHARS),
    };
    let is_diameter = key.starts_with("dia:");
    match (kind, partner) {
        ("icid", Partner::ThisCall) if is_diameter => {
            format!("IMS-Charging-Identifier {short} equals this call's icid-value")
        }
        ("icid", Partner::Key(_)) if is_diameter => {
            format!("IMS-Charging-Identifier {short} equals the icid-value of {other}")
        }
        ("icid", _) => format!("P-Charging-Vector icid-value {short} equals {other}"),
        ("sid" | "session" | "", _) => format!("Session-ID header {short} equals {other}"),
        (rule, _) => format!("Call-ID rule {rule} id {short} equals {other}"),
    }
}

/// Why `key`, a key of the linked call `siblings` with no correlation id
/// in common with the cluster, belongs to it: the link by hand.
fn linked_reason(key: &str, siblings: &[String]) -> String {
    siblings
        .iter()
        .find(|s| s.as_str() != key)
        .map(|s| format!("linked with {}", shorten(key_value(s), PARTNER_CHARS)))
        .unwrap_or_default()
}

/// One line of the "Can link with" box.
struct Candidate {
    /// Dot and letter of the call's group.
    label: String,
    color: Color,
    key: String,
    reason: String,
}

/// The keys of the other calls in the cursor's cluster, each with the id
/// that ties it to the cursor's call, or to the other call of the cluster
/// it is tied to when it shares nothing with the cursor's call.
fn candidates(ctx: &ListContext) -> Vec<Candidate> {
    let (Some(cursor), Some(store)) = (ctx.cursor, ctx.store) else {
        return Vec::new();
    };
    let Some(cluster) = ctx.app.clusters().get(cursor.cluster) else {
        return Vec::new();
    };
    let calls = ctx.app.calls();
    let own_keys = calls
        .get(cursor.call)
        .map_or(&[][..], |c| c.keys.as_slice());
    // Keys of the cluster outside the cursor's call, in cluster order: the
    // calls a candidate can be tied to when it shares nothing with this call.
    let others: Vec<&String> = cluster
        .calls
        .iter()
        .filter(|&&id| id != cursor.call)
        .filter_map(|&id| calls.get(id))
        .flat_map(|c| c.keys.iter())
        .collect();
    let mut out = Vec::new();
    for &id in cluster.calls.iter().filter(|&&id| id != cursor.call) {
        let Some(call) = calls.get(id) else {
            continue;
        };
        for key in &call.keys {
            let reason = own_keys
                .iter()
                .find_map(|own| store.shared_id(key, own))
                .map(|shared| candidate_reason(key, &shared, Partner::ThisCall))
                .or_else(|| {
                    others.iter().copied().filter(|&o| o != key).find_map(|o| {
                        let shared = store.shared_id(key, o)?;
                        Some(candidate_reason(key, &shared, Partner::Key(o)))
                    })
                })
                .unwrap_or_else(|| linked_reason(key, &call.keys));
            let group = ctx
                .app
                .call_rows()
                .iter()
                .find(|r| &r.key == key)
                .and_then(|r| ctx.groups.get(&r.idx));
            let (label, color) = group.map_or_else(
                || ("  ".to_string(), theme::MUTED),
                |g| (format!("{} {}", g.dot(), g.label()), g.color()),
            );
            out.push(Candidate {
                label,
                color,
                key: key_value(key).to_string(),
                reason,
            });
        }
    }
    out
}

/// Draws the "Can link with" box filling `area`.
fn draw_candidates(frame: &mut Frame, area: Rect, list: &[Candidate]) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::MUTED))
        .title(Line::styled(
            format!(" {CANDIDATES_TITLE} "),
            Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let muted = Style::new().fg(theme::MUTED);
    let lines: Vec<Line> = list
        .iter()
        .map(|c| {
            Line::from(vec![
                Span::styled(format!("{} ", c.label), Style::new().fg(c.color)),
                Span::raw(c.key.clone()),
                Span::styled(format!("  {}", c.reason), muted),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &CANDIDATE_HINTS);
}

/// Draws the table, the legend under it when some group exists and, when
/// the cursor's cluster has other calls, the "Can link with" box at the
/// bottom.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if area.height == 0 {
        return;
    }
    let rows = app.call_rows();
    let cursor = app.tab().list_cursor.min(rows.len().saturating_sub(1));
    let session = app.tab().session();
    let ctx = ListContext {
        app,
        groups: row_groups(app),
        store: session.as_deref().map(|s| &s.store),
        cursor: rows.get(cursor),
    };
    let list = candidates(&ctx);
    let box_height = if list.is_empty() {
        0
    } else {
        // Candidates, the key line and the borders, at most half the area.
        let wanted = list.len() as u16 + 1 + BOX_BORDERS;
        wanted.min(area.height / 2)
    };
    let box_shown = box_height > BOX_BORDERS;
    let above_box = if box_shown {
        area.height.saturating_sub(box_height)
    } else {
        area.height
    };
    let legend_shown = !ctx.groups.is_empty() && above_box > 1;
    let table_height = above_box - u16::from(legend_shown);
    draw_table(
        frame,
        Rect {
            height: table_height,
            ..area
        },
        &ctx,
        cursor,
    );
    if legend_shown {
        let legend = Rect {
            y: area.y + table_height,
            height: 1,
            ..area
        };
        frame.render_widget(Line::styled(LEGEND, Style::new().fg(theme::MUTED)), legend);
    }
    if box_shown {
        let box_area = Rect {
            y: area.y + area.height - box_height,
            height: box_height,
            ..area
        };
        draw_candidates(frame, box_area, &list);
    }
}

/// Draws the header and the rows that fit, scrolled so the cursor row
/// shows: once it is below the first screen it is the last visible row, as
/// sngrep does.
fn draw_table(frame: &mut Frame, area: Rect, ctx: &ListContext, cursor: usize) {
    if area.height == 0 {
        return;
    }
    let columns = visible_columns(area.width);
    frame.render_widget(header(&columns), Rect { height: 1, ..area });
    let visible = usize::from(area.height - 1);
    let first = (cursor + 1).saturating_sub(visible);
    let lines: Vec<Line> = ctx
        .app
        .call_rows()
        .iter()
        .skip(first)
        .take(visible)
        .map(|r| ctx.line(r, &columns, area.width))
        .collect();
    let body = Rect {
        y: area.y + 1,
        height: area.height - 1,
        ..area
    };
    frame.render_widget(Paragraph::new(lines), body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::style::Color;
    use ratatui::Terminal;
    use tempfile::TempDir;

    /// Pcap link type of the fixtures.
    const LINKTYPE_ETHERNET: u32 = 1;
    /// Rows above the first call row: the header.
    const FIRST_ROW_Y: u16 = 1;

    fn sip(start: &str, call_id: &str, tag: &str, icid: &str) -> Vec<u8> {
        format!(
            "{start}\r\nFrom: <sip:alice@a.example.com>;tag={tag}\r\nTo: <sip:bob@b.example.com>\r\n\
             Call-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             P-Charging-Vector: icid-value=\"{icid}\"\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    struct Env {
        data: TempDir,
        caps: TempDir,
    }

    impl Env {
        fn new() -> Env {
            Env {
                data: tempfile::tempdir().unwrap(),
                caps: tempfile::tempdir().unwrap(),
            }
        }

        fn open(&self, packets: &[(f64, Vec<u8>)]) -> App {
            let path = self.caps.path().join("call.pcap");
            std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, packets)).unwrap();
            let mut app = App::new(self.data.path().into(), self.caps.path().into());
            app.open_capture(&path).unwrap();
            app
        }

        /// Rows in order: `a1` and `b1` share an icid (suggested; `b1` is
        /// answered 486), `c1` stands alone, `d1`+`e1` are linked and share
        /// an icid, `f1`+`g1` are linked by hand.
        fn clusters(&self) -> App {
            let (ue, proxy, peer) = ("10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.3:5060");
            let invite = "INVITE sip:bob@b.example.com SIP/2.0";
            let busy = "SIP/2.0 486 Busy Here";
            let call =
                |t: f64, id: &str, icid: &str| (t, udp_v4(ue, proxy, &sip(invite, id, "t", icid)));
            let packets = vec![
                call(1.0, "a1@host", "8365f781deadbeef"),
                call(2.0, "b1@host", "8365f781deadbeef"),
                (
                    2.5,
                    udp_v4(proxy, ue, &sip(busy, "b1@host", "t", "8365f781deadbeef")),
                ),
                call(3.0, "c1@host", "lone"),
                call(4.0, "d1@host", "3f9a0c21aa"),
                (
                    5.0,
                    udp_v4(proxy, peer, &sip(invite, "e1@host", "u", "3f9a0c21aa")),
                ),
                call(6.0, "f1@host", "x1"),
                call(7.0, "g1@host", "x2"),
            ];
            let mut app = self.open(&packets);
            app.link(&["sip:d1@host".to_string(), "sip:e1@host".to_string()]);
            app.link(&["sip:f1@host".to_string(), "sip:g1@host".to_string()]);
            app
        }
    }

    fn render(app: &App, width: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal.draw(|f| draw(f, f.area(), app)).unwrap();
        terminal.backend().buffer().clone()
    }

    fn lines(buf: &Buffer) -> Vec<String> {
        let w = buf.area.width as usize;
        buf.content
            .chunks(w)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect()
    }

    /// Row of `needle` in the table (the first line containing it).
    fn y_of(buf: &Buffer, needle: &str) -> u16 {
        lines(buf).iter().position(|l| l.contains(needle)).unwrap() as u16
    }

    /// Column of `needle` on line `y`, in cells.
    fn x_of(buf: &Buffer, y: u16, needle: &str) -> u16 {
        let line = &lines(buf)[y as usize];
        let byte = line.find(needle).unwrap();
        line[..byte].chars().count() as u16
    }

    /// Group column text of the row holding `key`, the first `width` cells.
    fn group_cells(buf: &Buffer, key: &str, width: usize) -> String {
        let y = y_of(buf, key);
        lines(buf)[y as usize].chars().take(width).collect()
    }

    /// Environment rows `a1`, `b1` in a suggested cluster, `d1`, `e1`
    /// linked, and `h1` sharing the icid of the linked call.
    fn linked_and_suggested(env: &Env) -> App {
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let call =
            |t: f64, id: &str, icid: &str| (t, udp_v4(ue, proxy, &sip(invite, id, "t", icid)));
        let mut app = env.open(&[
            call(1.0, "d1@host", "3f9a0c21aa"),
            call(2.0, "e1@host", "other"),
            call(3.0, "h1@host", "3f9a0c21aa"),
        ]);
        app.link(&["sip:d1@host".to_string(), "sip:e1@host".to_string()]);
        app
    }

    #[test]
    fn header_comes_first_and_the_legend_sits_under_the_list() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        let ls = lines(&buf);
        let expected = [
            ("Group", 0),
            ("Time", 11),
            ("Call-ID / Session-Id", 25),
            ("From-tag", 55),
            ("Kind", 66),
            ("From \u{2192} To", 76),
            ("Msgs", 98),
            ("Shares", 104),
            ("State", 128),
        ];
        for (name, x) in expected {
            assert_eq!(x_of(&buf, 0, name), x, "{name}");
            assert_eq!(buf[(x, 0)].fg, theme::HEADING);
            assert!(buf[(x, 0)].modifier.contains(Modifier::BOLD));
        }
        let legend = y_of(&buf, "can be linked (space to pick, L to link)");
        assert!(ls[legend as usize].starts_with("\u{25cf} linked  \u{25cb} can be linked"));
        assert!(legend > y_of(&buf, "g1@host"));
        assert!(legend < y_of(&buf, "Can link with"));
        assert_eq!(buf[(0, legend)].fg, theme::MUTED);
    }

    #[test]
    fn linked_rows_show_a_dot_and_letter_in_the_group_color() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        // Groups by first appearance: a1+b1 A, d1+e1 B, f1+g1 C.
        for (key, letter, color) in [
            ("d1@host", "B", theme::LEG_PALETTE[1]),
            ("e1@host", "B", theme::LEG_PALETTE[1]),
            ("f1@host", "C", theme::LEG_PALETTE[2]),
            ("g1@host", "C", theme::LEG_PALETTE[2]),
        ] {
            let y = y_of(&buf, key);
            assert_eq!(buf[(0, y)].symbol(), "\u{25cf}", "{key}");
            assert_eq!(buf[(2, y)].symbol(), letter, "{key}");
            assert_eq!(buf[(0, y)].fg, color, "{key}");
            assert_eq!(buf[(2, y)].fg, color, "{key}");
            assert!(buf[(2, y)].modifier.contains(Modifier::BOLD), "{key}");
            assert_eq!(
                group_cells(&buf, key, 5).trim_end(),
                format!("\u{25cf} {letter}")
            );
        }
    }

    #[test]
    fn suggested_rows_show_a_hollow_dot_letter_and_muted_link_hint() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        for key in ["a1@host", "b1@host"] {
            let y = y_of(&buf, key);
            assert_eq!(
                group_cells(&buf, key, 10).trim_end(),
                "\u{25cb} A link?",
                "{key}"
            );
            assert_eq!(buf[(0, y)].fg, theme::LEG_PALETTE[0]);
            assert_eq!(buf[(2, y)].fg, theme::LEG_PALETTE[0]);
            assert!(!buf[(2, y)].modifier.contains(Modifier::BOLD));
            assert_eq!(buf[(4, y)].fg, theme::MUTED);
        }
    }

    #[test]
    fn ungrouped_rows_have_a_blank_group_column() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        assert_eq!(group_cells(&buf, "c1@host", 11), " ".repeat(11));
    }

    #[test]
    fn group_letters_run_a_to_z_then_aa() {
        assert_eq!(group_label(0), "A");
        assert_eq!(group_label(25), "Z");
        assert_eq!(group_label(26), "AA");
        assert_eq!(group_label(27), "AB");
        assert_eq!(group_label(51), "AZ");
        assert_eq!(group_label(52), "BA");
    }

    #[test]
    fn the_27th_group_is_labelled_aa() {
        let env = Env::new();
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let mut packets = Vec::new();
        for n in 0..27u32 {
            for k in 0..2u32 {
                let id = format!("n{n:02}k{k}@host");
                let icid = format!("icid{n:02}");
                let t = f64::from(n * 2 + k) + 1.0;
                packets.push((t, udp_v4(ue, proxy, &sip(invite, &id, "t", &icid))));
            }
        }
        let mut app = env.open(&packets);
        let last = app.call_rows().len() - 1;
        app.tab_mut().list_cursor = last;
        let buf = render(&app, 160);
        assert_eq!(group_cells(&buf, "n26k1@host", 10), "\u{25cb} AA link?");
        assert_eq!(group_cells(&buf, "n26k0@host", 10), "\u{25cb} AA link?");
        assert_eq!(
            buf[(0, y_of(&buf, "n26k1@host"))].fg,
            theme::leg_color(None, 26)
        );
    }

    #[test]
    fn a_call_linked_and_suggested_shows_only_its_linked_group() {
        let env = Env::new();
        let app = linked_and_suggested(&env);
        let buf = render(&app, 160);
        let d1 = group_cells(&buf, "d1@host", 10);
        let e1 = group_cells(&buf, "e1@host", 10);
        let h1 = group_cells(&buf, "h1@host", 10);
        assert_eq!(d1.trim_end(), "\u{25cf} A", "{d1}");
        assert_eq!(e1.trim_end(), "\u{25cf} A", "{e1}");
        assert_eq!(h1.trim_end(), "\u{25cb} B link?", "{h1}");
    }

    #[test]
    fn the_legend_shows_only_when_a_group_exists() {
        let env = Env::new();
        let grouped = lines(&render(&env.clusters(), 160)).join("\n");
        assert!(
            grouped.contains("\u{25cf} linked  \u{25cb} can be linked (space to pick, L to link)")
        );
        let invite = sip(
            "INVITE sip:bob@b.example.com SIP/2.0",
            "p1@host",
            "t",
            "solo",
        );
        let plain = env.open(&[(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &invite))]);
        let out = lines(&render(&plain, 160)).join("\n");
        assert!(!out.contains("can be linked"));
        assert!(!out.contains('\u{25cf}') && !out.contains('\u{25cb}'));
    }

    #[test]
    fn narrow_width_drops_the_link_hint_before_the_letter() {
        let env = Env::new();
        let buf = render(&env.clusters(), 134);
        let out = lines(&buf).join("\n");
        assert!(!out.contains("link?"), "{out}");
        assert_eq!(group_cells(&buf, "a1@host", 5).trim_end(), "\u{25cb} A");
        assert_eq!(group_cells(&buf, "d1@host", 5).trim_end(), "\u{25cf} B");
        assert!(lines(&buf)[0].contains("State"), "other columns stay");
    }

    #[test]
    fn the_old_gutter_characters_are_gone() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        for line in lines(&buf).iter().filter(|l| l.contains("@host")) {
            for old in [
                '\u{250c}', '\u{251c}', '\u{2514}', '\u{256d}', '\u{2506}', '\u{2570}',
            ] {
                assert!(!line.contains(old), "{old} in {line}");
            }
        }
        let out = lines(&buf).join("\n");
        assert!(!out.contains("linked into one call"));
    }

    #[test]
    fn shares_column_says_what_ties_each_row() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        let shares = |key: &str| {
            let y = y_of(&buf, key);
            lines(&buf)[y as usize]
                .chars()
                .skip(104)
                .take(24)
                .collect::<String>()
        };
        assert_eq!(shares("a1@host").trim_end(), "\u{2248} icid 8365f781");
        assert_eq!(shares("c1@host").trim_end(), "");
        assert_eq!(shares("d1@host").trim_end(), "= icid 3f9a0c21");
        assert_eq!(shares("f1@host").trim_end(), "= manual");
        let y = y_of(&buf, "a1@host");
        assert_eq!(buf[(104, y)].fg, theme::LEG_PALETTE[0]);
        let y = y_of(&buf, "e1@host");
        assert_eq!(buf[(104, y)].fg, theme::LEG_PALETTE[1]);
    }

    #[test]
    fn cursor_is_bold_amber_and_candidates_amber() {
        let env = Env::new();
        let app = env.clusters();
        let buf = render(&app, 160);
        let time = |key: &str| buf[(11, y_of(&buf, key))].clone();
        assert_eq!(time("a1@host").fg, theme::CURSOR);
        assert!(time("a1@host").modifier.contains(Modifier::BOLD));
        assert_eq!(time("b1@host").fg, theme::CURSOR);
        assert!(!time("b1@host").modifier.contains(Modifier::BOLD));
        assert_ne!(time("c1@host").fg, theme::CURSOR);
        let y = y_of(&buf, "b1@host");
        assert_eq!(buf[(x_of(&buf, y, "486"), y)].fg, theme::FAILURE);
    }

    #[test]
    fn picked_rows_get_the_mark_background() {
        let env = Env::new();
        let mut app = env.clusters();
        app.tab_mut().picked_calls.insert("sip:c1@host".to_string());
        let buf = render(&app, 160);
        let y = y_of(&buf, "c1@host");
        assert_eq!(buf[(11, y)].bg, theme::mark_background());
        assert_eq!(buf[(11, y_of(&buf, "d1@host"))].bg, Color::Reset);
    }

    #[test]
    fn can_link_with_box_lists_the_candidates() {
        let env = Env::new();
        let buf = render(&env.clusters(), 160);
        let ls = lines(&buf);
        let top = y_of(&buf, "Can link with");
        assert_eq!(top, 26, "the box sits at the bottom");
        assert!(ls[top as usize].starts_with("\u{256d}"));
        let x = x_of(&buf, top, "Can link with");
        assert_eq!(buf[(x, top)].fg, theme::HEADING);
        assert!(buf[(x, top)].modifier.contains(Modifier::BOLD));
        let line = &ls[top as usize + 1];
        assert!(line.contains("\u{25cb} A b1@host"), "{line}");
        assert!(
            line.contains("P-Charging-Vector icid-value 8365f781\u{2026} equals this call"),
            "{line}"
        );
        assert!(ls[top as usize + 2].contains(
            "L link all \u{b7} space pick some, then L \u{b7} enter open without linking"
        ));
        assert!(ls[29].starts_with("\u{2570}"));
    }

    #[test]
    fn can_link_with_box_is_absent_for_a_lone_call() {
        let env = Env::new();
        let mut app = env.clusters();
        app.tab_mut().list_cursor = 2;
        assert_eq!(app.call_rows()[2].key, "sip:c1@host");
        let out = lines(&render(&app, 160)).join("\n");
        assert!(!out.contains("Can link with"));
    }

    #[test]
    fn plain_capture_shows_no_glyphs() {
        let env = Env::new();
        let invite = sip(
            "INVITE sip:bob@b.example.com SIP/2.0",
            "p1@host",
            "t",
            "solo",
        );
        let app = env.open(&[(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &invite))]);
        let buf = render(&app, 160);
        let y = y_of(&buf, "p1@host");
        assert_eq!(y, FIRST_ROW_Y);
        for x in 0..11 {
            assert_eq!(buf[(x, y)].symbol(), " ");
        }
    }

    #[test]
    fn narrow_list_drops_state_and_shares_first() {
        let env = Env::new();
        let buf = render(&env.clusters(), 80);
        let header = &lines(&buf)[0];
        assert!(header.contains("Call-ID / Session-Id"), "{header}");
        assert!(header.contains("Time"));
        assert!(!header.contains("State"));
        assert!(!header.contains("Shares"));
        assert!(lines(&buf).iter().any(|l| l.contains("a1@host")));
    }

    /// `a1` and `b1` share icid `i1`; `b1` and `c1` share `i2`. With the
    /// cursor on `a1`, `c1` is in the group through `b1`, not through `a1`.
    #[test]
    fn candidate_tied_through_another_call_names_that_call() {
        let env = Env::new();
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let ringing = "SIP/2.0 180 Ringing";
        let app = env.open(&[
            (1.0, udp_v4(ue, proxy, &sip(invite, "a1@host", "t", "i1"))),
            (2.0, udp_v4(ue, proxy, &sip(invite, "b1@host", "t", "i1"))),
            (2.5, udp_v4(proxy, ue, &sip(ringing, "b1@host", "t", "i2"))),
            (3.0, udp_v4(ue, proxy, &sip(invite, "c1@host", "t", "i2"))),
        ]);
        let buf = render(&app, 160);
        let ls = lines(&buf);
        let top = y_of(&buf, "Can link with") as usize;
        let b1 = ls
            .iter()
            .skip(top)
            .find(|l| l.contains(" b1@host "))
            .unwrap();
        assert!(
            b1.contains("P-Charging-Vector icid-value i1 equals this call"),
            "{b1}"
        );
        let c1 = ls
            .iter()
            .skip(top)
            .find(|l| l.contains(" c1@host "))
            .unwrap();
        assert!(
            c1.contains("P-Charging-Vector icid-value i2 equals b1@host"),
            "{c1}"
        );
    }

    /// `b1` shares icid `i1` with `a1`; `c1` is linked to `b1` by hand and
    /// shares nothing, so its line names the link.
    #[test]
    fn candidate_linked_by_hand_names_its_linked_call() {
        let env = Env::new();
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let mut app = env.open(&[
            (1.0, udp_v4(ue, proxy, &sip(invite, "a1@host", "t", "i1"))),
            (2.0, udp_v4(ue, proxy, &sip(invite, "b1@host", "t", "i1"))),
            (3.0, udp_v4(ue, proxy, &sip(invite, "c1@host", "t", "z1"))),
        ]);
        app.link(&["sip:b1@host".to_string(), "sip:c1@host".to_string()]);
        let buf = render(&app, 160);
        let ls = lines(&buf);
        let top = y_of(&buf, "Can link with") as usize;
        let b1 = ls
            .iter()
            .skip(top)
            .find(|l| l.contains(" b1@host "))
            .unwrap();
        assert!(
            b1.contains("P-Charging-Vector icid-value i1 equals this call"),
            "{b1}"
        );
        let c1 = ls
            .iter()
            .skip(top)
            .find(|l| l.contains(" c1@host "))
            .unwrap();
        assert!(c1.contains("linked with b1@host"), "{c1}");
    }

    #[test]
    fn candidate_reason_names_the_call_it_is_tied_to() {
        assert_eq!(
            candidate_reason(
                "sip:c1@host",
                "b2b:FAFSU5KKBKXNMTU7",
                Partner::Key("sip:B2B.0-3HT3JQ35S5HFOG4D-leguidaa")
            ),
            "Call-ID rule b2b id FAFSU5KK\u{2026} equals B2B.0-3HT3JQ35S5HFOG\u{2026}"
        );
        assert_eq!(
            candidate_reason(
                "dia:s1",
                "icid:3f9a0c21deadbeef",
                Partner::Key("sip:a1@host")
            ),
            "IMS-Charging-Identifier 3f9a0c21\u{2026} equals the icid-value of a1@host"
        );
        assert_eq!(
            candidate_reason("sip:b1@host", "sid:abc", Partner::Key("sip:a1@host")),
            "Session-ID header abc equals a1@host"
        );
    }

    #[test]
    fn candidate_reason_names_the_header_of_the_shared_id() {
        assert_eq!(
            candidate_reason("sip:b1@host", "icid:3f9a0c21deadbeef", Partner::ThisCall),
            "P-Charging-Vector icid-value 3f9a0c21\u{2026} equals this call"
        );
        assert_eq!(
            candidate_reason("dia:s1", "icid:3f9a0c21deadbeef", Partner::ThisCall),
            "IMS-Charging-Identifier 3f9a0c21\u{2026} equals this call's icid-value"
        );
        assert_eq!(
            candidate_reason("sip:b1@host", "sid:abc", Partner::ThisCall),
            "Session-ID header abc equals this call"
        );
        assert_eq!(
            candidate_reason("sip:b1@host", "b2b:3HT3JQ35S5HFOG4D", Partner::ThisCall),
            "Call-ID rule b2b id 3HT3JQ35\u{2026} equals this call"
        );
    }

    #[test]
    fn short_area_without_the_box_keeps_the_full_table() {
        let env = Env::new();
        let app = env.clusters();
        let mut terminal = Terminal::new(TestBackend::new(160, 5)).unwrap();
        terminal.draw(|f| draw(f, f.area(), &app)).unwrap();
        let ls = lines(terminal.backend().buffer());
        assert!(!ls.join("\n").contains("Can link with"));
        for y in 1..4 {
            assert!(ls[y].contains("@host"), "row {y} is empty: {ls:?}");
        }
    }
}
