//! The copy menu (`y`): what can be copied from the current screen, in
//! titled groups, each item with its key, what it copies and a preview.
//!
//! Opening the menu builds only the previews; the text of an item is built
//! when it is chosen, from the state the menu was opened on (keys go to the
//! menu while it is open, so that state does not change).

use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{move_cursor, App, Flow, Screen};
use crate::export::copy::{self as text, Side};
use crate::export::diff_text::{self, Format};
use crate::export::wireshark;
use crate::model::{Message, Payload};

/// Title of the popup.
const TITLE: &str = "y \u{b7} Copy";

/// Widest the popup is drawn, borders included.
const POPUP_WIDTH: u16 = 72;

/// Cells the two borders take across the popup, in width or in height.
const BORDER_CELLS: u16 = 2;

/// Lines under the groups: a blank line and the key line.
const FOOTER_LINES: u16 = 2;

/// Drawn before the item under the cursor.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Takes the place of the cursor glyph on the other items.
const NO_CURSOR: &str = "  ";

/// Columns between the key, what it copies and the preview.
const COLUMN_GAP: &str = "  ";

/// Preview of an item that has nothing to copy.
const NOTHING: &str = "-";

/// Marks a cut preview.
const ELLIPSIS: char = '\u{2026}';

/// Bytes of the message the hex dump preview shows: one dump line.
const HEX_PREVIEW_BYTES: usize = 16;

/// Separates notes that follow a copy confirmation.
const NOTE_JOIN: &str = " \u{b7} ";

/// Info shown after copying a Wireshark filter while the components filter
/// is on but none of its components is a lane of the call.
pub const NO_COMPONENT_LANE_NOTE: &str =
    "components filter has no lane in this call; filter copied without addresses";

/// The popup's key line.
const HINTS: [Hint; 3] = [
    hint("j/k \u{2191}\u{2193}", "move"),
    hint("enter", "copy"),
    hint("esc", "close"),
];

/// Where the text of an item comes from. `Text` holds a short text built
/// with the preview; the others are built only when chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopySource {
    /// A text already built, or `None` when there is nothing to copy.
    Text(Option<String>),
    /// The Flow cursor message as text.
    Message,
    /// The Flow cursor message with its packet summary lines.
    Packet,
    /// The Flow cursor message bytes as a hex dump.
    MessageHex,
    /// The open flow as plain ladder lines.
    Flow,
    /// The Wireshark filter of the open flow's call.
    Wireshark,
    /// The open flow saved as SVG with the Export popup's defaults; the
    /// path written is copied (see `App::copy_flow_svg`).
    FlowSvg,
    /// The whole diff in a format, with the screen's toggles.
    Diff(Format),
}

/// What choosing an item does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyAction {
    /// Copies the text of `source`, named `what` in the status line.
    Copy { what: String, source: CopySource },
    /// Replaces the menu with these groups, such as the formats of the
    /// whole diff.
    Open(Vec<CopyGroup>),
}

/// One line of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyItem {
    /// Copies at once when typed.
    pub key: char,
    /// What the item copies.
    pub label: &'static str,
    /// The first line of what the item copies, shown muted.
    pub preview: String,
    /// What happens when the item is chosen.
    pub action: CopyAction,
}

impl CopyItem {
    /// An item that copies the short `text` it previews.
    fn text(key: char, label: &'static str, what: &str, text: Option<String>) -> Self {
        let preview = text.as_deref().map_or(NOTHING, first_line).to_string();
        Self::lazy(key, label, what, preview, CopySource::Text(text))
    }

    /// An item whose text `source` builds when it is chosen.
    fn lazy(
        key: char,
        label: &'static str,
        what: &str,
        preview: String,
        source: CopySource,
    ) -> Self {
        CopyItem {
            key,
            label,
            preview,
            action: CopyAction::Copy {
                what: what.to_string(),
                source,
            },
        }
    }
}

/// The first line of `text`.
fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("")
}

/// Items under a heading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyGroup {
    /// The heading, drawn in the heading color.
    pub title: &'static str,
    /// The items, in display order.
    pub items: Vec<CopyItem>,
}

/// What a key did to the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyOutcome {
    /// Keep the menu open.
    Stay,
    /// Copy the text of `source`, named `what`, and close.
    Copy {
        /// What is copied, as named in the status line.
        what: String,
        /// Where the text comes from.
        source: CopySource,
    },
    /// Close without copying.
    Close,
}

/// The open copy menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyForm {
    /// The menu's groups, in display order.
    pub groups: Vec<CopyGroup>,
    /// Index of the item under the cursor, counting across groups.
    pub cursor: usize,
}

impl CopyForm {
    /// A menu of `groups` with the cursor on the first item.
    pub fn new(groups: Vec<CopyGroup>) -> Self {
        CopyForm { groups, cursor: 0 }
    }

    /// Every item in display order.
    fn items(&self) -> impl Iterator<Item = &CopyItem> {
        self.groups.iter().flat_map(|g| &g.items)
    }

    /// Applies a key: an item key chooses that item, the arrows move,
    /// enter chooses the cursor item, esc closes.
    pub fn key(&mut self, key: KeyEvent) -> CopyOutcome {
        let len = self.items().count();
        if move_cursor(&mut self.cursor, len, key) {
            return CopyOutcome::Stay;
        }
        let chosen = match key.code {
            KeyCode::Esc => return CopyOutcome::Close,
            KeyCode::Enter => self.items().nth(self.cursor).cloned(),
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.items().find(|i| i.key == c).cloned()
            }
            _ => None,
        };
        match chosen.map(|item| item.action) {
            Some(CopyAction::Open(groups)) => {
                *self = CopyForm::new(groups);
                CopyOutcome::Stay
            }
            Some(CopyAction::Copy { what, source }) => CopyOutcome::Copy { what, source },
            None => CopyOutcome::Stay,
        }
    }
}

/// The text a chosen item copies, and notes for the status line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Produced {
    /// `None` when there is nothing to copy.
    pub text: Option<String>,
    /// Shown after the copy confirmation.
    pub note: Option<String>,
}

/// Builds the text of `source` from the state the menu was opened on.
pub fn produce(app: &App, source: &CopySource) -> Produced {
    let message = || app.current_message();
    let text = match source {
        CopySource::Text(text) => text.clone(),
        CopySource::Message => message().map(|m| text::message_text(&m)),
        CopySource::Packet => message().map(|m| text::packet_text(&m)),
        CopySource::MessageHex => message().map(|m| text::hex_dump(&m.raw)),
        CopySource::Flow => app.tab().flow.as_ref().map(super::flow::flow_text),
        CopySource::Wireshark => return produce_wireshark(app),
        CopySource::FlowSvg => None,
        CopySource::Diff(format) => Some(whole_diff(app, *format)),
    };
    Produced { text, note: None }
}

/// The Wireshark filter of the open flow's call. The notes say when the
/// components filter has no lane in the call and which ports Wireshark
/// must decode as SIP or Diameter.
fn produce_wireshark(app: &App) -> Produced {
    let Some(flow) = app.tab().flow.as_ref() else {
        return Produced::default();
    };
    let addresses = component_addresses(app, flow);
    let active = app.tab().components.active();
    let components = active.then_some(wireshark::Components {
        ips: &addresses,
        mode: app.tab().components.mode,
    });
    let filter = wireshark::display_filter(
        &call_keys(app, flow.call),
        components,
        &app.settings.messages,
        &app.settings,
    );
    let mut notes = Vec::new();
    if active && addresses.is_empty() {
        notes.push(NO_COMPONENT_LANE_NOTE.to_string());
    }
    notes.extend(wireshark::decode_as_hint(&app.settings));
    Produced {
        text: (!filter.is_empty()).then_some(filter),
        note: (!notes.is_empty()).then(|| notes.join(NOTE_JOIN)),
    }
}

/// The whole diff in `format`, following the screen's toggles.
fn whole_diff(app: &App, format: Format) -> String {
    diff_text::render(
        &app.tab().diff_rows,
        &super::diff::title_line(app),
        format,
        app.tab().diff_only_changes,
        app.tab().diff_hide_per_run,
    )
}

/// The copy menu for the screen `app` shows; `None` when it offers nothing
/// to copy.
pub fn menu(app: &App) -> Option<CopyForm> {
    let groups = match app.screen() {
        Screen::Flow => flow_groups(app)?,
        Screen::CallList => call_list_groups(app)?,
        Screen::Message => message_groups(app)?,
        Screen::Diff => diff_groups(app)?,
        Screen::Greeting | Screen::Quit => return None,
    };
    Some(CopyForm::new(groups))
}

/// Line `n` of a message's display text.
fn message_line(m: &Message, n: usize) -> Option<String> {
    m.display_text().lines().nth(n).map(str::to_string)
}

/// `Call-ID` or `Session-Id`, after the message's protocol.
fn id_name(m: &Message) -> &'static str {
    match m.payload {
        Payload::Diameter(_) => "Session-Id",
        _ => "Call-ID",
    }
}

/// The keys of call `call`, empty when there is no such call.
fn call_keys(app: &App, call: usize) -> Vec<String> {
    app.calls()
        .get(call)
        .map(|c| c.keys.clone())
        .unwrap_or_default()
}

/// The Flow menu: the pane line, the cursor message and the call.
fn flow_groups(app: &App) -> Option<Vec<CopyGroup>> {
    let flow = app.tab().flow.as_ref()?;
    let m = app.current_message()?;
    Some(vec![
        pane_line_group(&m, app.tab().pane_line),
        message_group(&m),
        call_group(app, flow),
    ])
}

/// Header, value and name of the line under the pane cursor.
fn pane_line_group(m: &Message, line: usize) -> CopyGroup {
    let parts = message_line(m, line).map(|l| text::line_parts(&l));
    let header = parts.as_ref().map(|p| p.header.clone());
    let value = parts.as_ref().map(|p| p.value.clone());
    let name = parts.and_then(|p| p.name);
    CopyGroup {
        title: "This line of the message",
        items: vec![
            CopyItem::text('e', "header", "header", header),
            CopyItem::text('v', "value only", "value", value),
            CopyItem::text('n', "name only", "name", name),
        ],
    }
}

/// The cursor message as text, with its packet summary, as hex and its id.
fn message_group(m: &Message) -> CopyGroup {
    let hex_preview = text::hex_dump(&m.raw[..m.raw.len().min(HEX_PREVIEW_BYTES)]);
    let id = m.key().map(|k| text::key_value(&k).to_string());
    CopyGroup {
        title: "This message",
        items: vec![
            CopyItem::lazy(
                'm',
                "message as text",
                "message",
                message_preview(m),
                CopySource::Message,
            ),
            CopyItem::lazy(
                'p',
                "packet as text",
                "packet",
                text::frame_line(m),
                CopySource::Packet,
            ),
            CopyItem::lazy(
                'x',
                "message as hex",
                "hex dump",
                format!("{hex_preview} {ELLIPSIS}"),
                CopySource::MessageHex,
            ),
            CopyItem::text('c', "Call-ID / Session-Id", id_name(m), id),
        ],
    }
}

/// The first line of a message without decoding all of it: the SIP start
/// line, else the label.
fn message_preview(m: &Message) -> String {
    match m.payload {
        Payload::Sip(_) => {
            let end = m
                .raw
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(m.raw.len());
            String::from_utf8_lossy(&m.raw[..end])
                .trim_end()
                .to_string()
        }
        _ => m.label(),
    }
}

/// The call as a flow, its keys and its Wireshark filter.
fn call_group(app: &App, flow: &Flow) -> CopyGroup {
    let keys = call_keys(app, flow.call);
    let flow_preview = format!(
        "{}, {}",
        counted(flow.rows.len(), "message"),
        counted(flow.lanes.len(), "lane")
    );
    let filter_preview =
        wireshark::display_filter(&keys, None, &app.settings.messages, &app.settings);
    let svg_preview = super::export::form(app).map_or_else(|| NOTHING.to_string(), |f| f.file);
    CopyGroup {
        title: "This call",
        items: vec![
            CopyItem::lazy('f', "flow as text", "flow", flow_preview, CopySource::Flow),
            CopyItem::text(
                'a',
                "all keys of the call",
                "keys",
                Some(text::keys_text(&keys)),
            ),
            CopyItem::lazy(
                'w',
                "Wireshark filter",
                "Wireshark filter",
                filter_preview,
                CopySource::Wireshark,
            ),
            CopyItem::lazy(
                's',
                "flow as SVG",
                "flow as SVG",
                svg_preview,
                CopySource::FlowSvg,
            ),
        ],
    }
}

/// `n noun`, the noun in the plural unless `n` is 1.
fn counted(n: usize, noun: &str) -> String {
    match n {
        1 => format!("1 {noun}"),
        n => format!("{n} {noun}s"),
    }
}

/// Addresses of the flow's messages that sit in a checked component lane,
/// in order of first appearance.
fn component_addresses(app: &App, flow: &Flow) -> Vec<IpAddr> {
    let Some(session) = app.tab().session() else {
        return Vec::new();
    };
    let messages = session.store.messages();
    let checked = |lane: usize| {
        flow.lanes
            .get(lane)
            .is_some_and(|l| !l.folded && app.tab().components.checked.contains(&l.name))
    };
    let mut out = Vec::new();
    for row in &flow.rows {
        let Some(m) = messages.get(row.message_id) else {
            continue;
        };
        for (lane, ip) in [(row.from, m.src.ip()), (row.to, m.dst.ip())] {
            if checked(lane) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// The Call List menu: the cursor row and its call.
fn call_list_groups(app: &App) -> Option<Vec<CopyGroup>> {
    let row = app.call_rows().get(app.tab().list_cursor)?;
    let keys = call_keys(app, row.call);
    let key = text::key_value(&row.key).to_string();
    Some(vec![CopyGroup {
        title: "This row",
        items: vec![
            CopyItem::text('c', "key of the row", "key", Some(key)),
            CopyItem::text(
                'a',
                "all keys of its call",
                "keys",
                Some(text::keys_text(&keys)),
            ),
            CopyItem::text('r', "row as text", "row", Some(text::call_row_text(row))),
        ],
    }])
}

/// The Message screen menu: the line under the cursor, as header, value
/// or name.
fn message_groups(app: &App) -> Option<Vec<CopyGroup>> {
    let m = app.current_message()?;
    Some(vec![pane_line_group(&m, app.tab().pane_line)])
}

/// The Diff menu: the cursor row, then the whole diff.
fn diff_groups(app: &App) -> Option<Vec<CopyGroup>> {
    let rows = app.visible_diff_rows();
    let row = rows.get(app.tab().diff_cursor)?;
    let this_row = CopyGroup {
        title: "This row",
        items: vec![
            CopyItem::text(
                'r',
                "row (field: A | B)",
                "row",
                Some(text::diff_row_text(row)),
            ),
            CopyItem::text(
                'a',
                "changed part of A",
                "changed part of A",
                text::changed_part(row, Side::A),
            ),
            CopyItem::text(
                'b',
                "changed part of B",
                "changed part of B",
                text::changed_part(row, Side::B),
            ),
        ],
    };
    let formats = diff_formats();
    let preview = formats
        .items
        .iter()
        .map(|i| i.label)
        .collect::<Vec<_>>()
        .join(", ");
    let whole = CopyGroup {
        title: "The whole diff",
        items: vec![CopyItem {
            key: 'w',
            label: "whole diff",
            preview,
            action: CopyAction::Open(vec![formats]),
        }],
    };
    Some(vec![this_row, whole])
}

/// The formats the whole diff can be copied in; each is rendered only when
/// chosen.
fn diff_formats() -> CopyGroup {
    let format = |key, label, what, preview: &str, format| {
        CopyItem::lazy(
            key,
            label,
            what,
            preview.to_string(),
            CopySource::Diff(format),
        )
    };
    CopyGroup {
        title: "Whole diff as",
        items: vec![
            format(
                's',
                "side by side",
                "diff (side by side)",
                "field, A and B columns",
                Format::SideBySide,
            ),
            format(
                'u',
                "unified",
                "diff (unified)",
                "- and + lines",
                Format::Unified,
            ),
            format(
                'm',
                "Markdown",
                "diff (Markdown)",
                "a Markdown table",
                Format::Markdown,
            ),
        ],
    }
}

/// Shortens `text` to `width` cells, ending in an ellipsis when cut.
fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}{ELLIPSIS}")
}

/// One item line: cursor glyph, amber key, what it copies padded to
/// `label_width`, muted preview clipped to the rest of `width`.
fn item_line(item: &CopyItem, selected: bool, label_width: usize, width: usize) -> Line<'static> {
    let glyph = if selected { CURSOR_GLYPH } else { NO_CURSOR };
    let key_style = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let label_style = if selected {
        theme::cursor_style()
    } else {
        Style::new()
    };
    let used = glyph.chars().count() + 1 + 2 * COLUMN_GAP.len() + label_width;
    let preview = clip(&item.preview, width.saturating_sub(used));
    Line::from(vec![
        Span::styled(glyph, theme::cursor_style()),
        Span::styled(item.key.to_string(), key_style),
        Span::raw(COLUMN_GAP),
        Span::styled(format!("{:<label_width$}", item.label), label_style),
        Span::raw(COLUMN_GAP),
        Span::styled(preview, Style::new().fg(theme::MUTED)),
    ])
}

/// The menu lines: each group's heading and items, a blank line between
/// groups.
fn menu_lines(form: &CopyForm, width: usize) -> Vec<Line<'static>> {
    let label_width = form
        .items()
        .map(|i| i.label.chars().count())
        .max()
        .unwrap_or(0);
    let heading = Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD);
    let mut lines = Vec::new();
    let mut at = 0;
    for (g, group) in form.groups.iter().enumerate() {
        if g > 0 {
            lines.push(Line::default());
        }
        lines.push(Line::styled(group.title, heading));
        for item in &group.items {
            lines.push(item_line(item, at == form.cursor, label_width, width));
            at += 1;
        }
    }
    lines
}

/// Draws the copy menu `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &CopyForm) {
    let width = usize::from(POPUP_WIDTH.min(area.width).saturating_sub(BORDER_CELLS));
    let lines = menu_lines(form, width);
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(FOOTER_LINES + BORDER_CELLS);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, height);
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &HINTS);
}

/// Draws the copy menu over `area` while it is open.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.copy_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn item(key: char, label: &'static str, text: Option<&str>) -> CopyItem {
        CopyItem::text(key, label, label, text.map(str::to_string))
    }

    fn form() -> CopyForm {
        CopyForm::new(vec![
            CopyGroup {
                title: "First",
                items: vec![
                    item('h', "header", Some("Call-ID: a1")),
                    item('n', "name", None),
                ],
            },
            CopyGroup {
                title: "Second",
                items: vec![CopyItem {
                    key: 'w',
                    label: "whole",
                    preview: "side".into(),
                    action: CopyAction::Open(vec![CopyGroup {
                        title: "Formats",
                        items: vec![CopyItem::lazy(
                            's',
                            "side",
                            "side",
                            "p".into(),
                            CopySource::Diff(Format::SideBySide),
                        )],
                    }]),
                }],
            },
        ])
    }

    fn press(f: &mut CopyForm, code: KeyCode) -> CopyOutcome {
        f.key(KeyEvent::from(code))
    }

    fn copied(what: &str, source: CopySource) -> CopyOutcome {
        CopyOutcome::Copy {
            what: what.into(),
            source,
        }
    }

    fn fixed(text: Option<&str>) -> CopySource {
        CopySource::Text(text.map(str::to_string))
    }

    #[test]
    fn item_key_chooses_at_once() {
        let mut f = form();
        assert_eq!(
            press(&mut f, KeyCode::Char('h')),
            copied("header", fixed(Some("Call-ID: a1")))
        );
    }

    #[test]
    fn arrows_and_enter_choose_the_cursor_item() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Down), CopyOutcome::Stay);
        assert_eq!(f.cursor, 1);
        assert_eq!(press(&mut f, KeyCode::Enter), copied("name", fixed(None)));
    }

    #[test]
    fn esc_closes_and_other_keys_stay() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Char('z')), CopyOutcome::Stay);
        assert_eq!(press(&mut f, KeyCode::Esc), CopyOutcome::Close);
        let ctrl_h = KeyEvent::new(KeyCode::Char('h'), KeyModifiers::CONTROL);
        assert_eq!(f.key(ctrl_h), CopyOutcome::Stay);
    }

    #[test]
    fn an_open_item_replaces_the_menu() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Char('w')), CopyOutcome::Stay);
        assert_eq!(f.groups[0].title, "Formats");
        assert_eq!(f.cursor, 0);
        assert_eq!(press(&mut f, KeyCode::Char('h')), CopyOutcome::Stay);
        assert_eq!(
            press(&mut f, KeyCode::Char('s')),
            copied("side", CopySource::Diff(Format::SideBySide))
        );
    }

    #[test]
    fn text_items_preview_their_first_line_or_a_dash() {
        assert_eq!(item('a', "a", Some("one\ntwo")).preview, "one");
        assert_eq!(item('a', "a", None).preview, "-");
    }

    fn render(f: &CopyForm, width: u16, height: u16) -> Buffer {
        let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
        t.draw(|frame| draw_form(frame, frame.area(), f)).unwrap();
        t.backend().buffer().clone()
    }

    fn text(buf: &Buffer) -> Vec<String> {
        buf.content
            .chunks(usize::from(buf.area.width))
            .map(|r| r.iter().map(|c| c.symbol()).collect::<String>())
            .collect()
    }

    #[test]
    fn draws_headings_items_previews_and_keys() {
        let buf = render(&form(), 80, 14);
        let lines = text(&buf);
        let all = lines.join("\n");
        assert!(all.contains("y \u{b7} Copy"), "{all}");
        assert!(all.contains("\u{203a} h  header  Call-ID: a1"), "{all}");
        assert!(all.contains("  n  name    -"), "{all}");
        assert!(all.contains("w  whole   side"), "{all}");
        assert!(all.contains("enter copy"), "{all}");
        let y = lines.iter().position(|l| l.contains("First")).unwrap();
        let x = lines[y].find("First").unwrap();
        let x = u16::try_from(lines[y][..x].chars().count()).unwrap();
        assert_eq!(buf[(x, u16::try_from(y).unwrap())].fg, theme::HEADING);
    }

    /// The Flow of a one-INVITE capture, its copy menu open.
    fn flow_menu(dir: &tempfile::TempDir) -> App {
        use crate::capture_fixtures::{pcap_bytes, udp_v4};
        let sip =
            "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                   To: <sip:bob@b.example.com>\r\nCall-ID: a1@host\r\nCSeq: 1 INVITE\r\n\
                   Content-Length: 0\r\n\r\n";
        let path = dir.path().join("c.pcap");
        let packets = vec![(
            1.0,
            udp_v4("10.0.0.1:5060", "10.0.0.2:5060", sip.as_bytes()),
        )];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(dir.path().join("data"), dir.path().into());
        app.open_capture(&path).unwrap();
        for code in [
            KeyCode::Enter,
            KeyCode::Tab,
            KeyCode::Down,
            KeyCode::Char('y'),
        ] {
            app.handle_key(KeyEvent::from(code));
        }
        assert_eq!(app.popup, crate::app::Popup::Copy);
        app
    }

    #[test]
    fn flow_menu_shows_the_three_groups_with_previews() {
        let dir = tempfile::tempdir().unwrap();
        let app = flow_menu(&dir);
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| crate::ui::draw(f, &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let lines = text(&buf);
        let all = lines.join("\n");
        for expected in [
            "y \u{b7} Copy",
            "This line of the message",
            "\u{203a} e  header                From: <sip:alice@a.example.com>;tag=1",
            "  v  value only            <sip:alice@a.example.com>;tag=1",
            "  n  name only             From",
            "This message",
            "  m  message as text       INVITE sip:bob@b.example.com SIP/2.0",
            "  p  packet as text        Frame: 1970-01-01 00:00:01.000000 UTC",
            "  x  message as hex        0000  49 4e 56 49 54 45",
            "  c  Call-ID / Session-Id  a1@host",
            "This call",
            "  f  flow as text          1 message, 2 lanes",
            "  a  all keys of the call  a1@host",
            "  w  Wireshark filter      sip.Call-ID in {\"a1@host\"}",
            "j/k \u{2191}\u{2193} move \u{b7} enter copy \u{b7} esc close",
        ] {
            assert!(all.contains(expected), "missing {expected:?} in\n{all}");
        }
        let y = lines
            .iter()
            .position(|l| l.contains("  x  message"))
            .unwrap();
        let col = lines[y].find("x  message").unwrap();
        let x = u16::try_from(lines[y][..col].chars().count()).unwrap();
        let y = u16::try_from(y).unwrap();
        assert_eq!(buf[(x, y)].fg, theme::CURSOR, "keys are amber");
        assert_eq!(buf[(x + 25, y)].fg, theme::MUTED, "previews are muted");
    }

    #[test]
    fn s_saves_the_flow_as_svg_and_copies_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_menu(&dir);
        let screen = text(&{
            let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
            t.draw(|f| crate::ui::draw(f, &app)).unwrap();
            t.backend().buffer().clone()
        })
        .join("\n");
        assert!(
            screen.contains("  s  flow as SVG           c-call-1.svg"),
            "{screen}"
        );
        app.handle_key(KeyEvent::from(KeyCode::Char('s')));
        assert_eq!(app.popup, crate::app::Popup::None);
        let path = dir.path().join("c-call-1.svg");
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("<svg"));
        let copied = app.take_clipboard().unwrap();
        assert_eq!(
            std::fs::canonicalize(&copied).unwrap(),
            std::fs::canonicalize(&path).unwrap()
        );
        let status = app.status.unwrap();
        assert_eq!(status.kind, crate::app::StatusKind::Info);
        assert!(status.text.ends_with("copied path"), "{}", status.text);
    }

    #[test]
    fn s_on_an_existing_file_asks_in_the_export_popup() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = flow_menu(&dir);
        let path = dir.path().join("c-call-1.svg");
        std::fs::write(&path, "old").unwrap();
        app.handle_key(KeyEvent::from(KeyCode::Char('s')));
        assert_eq!(app.popup, crate::app::Popup::Export);
        let form = app.export_form.as_ref().unwrap();
        assert_eq!(
            form.notice.as_deref(),
            Some(crate::ui::export::REPLACE_NOTICE)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(app.take_clipboard(), None);
        app.handle_key(KeyEvent::from(KeyCode::Char('y')));
        assert_eq!(app.popup, crate::app::Popup::None);
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("<svg"));
        assert!(app.take_clipboard().is_some());
    }

    #[test]
    fn tiny_terminals_do_not_panic() {
        for (w, h) in [(1, 1), (10, 3), (20, 6)] {
            render(&form(), w, h);
        }
    }
}
