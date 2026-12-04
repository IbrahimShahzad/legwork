//! The title bar and the key-hint bar.
//!
//! Both bars are one row, carry no background and take their colors from
//! the theme: amber bold keys, muted actions.

use std::path::PathBuf;

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::theme;
use crate::app::{shorten, App, Screen, MAX_TAB_LABEL};

/// Separates one hint from the next.
pub const SEPARATOR: &str = " \u{b7} ";

/// Name shown at the left of the title bar.
const APP_NAME: &str = "legwork";

/// Gap between the app name and the file name.
const TITLE_GAP: &str = "  ";
/// Joins the file names of merged captures in the title.
const CAPTURE_JOIN: &str = " + ";

/// One key and what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    /// The key as the user types it, such as `esc` or `ctrl-s`.
    pub key: &'static str,
    /// What the key does on this screen.
    pub action: &'static str,
}

/// Shorthand for building the static hint tables.
pub const fn hint(key: &'static str, action: &'static str) -> Hint {
    Hint { key, action }
}

/// Moves the cursor one row in a list: the vim keys or the arrows.
pub const MOVE: Hint = hint("j/k \u{2191}\u{2193}", "move");
/// Moves the cursor one row where letters are typed as text.
pub const TEXT_MOVE: Hint = hint("\u{2191}\u{2193} ctrl-n/p", "move");

/// Opens what is under the cursor in a new tab.
pub const NEW_TAB: Hint = hint("T", "new tab");
/// Switches to the previous or next tab.
pub const SWITCH_TAB: Hint = hint("{ }", "tabs");

/// Joins two tabs in the tab strip.
const TAB_JOIN: &str = " \u{2502} ";
/// Ends the tab strip: `T` opens another tab.
const NEW_TAB_TAIL: &str = "  + T";
/// Stands for tabs the strip has no room for.
const HIDDEN_TABS: &str = "\u{2026}";
/// Label lengths the strip tries in turn until every tab fits; with the
/// last one, tabs that still do not fit are hidden around the active one.
const STRIP_LABEL_CAPS: [usize; 4] = [MAX_TAB_LABEL, 16, 12, 8];

/// Hint bar of the Call List.
const CALL_LIST_HINTS: [Hint; 15] = [
    hint("enter", "flow"),
    hint("space", "pick"),
    hint("L", "link"),
    hint("u", "unlink"),
    hint("U", "split"),
    hint("D", "clean up"),
    hint("f", "filter"),
    hint("c", "components"),
    hint("/", "search"),
    hint("y", "copy"),
    hint("o", "open"),
    hint("s", "settings"),
    NEW_TAB,
    SWITCH_TAB,
    hint("?", "keys"),
];

/// Hint bar of the Call Flow.
const FLOW_HINTS: [Hint; 19] = [
    hint("esc", "back"),
    hint("enter", "message"),
    hint("space", "mark"),
    hint("=", "match A"),
    hint("f", "filter"),
    hint("c", "components"),
    hint("O", "lanes"),
    hint("n", "name"),
    hint("y", "copy"),
    hint("s", "settings"),
    hint("t", "pane"),
    hint("p", "ports"),
    hint("a", "note"),
    hint("m", "highlight"),
    hint("v", "range"),
    hint("e", "export"),
    NEW_TAB,
    SWITCH_TAB,
    hint("?", "keys"),
];

/// Hint bar of the Call Flow of a linked call: the same plus the leg jumps,
/// placed before the keys hint so narrow terminals drop the last hints first.
const FLOW_HINTS_LINKED: [Hint; 20] = [
    hint("esc", "back"),
    hint("enter", "message"),
    hint("space", "mark"),
    hint("=", "match A"),
    hint("f", "filter"),
    hint("c", "components"),
    hint("O", "lanes"),
    hint("n", "name"),
    hint("y", "copy"),
    hint("s", "settings"),
    hint("t", "pane"),
    hint("p", "ports"),
    hint("[ ]", "legs"),
    hint("a", "note"),
    hint("m", "highlight"),
    hint("v", "range"),
    hint("e", "export"),
    NEW_TAB,
    SWITCH_TAB,
    hint("?", "keys"),
];

/// Hint bar of the full Message screen.
const MESSAGE_HINTS: [Hint; 7] = [
    hint("esc", "back"),
    MOVE,
    hint("y", "copy"),
    hint("s", "settings"),
    NEW_TAB,
    SWITCH_TAB,
    hint("?", "keys"),
];

/// Hint bar of the Diff screen.
const DIFF_HINTS: [Hint; 8] = [
    hint("esc", "back"),
    MOVE,
    hint("z", "hide per-run"),
    hint("d", "only changes"),
    hint("y", "copy"),
    NEW_TAB,
    SWITCH_TAB,
    hint("?", "keys"),
];

/// Hint bar of the greeting: the only keys it answers to.
pub const GREETING_HINTS: [Hint; 4] = [
    hint("enter", "continue"),
    hint("o", "open"),
    hint("?", "keys"),
    hint("q", "quit"),
];

/// Hint bar of the quit screen: its only two keys.
pub const QUIT_HINTS: [Hint; 2] = [hint("y", "quit"), hint("n", "stay")];

/// The key hints shown at the bottom of `screen`, in display order.
pub fn hints_for(screen: Screen) -> &'static [Hint] {
    match screen {
        Screen::CallList => &CALL_LIST_HINTS,
        Screen::Flow => &FLOW_HINTS,
        Screen::Message => &MESSAGE_HINTS,
        Screen::Diff => &DIFF_HINTS,
        Screen::Greeting => &GREETING_HINTS,
        Screen::Quit => &QUIT_HINTS,
    }
}

/// The hints for the current state of `app`: the Call Flow of a linked call
/// also lists the leg jumps.
pub fn hints_for_app(app: &App) -> &'static [Hint] {
    let linked = app.tab().flow.as_ref().is_some_and(super::flow::has_legs);
    match app.screen() {
        Screen::Flow if linked => &FLOW_HINTS_LINKED,
        screen => hints_for(screen),
    }
}

/// Draws the title bar: the app name in bold, then the open file and its
/// call summary in muted.
///
/// With more than one tab open the bar is the tab strip instead; see
/// [`strip_spans`].
pub fn draw_title(frame: &mut Frame, area: Rect, app: &App) {
    if app.tabs().len() > 1 {
        let line = Line::from(strip_spans(app, usize::from(area.width)));
        frame.render_widget(Paragraph::new(line), area);
        return;
    }
    let muted = Style::new().fg(theme::MUTED);
    let mut spans = vec![Span::styled(
        APP_NAME,
        Style::new().add_modifier(Modifier::BOLD),
    )];
    if let Some(text) = summary(app) {
        spans.push(Span::styled(format!("{TITLE_GAP}{text}"), muted));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// One tab as the strip draws it.
struct StripTab {
    /// The tab's number, from 1.
    number: String,
    /// The tab's label, cut to the strip's cap.
    label: String,
    /// Whether this is the active tab.
    active: bool,
}

impl StripTab {
    /// Cells taken by `<number> <label>`.
    fn width(&self) -> usize {
        self.number.chars().count() + 1 + self.label.chars().count()
    }
}

/// Every tab of `app` with its label cut to `cap` characters.
fn strip_tabs(app: &App, cap: usize) -> Vec<StripTab> {
    app.tabs()
        .iter()
        .enumerate()
        .map(|(i, tab)| StripTab {
            number: (i + 1).to_string(),
            label: shorten(&tab.label(), cap),
            active: i == app.active(),
        })
        .collect()
}

/// Cells taken by `tabs[first..=last]` joined, plus a hidden-tabs mark and
/// a join on each side that has tabs left out.
fn window_width(tabs: &[StripTab], first: usize, last: usize) -> usize {
    let join = TAB_JOIN.chars().count();
    let mark = HIDDEN_TABS.chars().count() + join;
    let shown = &tabs[first..=last];
    let mut width = shown.iter().map(StripTab::width).sum::<usize>() + (shown.len() - 1) * join;
    if first > 0 {
        width += mark;
    }
    if last + 1 < tabs.len() {
        width += mark;
    }
    width
}

/// The tabs that fit in `room` cells and whether tabs are hidden before
/// and after them. Labels are cut shorter in steps until every tab fits;
/// when none does, the shortest labels are kept and the shown tabs grow
/// from the active one outwards, so the active tab is always shown. An
/// active tab too wide on its own has its label cut to the room left.
fn fit_strip(app: &App, room: usize) -> (Vec<StripTab>, bool, bool) {
    let join = TAB_JOIN.chars().count();
    for cap in STRIP_LABEL_CAPS {
        let tabs = strip_tabs(app, cap);
        let width = tabs.iter().map(StripTab::width).sum::<usize>() + (tabs.len() - 1) * join;
        if width <= room {
            return (tabs, false, false);
        }
    }
    let smallest = STRIP_LABEL_CAPS[STRIP_LABEL_CAPS.len() - 1];
    let mut tabs = strip_tabs(app, smallest);
    let active = app.active();
    let (mut first, mut last) = (active, active);
    let mut grew = true;
    while grew {
        grew = false;
        if last + 1 < tabs.len() && window_width(&tabs, first, last + 1) <= room {
            last += 1;
            grew = true;
        }
        if first > 0 && window_width(&tabs, first - 1, last) <= room {
            first -= 1;
            grew = true;
        }
    }
    let over = window_width(&tabs, first, last).saturating_sub(room);
    if over > 0 {
        let tab = &mut tabs[active];
        let keep = tab.label.chars().count().saturating_sub(over);
        tab.label = shorten(&tab.label, keep);
    }
    let hidden_before = first > 0;
    let hidden_after = last + 1 < tabs.len();
    let shown = tabs.drain(first..=last).collect();
    (shown, hidden_before, hidden_after)
}

/// The tab strip in `width` cells: the app name, each tab as its number
/// and label with a bar between tabs, then `+ T`. The active tab is amber,
/// bold and underlined; the others are muted with faint numbers. On narrow
/// terminals labels are cut and tabs away from the active one give way to
/// an ellipsis.
fn strip_spans(app: &App, width: usize) -> Vec<Span<'static>> {
    let muted = Style::new().fg(theme::MUTED);
    let faint = Style::new().fg(theme::FAINT);
    let active_style = Style::new()
        .fg(theme::CURSOR)
        .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
    let fixed = APP_NAME.len() + TITLE_GAP.len() + NEW_TAB_TAIL.len();
    let (tabs, hidden_before, hidden_after) = fit_strip(app, width.saturating_sub(fixed));
    let mut spans = vec![
        Span::styled(APP_NAME, Style::new().add_modifier(Modifier::BOLD)),
        Span::raw(TITLE_GAP),
    ];
    if hidden_before {
        spans.push(Span::styled(HIDDEN_TABS, muted));
        spans.push(Span::styled(TAB_JOIN, muted));
    }
    for (i, tab) in tabs.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(TAB_JOIN, muted));
        }
        if tab.active {
            spans.push(Span::styled(
                format!("{} {}", tab.number, tab.label),
                active_style,
            ));
            continue;
        }
        spans.push(Span::styled(tab.number, faint));
        spans.push(Span::styled(format!(" {}", tab.label), muted));
    }
    if hidden_after {
        spans.push(Span::styled(TAB_JOIN, muted));
        spans.push(Span::styled(HIDDEN_TABS, muted));
    }
    spans.push(Span::styled(NEW_TAB_TAIL, muted));
    spans
}

/// File names of the open captures joined with ` + `, as in
/// `a.pcapng + b.pcapng`; `None` when a path has no file name.
pub(crate) fn capture_names(paths: &[PathBuf]) -> Option<String> {
    let names: Option<Vec<String>> = paths
        .iter()
        .map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    Some(names?.join(CAPTURE_JOIN))
}

/// `<files> · <n> calls · <m> linked · <k> can be linked` for the open
/// capture: `m` counts calls made of linked keys, `k` counts calls that sit
/// in a cluster with other calls; ` · hiding <n> of <m> messages` follows
/// when the message filter hides any, then ` · components: <names>` when
/// the components filter is active. `None` when no capture is open.
fn summary(app: &App) -> Option<String> {
    let file = capture_names(&app.tab().session()?.paths)?;
    let calls = app.calls().len();
    let linked = app.calls().iter().filter(|c| c.linked).count();
    let candidates: usize = app
        .clusters()
        .iter()
        .filter(|c| c.calls.len() > 1)
        .map(|c| c.calls.len())
        .sum();
    let noun = if calls == 1 { "call" } else { "calls" };
    let mut text = format!(
        "{file}{SEPARATOR}{calls} {noun}{SEPARATOR}{linked} linked{SEPARATOR}{candidates} can be linked"
    );
    let (hidden, total) = app.hidden_messages();
    if hidden > 0 {
        text.push_str(&format!("{SEPARATOR}hiding {hidden} of {total} messages"));
    }
    if app.tab().components.active() {
        let names: Vec<&str> = app
            .tab()
            .components
            .checked
            .iter()
            .map(String::as_str)
            .collect();
        text.push_str(&format!("{SEPARATOR}components: {}", names.join(", ")));
    }
    Some(text)
}

/// Width in terminal cells of `hint` followed by nothing else.
fn hint_width(hint: &Hint) -> usize {
    hint.key.chars().count() + 1 + hint.action.chars().count()
}

/// Key of the hint that opens the Keys popup, kept when others are dropped.
const KEYS_KEY: &str = "?";

/// Width of `hints` drawn in a row with separators between them.
pub(super) fn row_width(hints: &[Hint]) -> usize {
    let separators = hints.len().saturating_sub(1) * SEPARATOR.chars().count();
    hints.iter().map(hint_width).sum::<usize>() + separators
}

/// The longest prefix of `hints` that fits in `width` cells.
fn fitting_prefix(hints: &[Hint], width: usize) -> &[Hint] {
    let end = (0..=hints.len())
        .rev()
        .find(|&n| row_width(&hints[..n]) <= width)
        .unwrap_or(0);
    &hints[..end]
}

/// The hints that fit in `width` cells, never cut in half.
///
/// Hints that do not fit are dropped from the end, except a trailing
/// `? keys`: it stays last and the hints before it are dropped instead, so
/// the way to the full key list is always shown.
fn fitting(hints: &[Hint], width: usize) -> Vec<Hint> {
    if row_width(hints) <= width {
        return hints.to_vec();
    }
    let Some((last, rest)) = hints.split_last().filter(|(h, _)| h.key == KEYS_KEY) else {
        return fitting_prefix(hints, width).to_vec();
    };
    let keys_width = hint_width(last);
    if keys_width > width {
        return fitting_prefix(hints, width).to_vec();
    }
    let room = width - keys_width;
    let separator = SEPARATOR.chars().count();
    let mut kept = match room.checked_sub(separator) {
        Some(room) => fitting_prefix(rest, room).to_vec(),
        None => Vec::new(),
    };
    kept.push(*last);
    kept
}

/// Draws the hint bar: amber bold keys, muted actions and separators.
pub fn draw_hints(frame: &mut Frame, area: Rect, hints: &[Hint]) {
    frame.render_widget(Paragraph::new(hint_line(hints, area.width)), area);
}

/// The hints that fit in `width` columns as one line: amber bold keys,
/// muted actions, joined by [`SEPARATOR`].
pub fn hint_line(hints: &[Hint], width: u16) -> Line<'static> {
    let muted = Style::new().fg(theme::MUTED);
    let key = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let mut spans = Vec::new();
    for (i, h) in fitting(hints, usize::from(width)).iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(SEPARATOR, muted));
        }
        spans.push(Span::styled(h.key, key));
        spans.push(Span::styled(format!(" {}", h.action), muted));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::style::Color;
    use ratatui::Terminal;

    const ALL_SCREENS: [Screen; 4] = [
        Screen::CallList,
        Screen::Flow,
        Screen::Message,
        Screen::Diff,
    ];

    fn render(width: u16, draw: impl FnOnce(&mut Frame, Rect)) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, 1)).unwrap();
        terminal.draw(|f| draw(f, f.area())).unwrap();
        terminal.backend().buffer().clone()
    }

    fn row(buf: &Buffer) -> String {
        buf.content.iter().map(|c| c.symbol()).collect()
    }

    fn app_with_capture() -> App {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let path = caps.path().join("call.pcap");
        let invite = b"INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: a1@host\r\n\
                       CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let packets = vec![(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", invite))];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_capture(&path).unwrap();
        app
    }

    #[test]
    fn title_shows_bold_name_and_muted_file() {
        let app = app_with_capture();
        let buf = render(120, |f, area| draw_title(f, area, &app));
        let line = row(&buf);
        assert_eq!(&line[..7], "legwork");
        for x in 0..7 {
            assert!(buf[(x, 0)].modifier.contains(Modifier::BOLD), "cell {x}");
        }
        let at = line.find("call.pcap").unwrap() as u16;
        assert_eq!(buf[(at, 0)].fg, theme::MUTED);
        assert!(buf.content.iter().all(|c| c.bg == Color::Reset));
    }

    #[test]
    fn title_summarises_calls_links_and_candidates() {
        let app = app_with_capture();
        let buf = render(120, |f, area| draw_title(f, area, &app));
        assert_eq!(
            row(&buf).trim_end(),
            "legwork  call.pcap \u{b7} 1 call \u{b7} 0 linked \u{b7} 0 can be linked"
        );
    }

    #[test]
    fn summary_counts_linked_calls_and_calls_in_suggested_clusters() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let path = caps.path().join("three.pcap");
        let invite = |id: &str, icid: &str| {
            format!(
                "INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: {id}\r\nCSeq: 1 INVITE\r\n\
                 P-Charging-Vector: icid-value=\"{icid}\"\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes()
        };
        let packets: Vec<_> = [("a@h", "i1"), ("b@h", "i1"), ("c@h", "i2"), ("d@h", "i3")]
            .iter()
            .enumerate()
            .map(|(i, (id, icid))| {
                let ts = i as f64 + 1.0;
                (
                    ts,
                    udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &invite(id, icid)),
                )
            })
            .collect();
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_capture(&path).unwrap();
        app.link(&["sip:c@h".to_string(), "sip:d@h".to_string()]);
        assert_eq!(
            summary(&app).as_deref(),
            Some("three.pcap \u{b7} 3 calls \u{b7} 1 linked \u{b7} 2 can be linked")
        );
    }

    #[test]
    fn hint_keys_are_amber_and_actions_muted() {
        let buf = render(120, |f, area| {
            draw_hints(f, area, hints_for(Screen::Flow));
        });
        let line = row(&buf);
        let esc = &buf[(line.find("esc").unwrap() as u16, 0)];
        assert_eq!(esc.fg, theme::CURSOR);
        assert!(esc.modifier.contains(Modifier::BOLD));
        let back = &buf[(line.find("back").unwrap() as u16, 0)];
        assert_eq!(back.fg, theme::MUTED);
        assert!(line.contains("back \u{b7} enter"));
        assert!(buf.content.iter().all(|c| c.bg == Color::Reset));
    }

    #[test]
    fn no_hint_mentions_function_keys() {
        for screen in ALL_SCREENS {
            for h in hints_for(screen) {
                let mut chars = h.key.chars();
                let is_f_key =
                    chars.next() == Some('F') && chars.next().is_some_and(|c| c.is_ascii_digit());
                assert!(!is_f_key, "{screen:?}: {}", h.key);
            }
        }
    }

    #[test]
    fn narrow_bar_keeps_the_keys_hint_last() {
        let buf = render(30, |f, area| {
            draw_hints(f, area, hints_for(Screen::Flow));
        });
        let line = row(&buf);
        assert_eq!(line.trim_end(), "esc back \u{b7} ? keys");
        assert!(!line.contains("space"));
        let buf = render(5, |f, area| {
            draw_hints(f, area, hints_for(Screen::Flow));
        });
        assert_eq!(row(&buf).trim_end(), "");
        let buf = render(40, |f, area| {
            draw_hints(f, area, hints_for(Screen::Flow));
        });
        assert_eq!(
            row(&buf).trim_end(),
            "esc back \u{b7} enter message \u{b7} ? keys"
        );
    }

    #[test]
    fn linked_flow_hints_add_the_leg_jumps() {
        assert!(!hints_for(Screen::Flow).iter().any(|h| h.action == "legs"));
        assert!(FLOW_HINTS_LINKED.iter().any(|h| h.key == "[ ]"));
    }

    #[test]
    fn hints_without_a_keys_hint_drop_from_the_end() {
        let hints = [hint("enter", "save"), hint("esc", "cancel")];
        let buf = render(14, |f, area| draw_hints(f, area, &hints));
        assert_eq!(row(&buf).trim_end(), "enter save");
    }

    #[test]
    fn summary_says_how_many_messages_are_hidden() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let path = caps.path().join("two.pcap");
        let message = |method: &str, id: &str| {
            format!(
                "{method} sip:a.example.com SIP/2.0\r\nCall-ID: {id}\r\nCSeq: 1 {method}\r\n\
                 Content-Length: 0\r\n\r\n"
            )
            .into_bytes()
        };
        let packets: Vec<_> = [("REGISTER", "a@h"), ("OPTIONS", "b@h")]
            .iter()
            .enumerate()
            .map(|(i, (m, id))| {
                let ts = i as f64 + 1.0;
                (
                    ts,
                    udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &message(m, id)),
                )
            })
            .collect();
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_capture(&path).unwrap();
        assert!(!summary(&app).unwrap().contains("hiding"));
        let mut settings = app.settings.clone();
        settings.messages.hidden_methods.insert("OPTIONS".into());
        app.apply_settings(settings).unwrap();
        assert_eq!(
            summary(&app).as_deref(),
            Some(
                "two.pcap \u{b7} 2 calls \u{b7} 0 linked \u{b7} 0 can be linked \
                 \u{b7} hiding 1 of 2 messages"
            )
        );
    }

    #[test]
    fn summary_names_the_checked_components() {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let path = caps.path().join("one.pcap");
        let text = b"OPTIONS sip:a.example.com SIP/2.0\r\nCall-ID: a@h\r\nCSeq: 1 OPTIONS\r\n\
                     Content-Length: 0\r\n\r\n";
        let packets = vec![(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", text))];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_capture(&path).unwrap();
        assert!(!summary(&app).unwrap().contains("components"));
        app.set_components(crate::filter::ComponentFilter {
            checked: ["10.0.0.1", "10.0.0.2"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ..Default::default()
        });
        assert!(summary(&app)
            .unwrap()
            .ends_with(" \u{b7} components: 10.0.0.1, 10.0.0.2"));
    }

    #[test]
    fn summary_says_one_call_in_the_singular() {
        let app = app_with_capture();
        let buf = render(120, |f, area| draw_title(f, area, &app));
        let text = row(&buf);
        assert!(text.contains("\u{b7} 1 call \u{b7} 0 linked"), "{text}");
    }

    #[test]
    fn call_list_hints_say_search_for_the_slash_key() {
        assert!(CALL_LIST_HINTS
            .iter()
            .any(|h| h.key == "/" && h.action == "search"));
        assert!(CALL_LIST_HINTS
            .iter()
            .any(|h| h.key == "f" && h.action == "filter"));
    }

    #[test]
    fn summary_joins_the_names_of_merged_captures() {
        use crate::capture_fixtures::pcapng_bytes_multi;
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let options = |id: &str| {
            format!("OPTIONS sip:a.example.com SIP/2.0\r\nCall-ID: {id}\r\nCSeq: 1 OPTIONS\r\n\r\n")
                .into_bytes()
        };
        let a = caps.path().join("a.pcap");
        let b = caps.path().join("b.pcapng");
        let frame = |id: &str| udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &options(id));
        std::fs::write(&a, pcap_bytes(1, &[(1.0, frame("a@h"))])).unwrap();
        std::fs::write(&b, pcapng_bytes_multi(&[1], &[(0, 2.0, frame("b@h"))])).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_captures(&[a, b], crate::merge::MergeOptions::default())
            .unwrap();
        assert!(summary(&app)
            .unwrap()
            .starts_with("a.pcap + b.pcapng \u{b7} 2 calls"));
    }

    #[test]
    fn flow_bars_list_the_lane_order_before_the_keys_hint() {
        for hints in [&FLOW_HINTS[..], &FLOW_HINTS_LINKED[..]] {
            let at = hints.iter().position(|h| h.key == "O").unwrap();
            assert_eq!(hints[at].action, "lanes");
            assert_eq!(hints.last().unwrap().key, "?");
        }
    }

    #[test]
    fn bars_show_the_moved_keys_and_both_forms_of_move() {
        let has = |hints: &[Hint], key: &str, action: &str| {
            hints.iter().any(|h| h.key == key && h.action == action)
        };
        for hints in [&FLOW_HINTS[..], &FLOW_HINTS_LINKED[..]] {
            assert!(has(hints, "m", "highlight"));
            assert!(!hints.iter().any(|h| h.key == "h" || h.key == "l"));
        }
        assert!(has(&DIFF_HINTS, "z", "hide per-run"));
        assert!(has(&DIFF_HINTS, "j/k \u{2191}\u{2193}", "move"));
        assert!(!DIFF_HINTS.iter().any(|h| h.key == "h"));
    }

    /// An app with `n` tabs on one capture, tab `active` active.
    fn app_with_tabs(n: usize, active: usize) -> App {
        let data = tempfile::tempdir().unwrap();
        let caps = tempfile::tempdir().unwrap();
        let path = caps.path().join("call.pcap");
        let invite = b"INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: a1@host\r\n\
                       CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let packets = vec![(1.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", invite))];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = App::new(data.path().into(), caps.path().into());
        app.open_capture(&path).unwrap();
        for _ in 1..n {
            app.open_tab(crate::app::Tab::default());
            app.open_capture(&path).unwrap();
        }
        app.switch_to(active);
        app
    }

    /// Column of the first cell of `text` in `line`, counted in cells.
    fn column(line: &str, text: &str) -> u16 {
        let byte = line.find(text).unwrap();
        line[..byte].chars().count() as u16
    }

    #[test]
    fn one_tab_keeps_the_summary_title() {
        let app = app_with_capture();
        let line = row(&render(120, |f, area| draw_title(f, area, &app)));
        assert!(line.contains("call.pcap"), "{line}");
        assert!(!line.contains('\u{2502}'), "{line}");
    }

    #[test]
    fn wide_strip_shows_every_tab_and_marks_the_active_one() {
        let app = app_with_tabs(3, 1);
        let buf = render(160, |f, area| draw_title(f, area, &app));
        let line = row(&buf);
        assert!(
            line.starts_with("legwork  1 Call List \u{2502} 2 Call List \u{2502} 3 Call List  + T"),
            "{line}"
        );
        let active = column(&line, "2 Call List") + 2;
        let cell = &buf[(active, 0)];
        assert_eq!(cell.fg, theme::CURSOR);
        assert!(cell.modifier.contains(Modifier::BOLD));
        assert!(cell.modifier.contains(Modifier::UNDERLINED));
        let other = column(&line, "1 Call List");
        assert_eq!(buf[(other, 0)].fg, theme::FAINT, "dim number");
        assert_eq!(buf[(other + 2, 0)].fg, theme::MUTED);
        assert!(!buf[(other + 2, 0)].modifier.contains(Modifier::UNDERLINED));
    }

    #[test]
    fn narrow_strip_truncates_and_keeps_the_active_tab_visible() {
        for active in [0, 3, 5] {
            let app = app_with_tabs(6, active);
            let buf = render(60, |f, area| draw_title(f, area, &app));
            let line = row(&buf);
            let number = format!("{} ", active + 1);
            let active_cells: Vec<u16> = (0..60)
                .filter(|&x| buf[(x, 0)].fg == theme::CURSOR)
                .collect();
            assert!(!active_cells.is_empty(), "active {active}: {line}");
            let shown: String = active_cells.iter().map(|&x| buf[(x, 0)].symbol()).collect();
            assert!(
                shown.starts_with(&number),
                "active {active}: {shown:?} in {line}"
            );
            assert!(line.contains('\u{2026}'), "active {active}: {line}");
            assert!(line.trim_end().chars().count() <= 60);
        }
    }

    #[test]
    fn every_screen_hints_new_tab_and_tab_switching() {
        for screen in ALL_SCREENS {
            let hints = hints_for(screen);
            assert!(
                hints.iter().any(|h| h.key == "T" && h.action == "new tab"),
                "{screen:?}"
            );
            assert!(
                hints.iter().any(|h| h.key == "{ }" && h.action == "tabs"),
                "{screen:?}"
            );
        }
    }
}
