//! Terminal rendering. Everything here only reads `&App`.

pub(crate) mod bars;
mod call_list;
pub mod cleanup;
pub mod components;
pub mod copy;
pub(crate) mod diff;
pub mod export;
pub mod filter;
pub mod flow;
pub mod folder;
pub mod greeting;
pub mod keys;
pub mod lanes;
pub mod leg_color;
pub mod merge;
pub(crate) mod message;
mod name;
mod note;
pub mod open_picker;
mod popup;
mod settings;
pub mod theme;

use std::borrow::Cow;

use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::Line;
use ratatui::Frame;

use crate::app::{App, Popup, Screen, StatusKind};

/// Marks the elided middle of a shortened endpoint address.
const ELISION: &str = "..";

/// Shortens an endpoint label to at most `width` characters.
///
/// An `ip:port` label keeps its `:port` suffix and loses the middle of the
/// address instead (`[2a01:59..1:2:3:4]:5060`), so endpoints that differ
/// only in the port stay distinct. Any other label, such as an alias, is
/// cut from the end.
pub(crate) fn fit_endpoint(label: &str, width: usize) -> String {
    let label = printable(label);
    let label = label.as_ref();
    let count = label.chars().count();
    if count <= width {
        return label.to_string();
    }
    let is_address = label.parse::<std::net::SocketAddr>().is_ok();
    let Some(colon) = label.rfind(':').filter(|_| is_address) else {
        return label.chars().take(width).collect();
    };
    let (address, port) = label.split_at(colon);
    let port_len = port.chars().count();
    let Some(room) = width
        .checked_sub(port_len + ELISION.len())
        .filter(|r| *r > 0)
    else {
        // No room for any of the address: keep the end, port included.
        return label.chars().skip(count - width).collect();
    };
    let head = room.div_ceil(2);
    let tail = room - head;
    let address_len = address.chars().count();
    let start: String = address.chars().take(head).collect();
    let end: String = address.chars().skip(address_len - tail).collect();
    format!("{start}{ELISION}{end}{port}")
}

/// Draws the whole screen: title bar, body, status line, hint bar, popup.
/// The greeting's frame takes the title bar's row too; its keys are in
/// the hint bar, as on every screen.
pub fn draw(frame: &mut Frame, app: &App) {
    let [title, body, status, hints] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    match app.screen() {
        Screen::CallList => call_list::draw(frame, body, app),
        Screen::Flow => flow::draw(frame, body, app),
        Screen::Message => message::draw(frame, body, app),
        Screen::Diff => diff::draw(frame, body, app),
        Screen::Greeting | Screen::Quit => greeting::draw(frame, title.union(body), app),
    }
    if !matches!(app.screen(), Screen::Greeting | Screen::Quit) {
        bars::draw_title(frame, title, app);
    }
    draw_status(frame, status, app);
    bars::draw_hints(frame, hints, bars::hints_for_app(app));
    if app.popup != Popup::None {
        popup::dim(frame, frame.area());
    }
    popup::draw(frame, frame.area(), app);
    strip_control_characters(frame.buffer_mut());
}

/// Stands in for a control character in capture text, and fills a cell
/// whose text was only control characters.
const CONTROL_MARK: char = char::REPLACEMENT_CHARACTER;

/// `text` with each control character shown as `CONTROL_MARK`. ratatui
/// leaves control characters out when it draws text but still counts each
/// one as a cell, so capture text laid out in columns must pass through
/// here first, or the rest of its row moves left.
pub(crate) fn printable(text: &str) -> Cow<'_, str> {
    if !text.contains(char::is_control) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.chars().map(printable_char).collect())
}

/// `c`, or `CONTROL_MARK` when it is a control character.
pub(crate) fn printable_char(c: char) -> char {
    match c.is_control() {
        true => CONTROL_MARK,
        false => c,
    }
}

/// `text` made printable and shortened to `width` cells, ending in an
/// ellipsis when cut.
pub(crate) fn clip(text: &str, width: usize) -> String {
    let text = printable(text);
    if text.chars().count() <= width {
        return text.into_owned();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}\u{2026}")
}

/// Takes control characters out of every cell of `buf`, so that text from
/// a capture (a Call-ID, a reason phrase, a DNS name) cannot send escape
/// sequences to the terminal. ratatui already drops them from the text of
/// spans, lines and paragraphs, but a cell set with `Cell::set_symbol`
/// keeps them, and in a debug build a lone one makes ratatui panic when
/// the frame is flushed. A cell left with only control characters shows
/// `CONTROL_MARK`.
fn strip_control_characters(buf: &mut Buffer) {
    for cell in &mut buf.content {
        if !cell.symbol().contains(char::is_control) {
            continue;
        }
        let kept: String = cell.symbol().chars().filter(|c| !c.is_control()).collect();
        if kept.is_empty() {
            cell.set_char(CONTROL_MARK);
        } else {
            cell.set_symbol(&kept);
        }
    }
}

/// Muted for instructions and confirmations, red for failures.
fn status_style(kind: StatusKind) -> Style {
    match kind {
        StatusKind::Info => Style::new().fg(theme::MUTED),
        StatusKind::Error => Style::new().fg(theme::ERROR),
    }
}

/// Draws the status message. With no status it draws the Call List filter
/// being typed, or on the Flow the tab of mark A when A is in another tab.
fn draw_status(frame: &mut Frame, area: Rect, app: &App) {
    let line = match &app.status {
        Some(msg) => Line::styled(msg.text.clone(), status_style(msg.kind)),
        None if app.tab().filter_editing => Line::from(format!("/{}", app.filter())),
        None if app.screen() == Screen::Flow => flow::mark_status(app)
            .map(|text| Line::styled(text, status_style(StatusKind::Info)))
            .unwrap_or_default(),
        None => Line::default(),
    };
    frame.render_widget(line, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Screen;
    use crate::capture_fixtures::{pcap_bytes, udp_v4};
    use crate::diff::{DiffRow, Status};
    use crossterm::event::{KeyCode, KeyEvent};
    use ratatui::backend::TestBackend;
    use ratatui::style::Modifier;
    use ratatui::Terminal;
    use tempfile::TempDir;

    fn sip(call_id: &str, icid: &str) -> Vec<u8> {
        format!(
            "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
             To: <sip:bob@b.example.com>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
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

        fn app(&self) -> App {
            App::new(self.data.path().into(), self.caps.path().into())
        }

        /// Two calls sharing an icid, so they can be linked.
        fn opened(&self) -> App {
            let path = self.caps.path().join("call.pcap");
            let packets = vec![
                (
                    1.0,
                    udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &sip("a1@host", "ic1")),
                ),
                (
                    2.0,
                    udp_v4("10.0.0.2:5060", "10.0.0.3:5060", &sip("b2@host", "ic1")),
                ),
            ];
            std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
            let mut app = self.app();
            app.open_capture(&path).unwrap();
            app
        }
    }

    fn render_sized(app: &App, w: u16, h: u16) -> ratatui::buffer::Buffer {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        terminal.backend().buffer().clone()
    }

    /// Asserts that no cell of `buf` holds a control character.
    fn assert_no_control_characters(buf: &ratatui::buffer::Buffer, screen: &str) {
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let symbol = buf[(x, y)].symbol();
                assert!(
                    !symbol.contains(char::is_control),
                    "{screen}: cell ({x},{y}) holds {symbol:?}"
                );
            }
        }
    }

    #[test]
    fn control_characters_are_taken_out_of_every_cell() {
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 3, 1));
        buf[(0, 0)].set_symbol("a\u{1b}");
        buf[(1, 0)].set_symbol("\u{7}");
        buf[(2, 0)].set_symbol("b");
        strip_control_characters(&mut buf);
        assert_eq!(buf[(0, 0)].symbol(), "a");
        assert_eq!(buf[(1, 0)].symbol(), CONTROL_MARK.to_string());
        assert_eq!(buf[(2, 0)].symbol(), "b");
    }

    /// A capture is untrusted: escape sequences in a Call-ID or a reason
    /// phrase must not reach the terminal from the Call List or the Flow.
    /// Opens a capture whose Call-ID and reason phrase carry escape
    /// sequences and a bell.
    fn app_with_control_characters(env: &Env) -> App {
        let path = env.caps.path().join("call.pcap");
        let call_id = "c\u{1b}]0;title\u{7}1@host";
        let busy = format!(
            "SIP/2.0 486 Bu\u{1b}[2Jsy\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
             To: <sip:bob@b.example.com>;tag=2\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes();
        let packets = vec![
            (
                1.0,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &sip(call_id, "ic1")),
            ),
            (1.5, udp_v4("10.0.0.2:5060", "10.0.0.1:5060", &busy)),
        ];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app
    }

    #[test]
    fn capture_text_cannot_send_escape_sequences_to_the_terminal() {
        let env = Env::new();
        let mut app = app_with_control_characters(&env);
        let list = render_sized(&app, 160, 30);
        assert_no_control_characters(&list, "call list");
        assert!(
            lines(&list).iter().any(|l| l.contains("]0;title")),
            "the Call-ID is still shown"
        );
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert_eq!(app.screen(), Screen::Flow);
        let flow = render_sized(&app, 160, 30);
        assert_no_control_characters(&flow, "flow");
    }

    #[test]
    fn printable_marks_each_control_character_and_keeps_the_rest() {
        assert!(matches!(printable("abc"), Cow::Borrowed("abc")));
        assert_eq!(printable(""), "");
        assert_eq!(
            printable("a\u{1b}[2J\tb\u{7f}"),
            "a\u{fffd}[2J\u{fffd}b\u{fffd}"
        );
        assert_eq!(
            printable("\u{65e5}\u{672c}\r\n"),
            "\u{65e5}\u{672c}\u{fffd}\u{fffd}"
        );
    }

    #[test]
    fn clip_keeps_one_cell_per_control_character() {
        assert_eq!(clip("ab\u{7}cd", 5), "ab\u{fffd}cd");
        assert_eq!(clip("ab\u{7}cd", 4), "ab\u{fffd}\u{2026}");
        assert_eq!(clip("", 3), "");
        assert_eq!(clip("abc", 3), "abc");
    }

    /// The cell column where `needle` starts in `row`.
    fn column_of(row: &str, needle: &str) -> usize {
        let byte = row
            .find(needle)
            .unwrap_or_else(|| panic!("{needle:?} in {row:?}"));
        row[..byte].chars().count()
    }

    /// The cell columns of every lane glyph in `row`.
    fn lane_columns(row: &str) -> Vec<usize> {
        row.chars()
            .enumerate()
            .filter(|&(_, c)| c == '\u{2502}')
            .map(|(i, _)| i)
            .collect()
    }

    #[test]
    fn control_characters_in_capture_text_keep_columns_in_place() {
        let env = Env::new();
        let mut app = app_with_control_characters(&env);
        let list = lines(&render_sized(&app, 160, 30));
        let header = list.iter().find(|l| l.contains("Kind")).unwrap();
        let call = list.iter().find(|l| l.contains("INVITE")).unwrap();
        assert_eq!(
            column_of(call, "INVITE"),
            column_of(header, "Kind"),
            "{call}"
        );
        assert_eq!(column_of(call, "486"), column_of(header, "State"), "{call}");
        assert_eq!(call.matches(CONTROL_MARK).count(), 3, "{call}");

        app.handle_key(KeyEvent::from(KeyCode::Enter));
        let flow = lines(&render_sized(&app, 160, 30));
        let row_at = |ts| {
            let shown = crate::app::local_time(ts);
            flow.iter().find(|l| l.contains(&shown)).unwrap()
        };
        let (invite, busy) = (row_at(1.0), row_at(1.5));
        assert_eq!(
            lane_columns(busy),
            lane_columns(invite),
            "\n{invite}\n{busy}"
        );
        assert_eq!(busy.matches(CONTROL_MARK).count(), 1, "{busy}");
    }

    #[test]
    fn the_greeting_shows_the_key_line_once_in_the_bottom_bar() {
        let env = Env::new();
        let mut app = env.opened();
        app.show_greeting();
        for (w, h) in [(80, 24), (120, 40), (200, 60)] {
            let rows = lines(&render_sized(&app, w, h));
            let all = rows.join("\n");
            assert_eq!(all.matches("enter continue").count(), 1, "{w}x{h}:\n{all}");
            assert!(
                rows[usize::from(h) - 1].contains("enter continue"),
                "{w}x{h}"
            );
            assert!(all.contains("1 tab restored"), "{w}x{h}:\n{all}");
        }
    }

    fn lines(buf: &ratatui::buffer::Buffer) -> Vec<String> {
        let w = buf.area.width as usize;
        buf.content
            .chunks(w)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect()
    }

    fn text(app: &App) -> String {
        lines(&render_sized(app, 120, 30)).join("\n")
    }

    #[test]
    fn start_up_shows_the_open_picker_over_the_call_list() {
        let env = Env::new();
        std::fs::write(env.caps.path().join("trace.pcap"), b"x").unwrap();
        std::fs::create_dir(env.caps.path().join("sub")).unwrap();
        std::fs::write(env.caps.path().join("sub/inner.pcapng"), b"x").unwrap();
        let app = env.app();
        let out = text(&app);
        assert!(out.contains("legwork"));
        assert!(out.contains("o \u{b7} Open capture"), "{out}");
        assert!(!out.contains("fuzzy"), "{out}");
        assert!(out.contains("trace.pcap"));
        assert!(out.contains("sub/"));
        assert!(!out.contains("inner.pcapng"));
    }

    #[test]
    fn call_list_shows_header_columns_and_rows() {
        let env = Env::new();
        let app = env.opened();
        let out = text(&app);
        assert!(out.contains("call.pcap \u{b7} 2 calls \u{b7} 0 linked \u{b7} 2 can be linked"));
        let buf = render_sized(&app, 130, 30);
        let title_row = lines(&buf)
            .iter()
            .position(|l| l.contains("Call-ID / Session-Id"))
            .unwrap();
        let header = &lines(&buf)[title_row];
        let mut from = 0;
        for col in [
            "Time",
            "Call-ID / Session-Id",
            "From-tag",
            "Kind",
            "From \u{2192} To",
            "Msgs",
            "Shares",
        ] {
            let at = header[from..].find(col).unwrap_or_else(|| panic!("{col}"));
            from += at + col.len();
        }
        assert!(out.contains("a1@host"));
        assert!(out.contains("b2@host"));
        let wide = lines(&render_sized(&app, 200, 30)).join("\n");
        assert!(wide.contains(
            "enter flow \u{b7} space pick \u{b7} L link \u{b7} u unlink \u{b7} U split \u{b7} D clean up \u{b7} f filter \u{b7} c components \u{b7} / search \u{b7} y copy \u{b7} o open \u{b7} s settings \u{b7} T new tab \u{b7} { } tabs \u{b7} ? keys"
        ));
        let cursor_row = lines(&buf)
            .iter()
            .position(|l| l.contains("a1@host"))
            .unwrap();
        let cell = &buf[(60, cursor_row as u16)];
        assert_eq!(cell.fg, theme::CURSOR, "cursor row is amber");
        assert!(!cell.modifier.contains(Modifier::REVERSED));
        let x = header.find("Kind").unwrap() as u16;
        assert_eq!(buf[(x, title_row as u16)].fg, theme::HEADING);
    }

    #[test]
    fn fit_endpoint_keeps_the_port_of_long_addresses() {
        let a = "[2a01:598:a1:b2c3:1:2:3:4]:5060";
        let b = "[2a01:598:a1:b2c3:1:2:3:4]:6060";
        for width in [21, 23] {
            let (fa, fb) = (fit_endpoint(a, width), fit_endpoint(b, width));
            assert_eq!(fa.chars().count(), width, "{fa}");
            assert!(fa.ends_with("]:5060"), "{fa}");
            assert!(fb.ends_with("]:6060"), "{fb}");
            assert!(fa.contains(ELISION) && fa.starts_with("[2a01:5"), "{fa}");
            assert_ne!(fa, fb);
        }
        assert_eq!(fit_endpoint(a, 6), "]:5060");
        assert_eq!(fit_endpoint(a, 8), "[..:5060");
        assert_eq!(fit_endpoint("10.0.0.1:5060", 21), "10.0.0.1:5060");
        assert_eq!(fit_endpoint("", 0), "");
        fit_endpoint(a, 0);
    }

    #[test]
    fn fit_endpoint_cuts_aliases_from_the_end() {
        assert_eq!(fit_endpoint("Ingress-west-1:primary", 7), "Ingress");
        assert_eq!(fit_endpoint("Relay", 21), "Relay");
    }

    #[test]
    fn call_list_shows_ipv6_hosts_in_the_route() {
        let env = Env::new();
        let mut app = env.app();
        let path = env.caps.path().join("v6.pcap");
        let invite = sip("v6@host", "ic6");
        let packets = vec![(
            1.0,
            crate::capture_fixtures::udp_v6(
                "[2a01:598:a1:b2c3:1:2:3:4]:5060",
                "[2a01:598:a1:b2c3:1:2:3:4]:6060",
                &invite,
            ),
        )];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        app.open_capture(&path).unwrap();
        let out = text(&app);
        assert!(out.contains("v6@host"), "{out}");
        assert!(out.contains("2a01:598"), "{out}");
    }

    #[test]
    fn call_list_marks_linked_and_picked() {
        let env = Env::new();
        let mut app = env.opened();
        app.tab_mut().picked_calls.insert("sip:b2@host".to_string());
        let buf = render_sized(&app, 120, 30);
        let out = lines(&buf);
        let y = |needle: &str| out.iter().position(|l| l.contains(needle)).unwrap();
        assert_eq!(buf[(11, y("b2@host") as u16)].bg, theme::mark_background());
        assert_ne!(buf[(11, y("a1@host") as u16)].bg, theme::mark_background());

        let keys: Vec<String> = app.call_rows().iter().map(|r| r.key.clone()).collect();
        app.link(&keys);
        app.tab_mut().picked_calls.insert("sip:a1@host".to_string());
        let buf = render_sized(&app, 120, 30);
        let out = lines(&buf);
        let y = |needle: &str| out.iter().position(|l| l.contains(needle)).unwrap();
        assert!(out[y("a1@host")].starts_with("\u{25cf} A"));
        assert!(out[y("b2@host")].starts_with("\u{25cf} A"));
        assert_eq!(buf[(11, y("b2@host") as u16)].bg, theme::mark_background());
        assert_eq!(buf[(11, y("a1@host") as u16)].bg, theme::mark_background());
    }

    /// Two calls with different icids, picked and about to be linked.
    fn confirming_link(env: &Env) -> App {
        let path = env.caps.path().join("apart.pcap");
        let packets = vec![
            (
                1.0,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &sip("a1@host", "ic1")),
            ),
            (
                2.0,
                udp_v4("10.0.0.2:5060", "10.0.0.3:5060", &sip("b2@host", "ic2")),
            ),
        ];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        for code in [KeyCode::Char(' '), KeyCode::Char(' '), KeyCode::Char('L')] {
            app.handle_key(KeyEvent::from(code));
        }
        assert_eq!(app.popup, Popup::ConfirmLink);
        app
    }

    #[test]
    fn confirm_link_popup_lists_the_calls_and_explains() {
        let env = Env::new();
        let app = confirming_link(&env);
        let buf = render_sized(&app, 120, 30);
        let out = lines(&buf);
        let text = out.join("\n");
        let y = |needle: &str| out.iter().position(|l| l.contains(needle)).unwrap();
        assert!(text.contains("Link into one call?"), "{text}");
        assert!(text.contains("\u{25cf} a1@host  icid ic1"), "{text}");
        assert!(text.contains("\u{25cf} b2@host  icid ic2"), "{text}");
        assert!(text.contains("These share no icid-value or Session-ID."));
        assert!(text.contains("They become legs A\u{2013}B of one call."));
        assert!(text.contains("The link is saved with this capture and shows \"manual\""));
        assert!(text.contains("in the Shares column."));
        assert!(text.contains("y link \u{b7} esc cancel"));
        let row = y("a1@host  icid");
        let x = out[row].find('\u{25cf}').unwrap();
        let x = out[row][..x].chars().count() as u16;
        assert_eq!(buf[(x, row as u16)].fg, theme::leg_color(None, 0));
        let warning = y("These share");
        let wx = out[warning][..out[warning].find("These").unwrap()]
            .chars()
            .count() as u16;
        assert_eq!(buf[(wx, warning as u16)].fg, theme::CURSOR);
    }

    #[test]
    fn confirm_link_popup_fits_an_80_column_terminal() {
        let env = Env::new();
        let app = confirming_link(&env);
        let out = lines(&render_sized(&app, 80, 24));
        let top = out
            .iter()
            .position(|l| l.contains("Link into one call?"))
            .unwrap();
        let chars: Vec<char> = out[top].chars().collect();
        let left = chars.iter().position(|&c| c == '\u{256d}').unwrap();
        let right = chars.iter().position(|&c| c == '\u{256e}').unwrap();
        assert!(right - left < 76, "{}", out[top]);
        let text = out.join("\n");
        assert!(text.contains("shows \"manual\""), "{text}");
        assert!(text.contains("in the Shares column."), "{text}");
        assert!(text.contains("y link \u{b7} esc cancel"), "{text}");
    }

    #[test]
    fn confirm_link_popup_names_an_already_linked_call() {
        let env = Env::new();
        let path = env.caps.path().join("three.pcap");
        let packets: Vec<_> = [("a1@host", "ic1"), ("b2@host", "ic2"), ("c3@host", "ic3")]
            .iter()
            .enumerate()
            .map(|(n, (call_id, icid))| {
                let text = sip(call_id, icid);
                (n as f64, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &text))
            })
            .collect();
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app.link(&["sip:a1@host".to_string(), "sip:b2@host".to_string()]);
        for code in [KeyCode::Char(' '), KeyCode::Char(' '), KeyCode::Char('L')] {
            app.handle_key(KeyEvent::from(code));
        }
        assert_eq!(app.popup, Popup::ConfirmLink);
        let text = lines(&render_sized(&app, 120, 30)).join("\n");
        assert!(
            text.contains("\u{25cf} already one call  icid ic1"),
            "{text}"
        );
        assert!(text.contains("\u{25cf} c3@host  icid ic3"), "{text}");
        assert!(
            text.contains("They become legs A\u{2013}C of one call."),
            "{text}"
        );
    }

    #[test]
    fn status_line_shows_error() {
        let env = Env::new();
        let mut app = env.opened();
        app.set_error("could not open file".to_string());
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let y = ls
            .iter()
            .position(|l| l.contains("could not open file"))
            .unwrap();
        assert_eq!(y, 28, "status sits directly above the hint bar");
        assert_eq!(buf[(0, y as u16)].fg, theme::ERROR);
    }

    #[test]
    fn hint_bar_has_no_background() {
        let env = Env::new();
        let app = env.opened();
        let buf = render_sized(&app, 120, 30);
        let key = &buf[(0, 29)];
        assert_eq!(key.symbol(), "e");
        assert_eq!(key.fg, theme::CURSOR);
        let action = &buf[(6, 29)];
        assert_eq!(action.symbol(), "f");
        assert_eq!(action.fg, theme::MUTED);
        assert!((0..120).all(|x| buf[(x, 29)].bg == ratatui::style::Color::Reset));
    }

    #[test]
    fn filter_editing_shows_typed_text() {
        let env = Env::new();
        let mut app = env.opened();
        app.tab_mut().filter_editing = true;
        app.set_filter("invite");
        assert!(lines(&render_sized(&app, 120, 30))[28].starts_with("/invite"));
    }

    #[test]
    fn the_quit_screen_is_the_skull_scene_with_only_y_and_n() {
        let env = Env::new();
        let mut app = env.opened();
        app.show_quit();
        for (w, h) in [(80, 24), (120, 40), (200, 60)] {
            let buf = render_sized(&app, w, h);
            let rows = lines(&buf);
            let all = rows.join("\n");
            assert!(all.contains("Quit legwork?"), "{w}x{h}:\n{all}");
            assert_eq!(rows[usize::from(h) - 1].trim_end(), "y quit \u{b7} n stay");
            assert!(!all.contains(crate::ui::greeting::TAGLINE), "{all}");
            let braille = all.chars().any(|c| ('\u{2801}'..='\u{28ff}').contains(&c));
            assert!(braille, "no braille skull");
            assert_eq!(
                all.matches('\u{256d}').count(),
                1,
                "only the frame, no popup box"
            );
            assert!(!buf
                .content
                .iter()
                .any(|c| c.modifier.contains(Modifier::DIM)));
        }
    }

    #[test]
    fn popup_border_is_rounded_with_bold_title() {
        let env = Env::new();
        let mut app = env.opened();
        app.popup = Popup::Keys;
        let buf = render_sized(&app, 80, 24);
        let rows = lines(&buf);
        assert!(rows.iter().any(|l| l.contains('\u{256d}')));
        assert!(rows.iter().any(|l| l.contains('\u{256e}')));
        let y = rows.iter().position(|l| l.contains(" Keys ")).unwrap();
        let x = rows[y]
            .find(" Keys ")
            .map(|b| rows[y][..b].chars().count() + 1)
            .unwrap() as u16;
        assert!(buf[(x, y as u16)].modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn popup_dims_the_screen_behind() {
        let env = Env::new();
        let mut app = env.opened();
        let plain = render_sized(&app, 80, 24);
        assert!(!plain[(0, 0)].modifier.contains(Modifier::DIM));
        app.popup = Popup::Keys;
        let buf = render_sized(&app, 80, 24);
        for (x, y) in [(0, 0), (0, 2), (79, 23)] {
            assert!(buf[(x, y)].modifier.contains(Modifier::DIM), "{x},{y}");
        }
    }

    #[test]
    fn popups_fit_tiny_terminals() {
        let env = Env::new();
        let mut app = env.opened();
        for (w, h) in [(30, 8), (10, 4), (1, 1)] {
            for popup in [Popup::ConfirmLink, Popup::Keys] {
                app.popup = popup;
                render_sized(&app, w, h);
            }
        }
    }

    #[test]
    fn other_screens_render_placeholder_with_hint() {
        let env = Env::new();
        let mut app = env.opened();
        for (screen, hint) in [
            (
                Screen::Flow,
                "esc back \u{b7} enter message \u{b7} space mark \u{b7} = match A \u{b7} f filter",
            ),
            (
                Screen::Message,
                "esc back \u{b7} j/k \u{2191}\u{2193} move \u{b7} y copy \u{b7} s settings \u{b7} T new tab \u{b7} { } tabs \u{b7} ? keys",
            ),
            (
                Screen::Diff,
                "esc back \u{b7} j/k \u{2191}\u{2193} move \u{b7} z hide per-run \u{b7} d only changes",
            ),
        ] {
            app.tab_mut().screen = screen;
            assert!(text(&app).contains(hint), "{screen:?}");
        }
    }

    fn diff_row(section: &str, field: &str, a: &str, b: &str, status: Status) -> DiffRow {
        DiffRow {
            section: section.to_string(),
            field: field.to_string(),
            a: (!a.is_empty()).then(|| a.to_string()),
            b: (!b.is_empty()).then(|| b.to_string()),
            status,
            depth: 0,
            code: None,
            group: false,
            per_run: false,
        }
    }

    fn diff_app(env: &Env) -> App {
        let mut app = env.opened();
        app.tab_mut().diff_rows = vec![
            diff_row("Headers", "Subject", "one", "two", Status::Changed),
            diff_row("Headers", "Route", "r1", "", Status::Dropped),
            diff_row("Headers", "Supported", "", "100rel", Status::Added),
            per_run_row("Call-ID", "a1", "b2", Status::Changed),
            diff_row("SDP", "m=audio", "same", "same", Status::Same),
        ];
        app.tab_mut().diff_pair = Some((0, 1));
        app.tab_mut().screen = Screen::Diff;
        app
    }

    #[test]
    fn diff_colors_only_the_changed_words() {
        let env = Env::new();
        let mut app = diff_app(&env);
        app.tab_mut().diff_rows = vec![
            diff_row("Headers", "Subject", "one", "one", Status::Same),
            diff_row(
                "Headers",
                "From",
                "<sip:alice@a.example.com>;tag=abc",
                "<sip:alice@a.example.com>;tag=xyz",
                Status::Changed,
            ),
            diff_row("Headers", "Privacy", "none", "", Status::Dropped),
        ];
        // Cursor on the first row, so the rows under test keep their colors.
        app.tab_mut().diff_cursor = 0;
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let fg_at = |y: usize, needle: &str, nth_from_left: usize| {
            let x = ls[y]
                .match_indices(needle)
                .nth(nth_from_left)
                .unwrap_or_else(|| panic!("{needle:?} in {:?}", ls[y]))
                .0;
            buf[(x as u16, y as u16)].fg
        };
        let from = ls.iter().position(|l| l.contains("tag=abc")).unwrap();
        assert_eq!(fg_at(from, "abc", 0), theme::DROPPED);
        assert_eq!(fg_at(from, "xyz", 0), theme::ADDED);
        // The shared part of each value stays uncolored.
        assert_eq!(fg_at(from, "alice", 0), ratatui::style::Color::Reset);
        assert_eq!(fg_at(from, "alice", 1), ratatui::style::Color::Reset);
        assert_eq!(fg_at(from, "changed", 0), theme::CHANGED);
        let privacy = ls.iter().position(|l| l.contains("Privacy")).unwrap();
        assert_eq!(fg_at(privacy, "none", 0), theme::DROPPED);
    }

    #[test]
    fn diff_screen_summary_and_colors() {
        let env = Env::new();
        let app = diff_app(&env);
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let out = ls.join("\n");
        let title = format!(
            "A {}  vs  B {}",
            app.message_heading(0).unwrap(),
            app.message_heading(1).unwrap()
        );
        assert!(title.contains(" INVITE  vs  B "), "{title}");
        assert!(out.contains(&title), "{out}");
        assert!(!out.contains("#0"));
        assert!(out.contains("2 changed (1 per-run)  1 dropped  1 added"));
        let header = ls.iter().find(|l| l.contains("Field")).unwrap();
        for col in ["Field", "A", "B", "Status"] {
            assert!(header.contains(col), "{col}");
        }
        assert!(out.contains("-- Headers"));
        assert!(out.contains("-- SDP"));
        let status_fg = |field: &str, word: &str| {
            let y = ls.iter().position(|l| l.contains(field)).unwrap();
            let x = ls[y].rfind(word).unwrap();
            buf[(x as u16, y as u16)].fg
        };
        assert_eq!(status_fg("Subject", "changed"), theme::CHANGED);
        assert_eq!(status_fg("Route", "dropped"), theme::DROPPED);
        assert_eq!(status_fg("Supported", "added"), theme::ADDED);
        let first_row = ls.iter().position(|l| l.contains("Subject")).unwrap();
        assert_eq!(buf[(60, first_row as u16)].fg, theme::CURSOR);
        assert!(!buf[(60, first_row as u16)]
            .modifier
            .contains(Modifier::REVERSED));
    }

    /// A diff row marked as differing per run.
    fn per_run_row(field: &str, a: &str, b: &str, status: Status) -> DiffRow {
        DiffRow {
            per_run: true,
            ..diff_row("Headers", field, a, b, status)
        }
    }

    #[test]
    fn per_run_rows_use_status_colors_and_a_muted_run_tag() {
        let env = Env::new();
        let mut app = diff_app(&env);
        app.tab_mut().diff_rows = vec![
            diff_row("Headers", "Subject", "one", "one", Status::Same),
            per_run_row("Call-ID", "a1", "b2", Status::Changed),
            per_run_row("Max-Forwards", "70", "70", Status::Same),
        ];
        app.tab_mut().diff_cursor = 0;
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let at = |field: &str, needle: &str| {
            let y = ls.iter().position(|l| l.contains(field)).unwrap();
            let x = ls[y].rfind(needle).unwrap();
            (x as u16, y as u16)
        };
        let (x, y) = at("Call-ID", "changed");
        assert_eq!(buf[(x, y)].fg, theme::CHANGED);
        let line = ls.iter().find(|l| l.contains("Call-ID")).unwrap();
        assert!(line.contains("Call-ID run"), "{line}");
        let (x, y) = at("Call-ID", "run");
        assert_eq!(buf[(x, y)].fg, theme::MUTED);
        let (x, y) = at("Max-Forwards", "same");
        assert_eq!(buf[(x, y)].fg, ratatui::style::Color::Reset);
        let line = ls.iter().find(|l| l.contains("Max-Forwards")).unwrap();
        assert!(line.contains("Max-Forwards run"), "{line}");
        let line = ls.iter().find(|l| l.contains("Subject")).unwrap();
        assert!(!line.contains("Subject run"), "{line}");
    }

    #[test]
    fn z_never_hides_a_changed_per_run_row_on_screen() {
        let env = Env::new();
        let mut app = diff_app(&env);
        app.tab_mut().diff_rows = vec![
            diff_row("Headers", "Subject", "one", "two", Status::Changed),
            per_run_row("Call-ID", "a1", "b2", Status::Changed),
        ];
        assert!(text(&app).contains("Call-ID"));
        app.tab_mut().diff_hide_per_run = true;
        assert!(text(&app).contains("Call-ID"));
        assert!(text(&app).contains("Subject"));
        assert!(text(&app).contains("2 changed (1 per-run)"));
    }

    #[test]
    fn z_keeps_per_run_rows_that_differ() {
        let env = Env::new();
        let mut app = diff_app(&env);
        app.tab_mut().diff_rows = vec![
            per_run_row(
                "Contact",
                "<sip:a@h;ob;+sip.instance=x>",
                "<sip:a@h>",
                Status::Changed,
            ),
            per_run_row("Max-Forwards", "70", "70", Status::Same),
        ];
        app.tab_mut().diff_hide_per_run = true;
        assert!(text(&app).contains("Contact"));
        assert!(!text(&app).contains("Max-Forwards"));
    }

    #[test]
    fn diff_screen_keeps_changed_per_run_rows_when_hiding() {
        let env = Env::new();
        let mut app = diff_app(&env);
        assert!(text(&app).contains("Call-ID"));
        app.tab_mut().diff_hide_per_run = true;
        assert!(text(&app).contains("Call-ID"));
        app.tab_mut().diff_hide_per_run = false;
        app.tab_mut().diff_only_changes = true;
        assert!(text(&app).contains("Call-ID"));
        assert!(!text(&app).contains("m=audio"));
    }

    #[test]
    fn diff_screen_wraps_scrolls_and_survives_tiny_sizes() {
        let env = Env::new();
        let mut app = diff_app(&env);
        app.tab_mut().diff_rows = (0..40)
            .map(|i| {
                let long = format!("\u{e9}{}", "x".repeat(200));
                diff_row("S", &format!("field{i:02}"), &long, "b", Status::Changed)
            })
            .collect();
        app.tab_mut().diff_cursor = 39;
        let out = lines(&render_sized(&app, 80, 12)).join("\n");
        assert!(out.contains("field39"), "{out}");
        assert!(!out.contains("field00"));
        // Long values wrap onto following lines instead of being cut.
        assert!(!out.contains("..."), "{out}");
        let wrapped = out.lines().filter(|l| l.contains("xxxxxxxx")).count();
        assert!(wrapped > 1, "{out}");
        for (w, h) in [(5, 2), (1, 1), (0, 0), (30, 4)] {
            render_sized(&app, w, h);
        }
    }

    fn settings_app(env: &Env, page: crate::app::SettingsPage) -> App {
        let mut app = env.app();
        app.open_settings();
        app.popup = Popup::Settings(page);
        app
    }

    #[test]
    fn settings_menu_shows_values_and_cursor_over_the_screen() {
        use crate::app::SettingsPage;
        let env = Env::new();
        let mut app = settings_app(&env, SettingsPage::Menu);
        app.settings.sip_ports = [5060, 6060, 7060].into();
        app.settings
            .hosts
            .insert("10.0.0.7".parse().unwrap(), "X".into());
        app.settings_form.menu = 1;
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let out = ls.join("\n");
        assert!(out.contains("Settings"));
        assert!(out.contains("SIP ports"));
        assert!(out.contains("5060 6060 7060"));
        assert!(out.contains("Diameter ports"));
        assert!(out.contains("Names"));
        assert!(out.contains("1 server, 0 endpoints"));
        assert!(out.contains("Detect"));
        assert!(out.contains("off"));
        assert!(out.contains("enter open"));
        // The Open screen underneath stays drawn.
        assert!(out.contains("legwork"));
        let y = ls
            .iter()
            .position(|l| l.contains("Diameter ports"))
            .unwrap();
        let x = ls[y].find("Diameter").unwrap() as u16;
        assert_eq!(buf[(x, y as u16)].fg, theme::CURSOR);
        let y = ls.iter().position(|l| l.contains("SIP ports")).unwrap();
        let x = ls[y].find("SIP").unwrap() as u16;
        assert_ne!(buf[(x, y as u16)].fg, theme::CURSOR);
    }

    #[test]
    fn settings_ports_page_lists_ports_and_input() {
        use crate::app::SettingsPage;
        let env = Env::new();
        let mut app = settings_app(&env, SettingsPage::SipPorts);
        app.settings_form.draft.sip_ports = [5060, 6060].into();
        app.settings_form.entry = 1;
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let out = ls.join("\n");
        assert!(out.contains("Settings \u{203a} SIP ports"));
        let y = ls.iter().position(|l| l.contains("6060")).unwrap();
        let x = ls[y].find("6060").unwrap() as u16;
        assert_eq!(buf[(x, y as u16)].fg, theme::CURSOR);
        assert!(out.contains("a add"));
        app.settings_form.input = Some("70".to_string());
        let out = text(&app);
        assert!(out.contains("Add: 70_"));
        assert!(out.contains("esc cancel"));
    }

    #[test]
    fn settings_names_page_lists_servers_first_and_shows_prompt() {
        use crate::app::SettingsPage;
        let env = Env::new();
        let mut app = settings_app(&env, SettingsPage::Names);
        let form = &mut app.settings_form;
        form.draft
            .aliases
            .insert("10.0.0.1:5060".parse().unwrap(), "Ingress".to_string());
        form.draft
            .hosts
            .insert("192.0.2.173".parse().unwrap(), "GATE".to_string());
        form.input = Some("10.0.0.9=".to_string());
        let ls = lines(&render_sized(&app, 120, 30));
        let server = ls
            .iter()
            .position(|l| l.contains("192.0.2.173 = GATE"))
            .unwrap();
        let endpoint = ls
            .iter()
            .position(|l| l.contains("10.0.0.1:5060 = Ingress"))
            .unwrap();
        assert!(server < endpoint);
        assert!(ls.join("\n").contains("ip=name for a server"));
    }

    #[test]
    fn settings_popup_shows_error_in_red() {
        use crate::app::SettingsPage;
        let env = Env::new();
        let mut app = settings_app(&env, SettingsPage::SipPorts);
        app.settings_form.error = Some("not a port (1 to 65535): \"x\"".to_string());
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let y = ls.iter().position(|l| l.contains("not a port")).unwrap();
        let x = ls[y].find("not a port").unwrap() as u16;
        assert_eq!(buf[(x, y as u16)].fg, theme::ERROR);
        for page in [
            SettingsPage::Menu,
            SettingsPage::DiameterPorts,
            SettingsPage::Names,
        ] {
            app.popup = Popup::Settings(page);
            for (w, h) in [(5, 2), (1, 1), (0, 0), (30, 4)] {
                render_sized(&app, w, h);
            }
        }
    }

    #[test]
    fn narrow_terminal_does_not_panic() {
        let env = Env::new();
        let mut app = env.opened();
        app.popup = Popup::ConfirmLink;
        render_sized(&app, 40, 10);
        app.popup = Popup::None;
        render_sized(&app, 40, 10);
        render_sized(&env.app(), 40, 10);
        render_sized(&app, 5, 2);
    }

    #[test]
    fn call_list_with_rows_on_very_short_terminals_does_not_panic() {
        let env = Env::new();
        let mut app = env.opened();
        for cursor in 0..2 {
            app.tab_mut().list_cursor = cursor;
            for h in 1..=7 {
                render_sized(&app, 120, h);
            }
        }
    }

    #[test]
    fn call_list_scrolls_with_cursor() {
        let env = Env::new();
        let path = env.caps.path().join("many.pcap");
        let packets: Vec<_> = (0..30)
            .map(|i| {
                let id = format!("call{i:02}@host");
                (
                    i as f64,
                    udp_v4(
                        "10.0.0.1:5060",
                        "10.0.0.2:5060",
                        &sip(&id, &format!("ic{i}")),
                    ),
                )
            })
            .collect();
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app.tab_mut().list_cursor = 29;
        let out = lines(&render_sized(&app, 120, 10)).join("\n");
        assert!(out.contains("call29@host"));
        assert!(!out.contains("call00@host"));
    }
    #[test]
    fn keys_popup_scrolls_when_short() {
        let env = Env::new();
        let mut app = env.opened();
        app.tab_mut().screen = Screen::Flow;
        app.popup = Popup::Keys;
        let first = |app: &App| {
            lines(&render_sized(app, 80, 8))
                .iter()
                .find(|l| l.contains('\u{2502}'))
                .cloned()
                .unwrap()
        };
        let before = first(&app);
        app.handle_key(crossterm::event::KeyEvent::from(
            crossterm::event::KeyCode::Down,
        ));
        assert_ne!(first(&app), before);
        for _ in 0..100 {
            app.handle_key(crossterm::event::KeyEvent::from(
                crossterm::event::KeyCode::Down,
            ));
            render_sized(&app, 80, 8);
        }
        let text = lines(&render_sized(&app, 80, 8)).join("\n");
        assert!(text.contains("close tab"), "last line reachable: {text}");
    }

    #[test]
    fn status_line_shows_info_muted() {
        let env = Env::new();
        let mut app = env.opened();
        app.set_info("select at least two rows".to_string());
        let buf = render_sized(&app, 120, 30);
        let y = lines(&buf)
            .iter()
            .position(|l| l.contains("select at least two rows"))
            .unwrap();
        assert_eq!(buf[(0, y as u16)].fg, theme::MUTED);
    }

    fn press(app: &mut App, code: crossterm::event::KeyCode) {
        app.handle_key(crossterm::event::KeyEvent::from(code));
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, crossterm::event::KeyCode::Char(c));
        }
    }

    /// Opens Settings and its Names page with the keys.
    fn names_page(app: &mut App) {
        use crossterm::event::KeyCode;
        app.open_settings();
        press(app, KeyCode::Down);
        press(app, KeyCode::Down);
        press(app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Settings(crate::app::SettingsPage::Names));
    }

    /// Cell column of the first `needle` in `line`.
    fn column(line: &str, needle: &str) -> u16 {
        let byte = line.find(needle).unwrap_or_else(|| panic!("{needle:?}"));
        line[..byte].chars().count() as u16
    }

    #[test]
    fn settings_names_input_is_visible_with_a_muted_hint() {
        let env = Env::new();
        let mut app = env.app();
        names_page(&mut app);
        press(&mut app, crossterm::event::KeyCode::Char('a'));
        type_text(&mut app, "10.9.9.9=zzzq");
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let input = ls
            .iter()
            .position(|l| l.contains("Add: 10.9.9.9=zzzq"))
            .unwrap_or_else(|| panic!("{}", ls.join("\n")));
        let hint = "ip=name for a server \u{b7} ip:port=name for one endpoint";
        let y = ls.iter().position(|l| l.contains(hint)).unwrap();
        assert_ne!(y, input, "the hint has its own line");
        let x = column(&ls[y], "ip=name");
        assert_eq!(buf[(x, y as u16)].fg, theme::MUTED);
    }

    #[test]
    fn settings_ports_input_is_visible() {
        let env = Env::new();
        let mut app = env.app();
        app.open_settings();
        press(&mut app, crossterm::event::KeyCode::Enter);
        press(&mut app, crossterm::event::KeyCode::Char('a'));
        type_text(&mut app, "65535");
        assert!(text(&app).contains("Add: 65535"));
    }

    #[test]
    fn settings_page_scrolls_to_the_cursor_and_pins_the_input() {
        use crossterm::event::KeyCode;
        let env = Env::new();
        let mut app = env.app();
        for i in 0..30 {
            app.settings
                .hosts
                .insert(format!("10.0.0.{i}").parse().unwrap(), format!("srv{i:02}"));
        }
        names_page(&mut app);
        press(&mut app, KeyCode::End);
        let ls = lines(&render_sized(&app, 120, 30));
        let out = ls.join("\n");
        let last = ls
            .iter()
            .position(|l| l.contains("10.0.0.29 = srv29"))
            .unwrap_or_else(|| panic!("{out}"));
        let keys = ls.iter().position(|l| l.contains("a add")).unwrap();
        assert!(last < keys, "{out}");
        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "x");
        let ls = lines(&render_sized(&app, 120, 30));
        let out = ls.join("\n");
        let input = ls
            .iter()
            .position(|l| l.contains("Add: x"))
            .unwrap_or_else(|| panic!("{out}"));
        let keys = ls.iter().position(|l| l.contains("enter add")).unwrap();
        assert!(input < keys, "{out}");
        assert!(out.contains("srv29"), "the cursor entry stays shown: {out}");
        app.settings_form.error = Some("bad entry here".to_string());
        let ls = lines(&render_sized(&app, 120, 30));
        let out = ls.join("\n");
        let error = ls
            .iter()
            .position(|l| l.contains("bad entry here"))
            .unwrap_or_else(|| panic!("{out}"));
        assert!(error < keys, "{out}");
        assert!(out.contains("Add: x"), "{out}");
        assert!(out.contains("srv29"), "{out}");
    }

    /// The opened capture's first call in the Flow with the Name popup open.
    fn name_popup_app(env: &Env) -> App {
        let mut app = env.opened();
        press(&mut app, crossterm::event::KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, crossterm::event::KeyCode::Char('n'));
        assert_eq!(app.popup, Popup::Name);
        app
    }

    #[test]
    fn name_popup_shows_servers_input_full_note_and_keys() {
        let env = Env::new();
        let mut app = name_popup_app(&env);
        type_text(&mut app, "UE");
        let out = text(&app);
        for needle in [
            "\u{203a} 10.0.0.1",
            "  10.0.0.2",
            "Name UE\u{258f}",
            "Applies to every port of 10.0.0.1.",
            "Servers with the same name share one lane.",
            "\u{2191}\u{2193} ctrl-n/p pick \u{b7} enter save \u{b7} ctrl-u clear \u{b7} esc cancel",
        ] {
            assert!(out.contains(needle), "{needle:?} in\n{out}");
        }
    }

    #[test]
    fn name_popup_failure_stays_open_with_a_red_error() {
        let env = Env::new();
        let mut app = name_popup_app(&env);
        type_text(&mut app, &"x".repeat(65));
        press(&mut app, crossterm::event::KeyCode::Enter);
        assert_eq!(app.popup, Popup::Name);
        assert!(app.settings.hosts.is_empty());
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let y = ls
            .iter()
            .position(|l| l.contains("alias name must be"))
            .unwrap_or_else(|| panic!("{}", ls.join("\n")));
        let x = column(&ls[y], "alias name");
        assert_eq!(buf[(x, y as u16)].fg, theme::ERROR);
        assert!(ls.join("\n").contains("esc cancel"));
    }

    #[test]
    fn message_screen_title_is_amber_bold() {
        let env = Env::new();
        let mut app = env.opened();
        press(&mut app, crossterm::event::KeyCode::Enter);
        press(&mut app, crossterm::event::KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        let buf = render_sized(&app, 120, 30);
        let ls = lines(&buf);
        let x = column(&ls[1], "INVITE");
        let cell = &buf[(x, 1)];
        assert_eq!(cell.fg, theme::CURSOR);
        assert!(cell.modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn message_screen_cursor_line_stays_visible_past_the_screen_height() {
        let env = Env::new();
        let path = env.caps.path().join("long.pcap");
        let body: String = (0..40).map(|i| format!("a=attr{i}\r\n")).collect();
        let text = format!(
            "INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: long@host\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let packets = vec![(
            1.0,
            udp_v4("10.0.0.1:5060", "10.0.0.2:5060", text.as_bytes()),
        )];
        std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        let top = lines(&render_sized(&app, 80, 12));
        assert!(
            top.iter().any(|l| l.contains("\u{203a} INVITE")),
            "{top:#?}"
        );
        for _ in 0..30 {
            press(&mut app, KeyCode::Down);
        }
        let moved = lines(&render_sized(&app, 80, 12));
        let marked: Vec<&String> = moved.iter().filter(|l| l.contains("\u{203a} ")).collect();
        assert_eq!(marked.len(), 1, "{moved:#?}");
        assert!(marked[0].contains("a=attr"), "{moved:#?}");
        press(&mut app, KeyCode::Char('G'));
        let end = lines(&render_sized(&app, 80, 12));
        assert!(end.iter().any(|l| l.contains("\u{203a} ")), "{end:#?}");
    }
}
