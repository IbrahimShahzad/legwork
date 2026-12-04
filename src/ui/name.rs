//! The Name popup: give the sender or receiver of the cursor message a name.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{App, NameForm};

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 64;

/// Rows of content besides the server list: blank, input, blank, two note
/// lines.
const FIXED_ROWS: u16 = 5;

/// Most server rows shown at once.
const MAX_LIST_ROWS: usize = 8;

/// Rows spent on the borders plus the key line.
const CHROME_ROWS: u16 = 3;

/// The text cursor after the input.
const CURSOR_GLYPH: &str = "\u{258f}";

/// The popup's key line.
const HINTS: [Hint; 4] = [
    hint("\u{2191}\u{2193} ctrl-n/p", "pick"),
    hint("enter", "save"),
    hint("ctrl-u", "clear"),
    hint("esc", "cancel"),
];

/// One server row: `› 10.0.0.1 UE`, the name or lane muted, the picked row
/// in the cursor style.
fn server_row(app: &App, form: &NameForm, index: usize) -> Line<'static> {
    let server = &form.servers[index];
    let picked = form.selected == index;
    let lead = if picked { "\u{203a} " } else { "  " };
    let head = if picked {
        theme::cursor_style()
    } else {
        Style::new()
    };
    let mut spans = vec![Span::styled(format!("{lead}{}", server.ip), head)];
    let note = app
        .display_server_name(server.ip)
        .or_else(|| (server.lane != server.ip.to_string()).then(|| server.lane.clone()));
    if let Some(note) = note {
        spans.push(Span::styled(
            format!(" {note}"),
            Style::new().fg(theme::MUTED),
        ));
    }
    Line::from(spans)
}

/// The slice of `total` rows to show in `visible` rows: from the top, moved
/// down just far enough to keep `selected` on screen.
fn list_window(selected: usize, total: usize, visible: usize) -> std::ops::Range<usize> {
    let start = (selected + 1)
        .saturating_sub(visible)
        .min(total.saturating_sub(visible));
    start..(start + visible).min(total)
}

/// The popup body, one line per row; the server list shows `visible` rows.
fn content_lines(app: &App, form: &NameForm, visible: usize) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = list_window(form.selected, form.servers.len(), visible)
        .map(|i| server_row(app, form, i))
        .collect();
    lines.extend([
        Line::default(),
        Line::from(vec![
            Span::styled("Name ", Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(form.input.clone()),
            Span::styled(CURSOR_GLYPH, Style::new().fg(theme::CURSOR)),
        ]),
        Line::default(),
        Line::styled(
            format!("Applies to every port of {}.", form.ip()),
            Style::new().fg(theme::MUTED),
        ),
        Line::styled(
            "Servers with the same name share one lane.",
            Style::new().fg(theme::MUTED),
        ),
    ]);
    if let Some(error) = &form.error {
        lines.push(Line::styled(error.clone(), Style::new().fg(theme::ERROR)));
    }
    lines
}

/// Draws the Name popup over `area`; text that does not fit is clipped.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(form) = &app.name_form else {
        return;
    };
    let extra = FIXED_ROWS + u16::from(form.error.is_some());
    let room = usize::from(area.height.saturating_sub(CHROME_ROWS + extra)).max(1);
    let visible = form.servers.len().min(MAX_LIST_ROWS).min(room);
    let lines = content_lines(app, form, visible);
    let rows = visible as u16 + extra;
    let inner = frame_popup(
        frame,
        area,
        "Name a server",
        POPUP_WIDTH,
        rows + CHROME_ROWS,
    );
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &HINTS);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::NameServer;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn app_with_servers(count: u8, selected: usize) -> (App, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(dir.path().to_path_buf(), dir.path().to_path_buf());
        let servers = (0..count)
            .map(|i| NameServer {
                ip: format!("10.0.0.{}", i + 1).parse().unwrap(),
                lane: format!("lane{i}"),
                capture_point: 0,
            })
            .collect();
        app.name_form = Some(NameForm {
            servers,
            selected,
            input: String::new(),
            error: None,
        });
        (app, dir)
    }

    fn render(app: &App, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(80, height)).unwrap();
        terminal.draw(|f| draw(f, f.area(), app)).unwrap();
        let buf = terminal.backend().buffer().clone();
        (0..height)
            .map(|y| {
                (0..80)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn list_scrolls_to_keep_selection_visible() {
        let (app, _dir) = app_with_servers(20, 0);
        let top = render(&app, 20);
        assert!(top.contains("10.0.0.1 "), "{top}");
        assert!(!top.contains("10.0.0.20"), "{top}");
        let (app, _dir) = app_with_servers(20, 19);
        let bottom = render(&app, 20);
        assert!(bottom.contains("10.0.0.20"), "{bottom}");
        assert!(!bottom.contains("10.0.0.1 "), "{bottom}");
        assert!(bottom.contains("\u{203a} 10.0.0.20"), "{bottom}");
    }

    #[test]
    fn short_terminal_still_shows_selection() {
        let (app, _dir) = app_with_servers(20, 12);
        let out = render(&app, 12);
        assert!(out.contains("10.0.0.13"), "{out}");
    }

    #[test]
    fn row_shows_name_or_lane_muted() {
        let (mut app, _dir) = app_with_servers(2, 0);
        app.settings
            .hosts
            .insert("10.0.0.2".parse().unwrap(), "peer".into());
        let out = render(&app, 20);
        assert!(out.contains("10.0.0.1 lane0"), "{out}");
        assert!(out.contains("10.0.0.2 peer"), "{out}");
    }
}
