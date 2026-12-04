//! The leg color popup: pick the color of the cursor row's leg.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::flow::leg_tag;
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{App, LegColorForm, COLOR_COLUMNS};

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 68;

/// Rows of content: key, blank, two swatch rows, blank, two preview rows,
/// blank, note.
const CONTENT_ROWS: u16 = 9;

/// Rows spent on the borders plus the key line.
const CHROME_ROWS: u16 = 3;

/// A swatch block.
const SWATCH: &str = "\u{2588}\u{2588}";

/// Marks the color the leg shows now.
const CURRENT_MARK: &str = "\u{25cf}";

/// The popup's key line.
const HINTS: [Hint; 4] = [
    hint("hjkl \u{2190}\u{2191}\u{2193}\u{2192}", "pick"),
    hint("enter", "apply"),
    hint("r", "reset"),
    hint("esc", "cancel"),
];

/// The 256-color index of swatch `i`, cycling past the last one.
pub fn swatch_index(i: usize) -> u8 {
    match theme::LEG_PALETTE[i % theme::LEG_PALETTE.len()] {
        Color::Indexed(index) => index,
        _ => 0,
    }
}

/// One swatch cell: the block in its color, `[ ]` around the cursor swatch
/// in amber, a `●` after the current color.
fn swatch_cell(form: &LegColorForm, i: usize) -> Vec<Span<'static>> {
    let index = swatch_index(i);
    let bracket = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let (open, close) = if form.cursor == i {
        (Span::styled("[", bracket), Span::styled("]", bracket))
    } else {
        (Span::raw(" "), Span::raw(" "))
    };
    let color = Style::new().fg(Color::Indexed(index));
    let mark = if form.current == index {
        CURRENT_MARK
    } else {
        " "
    };
    vec![
        open,
        Span::styled(SWATCH, color),
        Span::styled(mark, color),
        close,
    ]
}

/// One row of the swatch grid.
fn grid_row(form: &LegColorForm, row: usize) -> Line<'static> {
    let spans = (row * COLOR_COLUMNS..(row + 1) * COLOR_COLUMNS)
        .flat_map(|i| swatch_cell(form, i))
        .collect::<Vec<_>>();
    Line::from(spans)
}

/// The two preview lines: the rail glyphs and a mini card border, in the
/// color under the cursor.
fn preview_lines(form: &LegColorForm) -> [Line<'static>; 2] {
    let letter = leg_tag(form.leg);
    let style = Style::new().fg(Color::Indexed(swatch_index(form.cursor)));
    [
        Line::styled(
            format!("\u{250f}{letter}  \u{256d}\u{2500} leg {letter} \u{2500}\u{2500}\u{2500}\u{256e}"),
            style,
        ),
        Line::styled(
            format!("\u{2517}{letter}  \u{2570}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{256f}"),
            style,
        ),
    ]
}

/// The popup body, one line per row.
fn content_lines(form: &LegColorForm) -> Vec<Line<'static>> {
    let muted = Style::new().fg(theme::MUTED);
    let [top, bottom] = preview_lines(form);
    vec![
        Line::styled(form.key.clone(), muted),
        Line::default(),
        grid_row(form, 0),
        grid_row(form, 1),
        Line::default(),
        top,
        bottom,
        Line::default(),
        Line::styled(
            format!(
                "color {} \u{b7} used for the rail, the leg letter and the leg card",
                swatch_index(form.cursor)
            ),
            muted,
        ),
    ]
}

/// Draws the leg color popup over `area`; text that does not fit is clipped.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(form) = &app.leg_color_form else {
        return;
    };
    let title = format!("Color for leg {}", leg_tag(form.leg));
    let inner = frame_popup(frame, area, &title, POPUP_WIDTH, CONTENT_ROWS + CHROME_ROWS);
    frame.render_widget(Paragraph::new(content_lines(form)), inner);
    draw_key_line(frame, inner, &HINTS);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::COLOR_SWATCHES;

    fn form(cursor: usize, current: u8) -> LegColorForm {
        LegColorForm {
            key: "sip:a@h".to_string(),
            leg: 1,
            cursor,
            current,
        }
    }

    fn text(line: &Line) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn swatch_indexes_follow_the_palette() {
        let want = [73, 175, 110, 150, 180, 139, 174, 109, 186, 116, 146, 181];
        for (i, index) in want.iter().enumerate() {
            assert_eq!(swatch_index(i), *index);
        }
        assert_eq!(COLOR_SWATCHES, want.len());
    }

    #[test]
    fn grid_brackets_the_cursor_and_marks_the_current_color() {
        let f = form(1, 110);
        let row0 = text(&grid_row(&f, 0));
        let row1 = text(&grid_row(&f, 1));
        assert_eq!(row0.chars().filter(|&c| c == '[').count(), 1);
        assert_eq!(row0.matches(SWATCH).count(), COLOR_COLUMNS);
        assert_eq!(row1.matches(SWATCH).count(), COLOR_COLUMNS);
        assert!(row0.contains(&format!("[{SWATCH} ]")), "{row0}");
        assert!(
            row0.contains(&format!(" {SWATCH}{CURRENT_MARK} ")),
            "{row0}"
        );
        assert!(!row1.contains(CURRENT_MARK));
    }

    #[test]
    fn preview_uses_the_cursor_swatch_color() {
        let [top, bottom] = preview_lines(&form(2, 73));
        assert!(text(&top).starts_with("\u{250f}B"));
        assert!(text(&bottom).starts_with("\u{2517}B"));
        assert_eq!(top.style.fg, Some(Color::Indexed(110)));
        assert_eq!(bottom.style.fg, Some(Color::Indexed(110)));
    }

    #[test]
    fn popup_shows_the_full_note_and_key_line() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;
        let mut app = App::new(
            std::env::temp_dir().join("legwork-lc-test"),
            std::env::temp_dir(),
        );
        app.leg_color_form = Some(form(3, 73));
        let mut t = Terminal::new(TestBackend::new(100, 20)).unwrap();
        t.draw(|f| draw(f, f.area(), &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let out: String = buf
            .content
            .chunks(100)
            .map(|r| r.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            "color 150 \u{b7} used for the rail, the leg letter and the leg card",
            "hjkl \u{2190}\u{2191}\u{2193}\u{2192} pick \u{b7} enter apply \u{b7} r reset \u{b7} esc cancel",
            "Color for leg B",
        ] {
            assert!(out.contains(needle), "{needle:?} in\n{out}");
        }
    }

    #[test]
    fn body_names_the_key_and_the_color() {
        let lines = content_lines(&form(3, 73));
        assert_eq!(lines.len(), usize::from(CONTENT_ROWS));
        assert_eq!(text(&lines[0]), "sip:a@h");
        assert_eq!(
            text(&lines[8]),
            "color 150 \u{b7} used for the rail, the leg letter and the leg card"
        );
    }
}
