//! The note and range label popup: one input line for the text.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::annotations::{AnnotationForm, AnnotationTarget};
use crate::app::App;

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 64;

/// Rows of content: input, blank, one explanation line.
const CONTENT_ROWS: u16 = 3;

/// Rows spent on the borders plus the key line.
const CHROME_ROWS: u16 = 3;

/// The text cursor after the input.
const CURSOR_GLYPH: &str = "\u{258f}";

/// The popup's key line.
const HINTS: [Hint; 3] = [
    hint("enter", "save"),
    hint("ctrl-u", "clear"),
    hint("esc", "cancel"),
];

/// Title, input label and explanation of the popup for `form`.
fn wording(form: &AnnotationForm) -> (&'static str, &'static str, &'static str) {
    match form.target {
        AnnotationTarget::Note(_) => (
            "Note",
            "Note ",
            "Shown under the message; an empty note removes it.",
        ),
        AnnotationTarget::Range { .. } => (
            "Range label",
            "Label ",
            "Shown above the first message of the range.",
        ),
    }
}

/// The popup body, one line per row.
fn content_lines(form: &AnnotationForm) -> Vec<Line<'static>> {
    let (_, label, explanation) = wording(form);
    vec![
        Line::from(vec![
            Span::styled(label, Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(form.input.clone()),
            Span::styled(CURSOR_GLYPH, Style::new().fg(theme::CURSOR)),
        ]),
        Line::default(),
        Line::styled(explanation, Style::new().fg(theme::MUTED)),
    ]
}

/// Draws the note or range label popup over `area`; text that does not fit
/// is clipped.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(form) = &app.annotation_form else {
        return;
    };
    let (title, _, _) = wording(form);
    let inner = frame_popup(frame, area, title, POPUP_WIDTH, CONTENT_ROWS + CHROME_ROWS);
    frame.render_widget(Paragraph::new(content_lines(form)), inner);
    draw_key_line(frame, inner, &HINTS);
}
