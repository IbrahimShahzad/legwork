//! The Lane order popup: which order the ladder draws its lanes in.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::components::{widest, window};
use super::popup::{draw_key_line, frame_popup};
use super::{clip, theme};
use crate::app::{move_cursor, App};

/// Title of the popup.
const TITLE: &str = "l \u{b7} Lane order";

/// Width of the popup, borders included.
const POPUP_WIDTH: u16 = 64;

/// Cells the two borders take across the popup, in width or in height.
const BORDER_CELLS: u16 = 2;

/// Lines of the popup besides the lane rows: a blank line and the key line.
const FIXED_LINES: u16 = 2;

/// Drawn before the row under the cursor.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Takes the place of the cursor glyph on the other rows.
const NO_CURSOR: &str = "  ";

/// Columns between the name and the addresses.
const COLUMN_GAP: usize = 2;

/// Narrowest the name column is drawn.
const MIN_NAME_WIDTH: usize = 9;

/// The popup's key line.
const HINTS: [Hint; 5] = [
    hint("j/k \u{2191}\u{2193}", "select"),
    hint("K/J", "move"),
    hint("r", "reset"),
    hint("enter", "apply"),
    hint("esc", "cancel"),
];

/// One lane of the open flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneRow {
    /// The lane name as the ladder draws it.
    pub name: String,
    /// The addresses that fall in this lane.
    pub addresses: Vec<String>,
}

/// What a key press asks of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanesOutcome {
    /// Keep the popup open.
    Stay,
    /// Apply the order and close.
    Apply,
    /// Close without applying.
    Cancel,
}

/// What applying the popup would change in the saved lane order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneEdit {
    /// The order is the one the popup opened with: nothing to save.
    Unchanged,
    /// `r` was pressed and no lane moved after it: the flow's lanes go back
    /// to no preference.
    Reset,
    /// The lanes were reordered.
    Order,
}

/// The Lane order popup state: an editable copy of the flow's lane order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanesForm {
    /// The lanes in the order being edited.
    pub rows: Vec<LaneRow>,
    /// Index into `rows` of the selected lane.
    pub cursor: usize,
    /// The lanes in first-appearance order, what `r` goes back to.
    first_appearance: Vec<LaneRow>,
    /// The lane names in the order the popup opened with.
    initial: Vec<String>,
    /// Whether `r` was the last edit: no lane moved since.
    reset_pending: bool,
}

impl LanesForm {
    /// A popup on `rows`, the lanes in the order the ladder draws them,
    /// the cursor on the first lane. `first_appearance` holds the same
    /// lanes in the order they first show in the capture.
    pub fn new(rows: Vec<LaneRow>, first_appearance: Vec<LaneRow>) -> Self {
        Self {
            first_appearance,
            initial: rows.iter().map(|r| r.name.clone()).collect(),
            rows,
            cursor: 0,
            reset_pending: false,
        }
    }

    /// What applying the popup now would change.
    pub fn edit(&self) -> LaneEdit {
        if self.reset_pending {
            return LaneEdit::Reset;
        }
        match self.names() == self.initial {
            true => LaneEdit::Unchanged,
            false => LaneEdit::Order,
        }
    }

    /// The lane names in the edited order.
    pub fn names(&self) -> Vec<String> {
        self.rows.iter().map(|r| r.name.clone()).collect()
    }

    /// Applies one key press.
    pub fn key(&mut self, key: KeyEvent) -> LanesOutcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return LanesOutcome::Stay;
        }
        let shifted = key.modifiers.contains(KeyModifiers::SHIFT);
        match key.code {
            KeyCode::Enter => return LanesOutcome::Apply,
            KeyCode::Esc => return LanesOutcome::Cancel,
            KeyCode::Char('K') => self.move_lane(false),
            KeyCode::Char('J') => self.move_lane(true),
            KeyCode::Up if shifted => self.move_lane(false),
            KeyCode::Down if shifted => self.move_lane(true),
            KeyCode::Char('r') => self.reset(),
            _ => {
                move_cursor(&mut self.cursor, self.rows.len(), key);
            }
        }
        LanesOutcome::Stay
    }

    /// Swaps the selected lane with its neighbour above or, with `down`,
    /// below; the cursor follows the lane. At either end nothing moves.
    fn move_lane(&mut self, down: bool) {
        let to = match down {
            true => self.cursor + 1,
            false => match self.cursor.checked_sub(1) {
                Some(to) => to,
                None => return,
            },
        };
        if to >= self.rows.len() {
            return;
        }
        self.rows.swap(self.cursor, to);
        self.cursor = to;
        self.reset_pending = false;
    }

    /// Puts the lanes back in first-appearance order, the cursor on the
    /// lane it was on.
    fn reset(&mut self) {
        let selected = self.rows.get(self.cursor).map(|r| r.name.clone());
        self.rows = self.first_appearance.clone();
        self.reset_pending = true;
        self.cursor = selected
            .and_then(|name| self.rows.iter().position(|r| r.name == name))
            .unwrap_or(0);
    }
}

/// One line of the lane list.
fn lane_line(
    form: &LanesForm,
    at: usize,
    name_width: usize,
    address_width: usize,
) -> Line<'static> {
    let row = &form.rows[at];
    let selected = form.cursor == at;
    let pointer = if selected { CURSOR_GLYPH } else { NO_CURSOR };
    let gap = " ".repeat(COLUMN_GAP);
    let name = format!("{pointer}{:<name_width$}{gap}", row.name);
    let addresses = clip(&row.addresses.join(", "), address_width);
    let (name_style, rest_style) = match selected {
        true => (theme::cursor_style(), theme::cursor_style()),
        false => (Style::new(), Style::new().fg(theme::MUTED)),
    };
    Line::from(vec![
        Span::styled(name, name_style),
        Span::styled(format!("{addresses:<address_width$}"), rest_style),
    ])
}

/// Draws the popup for `form` over `area`.
pub fn draw_form(frame: &mut Frame, area: Rect, form: &LanesForm) {
    let rows = u16::try_from(form.rows.len()).unwrap_or(u16::MAX);
    let wanted = rows.saturating_add(FIXED_LINES + BORDER_CELLS);
    let inner = frame_popup(frame, area, TITLE, POPUP_WIDTH, wanted.min(area.height));
    let visible = usize::from(inner.height.saturating_sub(FIXED_LINES)).max(1);
    let name_width = widest(form.rows.iter().map(|r| r.name.as_str()), MIN_NAME_WIDTH);
    let address_width = usize::from(inner.width)
        .saturating_sub(NO_CURSOR.len() + name_width + COLUMN_GAP)
        .max(1);
    let (first, end) = window(form.cursor, form.rows.len(), visible);
    let lines: Vec<Line> = (first..end)
        .map(|at| lane_line(form, at, name_width, address_width))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &HINTS);
}

/// Draws the Lane order popup over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    if let Some(form) = &app.lanes_form {
        draw_form(frame, area, form);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn row(name: &str, address: &str) -> LaneRow {
        LaneRow {
            name: name.to_string(),
            addresses: vec![address.to_string()],
        }
    }

    fn natural() -> Vec<LaneRow> {
        vec![
            row("ingress", "10.0.0.1"),
            row("relay", "10.0.0.2"),
            row("router", "10.0.0.3"),
            row("db", "10.0.0.4"),
        ]
    }

    fn form() -> LanesForm {
        LanesForm::new(natural(), natural())
    }

    fn press(f: &mut LanesForm, code: KeyCode) -> LanesOutcome {
        f.key(KeyEvent::from(code))
    }

    fn names(f: &LanesForm) -> Vec<&str> {
        f.rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn arrows_move_the_cursor_without_moving_lanes() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        press(&mut f, KeyCode::Down);
        assert_eq!(f.cursor, 2);
        press(&mut f, KeyCode::Up);
        assert_eq!(f.cursor, 1);
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
    }

    #[test]
    fn j_moves_the_lane_down_and_the_cursor_follows() {
        let mut f = form();
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(names(&f), ["relay", "ingress", "router", "db"]);
        assert_eq!(f.cursor, 1);
    }

    #[test]
    fn k_moves_the_lane_up() {
        let mut f = form();
        press(&mut f, KeyCode::End);
        press(&mut f, KeyCode::Char('K'));
        assert_eq!(names(&f), ["ingress", "relay", "db", "router"]);
        assert_eq!(f.cursor, 2);
    }

    #[test]
    fn shift_arrows_move_the_lane() {
        let mut f = form();
        f.key(KeyEvent::new(KeyCode::Down, KeyModifiers::SHIFT));
        assert_eq!(names(&f), ["relay", "ingress", "router", "db"]);
        f.key(KeyEvent::new(KeyCode::Up, KeyModifiers::SHIFT));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
        assert_eq!(f.cursor, 0);
    }

    #[test]
    fn moving_past_either_end_does_nothing() {
        let mut f = form();
        press(&mut f, KeyCode::Char('K'));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
        assert_eq!(f.cursor, 0);
        press(&mut f, KeyCode::End);
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
        assert_eq!(f.cursor, 3);
    }

    #[test]
    fn r_goes_back_to_first_appearance_on_the_same_lane() {
        let mut f = form();
        press(&mut f, KeyCode::Char('J'));
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(f.cursor, 2);
        press(&mut f, KeyCode::Char('r'));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
        assert_eq!(f.cursor, 0);
    }

    #[test]
    fn r_undoes_a_saved_order_too() {
        let mut saved = natural();
        saved.reverse();
        let mut f = LanesForm::new(saved, natural());
        press(&mut f, KeyCode::Char('r'));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
    }

    #[test]
    fn a_fresh_popup_is_unchanged() {
        assert_eq!(form().edit(), LaneEdit::Unchanged);
    }

    #[test]
    fn a_move_is_an_order_edit_and_moving_back_is_unchanged() {
        let mut f = form();
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(f.edit(), LaneEdit::Order);
        press(&mut f, KeyCode::Char('K'));
        assert_eq!(f.edit(), LaneEdit::Unchanged);
    }

    #[test]
    fn r_alone_is_a_reset_edit_until_a_lane_moves() {
        let mut f = form();
        press(&mut f, KeyCode::Char('r'));
        assert_eq!(f.edit(), LaneEdit::Reset);
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(f.edit(), LaneEdit::Order);
    }

    #[test]
    fn names_follow_the_edited_order() {
        let mut f = form();
        press(&mut f, KeyCode::Char('J'));
        assert_eq!(f.names(), ["relay", "ingress", "router", "db"]);
    }

    #[test]
    fn enter_applies_and_esc_cancels() {
        let mut f = form();
        assert_eq!(press(&mut f, KeyCode::Enter), LanesOutcome::Apply);
        assert_eq!(press(&mut f, KeyCode::Esc), LanesOutcome::Cancel);
        assert_eq!(press(&mut f, KeyCode::Char('x')), LanesOutcome::Stay);
    }

    #[test]
    fn control_keys_are_not_commands() {
        let mut f = form();
        f.key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::CONTROL));
        assert_eq!(names(&f), ["ingress", "relay", "router", "db"]);
    }

    #[test]
    fn an_empty_popup_takes_keys_without_panicking() {
        let mut f = LanesForm::new(Vec::new(), Vec::new());
        for code in [KeyCode::Down, KeyCode::Char('J'), KeyCode::Char('K')] {
            press(&mut f, code);
        }
        press(&mut f, KeyCode::Char('r'));
        assert!(f.rows.is_empty());
    }

    fn render(f: &LanesForm, width: u16, height: u16) -> Buffer {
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
    fn draws_title_rows_cursor_and_key_line() {
        let mut f = form();
        press(&mut f, KeyCode::Down);
        let out = text(&render(&f, 100, 20));
        for needle in [
            "l \u{b7} Lane order",
            "  ingress",
            "\u{203a} relay",
            "10.0.0.2",
            "j/k \u{2191}\u{2193} select \u{b7} K/J move \u{b7} r reset \u{b7} enter apply \u{b7} esc cancel",
        ] {
            assert!(out.contains(needle), "{needle:?} in\n{out}");
        }
    }

    #[test]
    fn a_small_terminal_keeps_the_cursor_row_visible() {
        let mut f = form();
        press(&mut f, KeyCode::End);
        let out = text(&render(&f, 100, 6));
        assert!(out.contains("\u{203a} db"), "{out}");
    }
}
