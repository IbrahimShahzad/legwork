//! Centered bordered popups.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use ratatui::Frame;

use super::bars::{self, Hint};
use super::keys::keys_for;
use super::theme;
use crate::app::{App, LinkPlan, Popup};

/// A `width` x `height` rectangle centered in `area`, clipped to it.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    }
}

/// Title of the link confirmation popup.
const CONFIRM_LINK_TITLE: &str = "Link into one call?";

/// Warning of the link confirmation popup.
const CONFIRM_LINK_WARNING: &str = "These share no icid-value or Session-ID.";

/// The rest of the explanation of the link confirmation popup, wrapped so
/// the popup fits an 80-column terminal.
const CONFIRM_LINK_SAVED: [&str; 2] = [
    "The link is saved with this capture and shows \"manual\"",
    "in the Shares column.",
];

/// Widest the link confirmation popup grows, borders included; longer
/// call lines are cut.
const CONFIRM_LINK_MAX_WIDTH: u16 = 76;

/// Marker drawn before each call of the link confirmation popup.
const CALL_GLYPH: char = '\u{25cf}';

/// Lines of the link confirmation popup besides one per call: blank,
/// warning, three explanation lines, blank and the key line.
const CONFIRM_LINK_EXTRA_LINES: u16 = 7;

/// Columns between the key column and the action column.
const KEYS_GAP: usize = 2;

/// Cells the two borders take across a popup, in width or in height.
const BORDER_CELLS: u16 = 2;

/// Key line of the link confirmation popup.
const CONFIRM_LINK_HINTS: [Hint; 2] = [
    Hint {
        key: "y",
        action: "link",
    },
    Hint {
        key: "esc",
        action: "cancel",
    },
];

/// Adds the dim modifier to every cell of `area`, pushing it to the back.
pub fn dim(frame: &mut Frame, area: Rect) {
    let area = area.intersection(frame.area());
    frame
        .buffer_mut()
        .set_style(area, Style::new().add_modifier(Modifier::DIM));
}

/// Clears a `width` x `height` rectangle centered in `area` and draws the
/// popup frame: a rounded muted border with a bold `title` in the top edge.
///
/// Returns the inner rectangle for the content. When `area` is too small
/// to hold even the border, nothing is drawn and the result is empty.
pub fn frame_popup(frame: &mut Frame, area: Rect, title: &str, width: u16, height: u16) -> Rect {
    let rect = centered(area, width, height);
    if rect.width < BORDER_CELLS || rect.height < BORDER_CELLS {
        return Rect::default();
    }
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(theme::MUTED))
        .title(Line::styled(
            format!(" {title} "),
            Style::new().add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    inner
}

/// Draws the last row of `inner` as a muted key line.
pub(super) fn draw_key_line(frame: &mut Frame, inner: Rect, hints: &[Hint]) {
    if inner.height == 0 {
        return;
    }
    let row = Rect {
        y: inner.y + inner.height - 1,
        height: 1,
        ..inner
    };
    bars::draw_hints(frame, row, hints);
}

/// Draws the active popup, if any, over `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    match app.popup {
        Popup::None => {}
        Popup::Open => super::open_picker::draw(frame, area, app),
        Popup::ConfirmLink => confirm_link(frame, area, app),
        Popup::Keys => keys(frame, area, app),
        Popup::Settings(page) => super::settings::draw(frame, area, app, page),
        Popup::Name => super::name::draw(frame, area, app),
        Popup::LegColor => super::leg_color::draw(frame, area, app),
        Popup::Filter => super::filter::draw(frame, area, app),
        Popup::Components => super::components::draw(frame, area, app),
        Popup::Lanes => super::lanes::draw(frame, area, app),
        Popup::Copy => super::copy::draw(frame, area, app),
        Popup::Annotation => super::note::draw(frame, area, app),
        Popup::Merge => super::merge::draw(frame, area, app),
        Popup::Cleanup => super::cleanup::draw(frame, area, app),
        Popup::Export => super::export::draw(frame, area, app),
    }
}

/// The Call-ID or Session-Id of a key, without its `sip:` or `dia:` prefix.
fn key_value(key: &str) -> &str {
    key.split_once(':').map_or(key, |(_, value)| value)
}

/// Letters of the legs `0..count`: `A` for one, else a range like `A\u{2013}C`.
fn leg_range(count: usize) -> String {
    match count {
        0 | 1 => theme::leg_letter(0).to_string(),
        n => format!(
            "{}\u{2013}{}",
            theme::leg_letter(0),
            theme::leg_letter(n - 1)
        ),
    }
}

/// One line of the link confirmation popup for a joined call: a glyph in
/// the color its first key takes, the key (or `already one call`) and the
/// call's icid.
fn plan_call_line(
    app: &App,
    plan: &LinkPlan,
    keys: &[String],
    icid: Option<&str>,
) -> Line<'static> {
    let Some(first) = keys.first() else {
        return Line::default();
    };
    let session = app.tab().session();
    let store = session.as_deref().map(|s| &s.store);
    let leg = plan.keys.iter().position(|k| k == first).unwrap_or(0);
    let color = theme::leg_color(store.and_then(|s| s.color(first)), leg);
    let label = if keys.len() > 1 {
        "already one call".to_string()
    } else {
        key_value(first).to_string()
    };
    let icid = icid.map_or_else(|| "no icid".to_string(), |v| format!("icid {v}"));
    Line::from(vec![
        Span::styled(format!("{CALL_GLYPH} "), Style::new().fg(color)),
        Span::raw(label),
        Span::styled(format!("  {icid}"), Style::new().fg(theme::MUTED)),
    ])
}

/// Draws the link confirmation popup for `App::link_plan`.
fn confirm_link(frame: &mut Frame, area: Rect, app: &App) {
    let Some(plan) = &app.link_plan else {
        return;
    };
    let muted = Style::new().fg(theme::MUTED);
    let becomes = format!(
        "They become legs {} of one call.",
        leg_range(plan.keys.len())
    );
    let mut lines: Vec<Line> = plan
        .calls
        .iter()
        .zip(&plan.icids)
        .map(|(keys, icid)| plan_call_line(app, plan, keys, icid.as_deref()))
        .collect();
    lines.push(Line::default());
    lines.push(Line::styled(
        CONFIRM_LINK_WARNING,
        Style::new().fg(theme::CURSOR),
    ));
    lines.push(Line::styled(becomes, muted));
    for line in CONFIRM_LINK_SAVED {
        lines.push(Line::styled(line, muted));
    }
    let widest = lines.iter().map(Line::width).max().unwrap_or(0);
    let width = u16::try_from(widest)
        .unwrap_or(u16::MAX)
        .saturating_add(BORDER_CELLS)
        .min(CONFIRM_LINK_MAX_WIDTH);
    let calls = u16::try_from(plan.calls.len()).unwrap_or(u16::MAX);
    let height = calls
        .saturating_add(CONFIRM_LINK_EXTRA_LINES)
        .saturating_add(BORDER_CELLS);
    let inner = frame_popup(frame, area, CONFIRM_LINK_TITLE, width, height);
    frame.render_widget(Paragraph::new(lines), inner);
    draw_key_line(frame, inner, &CONFIRM_LINK_HINTS);
}

/// Draws the Keys popup: keys in amber bold, actions in the terminal
/// foreground, scrolled by `keys_scroll` when the list does not fit.
fn keys(frame: &mut Frame, area: Rect, app: &App) {
    let list = keys_for(app.screen());
    let key_width = list
        .iter()
        .map(|h| h.key.chars().count())
        .max()
        .unwrap_or(0);
    let action_width = list
        .iter()
        .map(|h| h.action.chars().count())
        .max()
        .unwrap_or(0);
    let width = u16::try_from(key_width + KEYS_GAP + action_width).unwrap_or(u16::MAX);
    let height = u16::try_from(list.len()).unwrap_or(u16::MAX);
    let inner = frame_popup(
        frame,
        area,
        "Keys",
        width.saturating_add(BORDER_CELLS),
        height.saturating_add(BORDER_CELLS),
    );
    app.keys_visible.set(inner.height);
    let visible = usize::from(inner.height);
    let first = usize::from(app.keys_scroll).min(list.len().saturating_sub(visible));
    let key_style = Style::new().fg(theme::CURSOR).add_modifier(Modifier::BOLD);
    let lines: Vec<Line> = list
        .iter()
        .skip(first)
        .take(visible)
        .map(|h| {
            Line::from(vec![
                Span::styled(format!("{:<key_width$}", h.key), key_style),
                Span::raw(format!("{:KEYS_GAP$}{}", "", h.action)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}
