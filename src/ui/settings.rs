//! The Settings popups: a menu and one page per editable list.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use super::bars::{hint, Hint};
use super::popup::{draw_key_line, frame_popup};
use super::theme;
use crate::app::{App, SettingsPage, SETTINGS_MENU_ROWS};
use crate::settings::DecodeSettings;

/// Columns of the label column in the menu.
const LABEL_WIDTH: usize = 16;

/// Width of every Settings popup, borders included.
const POPUP_WIDTH: u16 = 60;

/// Rows a popup spends on its borders plus the key line.
const CHROME_ROWS: u16 = 3;

/// Rows the key line takes at the bottom of the popup.
const KEY_LINE_ROWS: u16 = 1;

/// Shown before the text being added on every page.
const PROMPT: &str = "Add: ";

/// Shown before the Export folder being typed in the menu.
const EXPORT_DIR_PROMPT: &str = "Export folder: ";

/// The Export folder value when none is set.
const EXPORT_DIR_UNSET: &str = "capture folder";

/// What the Export folder input accepts, shown muted under it.
const EXPORT_DIR_HINT: &str = "a folder path \u{b7} empty for the capture's folder";

/// The text cursor after the input.
const CURSOR_GLYPH: &str = "_";

/// What the Names page accepts, shown muted under its input.
const NAMES_INPUT_HINT: &str = "ip=name for a server \u{b7} ip:port=name for one endpoint";

/// The Capture cleanup value: it opens a popup rather than holding one.
const CLEANUP_VALUE: &str = "clean up this capture";

/// Key line of the menu.
const MENU_HINTS: [Hint; 3] = [
    hint("j/k \u{2191}\u{2193}", "move"),
    hint("enter", "open"),
    hint("esc", "close"),
];

/// Key line of a list page.
const PAGE_HINTS: [Hint; 4] = [
    hint("a", "add"),
    hint("x", "remove"),
    hint("enter", "save"),
    hint("esc", "back"),
];

/// Key line while an entry is being typed.
const INPUT_HINTS: [Hint; 2] = [hint("enter", "add"), hint("esc", "cancel")];

/// Key line while the Export folder is being typed.
const EXPORT_DIR_HINTS: [Hint; 2] = [hint("enter", "save"), hint("esc", "cancel")];

/// `1 server`, `2 servers`.
fn count(n: usize, noun: &str) -> String {
    let plural = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{plural}")
}

/// The ports as one space-separated list, such as `5060 6060`.
fn ports_summary(ports: impl Iterator<Item = u16>) -> String {
    let ports: Vec<String> = ports.map(|p| p.to_string()).collect();
    ports.join(" ")
}

/// The menu rows as label and current value, in display order; row `i` is
/// the one the `MENU_*_ROW` constants of [`crate::app`] name.
fn menu_rows(settings: &DecodeSettings) -> [(&'static str, String); SETTINGS_MENU_ROWS] {
    [
        (
            "SIP ports",
            ports_summary(settings.sip_ports.iter().copied()),
        ),
        (
            "Diameter ports",
            ports_summary(settings.diameter_ports.iter().copied()),
        ),
        (
            "Names",
            format!(
                "{}, {}",
                count(settings.hosts.len(), "server"),
                count(settings.aliases.len(), "endpoint")
            ),
        ),
        (
            "Detect",
            if settings.detect { "on" } else { "off" }.to_string(),
        ),
        ("Show messages", settings.messages.summary()),
        (
            "Export folder",
            settings.export_dir.as_deref().map_or_else(
                || EXPORT_DIR_UNSET.to_string(),
                |dir| dir.display().to_string(),
            ),
        ),
        ("Capture cleanup", CLEANUP_VALUE.to_string()),
    ]
}

/// The popup title for `page`, such as `Settings › SIP ports`.
fn title(page: SettingsPage) -> &'static str {
    match page {
        SettingsPage::Menu => "Settings",
        SettingsPage::SipPorts => "Settings \u{203a} SIP ports",
        SettingsPage::DiameterPorts => "Settings \u{203a} Diameter ports",
        SettingsPage::Names => "Settings \u{203a} Names",
    }
}

/// A row in the cursor style when `highlighted`.
fn row(text: String, highlighted: bool) -> Line<'static> {
    if highlighted {
        Line::styled(text, theme::cursor_style())
    } else {
        Line::raw(text)
    }
}

/// The menu rows, label and value, the highlighted one in the cursor style.
fn menu_lines(app: &App) -> Vec<Line<'static>> {
    menu_rows(&app.settings)
        .into_iter()
        .enumerate()
        .map(|(i, (label, value))| {
            row(
                format!("{label:<LABEL_WIDTH$}{value}"),
                i == app.settings_form.menu,
            )
        })
        .collect()
}

/// The entries of the page's list, one display line each.
fn entry_texts(app: &App, page: SettingsPage) -> Vec<String> {
    let draft = &app.settings_form.draft;
    match page {
        SettingsPage::Menu => Vec::new(),
        SettingsPage::SipPorts => draft.sip_ports.iter().map(u16::to_string).collect(),
        SettingsPage::DiameterPorts => draft.diameter_ports.iter().map(u16::to_string).collect(),
        SettingsPage::Names => app
            .settings_form
            .alias_entries()
            .into_iter()
            .map(|(addr, name)| format!("{addr} = {name}"))
            .collect(),
    }
}

/// The page's entries, the highlighted one in the cursor style, or a muted
/// `none` when the list is empty.
fn page_lines(app: &App, page: SettingsPage) -> Vec<Line<'static>> {
    let form = &app.settings_form;
    let entries = entry_texts(app, page);
    if entries.is_empty() {
        return vec![Line::styled("none", Style::new().fg(theme::MUTED))];
    }
    entries
        .into_iter()
        .enumerate()
        .map(|(i, text)| row(text, i == form.entry))
        .collect()
}

/// The scrolling list of `page` and the index of its cursor row.
fn list_lines(app: &App, page: SettingsPage) -> (Vec<Line<'static>>, usize) {
    let form = &app.settings_form;
    match page {
        SettingsPage::Menu => (menu_lines(app), form.menu),
        _ => (page_lines(app, page), form.entry),
    }
}

/// The input being typed: the bold prompt, the text and a blinking cursor,
/// then on the Names page the muted hint of what it accepts.
fn input_lines(page: SettingsPage, text: &str) -> Vec<Line<'static>> {
    let prompt = match page {
        SettingsPage::Menu => EXPORT_DIR_PROMPT,
        _ => PROMPT,
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(prompt, Style::new().add_modifier(Modifier::BOLD)),
        Span::raw(text.to_string()),
        Span::styled(
            CURSOR_GLYPH,
            Style::new().add_modifier(Modifier::SLOW_BLINK),
        ),
    ])];
    let hint = match page {
        SettingsPage::Names => Some(NAMES_INPUT_HINT),
        SettingsPage::Menu => Some(EXPORT_DIR_HINT),
        _ => None,
    };
    if let Some(hint) = hint {
        lines.push(Line::styled(hint, Style::new().fg(theme::MUTED)));
    }
    lines
}

/// The lines kept just above the key line however the list scrolls: the
/// input while typing, then the validation error, each after a blank line.
fn footer_lines(app: &App, page: SettingsPage) -> Vec<Line<'static>> {
    let form = &app.settings_form;
    let mut lines = Vec::new();
    if let Some(text) = form.input.as_deref() {
        lines.push(Line::default());
        lines.extend(input_lines(page, text));
    }
    if let Some(error) = &form.error {
        lines.push(Line::default());
        lines.push(Line::styled(error.clone(), Style::new().fg(theme::ERROR)));
    }
    lines
}

/// The key line for `page`: the input keys while typing.
fn hints_for(app: &App, page: SettingsPage) -> &'static [Hint] {
    match page {
        SettingsPage::Menu if app.settings_form.input.is_some() => &EXPORT_DIR_HINTS,
        SettingsPage::Menu => &MENU_HINTS,
        _ if app.settings_form.input.is_some() => &INPUT_HINTS,
        _ => &PAGE_HINTS,
    }
}

/// Converts a line count to rows, saturating.
fn rows(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// Draws the Settings popup for `page` over `area`.
///
/// When the popup does not fit, the list scrolls so its cursor row shows,
/// while the input and error lines stay just above the key line.
pub fn draw(frame: &mut Frame, area: Rect, app: &App, page: SettingsPage) {
    let (list, cursor) = list_lines(app, page);
    let footer = footer_lines(app, page);
    let height = rows(list.len())
        .saturating_add(rows(footer.len()))
        .saturating_add(CHROME_ROWS);
    let inner = frame_popup(frame, area, title(page), POPUP_WIDTH, height);
    let body = inner.height.saturating_sub(KEY_LINE_ROWS);
    let footer_rows = rows(footer.len()).min(body);
    let list_rows = body - footer_rows;
    let first = (cursor + 1).saturating_sub(usize::from(list_rows));
    let shown: Vec<Line> = list
        .into_iter()
        .skip(first)
        .take(usize::from(list_rows))
        .collect();
    let list_area = Rect {
        height: list_rows,
        ..inner
    };
    frame.render_widget(Paragraph::new(shown), list_area);
    // On a short popup the footer keeps its last lines.
    let hidden = footer.len() - usize::from(footer_rows);
    let footer_area = Rect {
        y: inner.y + list_rows,
        height: footer_rows,
        ..inner
    };
    let footer: Vec<Line> = footer.into_iter().skip(hidden).collect();
    frame.render_widget(Paragraph::new(footer), footer_area);
    draw_key_line(frame, inner, hints_for(app, page));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        MENU_DETECT_ROW, MENU_DIAMETER_PORTS_ROW, MENU_MESSAGES_ROW, MENU_NAMES_ROW,
        MENU_SIP_PORTS_ROW,
    };

    #[test]
    fn menu_summarises_each_setting() {
        let mut s = DecodeSettings {
            sip_ports: [7060, 5060, 6060].into(),
            detect: true,
            ..DecodeSettings::default()
        };
        s.hosts.insert("10.0.0.1".parse().unwrap(), "A".into());
        s.hosts.insert("10.0.0.2".parse().unwrap(), "B".into());
        s.aliases
            .insert("10.0.0.1:5060".parse().unwrap(), "C".into());
        let rows = menu_rows(&s);
        assert_eq!(
            rows[MENU_SIP_PORTS_ROW],
            ("SIP ports", "5060 6060 7060".to_string())
        );
        assert_eq!(
            rows[MENU_DIAMETER_PORTS_ROW],
            ("Diameter ports", "3868".to_string())
        );
        assert_eq!(
            rows[MENU_NAMES_ROW],
            ("Names", "2 servers, 1 endpoint".to_string())
        );
        assert_eq!(rows[MENU_DETECT_ROW], ("Detect", "on".to_string()));
        assert_eq!(
            rows[MENU_MESSAGES_ROW],
            ("Show messages", "all shown".to_string())
        );
    }

    #[test]
    fn menu_summarises_the_message_filter() {
        let mut s = DecodeSettings::default();
        s.messages.hidden_methods.insert("OPTIONS".into());
        assert_eq!(
            menu_rows(&s)[MENU_MESSAGES_ROW],
            ("Show messages", "OPTIONS hidden".to_string())
        );
    }

    #[test]
    fn menu_shows_the_export_folder_or_the_capture_folder() {
        let mut s = DecodeSettings::default();
        assert_eq!(
            menu_rows(&s)[crate::app::MENU_EXPORT_DIR_ROW],
            ("Export folder", "capture folder".to_string())
        );
        s.export_dir = Some("/srv/out".into());
        assert_eq!(
            menu_rows(&s)[crate::app::MENU_EXPORT_DIR_ROW],
            ("Export folder", "/srv/out".to_string())
        );
    }

    #[test]
    fn menu_uses_singular_server_and_off() {
        let mut s = DecodeSettings::default();
        s.hosts.insert("10.0.0.1".parse().unwrap(), "A".into());
        s.detect = false;
        let rows = menu_rows(&s);
        assert_eq!(rows[MENU_NAMES_ROW].1, "1 server, 0 endpoints");
        assert_eq!(rows[MENU_DETECT_ROW].1, "off");
    }
}
