//! The full-screen Message view.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use super::theme;
use crate::app::App;

/// Marks the cursor line, the same glyph as the Flow message pane.
const CURSOR_GLYPH: &str = "\u{203a} ";

/// Splits a message's display text into lines with control characters made
/// printable, highlighting names against values: the first line (request,
/// status or Diameter header) bold, then SIP header names, SDP keys and
/// Diameter AVP names in the heading color.
pub fn printable_lines(text: &str) -> Vec<Line<'static>> {
    text.lines()
        .enumerate()
        .map(|(i, l)| {
            let clean: String = l
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            if i == 0 {
                return Line::styled(clean, Style::new().add_modifier(Modifier::BOLD));
            }
            highlight(clean)
        })
        .collect()
}

/// Where the name of a line ends, if it has one: a SIP header (`Name:`), an
/// SDP line (`v=`), or a Diameter AVP line (`  Name [M] = value`).
fn name_end(line: &str) -> Option<usize> {
    let indent = line.len() - line.trim_start().len();
    if indent > 0 {
        // Diameter AVP lines are indented and carry their flags in brackets;
        // anything else indented is a folded SIP header line.
        let at = line.find(" [")?;
        return line[at..].contains(']').then_some(at);
    }
    let bytes = line.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1] == b'=' {
        return Some(1);
    }
    let colon = line.find(':')?;
    let token = |c: char| c.is_ascii_alphanumeric() || "-_.!%*+`'~".contains(c);
    (colon > 0 && line[..colon].chars().all(token)).then_some(colon)
}

fn highlight(line: String) -> Line<'static> {
    let Some(end) = name_end(&line) else {
        return Line::from(line);
    };
    let indent = line.len() - line.trim_start().len();
    let rest = line[end..].to_string();
    let mut spans = Vec::with_capacity(3);
    if indent > 0 {
        spans.push(Span::raw(line[..indent].to_string()));
    }
    spans.push(Span::styled(
        line[indent..end].to_string(),
        Style::new().fg(theme::HEADING),
    ));
    spans.push(Span::raw(rest));
    Line::from(spans)
}

/// Marks line `cursor` with the amber glyph and returns the first line to
/// show so the marked line fits in `height` rows. The Message screen does
/// not wrap, so a line is a row.
fn mark_cursor_line(lines: &mut [Line<'static>], cursor: usize, height: u16) -> u16 {
    let Some(line) = lines.get_mut(cursor) else {
        return 0;
    };
    line.spans
        .insert(0, Span::styled(CURSOR_GLYPH, theme::cursor_style()));
    let scroll = (cursor + 1).saturating_sub(usize::from(height));
    u16::try_from(scroll).unwrap_or(u16::MAX)
}

/// Drops the first `columns` characters of `line`, keeping each span's
/// style, so the line is shown scrolled sideways.
fn shift_line(line: Line<'static>, columns: usize) -> Line<'static> {
    let mut skip = columns;
    let spans = line
        .spans
        .into_iter()
        .filter_map(|span| {
            let len = span.content.chars().count();
            if skip >= len {
                skip -= len;
                return None;
            }
            let rest: String = span.content.chars().skip(skip).collect();
            skip = 0;
            Some(Span::styled(rest, span.style))
        })
        .collect::<Vec<_>>();
    Line::from(spans)
}

/// Draws the highlighted message in full, with the line cursor marked and
/// kept in view, scrolled sideways by the tab's `message_hscroll` columns;
/// the cursor glyph stays at the left edge.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let title = app
        .tab()
        .flow
        .as_ref()
        .and_then(|f| f.rows.get(app.tab().flow_cursor))
        .map(|r| r.label.clone())
        .unwrap_or_default();
    let columns = usize::from(app.tab().message_hscroll);
    let mut lines: Vec<Line<'static>> = app
        .current_message()
        .map(|m| printable_lines(&m.display_text()))
        .unwrap_or_default()
        .into_iter()
        .map(|line| shift_line(line, columns))
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .title(Span::styled(title, theme::cursor_style()));
    let height = block.inner(area).height;
    let scroll = mark_cursor_line(&mut lines, app.tab().pane_line, height);
    frame.render_widget(Paragraph::new(lines).block(block).scroll((scroll, 0)), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_become_spaces_and_crlf_is_split() {
        let lines = printable_lines("a\tb\r\nc\u{1b}d\r\n");
        let text: Vec<String> = lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect();
        assert_eq!(text, vec!["a b", "c d"]);
    }

    /// (text, colored with the heading color) pairs of a line.
    fn parts(line: &Line) -> Vec<(String, bool)> {
        line.spans
            .iter()
            .map(|s| (s.content.to_string(), s.style.fg == Some(theme::HEADING)))
            .collect()
    }

    fn named(line: &Line) -> Option<String> {
        parts(line).into_iter().find(|p| p.1).map(|p| p.0)
    }

    #[test]
    fn sip_header_names_and_sdp_keys_are_highlighted() {
        let lines = printable_lines(
            "INVITE sip:b@x SIP/2.0\r\nCall-ID: a1@host\r\nP-Charging-Vector: icid-value=1\r\n \
             folded: not a name\r\n\r\nv=0\r\nm=audio 49170 RTP/AVP 96\r\nplain text\r\n",
        );
        assert!(lines[0].style.add_modifier.contains(Modifier::BOLD));
        assert_eq!(named(&lines[1]).as_deref(), Some("Call-ID"));
        assert_eq!(named(&lines[2]).as_deref(), Some("P-Charging-Vector"));
        assert_eq!(named(&lines[3]), None);
        assert_eq!(named(&lines[5]).as_deref(), Some("v"));
        assert_eq!(named(&lines[6]).as_deref(), Some("m"));
        assert_eq!(named(&lines[7]), None);
        let joined: String = parts(&lines[1]).into_iter().map(|p| p.0).collect();
        assert_eq!(joined, "Call-ID: a1@host");
    }

    #[test]
    fn diameter_avp_names_are_highlighted_and_indent_kept() {
        let lines = printable_lines(
            "MAR  app=16777216 hbh=0x1 e2e=0x2 flags=RP\n  Session-Id [M] = s1\n  \
             Vendor-Specific-Application-Id [M]:\n    Vendor-Id [M] = 10415\n",
        );
        assert_eq!(named(&lines[1]).as_deref(), Some("Session-Id"));
        assert_eq!(
            named(&lines[2]).as_deref(),
            Some("Vendor-Specific-Application-Id")
        );
        assert_eq!(named(&lines[3]).as_deref(), Some("Vendor-Id"));
        let joined: String = parts(&lines[3]).into_iter().map(|p| p.0).collect();
        assert_eq!(joined, "    Vendor-Id [M] = 10415");
    }
}
