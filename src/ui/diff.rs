//! The Diff screen: two messages compared field by field.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::Frame;

use super::{printable, theme};
use crate::app::{App, DiffSide};
use crate::diff::inline::{self, Segment};
use crate::diff::{DiffRow, Status};

const STATUS_WIDTH: usize = 8;
const COLUMN_GAPS: usize = 3;
/// Field, A and B column widths of a Diameter AVP tree.
const TREE_WIDTHS: [usize; 3] = [36, 40, 40];
/// Values of a Diameter AVP tree wrap before the column edge.
const TREE_VALUE_WRAP: usize = 38;
/// Tree guides: a child with later siblings, the last child, an ancestor
/// with later siblings, an ancestor without.
const TREE_BRANCH: &str = "\u{251c} ";
const TREE_LAST: &str = "\u{2514} ";
const TREE_PIPE: &str = "\u{2502} ";
const TREE_SPACE: &str = "  ";
const HEADER_LINES: usize = 3;
const NO_VALUE: &str = "-";

/// Shortens `text` to at most `width` characters, never splitting a character.
fn fit(text: &str, width: usize) -> String {
    let text = printable(text);
    if text.chars().count() <= width {
        return text.into_owned();
    }
    let keep = width.saturating_sub(3);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(&".".repeat(width.saturating_sub(keep)));
    out
}

/// `fit` padded with spaces to exactly `width` characters.
fn cell(text: &str, width: usize) -> String {
    let fitted = fit(text, width);
    let pad = width.saturating_sub(fitted.chars().count());
    format!("{fitted}{}", " ".repeat(pad))
}

/// The mark after the field name of a per-run row, with its leading space.
pub(crate) const RUN_TAG: &str = " run";

/// The status as the word shown in the Status column.
pub(crate) fn status_label(status: Status) -> &'static str {
    match status {
        Status::Same => "same",
        Status::Changed => "changed",
        Status::Added => "added",
        Status::Dropped => "dropped",
    }
}

fn status_style(status: Status) -> Style {
    match status {
        Status::Same => Style::new(),
        Status::Changed => Style::new().fg(theme::CHANGED),
        Status::Added => Style::new().fg(theme::ADDED),
        Status::Dropped => Style::new().fg(theme::DROPPED),
    }
}

/// Column widths for `Field`, `A`, `B` given the table width.
fn column_widths(width: usize) -> [usize; 3] {
    let room = width.saturating_sub(STATUS_WIDTH + COLUMN_GAPS);
    let field = room / 4;
    let a = room * 3 / 8;
    [field, a, room.saturating_sub(field + a)]
}

/// Widths of the three columns and the width at which values wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Columns {
    widths: [usize; 3],
    value_wrap: usize,
}

impl Columns {
    /// Values wrap at the column edge.
    fn plain(widths: [usize; 3]) -> Self {
        Columns {
            widths,
            value_wrap: widths[1].min(widths[2]),
        }
    }

    /// The fixed tree layout when the rows form a Diameter AVP tree and it
    /// fits the table width, else columns shared out by width.
    fn for_rows(rows: &[&DiffRow], width: usize) -> Self {
        let tree_width: usize = TREE_WIDTHS.iter().sum::<usize>() + COLUMN_GAPS + STATUS_WIDTH;
        let is_tree = rows.iter().any(|r| r.code.is_some());
        if is_tree && width >= tree_width {
            return Columns {
                widths: TREE_WIDTHS,
                value_wrap: TREE_VALUE_WRAP,
            };
        }
        Columns::plain(column_widths(width))
    }
}

/// Tree guides for each row: for every ancestor level a pipe when that
/// ancestor has a later sibling, then a branch or, for the last child, a
/// corner. Rows at depth 0 get no guide.
fn tree_prefixes(rows: &[&DiffRow]) -> Vec<String> {
    (0..rows.len())
        .map(|i| {
            let depth = rows[i].depth;
            (1..=depth)
                .map(|level| {
                    let more = has_later_sibling(rows, i, level);
                    match (level == depth, more) {
                        (true, true) => TREE_BRANCH,
                        (true, false) => TREE_LAST,
                        (false, true) => TREE_PIPE,
                        (false, false) => TREE_SPACE,
                    }
                })
                .collect()
        })
        .collect()
}

/// Whether a row after `i` sits at `level` before the tree climbs above it.
fn has_later_sibling(rows: &[&DiffRow], i: usize, level: u8) -> bool {
    rows[i + 1..]
        .iter()
        .take_while(|r| r.depth >= level && r.section == rows[i].section)
        .any(|r| r.depth == level)
}

fn header_line(widths: [usize; 3]) -> Line<'static> {
    let text = format!(
        "{} {} {} {}",
        cell("Field", widths[0]),
        cell("A", widths[1]),
        cell("B", widths[2]),
        cell("Status", STATUS_WIDTH)
    );
    Line::styled(
        text,
        Style::new()
            .fg(theme::HEADING)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
    )
}

fn separator_line(section: &str, width: usize) -> Line<'static> {
    let text = format!("-- {section} ");
    let rule = width.saturating_sub(text.chars().count());
    Line::styled(
        fit(&format!("{text}{}", "-".repeat(rule)), width),
        Style::new().fg(theme::HIDDEN).add_modifier(Modifier::DIM),
    )
}

/// Characters that make a good place to wrap a long value: after a
/// parameter (`;`), list item (`,`), URI (`>`) or word.
const WRAP_AFTER: [char; 4] = [';', ',', '>', ' '];

/// One value broken into lines of at most `width` characters, each a run of
/// (char, changed) pairs. Lines break after a `WRAP_AFTER` character in the
/// second half of the line when there is one, else at the width.
pub(crate) fn wrap_chars(chars: &[(char, bool)], width: usize) -> Vec<&[(char, bool)]> {
    if width == 0 {
        return vec![&[]];
    }
    let mut lines = Vec::new();
    let mut rest = chars;
    while rest.len() > width {
        let soft = rest[width / 2..width]
            .iter()
            .rposition(|(c, _)| WRAP_AFTER.contains(c))
            .map(|i| width / 2 + i + 1);
        let (line, tail) = rest.split_at(soft.unwrap_or(width));
        lines.push(line);
        rest = tail;
    }
    lines.push(rest);
    lines
}

/// One value cell as lines of spans, each exactly `width` characters wide:
/// changed segments in `changed_style`, the rest unstyled, wrapped (never
/// cut) when longer than the column.
fn segment_cell(
    segments: &[Segment],
    width: usize,
    changed_style: Style,
) -> Vec<Vec<Span<'static>>> {
    wrapped_cell(segments, width, width, changed_style)
}

/// `segment_cell` wrapping at `wrap` characters and padded to `width`.
fn wrapped_cell(
    segments: &[Segment],
    wrap: usize,
    width: usize,
    changed_style: Style,
) -> Vec<Vec<Span<'static>>> {
    let chars: Vec<(char, bool)> = segments
        .iter()
        .flat_map(|s| s.text.chars().map(move |c| (c, s.changed)))
        .collect();
    wrap_chars(&chars, wrap.min(width))
        .into_iter()
        .map(|line| {
            let mut spans: Vec<Span<'static>> = line
                .chunk_by(|x, y| x.1 == y.1)
                .map(|run| {
                    let text: String = run.iter().map(|(c, _)| c).collect();
                    let style = if run[0].1 {
                        changed_style
                    } else {
                        Style::new()
                    };
                    Span::styled(text, style)
                })
                .collect();
            spans.push(Span::raw(" ".repeat(width.saturating_sub(line.len()))));
            spans
        })
        .collect()
}

/// The cell for a side that lacks the field: a `-`, red and bold when
/// `flagged` (the row was added or dropped), plain otherwise.
fn missing_cell(width: usize, flagged: bool) -> Vec<Vec<Span<'static>>> {
    let style = Style::new().fg(theme::DROPPED).add_modifier(Modifier::BOLD);
    let dash = [Segment {
        text: NO_VALUE.to_string(),
        changed: flagged,
    }];
    segment_cell(&dash, width, style)
}

/// The A and B cells of a row. A changed row colors only the words that
/// differ (removed in A red, added in B green); a dropped or added row
/// colors the whole value it has and shows a red `-` on the other side; any
/// other one-sided row shows a plain `-`. A group row has no
/// values.
fn value_cells(row: &DiffRow, cols: Columns) -> [Vec<Vec<Span<'static>>>; 2] {
    let [_, wa, wb] = cols.widths;
    let removed = Style::new().fg(theme::DROPPED).add_modifier(Modifier::BOLD);
    let added = Style::new().fg(theme::ADDED).add_modifier(Modifier::BOLD);
    let cell = |segments: &[Segment], width: usize, style: Style| {
        wrapped_cell(segments, cols.value_wrap, width, style)
    };
    let whole = |text: &str, changed: bool| {
        vec![Segment {
            text: text.to_string(),
            changed,
        }]
    };
    if row.group {
        return [cell(&[], wa, Style::new()), cell(&[], wb, Style::new())];
    }
    match (&row.a, &row.b) {
        (Some(a), Some(b)) if row.status == Status::Changed => {
            let (a, b) = inline::compare(a, b);
            [cell(&a, wa, removed), cell(&b, wb, added)]
        }
        (a, b) => {
            let flagged = matches!(row.status, Status::Added | Status::Dropped);
            let side = |v: &Option<String>, width: usize, changed: bool, style: Style| match v {
                Some(text) => cell(&whole(text, changed), width, style),
                None => missing_cell(width, flagged),
            };
            [
                side(a, wa, row.status == Status::Dropped, removed),
                side(b, wb, row.status == Status::Added, added),
            ]
        }
    }
}

/// The field cell: tree guide, the run tag of a per-run row and the AVP
/// code muted around the name.
fn field_cell(row: &DiffRow, prefix: &str, width: usize) -> Vec<Vec<Span<'static>>> {
    let muted = Style::new().fg(theme::MUTED);
    let mut segments = vec![
        Segment {
            text: prefix.to_string(),
            changed: true,
        },
        Segment {
            text: row.field.clone(),
            changed: false,
        },
    ];
    if row.per_run {
        segments.push(Segment {
            text: RUN_TAG.to_string(),
            changed: true,
        });
    }
    if let Some(code) = row.code {
        segments.push(Segment {
            text: format!(" {code}"),
            changed: true,
        });
    }
    segment_cell(&segments, width, muted)
}

/// All lines of one row: the field, A and B columns wrap independently and
/// the row is as tall as the tallest; the status shows on the first line.
fn data_lines(row: &DiffRow, cols: Columns, prefix: &str, selected: bool) -> Vec<Line<'static>> {
    let widths = cols.widths;
    let field = field_cell(row, prefix, widths[0]);
    let [a, b] = value_cells(row, cols);
    let height = field.len().max(a.len()).max(b.len());
    let blank = |width: usize| vec![Span::raw(" ".repeat(width))];
    (0..height)
        .map(|i| {
            let column = |cells: &Vec<Vec<Span<'static>>>, width: usize| {
                cells.get(i).cloned().unwrap_or_else(|| blank(width))
            };
            let mut spans = column(&field, widths[0]);
            spans.push(Span::raw(" "));
            spans.extend(column(&a, widths[1]));
            spans.push(Span::raw(" "));
            spans.extend(column(&b, widths[2]));
            spans.push(Span::raw(" "));
            if i == 0 {
                spans.push(Span::styled(
                    cell(status_label(row.status), STATUS_WIDTH),
                    status_style(row.status),
                ));
            }
            let line = Line::from(spans);
            if selected {
                line.style(theme::cursor_style())
            } else {
                line
            }
        })
        .collect()
}

/// Table lines for the visible rows, plus the first and last line of the
/// cursor row.
fn table_lines(app: &App, width: usize) -> (Vec<Line<'static>>, usize, usize) {
    let rows = app.visible_diff_rows();
    let cols = Columns::for_rows(&rows, width);
    let prefixes = tree_prefixes(&rows);
    let mut lines = Vec::new();
    let (mut first, mut last) = (0, 0);
    let mut section: Option<&str> = None;
    for (i, row) in rows.iter().enumerate() {
        if section != Some(row.section.as_str()) {
            section = Some(row.section.as_str());
            lines.push(separator_line(&row.section, width));
        }
        let selected = i == app.tab().diff_cursor;
        if selected {
            first = lines.len();
        }
        lines.extend(data_lines(row, cols, &prefixes[i], selected));
        if selected {
            last = lines.len() - 1;
        }
    }
    (lines, first, last)
}

/// `A <heading> (tab <i>, <file>)  vs  B <heading> (tab <j>, <file>)` for
/// the diffed pair; a side whose tab is closed names only its file. A diff
/// without sides shows `A <heading>  vs  B <heading>`.
pub(crate) fn title_line(app: &App) -> String {
    if let Some([a, b]) = &app.tab().diff_sides {
        return format!("A {}  vs  B {}", side_text(a), side_text(b));
    }
    let Some((a, b)) = app.tab().diff_pair else {
        return "no diff".to_string();
    };
    let side = |id: usize| app.message_heading(id).unwrap_or_default();
    format!("A {}  vs  B {}", side(a), side(b))
}

/// `<heading> (tab <i>, <file>)`, or `<heading> (<file>)` once the tab is
/// closed.
fn side_text(side: &DiffSide) -> String {
    match side.tab {
        Some(tab) => format!("{} (tab {}, {})", side.heading, tab + 1, side.file),
        None => format!("{} ({})", side.heading, side.file),
    }
}

/// The summary counts over all `rows`, as drawn on screen and written by the
/// text export: `5 changed (3 per-run)  1 dropped  1 added`.
pub fn summary_text(rows: &[DiffRow]) -> String {
    let count = |status| rows.iter().filter(|r| r.status == status).count();
    let per_run = rows
        .iter()
        .filter(|r| r.status == Status::Changed && r.per_run)
        .count();
    format!(
        "{} changed ({per_run} per-run)  {} dropped  {} added",
        count(Status::Changed),
        count(Status::Dropped),
        count(Status::Added),
    )
}

/// Draws title, summary and the table, scrolled so the cursor row shows.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let width = usize::from(area.width);
    let height = usize::from(area.height);
    let (body, cursor_first, cursor_last) = table_lines(app, width);
    let cols = Columns::for_rows(&app.visible_diff_rows(), width);
    // Scroll so the whole cursor row shows; a row taller than the screen
    // shows from its first line.
    let view = height.saturating_sub(HEADER_LINES);
    let offset = (cursor_last + 1).saturating_sub(view).min(cursor_first);

    let mut lines = vec![
        Line::styled(
            fit(&title_line(app), width),
            Style::new().add_modifier(Modifier::BOLD),
        ),
        Line::raw(fit(&summary_text(&app.tab().diff_rows), width)),
        header_line(cols.widths),
    ];
    lines.extend(body.into_iter().skip(offset));
    lines.truncate(height);
    for (y, line) in (0..area.height).zip(lines) {
        frame.render_widget(
            line,
            Rect {
                y: area.y + y,
                height: 1,
                ..area
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::style::Color;

    fn text(spans: &[Span]) -> String {
        spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn styled(cells: &[Vec<Span>], style: Style) -> String {
        cells
            .iter()
            .flatten()
            .filter(|s| s.style == style)
            .map(|s| s.content.as_ref())
            .collect()
    }

    #[test]
    fn short_values_fit_on_one_padded_line() {
        let (a, _) = inline::compare("tag=abc", "tag=xyz");
        let red = Style::new().fg(theme::DROPPED);
        let cells = segment_cell(&a, 12, red);
        assert_eq!(cells.len(), 1);
        assert_eq!(text(&cells[0]), "tag=abc     ");
        assert_eq!(styled(&cells, red), "abc");
    }

    #[test]
    fn long_values_wrap_and_nothing_is_lost() {
        let a = "Digest username=\"user@ims.example.org\", realm=\"ims\", nonce=\"aaaa1111\"";
        let b = "Digest username=\"user@ims.example.org\", realm=\"ims\", nonce=\"bbbb2222\"";
        let (sa, _) = inline::compare(a, b);
        let red = Style::new().fg(theme::DROPPED);
        for width in [1, 7, 20, 30, 40] {
            let cells = segment_cell(&sa, width, red);
            assert!(cells.len() > 1, "width {width}");
            for line in &cells {
                assert_eq!(text(line).chars().count(), width, "{:?}", text(line));
            }
            let joined: String = cells
                .iter()
                .map(|l| text(l).trim_end().to_string())
                .collect();
            // Wrapped lines keep every character; padding is trimmed off.
            assert_eq!(joined.replace(' ', ""), a.replace(' ', ""), "width {width}");
            assert_eq!(styled(&cells, red), "aaaa1111", "width {width}");
        }
    }

    #[test]
    fn lines_break_after_separators_when_possible() {
        let segs = [Segment {
            text: "icid-value=abc;orig-ioi=ims.example.org".to_string(),
            changed: false,
        }];
        let cells = segment_cell(&segs, 20, Style::new());
        assert_eq!(text(&cells[0]).trim_end(), "icid-value=abc;");
    }

    #[test]
    fn zero_width_gives_one_empty_line() {
        let segs = [Segment {
            text: "x".to_string(),
            changed: true,
        }];
        let cells = segment_cell(&segs, 0, Style::new());
        assert_eq!(cells.len(), 1);
        assert_eq!(text(&cells[0]), "");
    }

    #[test]
    fn row_is_as_tall_as_its_tallest_column_with_status_on_line_one() {
        let row = DiffRow {
            section: "Headers".into(),
            field: "Authorization".into(),
            a: Some("x".repeat(50)),
            b: Some("y".repeat(10)),
            status: Status::Changed,
            depth: 0,
            code: None,
            group: false,
            per_run: false,
        };
        let widths = [10, 20, 20];
        let lines = data_lines(&row, Columns::plain(widths), "", false);
        assert_eq!(lines.len(), 3);
        let first: String = lines[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(first.contains("changed"));
        for line in &lines[1..] {
            let t: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            assert!(!t.contains("changed"));
        }
    }

    fn row(a: Option<&str>, b: Option<&str>, status: Status) -> DiffRow {
        DiffRow {
            section: "Headers".into(),
            field: "X-Test".into(),
            a: a.map(String::from),
            b: b.map(String::from),
            status,
            depth: 0,
            code: None,
            group: false,
            per_run: false,
        }
    }

    #[test]
    fn added_text_is_green() {
        let [_, b] = value_cells(
            &row(None, Some("value"), Status::Added),
            Columns::plain([10, 10, 10]),
        );
        let green = Style::new()
            .fg(Color::Indexed(70))
            .add_modifier(Modifier::BOLD);
        assert_eq!(styled(&b, green), "value");
    }

    #[test]
    fn missing_value_dash_is_red_bold() {
        let red = Style::new().fg(theme::DROPPED).add_modifier(Modifier::BOLD);
        let widths = [10, 10, 10];
        let [a, _] = value_cells(&row(None, Some("v"), Status::Added), Columns::plain(widths));
        assert_eq!(styled(&a, red), NO_VALUE);
        let [_, b] = value_cells(
            &row(Some("v"), None, Status::Dropped),
            Columns::plain(widths),
        );
        assert_eq!(styled(&b, red), NO_VALUE);
    }

    #[test]
    fn changed_row_has_no_dash_styling() {
        let red = Style::new().fg(theme::DROPPED).add_modifier(Modifier::BOLD);
        let [a, b] = value_cells(
            &row(Some("x1"), Some("x2"), Status::Changed),
            Columns::plain([10, 10, 10]),
        );
        assert_eq!(styled(&a, red), "x1");
        assert!(!text(&b[0]).contains(NO_VALUE));
    }

    #[test]
    fn rendered_diff_colors_values_and_dashes() {
        use crate::app::App;
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(dir.path().join("data"), dir.path().into());
        app.tab_mut().diff_rows = vec![
            row(None, Some("addedval"), Status::Added),
            row(Some("droppedval"), None, Status::Dropped),
        ];
        let mut t = Terminal::new(TestBackend::new(160, 40)).unwrap();
        t.draw(|f| draw(f, f.area(), &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let line = |y: u16| -> String { (0..160).map(|x| buf[(x, y)].symbol()).collect() };
        // Rows: 0 title, 1 summary, 2 header, 3 separator, 4 added, 5 dropped.
        let col = |y: u16, needle: &str| line(y).find(needle).expect(needle) as u16;
        let bold = Modifier::BOLD;

        let x = col(4, "addedval");
        for dx in 0..8 {
            let c = &buf[(x + dx, 4)];
            assert_eq!(c.fg, Color::Indexed(70));
            assert!(c.modifier.contains(bold));
        }
        let dash = &buf[(col(4, "-  "), 4)];
        assert_eq!(dash.symbol(), "-");
        assert_eq!(dash.fg, theme::DROPPED);
        assert!(dash.modifier.contains(bold));

        let x = col(5, "droppedval");
        assert_eq!(buf[(x, 5)].fg, theme::DROPPED);
        let b_dash = (x + 11..160)
            .find(|&x| buf[(x, 5)].symbol() == "-")
            .unwrap();
        assert_eq!(buf[(b_dash, 5)].fg, theme::DROPPED);
        assert!(buf[(b_dash, 5)].modifier.contains(bold));
    }

    #[test]
    fn body_sections_and_paths_render_readably() {
        use crate::app::App;
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(dir.path().join("data"), dir.path().into());
        let xml = "reginfo/registration[2]/contact@state";
        let mut rows = vec![
            row(Some("a"), Some("b"), Status::Changed),
            row(Some("active"), Some("terminated"), Status::Changed),
        ];
        rows[0].section = "Body: message/sip \u{203a} Headers".into();
        rows[0].field = "Expires".into();
        rows[1].section = "Body: application/reginfo+xml".into();
        rows[1].field = xml.into();
        app.tab_mut().diff_rows = rows;
        let mut t = Terminal::new(TestBackend::new(200, 20)).unwrap();
        t.draw(|f| draw(f, f.area(), &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let line = |y: u16| -> String { (0..200).map(|x| buf[(x, y)].symbol()).collect() };
        // Rows: 3 separator, 4 header row, 5 separator, 6 xml row.
        assert!(line(3).starts_with("-- Body: message/sip \u{203a} Headers -"));
        assert!(line(4).contains("Expires"));
        assert!(line(5).starts_with("-- Body: application/reginfo+xml -"));
        assert!(line(6).contains(xml), "{}", line(6));
        assert!(line(6).contains("terminated"));
    }

    #[test]
    fn unflagged_one_sided_row_has_a_plain_dash() {
        let red = Style::new().fg(theme::DROPPED).add_modifier(Modifier::BOLD);
        let widths = [10, 10, 10];
        let [a, b] = value_cells(&row(Some("v"), None, Status::Same), Columns::plain(widths));
        assert!(text(&b[0]).starts_with(NO_VALUE));
        assert_eq!(styled(&b, red), "");
        assert_eq!(styled(&a, red), "");
        let [a, _] = value_cells(&row(None, Some("v"), Status::Same), Columns::plain(widths));
        assert!(text(&a[0]).starts_with(NO_VALUE));
        assert_eq!(styled(&a, red), "");
    }

    #[test]
    fn column_titles_are_bold_heading_blue() {
        let line = header_line([10, 10, 10]);
        assert_eq!(line.style.fg, Some(theme::HEADING));
        assert!(line.style.add_modifier.contains(Modifier::BOLD));
    }

    fn tree_row(field: &str, depth: u8, code: u32, group: bool, a: &str, b: &str) -> DiffRow {
        let value = |v: &str| (!group).then(|| v.to_string());
        DiffRow {
            section: "AVPs".into(),
            field: field.into(),
            a: value(a),
            b: value(b),
            status: if a == b {
                Status::Same
            } else {
                Status::Changed
            },
            depth,
            code: Some(code),
            group,
            per_run: false,
        }
    }

    /// The MSCC part of the CCR-I vs CCR-U board, plus a later top-level AVP.
    fn tree_rows() -> Vec<DiffRow> {
        vec![
            tree_row("Multiple-Services-Credit-Control", 0, 456, true, "", "x"),
            tree_row("Rating-Group", 1, 432, false, "100", "100"),
            tree_row("Used-Service-Unit", 1, 446, true, "", ""),
            tree_row("CC-Time", 2, 420, false, "60", "120"),
            tree_row(
                "Reporting-Reason",
                1,
                872,
                false,
                "THRESHOLD (0)",
                "VALIDITY_TIME (4)",
            ),
            tree_row("Service-Context-Id", 0, 461, false, "a", "a"),
        ]
    }

    #[test]
    fn tree_prefixes_follow_siblings() {
        let rows = tree_rows();
        let refs: Vec<&DiffRow> = rows.iter().collect();
        assert_eq!(
            tree_prefixes(&refs),
            [
                "",
                "\u{251c} ",
                "\u{251c} ",
                "\u{2502} \u{2514} ",
                "\u{2514} ",
                "",
            ]
        );
    }

    #[test]
    fn tree_columns_only_for_avp_rows_that_fit() {
        let rows = tree_rows();
        let refs: Vec<&DiffRow> = rows.iter().collect();
        let tree = Columns::for_rows(&refs, 160);
        assert_eq!(tree.widths, [36, 40, 40]);
        assert_eq!(tree.value_wrap, 38);
        assert_eq!(
            Columns::for_rows(&refs, 100),
            Columns::plain(column_widths(100))
        );
        let plain = row(Some("a"), Some("b"), Status::Changed);
        assert_eq!(
            Columns::for_rows(&[&plain], 160),
            Columns::plain(column_widths(160))
        );
    }

    #[test]
    fn tree_values_wrap_at_38_in_40_wide_columns() {
        let long = tree_row("Session-Id", 0, 263, false, &"s".repeat(50), "x");
        let cols = Columns {
            widths: TREE_WIDTHS,
            value_wrap: TREE_VALUE_WRAP,
        };
        let [a, _] = value_cells(&long, cols);
        assert_eq!(a.len(), 2);
        assert_eq!(text(&a[0]), format!("{}  ", "s".repeat(38)));
        assert_eq!(text(&a[1]).chars().count(), 40);
    }

    #[test]
    fn rendered_tree_shows_muted_guides_and_codes() {
        use crate::app::App;
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(dir.path().join("data"), dir.path().into());
        app.tab_mut().diff_rows = tree_rows();
        let mut t = Terminal::new(TestBackend::new(160, 20)).unwrap();
        t.draw(|f| draw(f, f.area(), &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let line = |y: u16| -> String { (0..160).map(|x| buf[(x, y)].symbol()).collect() };
        // Rows: 0 title, 1 summary, 2 header, 3 separator, then the tree.
        assert!(line(4).starts_with("Multiple-Services-Credit-Control 456"));
        assert!(line(5).starts_with("\u{251c} Rating-Group 432"));
        assert!(line(7).starts_with("\u{2502} \u{2514} CC-Time 420"));
        assert!(line(8).starts_with("\u{2514} Reporting-Reason 872"));
        let muted = theme::MUTED;
        assert_eq!(buf[(0, 5)].fg, muted);
        assert_ne!(buf[(2, 5)].fg, muted);
        let code = line(5).find("432").unwrap() as u16;
        assert_eq!(buf[(code, 5)].fg, muted);
        // Values start after the 36 wide field column and its gap.
        let a_col = line(5).find("100").unwrap();
        assert_eq!(line(5)[..a_col].chars().count(), 37);
        let b_col = line(5).rfind("100").unwrap();
        assert_eq!(line(5)[..b_col].chars().count(), 78);
        // A group row has no values or dashes.
        assert_eq!(line(4)[37..117].trim(), "");
    }
}
