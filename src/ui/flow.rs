//! The Call Flow screen: a sngrep-style ladder on the left and the message
//! pane on the right, drawn in the Ink style (grey, an amber cursor, red
//! failures; see `theme`).

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Frame;

use super::theme;
use super::{fit_endpoint, printable_char};
use crate::annotations::{Highlight, RowDecor};
use crate::app::{App, ArrowStyle, Flow, FlowRow};
use crate::calls::Store;
use crate::model::Message;

/// Width of one lane column, in terminal cells.
pub const LANE_WIDTH: u16 = 24;
/// Width of the fixed time column, in terminal cells.
pub const TIME_WIDTH: u16 = 15;

const LANE_CELLS: usize = LANE_WIDTH as usize;
const TIME_CELLS: usize = TIME_WIDTH as usize;
/// Share of the screen taken by the message pane, in percent.
const RAW_PANE_PERCENT: u16 = 40;
const RAIL_START: char = '\u{250f}';
const RAIL_BODY: char = '\u{2503}';
const RAIL_END: char = '\u{2517}';
const LANE_GLYPH: char = '\u{2502}';
const LOOP_GLYPH: char = '\u{21ba}';
/// Range bracket in the margin column: `┌ label` above the first row, `│`
/// beside every line of its rows, `└` below the last row. Where a range and
/// a leg rail both apply, the range bracket takes the margin column.
const RANGE_START: char = '\u{250c}';
const RANGE_BODY: char = '\u{2502}';
const RANGE_END: char = '\u{2514}';
/// Starts the note line under an annotated row.
const NOTE_GLYPH: char = '\u{270e}';
/// Marks the message chosen as diff side A.
const MARK_GLYPH: char = '\u{25c6}';
/// Drawn before the message pane line under the pane cursor.
const PANE_CURSOR_GLYPH: &str = "\u{203a} ";
/// Column of the mark, then of the leg tag, in the time column.
const MARK_COLUMN: usize = 0;
const LEG_COLUMN: usize = 1;
/// First column of the time, after the leg tag and a space.
const TIME_COLUMN: usize = 3;

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    style: Style,
}

type Canvas = Vec<Cell>;

/// Where each lane of one drawn flow sits, as canvas columns counted from
/// the left edge of the time column.
///
/// Computed once per drawn flow. Every conversion from a lane index to a
/// column goes through it: arrows, labels, lane names, lane lines, loopbacks,
/// notes and the horizontal scroll limit.
struct LaneLayout {
    /// Column of each lane's center line, one per lane.
    x: Vec<usize>,
    /// Width of the whole canvas.
    width: usize,
}

impl LaneLayout {
    /// The layout of `flow`: lanes `LANE_WIDTH` apart where an arrow crosses
    /// the space between them, closer where none does (see `quiet_gap`),
    /// but wide enough for the loopback labels of the left lane.
    fn new(flow: &Flow) -> Self {
        let crossed = crossed_gaps(flow);
        let loops = loop_label_cells(flow);
        let mut x = Vec::with_capacity(flow.lanes.len());
        let mut at = TIME_CELLS + LANE_CELLS / 2;
        for (i, lane) in flow.lanes.iter().enumerate() {
            if i > 0 {
                let gap = if crossed[i - 1] {
                    LANE_CELLS
                } else {
                    let names = quiet_gap(&flow.lanes[i - 1].name, &lane.name);
                    let label = loops[i - 1] + LOOP_LABEL_OFFSET + QUIET_LOOP_MARGIN;
                    names.max(label).min(LANE_CELLS)
                };
                at += gap;
            }
            x.push(at);
        }
        let width = x.last().map_or(TIME_CELLS, |last| last + LANE_CELLS / 2);
        Self { x, width }
    }

    /// Column of the center line of `lane`.
    fn center(&self, lane: usize) -> usize {
        self.x[lane]
    }
}

/// Most cells of a loopback label.
const LOOP_LABEL_CELLS: usize = LANE_CELLS - 4;
/// Fewest cells between two neighbouring lane center lines.
const MIN_QUIET_GAP: usize = 8;
/// Blank cells kept between two lane names that share a quiet gap.
const QUIET_NAME_MARGIN: usize = 2;

/// For each pair of neighbouring lanes (`i` and `i + 1`), whether some
/// message crosses the space between them: one end at or left of lane `i`
/// and the other at or right of lane `i + 1`. Loopbacks and rows that name a
/// lane outside the flow cross nothing.
pub fn crossed_gaps(flow: &Flow) -> Vec<bool> {
    let mut crossed = vec![false; flow.lanes.len().saturating_sub(1)];
    for row in &flow.rows {
        let (low, high) = (row.from.min(row.to), row.from.max(row.to));
        if low == high || high >= flow.lanes.len() {
            continue;
        }
        for gap in &mut crossed[low..high] {
            *gap = true;
        }
    }
    crossed
}

/// Cells between a lane's center line and the start of its loopback label.
const LOOP_LABEL_OFFSET: usize = 2;
/// Blank cells kept between a loopback label and the next lane line.
const QUIET_LOOP_MARGIN: usize = 1;

/// For each lane, the cells of its widest loopback label as drawn (see
/// `row_lines`), 0 for a lane without loopbacks.
fn loop_label_cells(flow: &Flow) -> Vec<usize> {
    let mut cells = vec![0; flow.lanes.len()];
    for row in flow.rows.iter().filter(|r| r.from == r.to) {
        if let Some(widest) = cells.get_mut(row.from) {
            let shown = shown_label(row).chars().count().min(LOOP_LABEL_CELLS);
            *widest = (*widest).max(shown);
        }
    }
    cells
}

/// Cells of a lane name left of its center line when it is drawn.
fn name_left(shown: usize) -> usize {
    (shown + 2) / 2
}

/// Distance between the center lines of two lanes that no arrow connects:
/// what the two names need plus `QUIET_NAME_MARGIN`, at least
/// `MIN_QUIET_GAP`, at most `LANE_CELLS`.
fn quiet_gap(left: &str, right: &str) -> usize {
    let shown = |name: &str| name.chars().count().min(LANE_CELLS - 1);
    let left_shown = shown(left);
    let right_of_left = left_shown - name_left(left_shown);
    let needed = right_of_left + name_left(shown(right)) + QUIET_NAME_MARGIN;
    needed.clamp(MIN_QUIET_GAP, LANE_CELLS)
}

fn lane_line(layout: &LaneLayout, with_bars: bool) -> Canvas {
    let blank = Cell {
        ch: ' ',
        style: Style::new(),
    };
    let mut cells = vec![blank; layout.width];
    if with_bars {
        for &at in &layout.x {
            cells[at] = Cell {
                ch: LANE_GLYPH,
                style: Style::new().fg(theme::FAINT),
            };
        }
    }
    cells
}

/// Writes `text` starting at `start`, clipped to `[start, end)` and the canvas.
fn put_text(cells: &mut Canvas, start: usize, end: usize, text: &str, style: Style) {
    for (offset, ch) in text.chars().enumerate() {
        let at = start + offset;
        if at >= end || at >= cells.len() {
            break;
        }
        cells[at] = Cell {
            ch: printable_char(ch),
            style,
        };
    }
}

/// Centers `text` in `[start, start + span)`, truncating it to `span` chars.
fn put_centered(cells: &mut Canvas, start: usize, span: usize, text: &str, style: Style) {
    let shown: String = text.chars().take(span).collect();
    let n = shown.chars().count();
    put_text(cells, start + (span - n) / 2, start + span, &shown, style);
}

fn header_line(flow: &Flow, layout: &LaneLayout) -> Canvas {
    let mut cells = lane_line(layout, false);
    for (i, lane) in flow.lanes.iter().enumerate() {
        let shown = fit_endpoint(&lane.name, LANE_CELLS - 1);
        let start = layout.center(i) - name_left(shown.chars().count());
        let end = cells.len();
        put_text(
            &mut cells,
            start,
            end,
            &shown,
            Style::new().fg(theme::HEADING).add_modifier(Modifier::BOLD),
        );
    }
    cells
}

fn arrow_glyph(style: ArrowStyle) -> char {
    match style {
        ArrowStyle::Request => '\u{2500}',
        ArrowStyle::Response => '-',
        ArrowStyle::Diameter | ArrowStyle::Dns => '\u{b7}',
    }
}

/// Draws an arrow over `[first, last]`, with its head at `head`.
fn put_arrow(
    cells: &mut Canvas,
    first: usize,
    last: usize,
    rightward: bool,
    row: &FlowRow,
    style: Style,
) {
    let glyph = arrow_glyph(row.style);
    let head = if rightward { last } else { first };
    for (at, cell) in cells.iter_mut().enumerate().take(last + 1).skip(first) {
        let distance = at.abs_diff(head);
        let ch = match (distance, row.style) {
            (0, _) => {
                if rightward {
                    '>'
                } else {
                    '<'
                }
            }
            (d, ArrowStyle::Response) if d % 2 == 0 => ' ',
            _ => glyph,
        };
        *cell = Cell { ch, style };
    }
}

/// Leg tag shown in the margin: A for the call's first key, B, C, ...
pub fn leg_tag(key_index: usize) -> char {
    theme::leg_letter(key_index)
}

/// Style of a partner row: muted amber, not bold.
fn partner_style() -> Style {
    Style::new().fg(theme::PARTNER)
}

/// Ink styles of one row: (time and leg tag, label, arrow).
///
/// `partner` marks the request or response paired with the cursor row.
fn row_styles(row: &FlowRow, cursor: bool, partner: bool) -> (Style, Style, Style) {
    let failure = Style::new().fg(theme::FAILURE);
    if cursor {
        // A selected failure stays red; the amber time and tag still show
        // where the cursor is.
        let bold_failure = failure.add_modifier(Modifier::BOLD);
        return match row.failed {
            false => (
                theme::cursor_style(),
                theme::cursor_style(),
                theme::cursor_style(),
            ),
            true => (theme::cursor_style(), bold_failure, bold_failure),
        };
    }
    if partner {
        return match row.failed {
            false => (partner_style(), partner_style(), partner_style()),
            true => (partner_style(), failure, failure),
        };
    }
    let arrow = match row.style {
        ArrowStyle::Dns => Style::new().fg(theme::FAINT),
        _ => Style::new().fg(theme::MUTED),
    };
    match row.failed {
        false => (Style::new().fg(theme::MUTED), Style::new(), arrow),
        true => (Style::new().fg(theme::MUTED), failure, failure),
    }
}

/// Drawn before the label of a retransmitted message.
pub const RETRANSMISSION_MARK: &str = "\u{21bb}";

/// The label as drawn: the row's label, after the retransmission mark for
/// a retransmitted message.
pub fn shown_label(row: &FlowRow) -> String {
    match row.retransmission {
        true => format!("{RETRANSMISSION_MARK} {}", row.label),
        false => row.label.clone(),
    }
}

/// Status code of a SIP response row, read from the start of its label.
fn sip_status(row: &FlowRow) -> Option<u16> {
    row.label.get(..3)?.parse().ok()
}

/// Whether a non-request row is a final response: any Diameter answer, or a
/// SIP status of 200 and above.
fn is_final_response(row: &FlowRow) -> bool {
    matches!(row.style, ArrowStyle::Diameter | ArrowStyle::Dns)
        || sip_status(row).is_some_and(|code| code >= 200)
}

/// The protocol of a row's arrow style; SIP requests and responses share
/// one.
fn protocol(style: ArrowStyle) -> u8 {
    match style {
        ArrowStyle::Request | ArrowStyle::Response => 0,
        ArrowStyle::Diameter => 1,
        ArrowStyle::Dns => 2,
    }
}

/// Whether `reply` travels back along the hop of `request`, in the same
/// protocol, on the same key and, when both rows know it, in the same
/// transaction. DNS rows borrow the key of the leg around them, so a DNS
/// query and its answer pair whatever their keys.
fn answers(request: &FlowRow, reply: &FlowRow) -> bool {
    if protocol(request.style) != protocol(reply.style) {
        return false;
    }
    let both_dns = request.style == ArrowStyle::Dns && reply.style == ArrowStyle::Dns;
    let same_transaction = request.transaction.is_empty()
        || reply.transaction.is_empty()
        || request.transaction == reply.transaction;
    reply.from == request.to
        && reply.to == request.from
        && (both_dns || reply.key == request.key)
        && same_transaction
}

/// The row paired with row `row`: the request of a response, or the final
/// response (else the last provisional one) of a request.
pub fn partner(flow: &Flow, row: usize) -> Option<usize> {
    let this = flow.rows.get(row)?;
    if !this.is_request {
        return flow.rows[..row]
            .iter()
            .rposition(|r| r.is_request && answers(r, this));
    }
    let mut last_provisional = None;
    for (j, r) in flow.rows.iter().enumerate().skip(row + 1) {
        if r.is_request || !answers(this, r) {
            continue;
        }
        if is_final_response(r) {
            return Some(j);
        }
        last_provisional = Some(j);
    }
    last_provisional
}

/// Gives every cell of `cells` the mark tint as background.
fn tint(cells: &mut Canvas) {
    let background = theme::mark_background();
    for cell in cells.iter_mut() {
        cell.style = cell.style.bg(background);
    }
}

#[cfg(test)]
thread_local! {
    /// Number of `has_legs` calls on this thread, for the once-per-draw test.
    static HAS_LEGS_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether the call has more than one key, so its legs get a rail.
pub fn has_legs(flow: &Flow) -> bool {
    #[cfg(test)]
    HAS_LEGS_CALLS.with(|c| c.set(c.get() + 1));
    let Some(first) = flow.rows.first() else {
        return false;
    };
    flow.rows.iter().any(|r| r.key != first.key)
}

/// Color of a row's leg: the color stored for its key, else the palette
/// entry for the leg. Without a store the palette applies.
fn row_leg_color(row: &FlowRow, store: Option<&Store>) -> Color {
    let stored = store.and_then(|s| s.color(&row.key));
    theme::leg_color(stored, row.key_index)
}

/// `row_leg_color` with a store, for tests outside this module.
#[cfg(test)]
pub fn row_leg_color_for_test(row: &FlowRow, store: &Store) -> Color {
    row_leg_color(row, Some(store))
}

/// Whether row `i` starts a run: the first row of a leg's consecutive rows.
fn starts_run(flow: &Flow, i: usize) -> bool {
    i == 0 || flow.rows[i - 1].key_index != flow.rows[i].key_index
}

/// Whether row `i` ends a run.
fn ends_run(flow: &Flow, i: usize) -> bool {
    i + 1 >= flow.rows.len() || flow.rows[i + 1].key_index != flow.rows[i].key_index
}

/// The first row of the run after (`forward`) or before the run holding
/// `cursor`, or `None` at either end.
pub fn adjacent_run_start(flow: &Flow, cursor: usize, forward: bool) -> Option<usize> {
    let len = flow.rows.len();
    if cursor >= len {
        return None;
    }
    if forward {
        return (cursor + 1..len).find(|&i| starts_run(flow, i));
    }
    let current = (0..=cursor).rev().find(|&i| starts_run(flow, i))?;
    (0..current).rev().find(|&i| starts_run(flow, i))
}

/// Rail position of one row: its leg color and where it sits in its run.
#[derive(Clone, Copy)]
struct Rail {
    color: Color,
    run_start: bool,
    run_end: bool,
}

/// The rail of row `i`, or `None` when the call has no legs (`legs` is
/// `has_legs(flow)`, computed once by the caller).
fn rail_for(flow: &Flow, i: usize, legs: bool, store: Option<&Store>) -> Option<Rail> {
    if !legs {
        return None;
    }
    Some(Rail {
        color: row_leg_color(&flow.rows[i], store),
        run_start: starts_run(flow, i),
        run_end: ends_run(flow, i),
    })
}

/// Draws the rail in the margin column of both lines of a row.
fn put_rail(top: &mut Canvas, arrow: &mut Canvas, rail: Rail) {
    let style = Style::new().fg(rail.color);
    let top_ch = if rail.run_start {
        RAIL_START
    } else {
        RAIL_BODY
    };
    let arrow_ch = if rail.run_end { RAIL_END } else { RAIL_BODY };
    top[MARK_COLUMN] = Cell { ch: top_ch, style };
    arrow[MARK_COLUMN] = Cell {
        ch: arrow_ch,
        style,
    };
}

/// Highlight state of one ladder row.
#[derive(Clone, Copy)]
struct RowMarks {
    marked: bool,
    cursor: bool,
    partner: bool,
    rail: Option<Rail>,
    /// The row's annotation color; the mark tint wins over it.
    highlight: Option<Highlight>,
    /// The row sits in a range, whose bracket takes the margin column.
    in_range: bool,
    /// The row sits in the range being picked with `v`.
    pending: Option<PendingRow>,
}

/// Where a row sits in the range being picked with `v`.
#[derive(Clone, Copy)]
struct PendingRow {
    /// The row opens the range: `┌` beside its first line.
    first: bool,
    /// The row closes the range: `└` beside its second line.
    last: bool,
}

/// Where row `i` sits in the pending range `(lo, hi)`, if inside it.
fn pending_row(pending: Option<(usize, usize)>, i: usize) -> Option<PendingRow> {
    let (lo, hi) = pending?;
    (lo..=hi).contains(&i).then_some(PendingRow {
        first: i == lo,
        last: i == hi,
    })
}

/// Puts `ch` in the range color in the margin column of `cells`.
fn put_margin(cells: &mut Canvas, ch: char) {
    if let Some(cell) = cells.get_mut(MARK_COLUMN) {
        *cell = Cell {
            ch,
            style: Style::new().fg(theme::RANGE),
        };
    }
}

/// Gives every cell of `cells` the pending range tint as background.
fn pending_tint(cells: &mut Canvas) {
    let background = theme::pending_range_background();
    for cell in cells.iter_mut() {
        cell.style = cell.style.bg(background);
    }
}

/// Draws the provisional bracket of a pending range beside both lines of a
/// row.
fn put_pending(top: &mut Canvas, arrow: &mut Canvas, row: PendingRow) {
    put_margin(top, if row.first { RANGE_START } else { RANGE_BODY });
    put_margin(arrow, if row.last { RANGE_END } else { RANGE_BODY });
}

/// Gives every cell of `cells` the tint of highlight `h` as background.
fn highlight_tint(cells: &mut Canvas, h: Highlight) {
    let background = theme::highlight_background(h);
    for cell in cells.iter_mut() {
        cell.style = cell.style.bg(background);
    }
}

/// The range bracket body in the margin column of `cells`.
fn put_range_body(cells: &mut Canvas) {
    if let Some(cell) = cells.get_mut(MARK_COLUMN) {
        *cell = Cell {
            ch: RANGE_BODY,
            style: Style::new().fg(theme::RANGE),
        };
    }
}

/// The note line under `row`: `✎ text` in italic from just right of the
/// row's leftmost lane, the rail continued when the leg's run goes on.
fn note_line(
    flow: &Flow,
    layout: &LaneLayout,
    row: &FlowRow,
    note: &str,
    marks: RowMarks,
) -> Canvas {
    let mut cells = lane_line(layout, true);
    if let Some(rail) = marks.rail.filter(|r| !r.run_end) {
        cells[MARK_COLUMN] = Cell {
            ch: RAIL_BODY,
            style: Style::new().fg(rail.color),
        };
    }
    if marks.in_range {
        put_range_body(&mut cells);
    }
    if marks.pending.is_some_and(|p| !p.last) {
        put_margin(&mut cells, RANGE_BODY);
    }
    let lanes = flow.lanes.len();
    let start = if row.from < lanes && row.to < lanes {
        layout.center(row.from.min(row.to)) + 2
    } else {
        TIME_CELLS + 1
    };
    let end = cells.len();
    let style = Style::new().fg(theme::NOTE).add_modifier(Modifier::ITALIC);
    put_text(
        &mut cells,
        start,
        end,
        &format!("{NOTE_GLYPH} {note}"),
        style,
    );
    if marks.pending.is_some() {
        pending_tint(&mut cells);
    }
    cells
}

/// The line above the first row of a range: `┌ label`.
fn range_open_line(label: &str) -> Line<'static> {
    let text = match label {
        "" => RANGE_START.to_string(),
        _ => format!("{RANGE_START} {label}"),
    };
    Line::from(Span::styled(text, Style::new().fg(theme::RANGE)))
}

/// The line below the last row of a range: `└`.
fn range_close_line() -> Line<'static> {
    Line::from(Span::styled(
        RANGE_END.to_string(),
        Style::new().fg(theme::RANGE),
    ))
}

fn row_lines(flow: &Flow, layout: &LaneLayout, row: &FlowRow, marks: RowMarks) -> [Canvas; 2] {
    let RowMarks {
        marked,
        cursor,
        partner,
        rail,
        highlight,
        in_range,
        pending,
    } = marks;
    let (meta, label_style, style) = row_styles(row, cursor, partner);
    let mut top = lane_line(layout, true);
    let mut arrow = lane_line(layout, true);
    let tag_style = match rail {
        Some(rail) if !cursor => Style::new().fg(rail.color).add_modifier(Modifier::BOLD),
        _ => meta,
    };
    top[LEG_COLUMN] = Cell {
        ch: leg_tag(row.key_index),
        style: tag_style,
    };
    if let Some(rail) = rail {
        put_rail(&mut top, &mut arrow, rail);
    }
    if in_range {
        put_range_body(&mut top);
        put_range_body(&mut arrow);
    }
    if let Some(pending) = pending {
        put_pending(&mut top, &mut arrow, pending);
    }
    if marked {
        top[MARK_COLUMN] = Cell {
            ch: MARK_GLYPH,
            style: theme::cursor_style(),
        };
    }
    put_text(&mut top, TIME_COLUMN, TIME_CELLS, &row.time, meta);

    let lanes = flow.lanes.len();
    if row.from < lanes && row.to < lanes {
        let (a, b) = (layout.center(row.from), layout.center(row.to));
        if a == b {
            arrow[a + 1] = Cell {
                ch: LOOP_GLYPH,
                style,
            };
            // The label keeps its full width and runs over the lane lines of
            // any narrowed lanes beside it, as a note line does.
            let start = a + LOOP_LABEL_OFFSET;
            put_text(
                &mut top,
                start,
                start + LOOP_LABEL_CELLS,
                &shown_label(row),
                label_style,
            );
        } else {
            let (first, last) = (a.min(b) + 1, a.max(b) - 1);
            put_arrow(&mut arrow, first, last, b > a, row, style);
            put_centered(
                &mut top,
                first,
                last - first + 1,
                &shown_label(row),
                label_style,
            );
        }
    }
    if pending.is_some() {
        pending_tint(&mut top);
        pending_tint(&mut arrow);
    }
    if let Some(h) = highlight.filter(|_| !marked) {
        highlight_tint(&mut top, h);
        highlight_tint(&mut arrow, h);
    }
    if marked {
        tint(&mut top);
        tint(&mut arrow);
    }
    [top, arrow]
}

/// Applies the horizontal scroll (time column stays) and merges equal styles.
fn to_line(cells: &[Cell], scroll: usize, visible: usize) -> Line<'static> {
    let ladder_start = (TIME_CELLS + scroll).min(cells.len());
    let ladder_end = (ladder_start + visible).min(cells.len());
    let shown = cells[..TIME_CELLS.min(cells.len())]
        .iter()
        .chain(&cells[ladder_start..ladder_end]);
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut run_style = Style::new();
    for cell in shown {
        if cell.style != run_style && !run.is_empty() {
            spans.push(Span::styled(std::mem::take(&mut run), run_style));
        }
        run_style = cell.style;
        run.push(cell.ch);
    }
    if !run.is_empty() {
        spans.push(Span::styled(run, run_style));
    }
    Line::from(spans)
}

/// Largest useful horizontal scroll for a ladder shown in `width` cells.
fn max_scroll(layout: &LaneLayout, width: u16) -> usize {
    let visible = usize::from(width).saturating_sub(TIME_CELLS);
    (layout.width - TIME_CELLS).saturating_sub(visible)
}

/// Lays out the ladder: lane names on line 0, then two lines per row.
///
/// The screen uses `ladder_lines_marked` to also show mark A.
pub fn ladder_lines(flow: &Flow, cursor: usize, scroll: u16, width: u16) -> Vec<Line<'static>> {
    ladder_lines_marked(flow, cursor, scroll, width, None)
}

#[cfg_attr(not(test), allow(dead_code))]
fn ladder_lines_marked(
    flow: &Flow,
    cursor: usize,
    scroll: u16,
    width: u16,
    marked: Option<usize>,
) -> Vec<Line<'static>> {
    ladder_lines_colored(flow, cursor, scroll, width, marked, None)
}

/// Like `ladder_lines_marked`, with the rail colors read from `store`.
fn ladder_lines_colored(
    flow: &Flow,
    cursor: usize,
    scroll: u16,
    width: u16,
    marked: Option<usize>,
    store: Option<&Store>,
) -> Vec<Line<'static>> {
    ladder(
        flow,
        cursor,
        scroll,
        width,
        marked,
        store,
        Overlay::default(),
    )
    .lines
}

/// The laid out ladder: every line, and which lines each row takes.
struct Ladder {
    /// Lane names on line 0, then the rows.
    lines: Vec<Line<'static>>,
    /// Lines of each row in `lines`: its range opening line, its two lines,
    /// its note line and its range closing line, as present.
    rows: Vec<std::ops::Range<usize>>,
}

/// What the ladder draws over its rows besides the cursor and the mark.
#[derive(Clone, Copy, Default)]
struct Overlay<'a> {
    /// The annotations, one per row, or none at all.
    decor: Option<&'a [RowDecor]>,
    /// First and last row of the range being picked with `v`.
    pending: Option<(usize, usize)>,
}

/// Lays out the ladder with the annotations and pending range of `overlay`.
/// A row takes two lines, one more for a note, and one more above or below
/// where a range opens or closes.
fn ladder(
    flow: &Flow,
    cursor: usize,
    scroll: u16,
    width: u16,
    marked: Option<usize>,
    store: Option<&Store>,
    overlay: Overlay,
) -> Ladder {
    let decor = overlay.decor;
    let layout = LaneLayout::new(flow);
    let scroll = usize::from(scroll).min(max_scroll(&layout, width));
    let visible = usize::from(width).saturating_sub(TIME_CELLS);
    let mut lines = vec![to_line(&header_line(flow, &layout), scroll, visible)];
    let mut rows = Vec::with_capacity(flow.rows.len());
    let paired = partner(flow, cursor);
    let legs = has_legs(flow);
    let none = RowDecor::default();
    for (i, row) in flow.rows.iter().enumerate() {
        let d = decor.and_then(|d| d.get(i)).unwrap_or(&none);
        let marks = RowMarks {
            marked: marked == Some(row.message_id),
            cursor: i == cursor,
            partner: paired == Some(i),
            rail: rail_for(flow, i, legs, store),
            highlight: d.highlight,
            in_range: d.range.is_some(),
            pending: pending_row(overlay.pending, i),
        };
        let start = lines.len();
        if let Some(range) = d.range.as_ref().filter(|r| r.first) {
            lines.push(range_open_line(&range.label));
        }
        for cells in row_lines(flow, &layout, row, marks) {
            lines.push(to_line(&cells, scroll, visible));
        }
        if let Some(note) = &d.note {
            lines.push(to_line(
                &note_line(flow, &layout, row, note, marks),
                scroll,
                visible,
            ));
        }
        if d.range.as_ref().is_some_and(|r| r.last) {
            lines.push(range_close_line());
        }
        rows.push(start..lines.len());
    }
    Ladder { lines, rows }
}

/// First ladder line to show under the lane names so the cursor row is
/// whole on screen, starting on a row boundary: the earliest row whose
/// start leaves the cursor row inside `visible` lines, or the cursor row
/// itself when it alone is taller. Line 1 when there are no rows.
fn first_shown_line(rows: &[std::ops::Range<usize>], cursor: usize, visible: usize) -> usize {
    let Some(last) = rows.len().checked_sub(1) else {
        return 1;
    };
    let cursor = cursor.min(last);
    let end = rows[cursor].end;
    rows[..=cursor]
        .iter()
        .find(|r| end - r.start <= visible)
        .map_or(rows[cursor].start, |r| r.start)
}

/// The annotations of the open flow's rows, or none when the capture has
/// no annotations.
fn flow_decor(app: &App) -> Option<Vec<RowDecor>> {
    let annotations = app.tab().annotations()?;
    if annotations.is_empty() {
        return None;
    }
    Some(annotations.decorate(&app.flow_fingerprints()))
}

/// The whole ladder as plain text, every lane shown and no row under the
/// cursor: one line per ladder line, trailing spaces trimmed.
pub fn flow_text(flow: &Flow) -> String {
    let width = u16::try_from(LaneLayout::new(flow).width).unwrap_or(u16::MAX);
    ladder_lines(flow, flow.rows.len(), 0, width)
        .iter()
        .map(|line| {
            let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            text.trim_end().to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The mark glyph and `A is in tab <i> (<file>)` while mark A is in a tab
/// other than the active one. `None` when nothing is marked or A is in the
/// active tab, whose ladder shows the glyph.
pub fn mark_status(app: &App) -> Option<String> {
    let mark = app.mark_a.filter(|m| m.tab != app.active())?;
    let tab = app.tabs().get(mark.tab)?;
    Some(format!(
        "{MARK_GLYPH} A is in tab {} ({})",
        mark.tab + 1,
        tab.capture_name()
    ))
}

/// Draws the ladder on the left and the message pane of the highlighted
/// message on the right, as sngrep does, unless the pane is hidden with `t`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let Some(flow) = &app.tab().flow else {
        return;
    };
    let (ladder_area, raw_area) = if app.tab().show_raw {
        let [left, right] = Layout::horizontal([
            Constraint::Percentage(100 - RAW_PANE_PERCENT),
            Constraint::Percentage(RAW_PANE_PERCENT),
        ])
        .areas(area);
        (left, Some(right))
    } else {
        (area, None)
    };
    draw_ladder(frame, ladder_area, app, flow);
    if let Some(raw_area) = raw_area {
        draw_raw(frame, raw_area, app, flow);
    }
}

fn draw_ladder(frame: &mut Frame, area: Rect, app: &App, flow: &Flow) {
    let decor = flow_decor(app);
    let session = app.tab().session();
    let ladder = ladder(
        flow,
        app.tab().flow_cursor,
        app.tab().flow_scroll,
        area.width,
        app.mark_a
            .filter(|m| m.tab == app.active())
            .map(|m| m.message),
        session.as_deref().map(|s| &s.store),
        Overlay {
            decor: decor.as_deref(),
            pending: app.pending_range(),
        },
    );
    let visible = usize::from(area.height).saturating_sub(1).max(1);
    let first = first_shown_line(&ladder.rows, app.tab().flow_cursor, visible);
    let mut shown = Vec::with_capacity(usize::from(area.height));
    let mut lines = ladder.lines.into_iter();
    shown.extend(lines.next());
    shown.extend(lines.skip(first - 1));
    frame.render_widget(Paragraph::new(shown), area);
}

/// What the leg card shows about the cursor row's leg.
struct LegCard {
    leg: usize,
    color: Color,
    id_label: &'static str,
    id: String,
    from_tag: Option<String>,
    note: String,
}

/// Title of the message pane: the cursor row's label in bold amber.
fn pane_title(label: &str) -> Span<'static> {
    Span::styled(label.to_string(), theme::cursor_style())
}

/// Index of the first row of leg `leg`.
fn first_row_of_leg(flow: &Flow, leg: usize) -> Option<usize> {
    flow.rows
        .iter()
        .position(|r| r.key_index == leg && r.style != ArrowStyle::Dns)
}

/// The first message of leg `leg`, which names its Call-ID and From tag.
fn leg_message<'a>(flow: &Flow, messages: &'a [Message], leg: usize) -> Option<&'a Message> {
    let row = &flow.rows[first_row_of_leg(flow, leg)?];
    messages.get(row.message_id)
}

/// Whether two messages carry the same `icid:` correlation id.
fn share_icid(a: &Message, b: &Message) -> bool {
    let icids = |m: &Message| {
        m.correlation_ids()
            .into_iter()
            .filter(|id| id.starts_with("icid:"))
            .collect::<Vec<_>>()
    };
    let theirs = icids(b);
    icids(a).iter().any(|id| theirs.contains(id))
}

/// Whether both messages are SIP, both have a From tag, and the tags differ.
fn from_tag_changed(this: &Message, before: &Message) -> bool {
    match (crate::model::from_tag(this), crate::model::from_tag(before)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

/// The muted note of a leg that follows another: what changed, who sent it
/// and which leg came before.
fn follow_up_note(flow: &Flow, messages: &[Message], first: usize, id_label: &str) -> String {
    let row = &flow.rows[first];
    let previous = &flow.rows[first - 1];
    let this = leg_message(flow, messages, row.key_index);
    let before = leg_message(flow, messages, previous.key_index);
    let mut note = format!("new {id_label}");
    if let (Some(this), Some(before)) = (this, before) {
        if from_tag_changed(this, before) {
            note.push_str(" and From-tag");
        }
    }
    let sender = flow.lanes.get(row.from).map_or("?", |l| l.name.as_str());
    note.push_str(&format!(
        " from {sender} \u{b7} was leg {}",
        leg_tag(previous.key_index)
    ));
    if matches!((this, before), (Some(a), Some(b)) if share_icid(a, b)) {
        note.push_str(" \u{b7} same icid");
    }
    note
}

/// The leg card of the cursor row, or `None` for a call with one key.
fn leg_card(
    flow: &Flow,
    cursor: usize,
    messages: &[Message],
    store: Option<&Store>,
) -> Option<LegCard> {
    if !has_legs(flow) {
        return None;
    }
    let row = flow.rows.get(cursor)?;
    let first = first_row_of_leg(flow, row.key_index)?;
    let (id_label, id) = match row.key.split_once(':') {
        Some(("dia", id)) => ("Session-Id", id),
        Some((_, id)) => ("Call-ID", id),
        None => ("Call-ID", row.key.as_str()),
    };
    let from_tag = match id_label {
        "Call-ID" => leg_message(flow, messages, row.key_index).and_then(crate::model::from_tag),
        _ => None,
    };
    let note = match first {
        0 => "first leg".to_string(),
        _ => follow_up_note(flow, messages, first, id_label),
    };
    Some(LegCard {
        leg: row.key_index,
        color: row_leg_color(row, store),
        id_label,
        id: id.to_string(),
        from_tag,
        note,
    })
}

/// Rows `text` takes when word-wrapped to `width` cells.
fn wrapped_rows(text: &str, width: usize) -> usize {
    let width = width.max(1);
    let mut rows = 1;
    let mut used = 0;
    for word in text.split(' ') {
        let len = word.chars().count();
        if used > 0 && used + 1 + len <= width {
            used += 1 + len;
            continue;
        }
        if used > 0 {
            rows += 1;
        }
        rows += len.saturating_sub(1) / width;
        used = len - len.saturating_sub(1) / width * width;
    }
    rows
}

/// Body lines of the card: the id, the From tag when known, the note.
fn card_lines(card: &LegCard) -> Vec<Line<'static>> {
    let name_width = card.id_label.len().max("From-tag".len());
    let field = |name: &str, value: &str| {
        Line::from(vec![
            Span::styled(
                format!("{name:<name_width$} "),
                Style::new().fg(theme::HEADING),
            ),
            Span::raw(value.to_string()),
        ])
    };
    let mut lines = vec![field(card.id_label, &card.id)];
    if let Some(tag) = &card.from_tag {
        lines.push(field("From-tag", tag));
    }
    lines.push(Line::styled(
        card.note.clone(),
        Style::new().fg(theme::MUTED),
    ));
    lines
}

/// Height of the card for a given outer width: body rows plus borders.
fn card_height(lines: &[Line], width: u16) -> u16 {
    let inner = usize::from(width.saturating_sub(2));
    let body: usize = lines
        .iter()
        .map(|l| {
            let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
            wrapped_rows(&text, inner)
        })
        .sum();
    u16::try_from(body + 2).unwrap_or(u16::MAX)
}

/// Draws the leg card in the leg's color.
fn draw_card(frame: &mut Frame, area: Rect, card: &LegCard, lines: Vec<Line<'static>>) {
    let color = Style::new().fg(card.color);
    let title = Span::styled(
        format!("leg {}", leg_tag(card.leg)),
        color.add_modifier(Modifier::BOLD),
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(color)
        .title(title);
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_raw(frame: &mut Frame, area: Rect, app: &App, flow: &Flow) {
    let session = app.tab().session();
    let store = session.as_deref().map(|s| &s.store);
    let messages = store.map_or(&[][..], |s| s.messages());
    let area = match leg_card(flow, app.tab().flow_cursor, messages, store) {
        Some(card) => {
            let lines = card_lines(&card);
            let height = card_height(&lines, area.width).min(area.height / 2);
            let [top, rest] =
                Layout::vertical([Constraint::Length(height), Constraint::Min(0)]).areas(area);
            draw_card(frame, top, &card, lines);
            rest
        }
        None => area,
    };
    let label = flow
        .rows
        .get(app.tab().flow_cursor)
        .map(|r| r.label.clone())
        .unwrap_or_default();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(theme::BORDER))
        .title(pane_title(&label));
    let mut text = app
        .current_message()
        .map(|m| super::message::printable_lines(&m.display_text()))
        .unwrap_or_default();
    let inner = block.inner(area);
    let scroll = match app.tab().pane_focus {
        true => mark_pane_line(&mut text, app.tab().pane_line, inner),
        false => 0,
    };
    // Wrapped, not truncated, so the whole message is readable in the pane.
    frame.render_widget(
        Paragraph::new(text)
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        area,
    );
}

/// Puts the amber pane cursor glyph before line `cursor` of the message
/// pane and returns the scroll, in wrapped rows, that keeps it in `inner`.
fn mark_pane_line(lines: &mut [Line<'static>], cursor: usize, inner: Rect) -> u16 {
    let Some(line) = lines.get_mut(cursor) else {
        return 0;
    };
    line.spans
        .insert(0, Span::styled(PANE_CURSOR_GLYPH, theme::cursor_style()));
    let width = usize::from(inner.width);
    let rows = |l: &Line| {
        let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
        wrapped_rows(&text, width)
    };
    let before: usize = lines[..cursor].iter().map(rows).sum();
    let end = before + rows(&lines[cursor]);
    let scroll = end.saturating_sub(usize::from(inner.height)).min(before);
    u16::try_from(scroll).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Lane;

    fn lane(i: u8, name: &str) -> Lane {
        Lane {
            addr: format!("10.0.0.{i}:5060").parse().unwrap(),
            name: name.to_string(),
            folded: false,
            source: 0,
        }
    }

    fn row(from: usize, to: usize, style: ArrowStyle, label: &str) -> FlowRow {
        FlowRow {
            message_id: 0,
            time: "10:00:00.000".to_string(),
            from,
            to,
            label: label.to_string(),
            style,
            is_request: style == ArrowStyle::Request,
            transaction: String::new(),
            key: "k".to_string(),
            key_index: 0,
            failed: false,
            retransmission: false,
            fingerprint: String::new(),
        }
    }

    fn flow(rows: Vec<FlowRow>) -> Flow {
        Flow {
            call: 0,
            lanes: vec![lane(1, "alice"), lane(2, "proxy"), lane(3, "bob")],
            rows,
        }
    }

    /// Column of the center line of lane `lane` of `flow`.
    fn center(flow: &Flow, lane: usize) -> usize {
        LaneLayout::new(flow).center(lane)
    }

    fn text(line: &Line) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn chars(line: &Line) -> Vec<char> {
        text(line).chars().collect()
    }

    #[test]
    fn flow_text_shows_every_lane_without_styles_or_trailing_spaces() {
        let mut f = flow(vec![
            row(0, 2, ArrowStyle::Request, "INVITE"),
            row(2, 0, ArrowStyle::Response, "200 OK"),
        ]);
        f.lanes.push(lane(3, "c"));
        let text = flow_text(&f);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "{text}");
        assert!(lines[0].contains('a') && lines[0].ends_with('c'), "{text}");
        assert!(lines[1].contains("INVITE"), "{text}");
        assert!(lines[3].contains("200 OK"), "{text}");
        assert!(lines.iter().all(|l| l == &l.trim_end()));
        // Every lane is shown, however wide: no horizontal scroll cut.
        let wide = u16::try_from(lines[2].chars().count()).unwrap();
        assert!(wide > LANE_WIDTH * 2, "{text}");
    }

    #[test]
    fn long_ipv6_lane_names_keep_their_ports() {
        let mut f = flow(vec![]);
        f.lanes = [
            "[2a01:598:a1:b2c3:1:2:3:4]:5060",
            "[2a01:598:a1:b2c3:1:2:3:4]:6060",
        ]
        .iter()
        .map(|name| Lane {
            addr: name.parse().unwrap(),
            name: name.to_string(),
            folded: false,
            source: 0,
        })
        .collect();
        let header = text(&ladder_lines(&f, 0, 0, 120)[0]);
        assert!(header.contains("]:5060"), "{header}");
        assert!(header.contains("]:6060"), "{header}");
    }

    #[test]
    fn lane_names_centered() {
        let f = flow(vec![]);
        let lines = ladder_lines(&f, 0, 0, 120);
        assert_eq!(lines.len(), 1);
        let c = chars(&lines[0]);
        for (i, name) in ["alice", "proxy", "bob"].iter().enumerate() {
            let at = c.iter().collect::<String>().find(name).unwrap();
            let mid = at + name.len() / 2;
            let center = center(&f, i);
            assert!(mid.abs_diff(center) <= 1, "{name}: {mid} vs {center}");
        }
    }

    #[test]
    fn request_arrow_spans_lane_centers() {
        let f = flow(vec![row(0, 2, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines(&f, 5, 0, 120);
        assert_eq!(lines.len(), 3);
        let top = text(&lines[1]);
        assert!(top.contains("10:00:00.000"));
        assert!(top.contains("INVITE"));
        let arrow = chars(&lines[2]);
        let (a, b) = (center(&f, 0), center(&f, 2));
        assert_eq!(arrow[b - 1], '>');
        assert_eq!(arrow[a], '\u{2502}');
        assert_eq!(arrow[b], '\u{2502}');
        assert_eq!(arrow[center(&f, 1)], '\u{2500}');
        assert!(arrow[a + 1..b - 1].iter().all(|c| *c == '\u{2500}'));
    }

    #[test]
    fn response_arrow_is_dashed_and_points_left() {
        let f = flow(vec![row(2, 0, ArrowStyle::Response, "200 OK")]);
        let arrow = chars(&ladder_lines(&f, 5, 0, 120)[2]);
        let (a, b) = (center(&f, 0), center(&f, 2));
        assert_eq!(arrow[a + 1], '<');
        assert_eq!(arrow[a + 2], '-');
        assert_eq!(arrow[a + 3], ' ');
        assert_eq!(arrow[a + 4], '-');
        assert!(!arrow[a + 1..b].contains(&'>'));
    }

    #[test]
    fn diameter_arrow_is_dotted() {
        let f = flow(vec![row(1, 2, ArrowStyle::Diameter, "CCR")]);
        let arrow = chars(&ladder_lines(&f, 5, 0, 120)[2]);
        let (a, b) = (center(&f, 1), center(&f, 2));
        assert_eq!(arrow[b - 1], '>');
        assert!(arrow[a + 1..b - 1].iter().all(|c| *c == '\u{b7}'));
    }

    #[test]
    fn scroll_shifts_lanes_but_not_time() {
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE")]);
        let plain = ladder_lines(&f, 5, 0, 60);
        let shifted = ladder_lines(&f, 5, 10, 60);
        let (p, s) = (chars(&plain[1]), chars(&shifted[1]));
        assert_eq!(p[..TIME_CELLS], s[..TIME_CELLS]);
        let bar = |c: &[char]| c.iter().position(|ch| *ch == '\u{2502}');
        let (pa, sa) = (
            bar(&chars(&plain[2])).unwrap(),
            bar(&chars(&shifted[2])).unwrap(),
        );
        assert_eq!(pa, center(&f, 0));
        assert_eq!(sa, center(&f, 0) - 10);
    }

    #[test]
    fn scroll_is_clamped_and_never_panics() {
        let f = flow(vec![row(0, 2, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines(&f, 0, u16::MAX, 60);
        assert!(lines.iter().all(|l| chars(l).len() <= 60));
        ladder_lines(&f, 0, 0, 0);
        ladder_lines(&f, 0, 3, 5);
    }

    #[test]
    fn long_and_non_ascii_labels_are_truncated() {
        let f = flow(vec![row(
            0,
            1,
            ArrowStyle::Request,
            "\u{e9}\u{e9}\u{e9} very long label that cannot fit in one lane",
        )]);
        let lines = ladder_lines(&f, 0, 0, 120);
        let top = chars(&lines[1]);
        let (a, b) = (center(&f, 0), center(&f, 1));
        assert_eq!(top[a], '\u{2502}');
        assert_eq!(top[b], '\u{2502}');
        assert_eq!(top[a + 1], '\u{e9}');
    }

    #[test]
    fn self_message_draws_loop_marker() {
        let f = flow(vec![row(1, 1, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines(&f, 5, 0, 120);
        assert_eq!(chars(&lines[2])[center(&f, 1) + 1], '\u{21ba}');
        assert!(text(&lines[1]).contains("INVITE"));
    }

    /// Style of the first span whose text contains `needle`.
    fn style_of(line: &Line, needle: &str) -> Style {
        line.spans
            .iter()
            .find(|s| s.content.contains(needle))
            .map(|s| s.style)
            .unwrap_or_else(|| panic!("{needle:?} not in {:?}", text(line)))
    }

    #[test]
    fn cursor_row_is_amber_with_no_background() {
        let mut unrelated = row(1, 0, ArrowStyle::Response, "200 OK");
        unrelated.key = "other".to_string();
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE"), unrelated]);
        let lines = ladder_lines(&f, 0, 0, 120);
        for line in &lines[1..=2] {
            for span in &line.spans {
                assert_eq!(span.style.bg, None, "{:?}", span.content);
                assert!(!span.style.add_modifier.contains(Modifier::REVERSED));
            }
        }
        assert_eq!(style_of(&lines[1], "INVITE").fg, Some(theme::CURSOR));
        assert_eq!(style_of(&lines[1], "10:00:00.000").fg, Some(theme::CURSOR));
        assert_eq!(style_of(&lines[2], ">").fg, Some(theme::CURSOR));
        // Rows off the cursor: default text for labels, grey arrows.
        assert_eq!(style_of(&lines[3], "200 OK").fg, None);
        assert_eq!(style_of(&lines[4], "<").fg, Some(theme::MUTED));
        assert_eq!(style_of(&lines[4], "\u{2502}").fg, Some(theme::FAINT));
    }

    #[test]
    fn dns_arrows_are_dotted_and_faint() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            row(0, 2, ArrowStyle::Dns, "DNS A ingress"),
        ]);
        let lines = ladder_lines(&f, 0, 0, 120);
        let arrow = &lines[4];
        assert!(text(arrow).contains('\u{b7}'), "{}", text(arrow));
        assert_eq!(style_of(arrow, ">").fg, Some(theme::FAINT));
    }

    #[test]
    fn failures_are_red_even_under_the_cursor() {
        let mut failed = row(1, 0, ArrowStyle::Response, "500 Server Error");
        failed.failed = true;
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE"), failed]);
        let off = ladder_lines(&f, 0, 0, 120);
        assert_eq!(
            style_of(&off[3], "500 Server Error").fg,
            Some(theme::FAILURE)
        );
        assert_eq!(style_of(&off[4], "<").fg, Some(theme::FAILURE));
        let on = ladder_lines(&f, 1, 0, 120);
        assert_eq!(
            style_of(&on[3], "500 Server Error").fg,
            Some(theme::FAILURE)
        );
        assert_eq!(style_of(&on[3], "10:00:00.000").fg, Some(theme::CURSOR));
    }

    #[test]
    fn legs_are_tagged_with_letters() {
        let mut second = row(1, 2, ArrowStyle::Diameter, "SAR");
        second.key_index = 1;
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "REGISTER"), second]);
        let lines = ladder_lines(&f, 5, 0, 120);
        assert_eq!(chars(&lines[1])[LEG_COLUMN], 'A');
        assert_eq!(chars(&lines[3])[LEG_COLUMN], 'B');
    }

    #[test]
    fn marked_row_shows_a_diamond_before_the_leg_tag() {
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines_marked(&f, 5, 0, 120, Some(0));
        assert_eq!(chars(&lines[1])[MARK_COLUMN], MARK_GLYPH);
        assert!(text(&lines[1]).contains("\u{25c6}A 10:00:00.000"));
    }

    fn answer(from: usize, to: usize, style: ArrowStyle, label: &str) -> FlowRow {
        row(from, to, style, label)
    }

    #[test]
    fn response_lights_its_request() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "REGISTER"),
            answer(1, 0, ArrowStyle::Response, "401 Unauthorized"),
        ]);
        assert_eq!(partner(&f, 1), Some(0));
    }

    #[test]
    fn request_lights_its_final_response() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            answer(1, 0, ArrowStyle::Response, "100 Trying"),
            answer(1, 0, ArrowStyle::Response, "180 Ringing"),
            answer(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        assert_eq!(partner(&f, 0), Some(3));
    }

    #[test]
    fn a_retransmitted_final_response_still_pairs_and_is_drawn_marked() {
        let mut again = answer(1, 0, ArrowStyle::Response, "200 OK");
        again.retransmission = true;
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            answer(1, 0, ArrowStyle::Response, "180 Ringing"),
            again.clone(),
        ]);
        assert_eq!(sip_status(&again), Some(200));
        assert_eq!(partner(&f, 0), Some(2));
        assert_eq!(shown_label(&again), "\u{21bb} 200 OK");
        assert_eq!(shown_label(&f.rows[1]), "180 Ringing");
    }

    #[test]
    fn request_without_final_lights_last_provisional() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            answer(1, 0, ArrowStyle::Response, "100 Trying"),
            answer(1, 0, ArrowStyle::Response, "180 Ringing"),
        ]);
        assert_eq!(partner(&f, 0), Some(2));
    }

    #[test]
    fn diameter_answer_pairs_with_request() {
        let mut mar = row(2, 3, ArrowStyle::Diameter, "MAR");
        mar.is_request = true;
        let maa = row(3, 2, ArrowStyle::Diameter, "MAA 2001");
        let mut f = flow(vec![mar, maa]);
        f.lanes.push(lane(4, "db"));
        assert_eq!(partner(&f, 0), Some(1));
        assert_eq!(partner(&f, 1), Some(0));
    }

    #[test]
    fn different_key_is_not_a_partner() {
        let mut other = answer(1, 0, ArrowStyle::Response, "200 OK");
        other.key = "other".to_string();
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE"), other]);
        assert_eq!(partner(&f, 0), None);
        assert_eq!(partner(&f, 1), None);
        assert_eq!(partner(&f, 7), None);
    }

    #[test]
    fn partner_row_is_muted_amber_not_bold() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "REGISTER"),
            answer(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        let lines = ladder_lines(&f, 0, 0, 120);
        for (line, needle) in [(&lines[3], "200 OK"), (&lines[3], "10:00:00.000")] {
            let st = style_of(line, needle);
            assert_eq!(st.fg, Some(theme::PARTNER));
            assert!(!st.add_modifier.contains(Modifier::BOLD));
        }
        let arrow = style_of(&lines[4], "<");
        assert_eq!(arrow.fg, Some(theme::PARTNER));
        assert!(!arrow.add_modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn failed_partner_stays_red() {
        let mut failed = answer(1, 0, ArrowStyle::Response, "486 Busy Here");
        failed.failed = true;
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE"), failed]);
        let lines = ladder_lines(&f, 0, 0, 120);
        assert_eq!(
            style_of(&lines[3], "486 Busy Here").fg,
            Some(theme::FAILURE)
        );
        assert_eq!(style_of(&lines[4], "<").fg, Some(theme::FAILURE));
        assert_eq!(style_of(&lines[3], "10:00:00.000").fg, Some(theme::PARTNER));
    }

    #[test]
    fn marked_row_has_tint_background() {
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines_marked(&f, 5, 0, 120, Some(0));
        for line in &lines[1..=2] {
            for span in &line.spans {
                assert_eq!(span.style.bg, Some(theme::mark_background()));
            }
        }
        assert_eq!(chars(&lines[1])[MARK_COLUMN], MARK_GLYPH);
        assert_eq!(style_of(&lines[1], "INVITE").fg, None);
        assert_eq!(style_of(&lines[2], ">").fg, Some(theme::MUTED));
    }

    #[test]
    fn pane_title_is_amber_label() {
        let title = pane_title("INVITE");
        assert_eq!(title.content, "INVITE");
        assert_eq!(title.style, theme::cursor_style());
    }

    fn in_tx(mut r: FlowRow, tx: &str) -> FlowRow {
        r.transaction = tx.to_string();
        r
    }

    #[test]
    fn cancel_and_invite_pair_with_their_own_answers() {
        let f = flow(vec![
            in_tx(row(0, 1, ArrowStyle::Request, "INVITE"), "1 INVITE"),
            in_tx(row(0, 1, ArrowStyle::Request, "CANCEL"), "1 CANCEL"),
            in_tx(answer(1, 0, ArrowStyle::Response, "200 OK"), "1 CANCEL"),
            in_tx(
                answer(1, 0, ArrowStyle::Response, "487 Terminated"),
                "1 INVITE",
            ),
        ]);
        assert_eq!(partner(&f, 0), Some(3));
        assert_eq!(partner(&f, 3), Some(0));
        assert_eq!(partner(&f, 1), Some(2));
        assert_eq!(partner(&f, 2), Some(1));
    }

    #[test]
    fn interleaved_diameter_exchanges_pair_by_hop_by_hop() {
        let req = |tx: &str| {
            let mut r = in_tx(row(2, 3, ArrowStyle::Diameter, "MAR"), tx);
            r.is_request = true;
            r
        };
        let mut f = flow(vec![
            req("1"),
            req("2"),
            in_tx(row(3, 2, ArrowStyle::Diameter, "MAA 2001"), "1"),
            in_tx(row(3, 2, ArrowStyle::Diameter, "MAA 2001"), "2"),
        ]);
        f.lanes.push(lane(4, "db"));
        assert_eq!(partner(&f, 0), Some(2));
        assert_eq!(partner(&f, 1), Some(3));
        assert_eq!(partner(&f, 2), Some(0));
        assert_eq!(partner(&f, 3), Some(1));
    }

    /// A DNS row of `key` in transaction `tx`.
    fn dns(from: usize, to: usize, query: bool, key: &str, tx: &str) -> FlowRow {
        let mut r = in_tx(row(from, to, ArrowStyle::Dns, "DNS"), tx);
        r.is_request = query;
        r.key = key.to_string();
        r
    }

    #[test]
    fn a_dns_query_pairs_with_its_answer_across_a_leg_change() {
        let f = flow(vec![
            dns(0, 1, true, "leg1", "7"),
            dns(1, 0, false, "leg2", "7"),
        ]);
        assert_eq!(partner(&f, 0), Some(1));
        assert_eq!(partner(&f, 1), Some(0));
    }

    #[test]
    fn dns_rows_never_pair_with_sip_or_diameter_rows() {
        let mut diameter = row(0, 1, ArrowStyle::Diameter, "CCR");
        diameter.is_request = true;
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            dns(1, 0, false, "k", ""),
            diameter,
            dns(1, 0, false, "k", ""),
            dns(0, 1, true, "k", ""),
            answer(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        assert_eq!(partner(&f, 0), Some(5));
        assert_eq!(partner(&f, 1), None);
        assert_eq!(partner(&f, 2), None);
        assert_eq!(partner(&f, 3), None);
        assert_eq!(partner(&f, 4), None);
        assert_eq!(partner(&f, 5), Some(0));
    }

    #[test]
    fn unanswered_request_does_not_borrow_a_later_answer() {
        let f = flow(vec![
            in_tx(row(0, 1, ArrowStyle::Request, "OPTIONS"), "1 OPTIONS"),
            in_tx(row(0, 1, ArrowStyle::Request, "OPTIONS"), "2 OPTIONS"),
            in_tx(answer(1, 0, ArrowStyle::Response, "200 OK"), "2 OPTIONS"),
        ]);
        assert_eq!(partner(&f, 0), None);
        assert_eq!(partner(&f, 1), Some(2));
        assert_eq!(partner(&f, 2), Some(1));
    }

    #[test]
    fn marked_cursor_row_has_tint_and_cursor_styles() {
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines_marked(&f, 0, 0, 120, Some(0));
        for line in &lines[1..=2] {
            for span in &line.spans {
                assert_eq!(span.style.bg, Some(theme::mark_background()));
            }
        }
        let label = style_of(&lines[1], "INVITE");
        assert_eq!(label.fg, Some(theme::CURSOR));
        assert!(label.add_modifier.contains(Modifier::BOLD));
        assert_eq!(style_of(&lines[2], ">").fg, Some(theme::CURSOR));
        assert_eq!(chars(&lines[1])[MARK_COLUMN], MARK_GLYPH);
    }

    mod screen {
        use super::*;
        use crate::app::Screen;
        use crate::capture_fixtures::{pcap_bytes, udp_v4};
        use crate::ui::draw as draw_all;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        fn flow_app(dir: &tempfile::TempDir) -> App {
            let sip =
                "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                       To: <sip:bob@b.example.com>\r\nCall-ID: a1@host\r\nCSeq: 1 INVITE\r\n\
                       Content-Length: 0\r\n\r\n";
            let path = dir.path().join("c.pcap");
            let packets = vec![(
                1.0,
                udp_v4("10.0.0.1:5060", "10.0.0.2:5060", sip.as_bytes()),
            )];
            std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
            let mut app = App::new(dir.path().join("data"), dir.path().into());
            app.open_capture(&path).unwrap();
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            assert_eq!(app.tab().screen, Screen::Flow);
            app
        }

        fn render(app: &App, w: u16, h: u16) -> String {
            let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
            t.draw(|f| draw_all(f, app)).unwrap();
            let buf = t.backend().buffer().clone();
            buf.content
                .chunks(usize::from(w))
                .map(|r| r.iter().map(|c| c.symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n")
        }

        #[test]
        fn rendered_pane_title_is_amber_and_bold() {
            let dir = tempfile::tempdir().unwrap();
            let app = flow_app(&dir);
            let mut t = Terminal::new(TestBackend::new(160, 20)).unwrap();
            t.draw(|f| draw_all(f, &app)).unwrap();
            let buf = t.backend().buffer().clone();
            let corner = (0..20)
                .flat_map(|y| (0..160).map(move |x| (x, y)))
                .find(|&(x, y)| buf[(x, y)].symbol() == "\u{250c}")
                .expect("pane border corner");
            let (x, y) = (corner.0 + 1, corner.1);
            let cell = &buf[(x, y)];
            assert_eq!(cell.symbol(), "I");
            assert_eq!(cell.fg, theme::CURSOR);
            assert!(cell.modifier.contains(Modifier::BOLD));
        }

        #[test]
        fn message_pane_wraps_long_lines() {
            let dir = tempfile::tempdir().unwrap();
            let app = flow_app(&dir);
            // A 60-column screen leaves the pane 24 columns: the From line
            // is longer, so its tail must appear on a following line.
            let out = render(&app, 60, 30);
            // Join the text inside the pane's borders across lines.
            let pane: String = out
                .lines()
                .filter_map(|l| l.split('\u{2502}').nth(1))
                .map(str::trim_end)
                .collect();
            assert!(pane.contains("<sip:alice@a.example.com>;tag=1"), "{out}");
            assert!(
                !out.lines()
                    .any(|l| l.contains("From:") && l.contains(";tag=1")),
                "the From line should not fit on one pane line: {out}"
            );
        }

        #[test]
        fn message_pane_is_shown_on_the_right_until_toggled_off() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = flow_app(&dir);
            let with = render(&app, 160, 20);
            assert!(with.contains("Call-ID: a1@host"));
            assert!(with.contains("From: <sip:alice@a.example.com>;tag=1"));
            let lines: Vec<&str> = with.lines().collect();
            let pane_x = lines
                .iter()
                .find_map(|l| l.find("Call-ID: a1@host"))
                .unwrap();
            let lane_x = lines.iter().find_map(|l| l.find("10.0.0.1")).unwrap();
            assert!(pane_x > lane_x, "pane at {pane_x}, ladder at {lane_x}");
            app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
            let without = render(&app, 160, 20);
            assert!(!without.contains("Call-ID: a1@host"));
            assert!(without.contains("INVITE"));
        }

        #[test]
        fn pane_cursor_marks_the_picked_line_in_amber() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = flow_app(&dir);
            let before = render(&app, 160, 20);
            assert!(!before.contains("\u{203a} "), "{before}");
            let press = |app: &mut App, code| {
                app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
            };
            press(&mut app, KeyCode::Tab);
            for _ in 0..3 {
                press(&mut app, KeyCode::Down);
            }
            let mut t = Terminal::new(TestBackend::new(160, 20)).unwrap();
            t.draw(|f| draw_all(f, &app)).unwrap();
            let buf = t.backend().buffer().clone();
            let (x, y) = (0..20)
                .flat_map(|y| (0..160).map(move |x| (x, y)))
                .find(|&(x, y)| {
                    buf[(x, y)].symbol() == "\u{203a}" && buf[(x + 2, y)].symbol() == "C"
                })
                .expect("pane cursor before Call-ID");
            assert_eq!(buf[(x, y)].fg, theme::CURSOR);
            let row: String = (x..x + 18).map(|x| buf[(x, y)].symbol()).collect();
            assert_eq!(row, "\u{203a} Call-ID: a1@host");
            press(&mut app, KeyCode::Tab);
            assert!(!render(&app, 160, 20).contains("\u{203a} "));
        }

        #[test]
        fn pane_cursor_scrolls_a_long_message() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = flow_app(&dir);
            app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
            for _ in 0..5 {
                app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
            }
            // The sixth line, in a pane a few rows high, must show.
            let out = render(&app, 160, 8);
            assert!(out.contains("\u{203a} Content-Length: 0"), "{out}");
        }

        const LONG_ID: &str = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff-0123456789@ims.example.com";

        fn invite(call_id: &str, tag: &str, icid: &str) -> String {
            format!(
                "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag={tag}\r\n\
                 To: <sip:bob@b.example.com>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
                 P-Charging-Vector: icid-value=\"{icid}\"\r\n\
                 Content-Length: 0\r\n\r\n"
            )
        }

        /// Two linked legs: A on 10.0.0.1 -> 10.0.0.2 and B on
        /// 10.0.0.2 -> 10.0.0.3, with the given From tag and icid for B.
        fn legs_app(dir: &tempfile::TempDir, second_tag: &str, second_icid: &str) -> App {
            let path = dir.path().join("l.pcap");
            let leg_a = invite("a1@host", "1", "icid1");
            let leg_b = invite(LONG_ID, second_tag, second_icid);
            let packets = vec![
                (
                    1.0,
                    udp_v4("10.0.0.1:5060", "10.0.0.2:5060", leg_a.as_bytes()),
                ),
                (
                    2.0,
                    udp_v4("10.0.0.2:5060", "10.0.0.3:5060", leg_b.as_bytes()),
                ),
            ];
            std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
            let mut app = App::new(dir.path().join("data"), dir.path().into());
            app.open_capture(&path).unwrap();
            app.link(&["sip:a1@host".to_string(), format!("sip:{LONG_ID}")]);
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            assert_eq!(app.tab().screen, Screen::Flow);
            assert!(
                has_legs(app.tab().flow.as_ref().unwrap()),
                "fixture must link"
            );
            app
        }

        /// The right-hand 40 percent of the screen, one string per line.
        fn pane_lines(app: &App, w: u16, h: u16) -> Vec<String> {
            let from = usize::from(w) * 60 / 100;
            render(app, w, h)
                .lines()
                .map(|l| l.chars().skip(from).collect::<String>())
                .collect()
        }

        /// The pane text with all runs of whitespace and borders collapsed.
        fn flat_pane(app: &App, w: u16, h: u16) -> String {
            pane_lines(app, w, h)
                .join(" ")
                .replace(
                    [
                        '\u{2502}', '\u{256d}', '\u{256e}', '\u{2570}', '\u{256f}', '\u{2500}',
                    ],
                    " ",
                )
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        }

        #[test]
        fn card_on_first_leg_says_first_leg() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            app.tab_mut().flow_cursor = 0;
            let flat = flat_pane(&app, 160, 30);
            for want in ["leg A", "Call-ID a1@host", "From-tag 1", "first leg"] {
                assert!(flat.contains(want), "{want}: {flat}");
            }
        }

        #[test]
        fn card_on_later_leg_names_sender_previous_leg_and_icid() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            app.tab_mut().flow_cursor = 1;
            let flat = flat_pane(&app, 200, 30);
            assert!(flat.contains("leg B"), "{flat}");
            assert!(
                flat.contains(
                    "new Call-ID and From-tag from 10.0.0.2 \u{b7} was leg A \u{b7} same icid"
                ),
                "{flat}"
            );
        }

        #[test]
        fn card_note_omits_from_tag_and_icid_when_unchanged_or_distinct() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "1", "icid2");
            app.tab_mut().flow_cursor = 1;
            let flat = flat_pane(&app, 200, 30);
            assert!(flat.contains("new Call-ID from"), "{flat}");
            assert!(!flat.contains("and From-tag"), "{flat}");
            assert!(!flat.contains("same icid"), "{flat}");
        }

        #[test]
        fn card_wraps_the_full_call_id() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            app.tab_mut().flow_cursor = 1;
            let wrapped: String = pane_lines(&app, 120, 30)
                .iter()
                .map(|l| {
                    l.trim_matches(|c: char| c == '\u{2502}' || c == ' ')
                        .to_string()
                })
                .collect();
            assert!(wrapped.contains(LONG_ID), "{wrapped}");
        }

        #[test]
        fn card_border_and_title_follow_the_cursor_leg() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            for leg in 0..2 {
                app.tab_mut().flow_cursor = leg;
                let mut t = Terminal::new(TestBackend::new(160, 30)).unwrap();
                t.draw(|f| draw_all(f, &app)).unwrap();
                let buf = t.backend().buffer().clone();
                let corner = (0..30)
                    .flat_map(|y| (0..160).map(move |x| (x, y)))
                    .find(|&(x, y)| buf[(x, y)].symbol() == "\u{256d}")
                    .expect("rounded card corner");
                let color = theme::leg_color(None, leg);
                assert_eq!(buf[corner].fg, color);
                let title = &buf[(corner.0 + 1, corner.1)];
                assert_eq!(title.fg, color);
                assert!(title.modifier.contains(Modifier::BOLD));
            }
        }

        #[test]
        fn stored_leg_color_recolors_the_rail_and_the_card() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            app.tab_mut().flow_cursor = 0;
            app.handle_key(KeyEvent::new(KeyCode::Char('C'), KeyModifiers::NONE));
            app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            let want = Color::Indexed(crate::ui::leg_color::swatch_index(6));
            let mut t = Terminal::new(TestBackend::new(160, 30)).unwrap();
            t.draw(|f| draw_all(f, &app)).unwrap();
            let buf = t.backend().buffer().clone();
            let corner = (0..30)
                .flat_map(|y| (0..160).map(move |x| (x, y)))
                .find(|&(x, y)| buf[(x, y)].symbol() == "\u{256d}")
                .expect("rounded card corner");
            assert_eq!(buf[corner].fg, want);
            let store = &app.tab().session().unwrap().store;
            let flow = app.tab().flow.as_ref().unwrap();
            let rail = rail_for(flow, 0, true, Some(store)).unwrap();
            assert_eq!(rail.color, want);
            let other = rail_for(flow, 1, true, Some(store)).unwrap();
            assert_eq!(other.color, theme::leg_color(None, 1));
        }

        #[test]
        fn single_key_call_has_no_card() {
            let dir = tempfile::tempdir().unwrap();
            let app = flow_app(&dir);
            let out = render(&app, 160, 20);
            assert!(!out.contains("first leg"), "{out}");
            assert!(!out.contains('\u{256d}'), "{out}");
        }

        fn dia_session_message(id: usize, session: &str) -> Message {
            use crate::model::Payload;
            let value = session.as_bytes();
            let avp_len = 8 + value.len();
            let padded = avp_len.div_ceil(4) * 4;
            let mut body = 263u32.to_be_bytes().to_vec();
            body.push(0x40);
            body.extend_from_slice(&(avp_len as u32).to_be_bytes()[1..]);
            body.extend_from_slice(value);
            body.resize(padded, 0);
            let mut bytes = vec![1];
            bytes.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
            bytes.push(0x80);
            bytes.extend_from_slice(&272u32.to_be_bytes()[1..]);
            bytes.extend_from_slice(&4u32.to_be_bytes());
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&2u32.to_be_bytes());
            bytes.extend_from_slice(&body);
            Message {
                source: 0,
                capture_point: 0,
                interface: 0,
                src_mac: None,
                ttl: None,
                pkt_type: None,
                ip_id: None,
                retransmission: false,
                id,
                ts: 1.0,
                src: "10.0.0.4:3868".parse().unwrap(),
                dst: "10.0.0.5:3868".parse().unwrap(),
                transport: crate::net::Transport::Tcp,
                payload: Payload::Diameter(crate::diameter::parse(&bytes).unwrap()),
                raw: bytes,
            }
        }

        #[test]
        fn diameter_leg_shows_session_id_and_no_from_tag() {
            let messages = vec![dia_session_message(0, "relay.example.com;1;2")];
            let mut sip_row = on_leg(row(0, 1, ArrowStyle::Request, "INVITE"), 0);
            sip_row.message_id = 99;
            let mut dia_row = on_leg(row(0, 1, ArrowStyle::Diameter, "CCR-I"), 1);
            dia_row.key = "dia:relay.example.com;1;2".to_string();
            let f = flow(vec![sip_row, dia_row]);
            let card = leg_card(&f, 1, &messages, None).expect("linked flow has a card");
            assert_eq!(card.id_label, "Session-Id");
            assert_eq!(card.id, "relay.example.com;1;2");
            assert_eq!(card.from_tag, None);
            assert_eq!(card.leg, 1);
        }

        #[test]
        fn diameter_leg_after_sip_leg_mentions_no_from_tag() {
            let sip_text = invite("a1@host", "1", "icid1");
            let sip_msg = Message {
                source: 0,
                capture_point: 0,
                interface: 0,
                src_mac: None,
                ttl: None,
                pkt_type: None,
                ip_id: None,
                retransmission: false,
                id: 0,
                ts: 1.0,
                src: "10.0.0.1:5060".parse().unwrap(),
                dst: "10.0.0.2:5060".parse().unwrap(),
                transport: crate::net::Transport::Udp,
                payload: crate::model::Payload::Sip(
                    crate::sip::parse(sip_text.as_bytes()).unwrap(),
                ),
                raw: sip_text.into_bytes(),
            };
            let messages = vec![sip_msg, dia_session_message(1, "s;1;2")];
            let mut sip_row = on_leg(row(0, 1, ArrowStyle::Request, "INVITE"), 0);
            sip_row.message_id = 0;
            let mut dia_row = on_leg(row(1, 2, ArrowStyle::Diameter, "CCR-I"), 1);
            dia_row.key = "dia:s;1;2".to_string();
            dia_row.message_id = 1;
            let f = flow(vec![sip_row, dia_row]);
            let card = leg_card(&f, 1, &messages, None).unwrap();
            assert!(
                card.note.starts_with("new Session-Id from proxy"),
                "{}",
                card.note
            );
            assert!(!card.note.contains("From-tag"), "{}", card.note);
        }

        #[test]
        fn linked_flow_survives_tiny_sizes_and_keeps_pane_rows() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = legs_app(&dir, "2", "icid1");
            app.tab_mut().flow_cursor = 1;
            render(&app, 30, 6);
            let out = render(&app, 60, 10);
            let right: Vec<String> = out.lines().map(|l| l.chars().skip(36).collect()).collect();
            assert!(
                right.iter().any(|l: &String| l.contains('\u{2514}')),
                "message pane bottom border missing: {out}"
            );
        }

        #[test]
        fn flow_screen_survives_tiny_terminals() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = flow_app(&dir);
            app.tab_mut().show_raw = true;
            app.tab_mut().flow_scroll = 500;
            render(&app, 10, 3);
            render(&app, 3, 1);
        }

        /// An app on the Flow of a four-message call, every message noted.
        fn noted_app(dir: &tempfile::TempDir) -> App {
            let msg = |start: &str| {
                format!(
                    "{start}\r\nFrom: <sip:alice@a.example.com>;tag=1\r\nTo: <sip:bob@b.example.com>\r\n\
                     Call-ID: n4@host\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
                )
            };
            let starts = [
                (
                    "10.0.0.1:5060",
                    "10.0.0.2:5060",
                    "INVITE sip:bob@b.example.com SIP/2.0",
                ),
                ("10.0.0.2:5060", "10.0.0.1:5060", "SIP/2.0 100 Trying"),
                ("10.0.0.2:5060", "10.0.0.1:5060", "SIP/2.0 180 Ringing"),
                ("10.0.0.2:5060", "10.0.0.1:5060", "SIP/2.0 200 OK"),
            ];
            let packets: Vec<_> = starts
                .iter()
                .enumerate()
                .map(|(i, (src, dst, start))| {
                    (i as f64 + 1.0, udp_v4(src, dst, msg(start).as_bytes()))
                })
                .collect();
            let path = dir.path().join("n.pcap");
            std::fs::write(&path, pcap_bytes(1, &packets)).unwrap();
            let mut app = App::new(dir.path().join("data"), dir.path().into());
            app.open_capture(&path).unwrap();
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            for (i, fp) in app.flow_fingerprints().into_iter().enumerate() {
                app.tab()
                    .record_ref()
                    .unwrap()
                    .borrow_mut()
                    .annotations
                    .set_note(&fp, &format!("note {i}"));
            }
            app
        }

        #[test]
        fn rendered_ladder_shows_notes_and_range_brackets() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = noted_app(&dir);
            let rows = app.flow_fingerprints();
            app.tab()
                .record_ref()
                .unwrap()
                .borrow_mut()
                .annotations
                .add_range(&rows, &rows[1], &rows[2], "early");
            app.tab_mut().show_raw = false;
            let screen = render(&app, 100, 30);
            assert!(screen.contains("\u{270e} note 0"), "{screen}");
            assert!(screen.contains("\u{250c} early"), "{screen}");
            assert!(screen.contains('\u{2514}'), "{screen}");
        }

        /// The four-message app without notes, its ladder as the screen
        /// lays it out (the pending range included).
        fn pending_ladder(app: &App) -> Vec<Line<'static>> {
            let overlay = Overlay {
                decor: None,
                pending: app.pending_range(),
            };
            let flow = app.tab().flow.as_ref().unwrap();
            ladder(flow, app.tab().flow_cursor, 0, 120, None, None, overlay).lines
        }

        fn plain_app(dir: &tempfile::TempDir) -> App {
            let app = noted_app(dir);
            app.tab().record_ref().unwrap().borrow_mut().annotations =
                crate::annotations::Annotations::default();
            app
        }

        fn press(app: &mut App, code: KeyCode) {
            app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        }

        /// Whether every span of `line` has the pending range background.
        fn pending_tinted(line: &Line) -> bool {
            let tint = theme::pending_range_background();
            line.spans.iter().all(|s| s.style.bg == Some(tint))
        }

        /// The margin glyphs of the two lines of each row.
        fn margins(lines: &[Line]) -> Vec<(char, char)> {
            lines[1..]
                .chunks(2)
                .map(|pair| (chars(&pair[0])[MARK_COLUMN], chars(&pair[1])[MARK_COLUMN]))
                .collect()
        }

        #[test]
        fn a_started_range_grows_with_the_cursor() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = plain_app(&dir);
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Char('v'));
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Down);
            assert_eq!(app.pending_range(), Some((1, 3)));
            let lines = pending_ladder(&app);
            let tinted: Vec<bool> = lines[1..].iter().map(pending_tinted).collect();
            assert_eq!(
                tinted,
                vec![false, false, true, true, true, true, true, true]
            );
            let m = margins(&lines);
            assert_eq!(m[1], (RANGE_START, RANGE_BODY));
            assert_eq!(m[2], (RANGE_BODY, RANGE_BODY));
            assert_eq!(m[3], (RANGE_BODY, RANGE_END));
            assert_eq!(
                style_of(&lines[3], &RANGE_START.to_string()).fg,
                Some(theme::RANGE)
            );
            let status = app.status.as_ref().unwrap();
            assert!(
                status.text.starts_with("range starts here"),
                "{}",
                status.text
            );
        }

        #[test]
        fn a_started_range_grows_upward() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = plain_app(&dir);
            press(&mut app, KeyCode::End);
            press(&mut app, KeyCode::Char('v'));
            press(&mut app, KeyCode::Up);
            press(&mut app, KeyCode::Up);
            assert_eq!(app.pending_range(), Some((1, 3)));
            let lines = pending_ladder(&app);
            assert!(!pending_tinted(&lines[1]) && !pending_tinted(&lines[2]));
            assert!(lines[3..].iter().all(pending_tinted));
            let m = margins(&lines);
            assert_eq!(m[1].0, RANGE_START);
            assert_eq!(m[3].1, RANGE_END);
        }

        #[test]
        fn esc_drops_the_pending_range_and_a_second_v_asks_for_the_label() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = plain_app(&dir);
            press(&mut app, KeyCode::Char('v'));
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Esc);
            assert_eq!(app.pending_range(), None);
            assert!(!pending_ladder(&app).iter().any(pending_tinted));
            press(&mut app, KeyCode::Char('v'));
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Char('v'));
            assert_eq!(app.popup, crate::app::Popup::Annotation);
            assert_eq!(app.pending_range(), None);
        }

        #[test]
        fn cursor_row_stays_visible_when_notes_make_rows_taller() {
            let dir = tempfile::tempdir().unwrap();
            let mut app = noted_app(&dir);
            app.tab_mut().show_raw = false;
            app.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
            assert_eq!(app.tab().flow_cursor, 3);
            let screen = render(&app, 100, 12);
            assert!(screen.contains("200 OK"), "{screen}");
            assert!(screen.contains("note 3"), "{screen}");
        }
    }

    #[test]
    fn lane_names_are_bold_heading_blue() {
        let f = flow(vec![]);
        let header = &ladder_lines(&f, 0, 0, 120)[0];
        let style = style_of(header, "alice");
        assert_eq!(style.fg, Some(theme::HEADING));
        assert!(style.add_modifier.contains(Modifier::BOLD));
    }

    fn on_leg(mut r: FlowRow, leg: usize) -> FlowRow {
        r.key_index = leg;
        r.key = format!("call-{leg}");
        r
    }

    fn legs_flow(legs: &[usize]) -> Flow {
        flow(
            legs.iter()
                .map(|l| on_leg(row(0, 1, ArrowStyle::Request, "INVITE"), *l))
                .collect(),
        )
    }

    fn rail_of(lines: &[Line]) -> String {
        lines[1..].iter().map(|l| chars(l)[MARK_COLUMN]).collect()
    }

    #[test]
    fn rail_glyphs_follow_the_runs() {
        let f = legs_flow(&[0, 0, 1, 1, 0]);
        let lines = ladder_lines(&f, 9, 0, 120);
        assert_eq!(
            rail_of(&lines),
            "\u{250f}\u{2503}\u{2503}\u{2517}\u{250f}\u{2503}\u{2503}\u{2517}\u{250f}\u{2517}"
        );
    }

    #[test]
    fn has_legs_is_computed_once_per_draw() {
        let keys: Vec<usize> = (0..200).map(|i| i / 50).collect();
        let f = legs_flow(&keys);
        let before = HAS_LEGS_CALLS.with(|c| c.get());
        let lines = ladder_lines(&f, 0, 0, 120);
        let after = HAS_LEGS_CALLS.with(|c| c.get());
        assert_eq!(after - before, 1);
        assert_eq!(lines.len(), 1 + 2 * keys.len());
        assert!(rail_for(&f, 0, true, None).unwrap().run_start);
        assert!(rail_for(&f, 0, false, None).is_none());
    }

    #[test]
    fn rail_and_leg_tag_take_the_leg_color() {
        let f = legs_flow(&[0, 1]);
        let lines = ladder_lines(&f, 9, 0, 120);
        for (line, leg) in [
            (&lines[1], 0),
            (&lines[2], 0),
            (&lines[3], 1),
            (&lines[4], 1),
        ] {
            let st = line.spans[0].style;
            assert_eq!(st.fg, Some(theme::leg_color(None, leg)));
        }
        let tag = lines[3]
            .spans
            .iter()
            .find(|s| s.content.contains('B'))
            .unwrap();
        assert_eq!(tag.style.fg, Some(theme::leg_color(None, 1)));
        assert!(tag.style.add_modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn single_key_call_has_no_rail() {
        let f = flow(vec![row(0, 1, ArrowStyle::Request, "INVITE")]);
        let lines = ladder_lines(&f, 9, 0, 120);
        assert_eq!(rail_of(&lines), "  ");
    }

    #[test]
    fn mark_replaces_the_rail_on_the_first_line_only() {
        let f = legs_flow(&[0, 1]);
        let lines = ladder_lines_marked(&f, 9, 0, 120, Some(0));
        assert_eq!(chars(&lines[1])[MARK_COLUMN], MARK_GLYPH);
        assert_eq!(chars(&lines[2])[MARK_COLUMN], RAIL_END);
    }

    #[test]
    fn run_jumps_stop_at_the_ends() {
        let f = legs_flow(&[0, 0, 1, 1, 0]);
        assert_eq!(adjacent_run_start(&f, 0, true), Some(2));
        assert_eq!(adjacent_run_start(&f, 3, true), Some(4));
        assert_eq!(adjacent_run_start(&f, 4, true), None);
        assert_eq!(adjacent_run_start(&f, 4, false), Some(2));
        assert_eq!(adjacent_run_start(&f, 3, false), Some(0));
        assert_eq!(adjacent_run_start(&f, 1, false), None);
    }

    use crate::annotations::{Highlight, RangeRow, RowDecor};

    /// The ladder of `f` with `decor`, no cursor row, every lane shown.
    fn decorated(f: &Flow, decor: &[RowDecor]) -> Vec<Line<'static>> {
        let overlay = Overlay {
            decor: Some(decor),
            pending: None,
        };
        ladder(f, 9, 0, 120, None, None, overlay).lines
    }

    fn ranged(first: bool, last: bool, label: &str) -> RowDecor {
        RowDecor {
            range: Some(RangeRow {
                first,
                last,
                label: label.into(),
            }),
            ..RowDecor::default()
        }
    }

    #[test]
    fn note_renders_as_an_italic_line_under_its_row() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            row(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        let decor = [
            RowDecor {
                note: Some("late answer".into()),
                ..RowDecor::default()
            },
            RowDecor::default(),
        ];
        let lines = decorated(&f, &decor);
        assert_eq!(lines.len(), 6);
        let note = text(&lines[3]);
        assert!(note.contains("\u{270e} late answer"), "{note}");
        let st = style_of(&lines[3], "late answer");
        assert_eq!(st.fg, Some(theme::NOTE));
        assert!(st.add_modifier.contains(Modifier::ITALIC));
        assert!(text(&lines[4]).contains("200 OK"));
    }

    #[test]
    fn highlight_tints_both_lines_of_its_row_only() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            row(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        let decor = [
            RowDecor {
                highlight: Some(Highlight::Green),
                ..RowDecor::default()
            },
            RowDecor::default(),
        ];
        let lines = decorated(&f, &decor);
        let tint = theme::highlight_background(Highlight::Green);
        for line in &lines[1..=2] {
            assert!(line.spans.iter().all(|s| s.style.bg == Some(tint)));
        }
        assert!(lines[3].spans.iter().all(|s| s.style.bg.is_none()));
    }

    #[test]
    fn range_draws_a_labelled_bracket_in_column_zero() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            row(1, 0, ArrowStyle::Response, "180 Ringing"),
            row(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        let decor = [
            ranged(true, false, "setup"),
            ranged(false, true, "setup"),
            RowDecor::default(),
        ];
        let lines = decorated(&f, &decor);
        assert_eq!(lines.len(), 1 + 1 + 4 + 1 + 2);
        assert!(text(&lines[1]).starts_with("\u{250c} setup"));
        assert_eq!(lines[1].spans[0].style.fg, Some(theme::RANGE));
        for line in &lines[2..=5] {
            assert_eq!(chars(line)[0], RANGE_BODY);
            assert_eq!(line.spans[0].style.fg, Some(theme::RANGE));
        }
        assert_eq!(chars(&lines[6])[0], RANGE_END);
        assert!(text(&lines[7]).contains("200 OK"));
        assert_eq!(chars(&lines[7])[0], ' ');
    }

    #[test]
    fn range_bracket_wins_over_the_rail() {
        let f = legs_flow(&[0, 1]);
        let decor = [ranged(true, false, "x"), ranged(false, true, "x")];
        let lines = decorated(&f, &decor);
        let rail: String = lines[2..=5].iter().map(|l| chars(l)[0]).collect();
        assert_eq!(rail, "\u{2502}".repeat(4));
    }

    #[test]
    fn note_line_continues_the_rail_inside_a_run() {
        let f = legs_flow(&[0, 0, 1]);
        let decor = [
            RowDecor {
                note: Some("n".into()),
                ..RowDecor::default()
            },
            RowDecor::default(),
            RowDecor::default(),
        ];
        let lines = decorated(&f, &decor);
        assert_eq!(chars(&lines[3])[MARK_COLUMN], RAIL_BODY);
    }

    #[test]
    fn row_spans_count_every_line_of_a_row() {
        let f = flow(vec![
            row(0, 1, ArrowStyle::Request, "INVITE"),
            row(1, 0, ArrowStyle::Response, "200 OK"),
        ]);
        let decor = [
            RowDecor {
                note: Some("n".into()),
                ..ranged(true, true, "r")
            },
            RowDecor::default(),
        ];
        let overlay = Overlay {
            decor: Some(&decor),
            pending: None,
        };
        let l = ladder(&f, 9, 0, 120, None, None, overlay);
        assert_eq!(l.rows, vec![1..6, 6..8]);
        assert_eq!(l.lines.len(), 8);
    }

    #[test]
    fn first_shown_line_keeps_the_cursor_row_whole() {
        let rows = vec![1..4, 4..7, 7..10];
        assert_eq!(first_shown_line(&rows, 0, 5), 1);
        assert_eq!(first_shown_line(&rows, 1, 6), 1);
        assert_eq!(first_shown_line(&rows, 1, 5), 4);
        assert_eq!(first_shown_line(&rows, 2, 5), 7);
        assert_eq!(first_shown_line(&rows, 2, 6), 4);
        // A row taller than the screen starts at its own first line.
        assert_eq!(first_shown_line(&rows, 2, 2), 7);
        assert_eq!(first_shown_line(&[], 0, 5), 1);
    }

    /// A flow with the named lanes and `rows`.
    fn named(names: &[&str], rows: Vec<FlowRow>) -> Flow {
        Flow {
            call: 0,
            lanes: names
                .iter()
                .enumerate()
                .map(|(i, n)| lane(u8::try_from(i + 1).unwrap(), n))
                .collect(),
            rows,
        }
    }

    /// Distance between the centers of `lane` and the next lane.
    fn gap_after(flow: &Flow, lane: usize) -> usize {
        center(flow, lane + 1) - center(flow, lane)
    }

    /// Column where `needle` starts in `line`, counted in cells.
    fn column_of(line: &Line, needle: &str) -> usize {
        let t = text(line);
        let byte = t.find(needle).unwrap_or_else(|| panic!("{needle} in {t}"));
        t[..byte].chars().count()
    }

    #[test]
    fn a_gap_no_arrow_crosses_is_narrowed_and_the_names_stay_whole() {
        let f = named(
            &["alpha", "ingress-ext", "ingress-0", "delta"],
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(2, 3, ArrowStyle::Request, "INVITE"),
            ],
        );
        assert_eq!(gap_after(&f, 0), usize::from(LANE_WIDTH));
        assert_eq!(gap_after(&f, 2), usize::from(LANE_WIDTH));
        assert!(
            gap_after(&f, 1) < usize::from(LANE_WIDTH),
            "{}",
            gap_after(&f, 1)
        );
        assert!(gap_after(&f, 1) >= 8);
        let header = &ladder_lines(&f, 9, 0, 200)[0];
        let (ext, zero) = (
            column_of(header, "ingress-ext"),
            column_of(header, "ingress-0"),
        );
        assert!(zero >= ext + "ingress-ext".len() + 2, "{}", text(header));
    }

    #[test]
    fn a_gap_inside_a_long_arrow_keeps_the_full_lane_width() {
        let f = named(
            &["a", "b", "c"],
            vec![row(0, 2, ArrowStyle::Request, "INVITE")],
        );
        assert_eq!(gap_after(&f, 0), usize::from(LANE_WIDTH));
        assert_eq!(gap_after(&f, 1), usize::from(LANE_WIDTH));
        let f = named(
            &["a", "b", "c", "d"],
            vec![
                row(3, 1, ArrowStyle::Response, "200 OK"),
                row(0, 1, ArrowStyle::Request, "INVITE"),
            ],
        );
        assert_eq!(gap_after(&f, 0), usize::from(LANE_WIDTH));
        assert_eq!(gap_after(&f, 1), usize::from(LANE_WIDTH));
        assert_eq!(gap_after(&f, 2), usize::from(LANE_WIDTH));
    }

    #[test]
    fn a_short_loopback_does_not_cross_or_widen_a_quiet_gap() {
        let names = ["a", "ingress-ext", "ingress-0", "d"];
        let plain = named(
            &names,
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(2, 3, ArrowStyle::Request, "INVITE"),
            ],
        );
        let f = named(
            &names,
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(1, 1, ArrowStyle::Request, "OPT"),
                row(2, 3, ArrowStyle::Request, "INVITE"),
            ],
        );
        assert_eq!(gap_after(&f, 1), gap_after(&plain, 1));
        assert!(gap_after(&f, 1) < usize::from(LANE_WIDTH));
        let lines = ladder_lines(&f, 9, 0, 200);
        assert_eq!(chars(&lines[4])[center(&f, 1) + 1], '\u{21ba}');
        assert_eq!(column_of(&lines[3], "OPT"), center(&f, 1) + 2);
    }

    #[test]
    fn a_loopback_label_widens_the_quiet_gap_on_its_right_to_fit() {
        let label = "SUBSCRIBE reg";
        let f = named(
            &["a", "ingress-ext", "ingress-0", "d"],
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(1, 1, ArrowStyle::Request, label),
                row(2, 3, ArrowStyle::Request, "INVITE"),
            ],
        );
        let gap = gap_after(&f, 1);
        assert!(gap < usize::from(LANE_WIDTH), "{gap}");
        let lines = ladder_lines(&f, 9, 0, 200);
        let start = column_of(&lines[3], label);
        assert_eq!(start, center(&f, 1) + 2);
        assert!(start + label.len() < center(&f, 2), "{}", text(&lines[3]));
        assert_eq!(chars(&lines[3])[center(&f, 2)], '\u{2502}');
        let long = "a loopback label much longer than any gap";
        let f = named(
            &["a", "ingress-ext", "ingress-0", "d"],
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(1, 1, ArrowStyle::Request, long),
                row(2, 3, ArrowStyle::Request, "INVITE"),
            ],
        );
        let widest = gap_after(&f, 1);
        assert!(
            widest > gap && widest <= usize::from(LANE_WIDTH),
            "{widest}"
        );
        let lines = ladder_lines(&f, 9, 0, 200);
        assert_eq!(chars(&lines[3])[center(&f, 2)], '\u{2502}');
    }

    #[test]
    fn arrows_and_labels_draw_at_the_narrowed_columns_for_every_row_kind() {
        let f = named(
            &["ingress-ext", "ingress-0", "router-1", "relay-1"],
            vec![
                row(2, 3, ArrowStyle::Request, "INVITE"),
                row(3, 2, ArrowStyle::Response, "200 OK"),
                row(3, 3, ArrowStyle::Request, "LOOP"),
                row(2, 3, ArrowStyle::Dns, "NAPTR"),
            ],
        );
        let (a, b) = (center(&f, 2), center(&f, 3));
        assert!(a < TIME_CELLS + 2 * LANE_CELLS + LANE_CELLS / 2);
        let lines = ladder_lines(&f, 9, 0, 200);
        let request = (chars(&lines[2]), column_of(&lines[1], "INVITE"));
        assert_eq!(request.0[b - 1], '>');
        assert_eq!(request.0[a + 1], '\u{2500}');
        assert!(request.1 > a && request.1 < b, "{}", text(&lines[1]));
        let response = (chars(&lines[4]), column_of(&lines[3], "200 OK"));
        assert_eq!(response.0[a + 1], '<');
        assert!(response.1 > a && response.1 < b);
        assert_eq!(chars(&lines[6])[b + 1], '\u{21ba}');
        assert!(column_of(&lines[5], "LOOP") > b);
        let dns = chars(&lines[8]);
        assert_eq!(dns[b - 1], '>');
        assert!(dns[a + 1..b - 1].iter().all(|c| *c == '\u{b7}'));
        assert!(column_of(&lines[7], "NAPTR") > a);
    }

    #[test]
    fn the_last_lane_stays_reachable_by_scrolling_when_gaps_are_narrowed() {
        let f = named(
            &["alpha", "bravo", "charlie", "delta", "echo", "last-lane"],
            vec![row(0, 0, ArrowStyle::Request, "INVITE")],
        );
        let layout = LaneLayout::new(&f);
        assert!(layout.width < TIME_CELLS + LANE_CELLS * f.lanes.len());
        let lines = ladder_lines(&f, 9, u16::MAX, 40);
        assert!(text(&lines[0]).contains("last-lane"), "{}", text(&lines[0]));
        assert!(lines.iter().all(|l| chars(l).len() <= 40));
        let bar = chars(&lines[2]).len() - 1;
        let last = center(&f, 5) - (layout.width - 40);
        assert!(last <= bar);
    }

    #[test]
    fn the_five_lane_example_puts_the_two_ingress_lanes_close_together() {
        let f = named(
            &[
                "203.0.113.24",
                "ingress-ext",
                "ingress-0",
                "router-1",
                "relay-1",
            ],
            vec![
                row(0, 1, ArrowStyle::Request, "INVITE"),
                row(2, 3, ArrowStyle::Request, "INVITE"),
                row(3, 4, ArrowStyle::Request, "INVITE"),
                row(4, 3, ArrowStyle::Response, "200 OK"),
            ],
        );
        let out = flow_text(&f);
        let header = out.lines().next().unwrap();
        for name in [
            "203.0.113.24",
            "ingress-ext",
            "ingress-0",
            "router-1",
            "relay-1",
        ] {
            assert!(header.contains(name), "{header}");
        }
        assert!(header.contains("ingress-ext  ingress-0"), "{header}");
        assert_eq!(gap_after(&f, 0), usize::from(LANE_WIDTH));
        assert!(gap_after(&f, 1) < usize::from(LANE_WIDTH));
        assert_eq!(gap_after(&f, 2), usize::from(LANE_WIDTH));
        assert_eq!(out.lines().filter(|l| l.contains("INVITE")).count(), 3);
    }
}
