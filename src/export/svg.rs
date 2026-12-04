//! The annotated ladder of one call as a self-contained SVG picture.
//!
//! The picture holds no external references: colors are written as hex
//! values of the fixed part of the 256-color palette, text uses a list of
//! common monospace fonts, and every text is XML-escaped.

use std::fmt::Write as _;

use crate::annotations::{Annotations, Highlight, RowDecor};
use crate::app::{ArrowStyle, Flow, FlowRow};
use crate::ui::flow::{crossed_gaps, has_legs, shown_label};
use crate::ui::theme;

/// Fonts tried in order; every viewer has the generic `monospace`.
const FONT_FAMILY: &str =
    "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', monospace";
/// Size of ordinary text, in pixels.
const FONT_SIZE: u32 = 12;
/// Size of the title, in pixels.
const TITLE_SIZE: u32 = 16;
/// Space around the picture, in pixels.
const MARGIN: u32 = 24;
/// Baseline of the title.
const TITLE_Y: u32 = 32;
/// Baseline of the subtitle.
const SUBTITLE_Y: u32 = 50;
/// Top of the lane name boxes.
const LANE_TOP: u32 = 66;
/// Height of a lane name box with its address.
const LANE_BOX_HEIGHT: u32 = 40;
/// Height of a lane name box without address.
const LANE_BOX_HEIGHT_BARE: u32 = 24;
/// Space between the lane boxes and the first row.
const LANE_BOX_GAP: u32 = 16;
/// Distance between two lane centers.
const LANE_GAP: u32 = 240;
/// Width of a lane name box.
const LANE_BOX_WIDTH: u32 = 224;
/// Space kept between two neighbouring lane name boxes.
const LANE_BOX_MARGIN: u32 = 16;
/// Width of a lane name box beside a quiet gap.
const QUIET_BOX_WIDTH: u32 = 144;
/// Distance between the centers of two neighbouring lanes that no arrow
/// connects (see `crossed_gaps`): two quiet boxes and `LANE_BOX_MARGIN`.
/// Full boxes (`LANE_BOX_WIDTH`) would need `LANE_GAP` here, so a lane next
/// to a quiet gap draws a narrower box; the boxes of a quiet pair never
/// touch and a name is cut to the box width.
const QUIET_LANE_GAP: u32 = QUIET_BOX_WIDTH + LANE_BOX_MARGIN;
/// Width of the time column.
const TIME_WIDTH: u32 = 96;
/// Width of the leg rail column.
const RAIL_WIDTH: u32 = 20;
/// Width of the leg rail bar itself.
const RAIL_BAR: u32 = 4;
/// Width of the range bracket column.
const RANGE_WIDTH: u32 = 180;
/// Width of the message pane.
const PANE_WIDTH: u32 = 460;
/// Height of one message row.
const ROW_HEIGHT: u32 = 32;
/// Offset of the arrow inside its row.
const ARROW_DY: u32 = 22;
/// Offset of the label baseline inside its row.
const LABEL_DY: u32 = 16;
/// Height of a note line under a row.
const NOTE_HEIGHT: u32 = 18;
/// Length of an arrowhead.
const HEAD: u32 = 8;
/// Distance from a lane's center line to the start of its loopback label.
const LOOP_LABEL_DX: u32 = 6;
/// Width of the loop drawn for a message to its own lane.
const LOOP_WIDTH: u32 = 28;
/// Height of a pane text line.
const PANE_LINE: u32 = 15;
/// Most message pane lines drawn.
const PANE_MAX_LINES: usize = 80;
/// Most characters of a pane line drawn.
const PANE_MAX_CHARS: usize = 60;
/// Width of one character of ordinary text, in tenths of a pixel: about
/// 0.6 em for the monospace fonts listed.
const CHAR_WIDTH_TENTHS: u32 = 72;
/// Marks a cut text.
const ELLIPSIS: char = '\u{2026}';
/// Narrowest picture, so the title has room.
const MIN_WIDTH: u32 = 520;
/// Opacity of a highlight band.
const BAND_OPACITY: &str = "0.18";
/// Dash pattern of a SIP response.
const DASH_RESPONSE: &str = "6 4";
/// Dash pattern of Diameter and DNS messages.
const DASH_DOTTED: &str = "2 3";
/// Dash pattern of the lane lines: long enough dashes to read as a line.
const DASH_LANE: &str = "4 3";
/// Stroke width of the lane lines, heavier than the default hairline so the
/// components stay visible in print and on light backgrounds.
const LANE_STROKE_WIDTH: &str = "1.5";
/// Separates the parts of the subtitle.
const SUBTITLE_JOIN: &str = " \u{b7} ";
/// The program name closing the subtitle.
const APP_NAME: &str = "legwork";

/// What the picture shows, and what it needs besides the flow.
///
/// The toggles default to on, except `message_pane` and `dark`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvgOptions {
    /// Note text under the annotated rows.
    pub notes: bool,
    /// Colored bands behind highlighted rows.
    pub highlights: bool,
    /// Labelled brackets beside the ranges.
    pub ranges: bool,
    /// The time column.
    pub times: bool,
    /// `1.`, `2.`, ... before each label.
    pub numbers: bool,
    /// The request method after a response label: `(REGISTER)`.
    pub response_methods: bool,
    /// The address under each lane name.
    pub addresses: bool,
    /// The leg rail beside the rows of a linked call.
    pub legs: bool,
    /// A pane with `pane_text` beside the ladder.
    pub message_pane: bool,
    /// The dark look instead of the light one.
    pub dark: bool,
    /// Only the rows of this range (an index into `Annotations::ranges`);
    /// the whole call when `None`.
    pub range: Option<usize>,
    /// Capture name in the subtitle.
    pub capture: String,
    /// Fingerprints of the flow rows, in row order, to find annotations.
    pub fingerprints: Vec<String>,
    /// Stored color index of each leg, by key index; `None` takes the
    /// palette color.
    pub leg_colors: Vec<Option<u8>>,
    /// Text of the message pane.
    pub pane_text: String,
}

impl Default for SvgOptions {
    fn default() -> Self {
        Self {
            notes: true,
            highlights: true,
            ranges: true,
            times: true,
            numbers: true,
            response_methods: true,
            addresses: true,
            legs: true,
            message_pane: false,
            dark: false,
            range: None,
            capture: String::new(),
            fingerprints: Vec::new(),
            leg_colors: Vec::new(),
            pane_text: String::new(),
        }
    }
}

/// Palette indexes of one look.
struct Look {
    /// The page behind everything.
    background: u8,
    /// Labels, lane names and arrows.
    ink: u8,
    /// Times, addresses and other secondary text.
    muted: u8,
    /// Lane lines.
    faint: u8,
    /// The boxes behind lane names.
    lane_fill: u8,
    /// Arrows and labels of failure responses.
    failure: u8,
    /// Note text under a row.
    note: u8,
    /// Range brackets and labels.
    range: u8,
}

/// Light look: white paper, dark ink.
const LIGHT: Look = Look {
    background: 231,
    ink: 235,
    muted: 244,
    faint: 250,
    lane_fill: 255,
    failure: 160,
    note: 136,
    range: 30,
};

/// Dark look: the terminal's dark grey, light ink.
const DARK: Look = Look {
    background: 234,
    ink: 252,
    muted: 245,
    faint: 239,
    lane_fill: 236,
    failure: 203,
    note: 180,
    range: 73,
};

/// Band color of each highlight: red, green, blue.
fn band_index(h: Highlight) -> u8 {
    match h {
        Highlight::Red => 160,
        Highlight::Green => 70,
        Highlight::Blue => 33,
    }
}

/// Levels of the 6x6x6 color cube of the 256-color palette.
const CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
/// First index of the color cube.
const CUBE_START: u8 = 16;
/// First index of the grey ramp.
const GREY_START: u8 = 232;
/// Hex values of the 16 named colors (xterm defaults).
const NAMED: [u32; 16] = [
    0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0, 0x808080,
    0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

/// `#rrggbb` of a 256-color palette index, as xterm draws it.
pub fn xterm_hex(index: u8) -> String {
    let (r, g, b) = match index {
        i if i < CUBE_START => {
            let v = NAMED[usize::from(i)];
            ((v >> 16) as u8, (v >> 8) as u8, v as u8)
        }
        i if i < GREY_START => {
            let n = i - CUBE_START;
            let level = |k: u8| CUBE_LEVELS[usize::from(k % 6)];
            (level(n / 36), level(n / 6), level(n))
        }
        i => {
            let v = 8 + 10 * (i - GREY_START);
            (v, v, v)
        }
    };
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// `text` with the five XML special characters escaped.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// `text` on one line: every line break becomes a space.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect()
}

/// `text` on one line, cut with an ellipsis to fit `width` pixels.
fn fit(text: &str, width: u32) -> String {
    let text = one_line(text);
    let max = usize::try_from(width * 10 / CHAR_WIDTH_TENTHS).unwrap_or(usize::MAX);
    if text.chars().count() <= max {
        return text;
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push(ELLIPSIS);
    cut
}

/// The request a response or answer belongs to: the CSeq method of a SIP
/// response (`REGISTER`), the request name of a Diameter answer (`MAR` for
/// `MAA 2001`, `CCR-I` for `CCA-I 2001`). `None` for requests, DNS and
/// unknown commands.
pub fn response_method(row: &FlowRow) -> Option<String> {
    if row.is_request {
        return None;
    }
    match row.style {
        ArrowStyle::Response => row
            .transaction
            .split_whitespace()
            .nth(1)
            .map(str::to_string),
        ArrowStyle::Diameter => diameter_request_name(&row.label),
        _ => None,
    }
}

/// The request name of a Diameter answer label: every answer abbreviation
/// of the dictionary ends in `A` where its request ends in `R`, before any
/// `-I`/`-U`/`-T`/`-E` suffix.
fn diameter_request_name(label: &str) -> Option<String> {
    let name = label.split_whitespace().next()?;
    let (base, suffix) = match name.split_once('-') {
        Some((base, suffix)) => (base, Some(suffix)),
        None => (name, None),
    };
    let stem = base.strip_suffix('A')?;
    if stem.is_empty() || !stem.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    Some(match suffix {
        Some(suffix) => format!("{stem}R-{suffix}"),
        None => format!("{stem}R"),
    })
}

/// The label drawn on row `i`: number, label (after the retransmission
/// mark for a retransmitted message, as on the ladder) and request method as
/// the options say.
pub fn row_label(row: &FlowRow, i: usize, opts: &SvgOptions) -> String {
    let mut text = String::new();
    if opts.numbers {
        let _ = write!(text, "{}. ", i + 1);
    }
    text.push_str(&shown_label(row));
    if let Some(method) = response_method(row).filter(|_| opts.response_methods) {
        let _ = write!(text, " ({method})");
    }
    text
}

/// Indexes of the rows to draw: all, or those of the chosen range. A range
/// that is unknown or not in the flow draws nothing.
pub fn selected_rows(flow: &Flow, opts: &SvgOptions, notes: &Annotations) -> Vec<usize> {
    let Some(index) = opts.range else {
        return (0..flow.rows.len()).collect();
    };
    let Some(range) = notes.ranges.get(index) else {
        return Vec::new();
    };
    let find = |fp: &str| {
        opts.fingerprints
            .iter()
            .position(|f| !f.is_empty() && f == fp)
    };
    match (find(&range.from), find(&range.to)) {
        (Some(a), Some(b)) => (a.min(b)..=a.max(b))
            .filter(|&i| i < flow.rows.len())
            .collect(),
        _ => Vec::new(),
    }
}

/// Palette index of a leg: its stored color, else the palette color.
fn leg_index(opts: &SvgOptions, leg: usize) -> u8 {
    let stored = opts.leg_colors.get(leg).copied().flatten();
    match theme::leg_color(stored, leg) {
        ratatui::style::Color::Indexed(i) => i,
        _ => LIGHT.muted,
    }
}

/// Horizontal geometry of the picture.
struct Columns {
    /// Left edge of the time column.
    time_x: u32,
    /// Left edge of the leg rail column.
    rail_x: u32,
    /// Center of each lane.
    lane_x: Vec<u32>,
    /// Width of each lane name box.
    box_width: Vec<u32>,
    /// Left edge of the range column.
    range_x: u32,
    /// Left edge of the message pane.
    pane_x: u32,
    /// Width of the whole picture.
    width: u32,
}

impl Columns {
    /// Lays out the columns for the lanes of `flow` and the shown parts.
    ///
    /// Lanes are `LANE_GAP` apart where an arrow crosses the space between
    /// them and `QUIET_LANE_GAP` apart where none does, or more when a
    /// loopback label of the left lane needs it; a lane beside a quiet gap
    /// gets a `QUIET_BOX_WIDTH` box.
    fn new(flow: &Flow, opts: &SvgOptions, legs: bool, ranges: bool) -> Self {
        let time_x = MARGIN;
        let rail_x = time_x + if opts.times { TIME_WIDTH } else { 0 };
        let lanes_x = rail_x + if legs { RAIL_WIDTH } else { 0 };
        let crossed = crossed_gaps(flow);
        let loops = loop_label_widths(flow, opts);
        let mut lane_x = Vec::with_capacity(flow.lanes.len());
        let mut at = lanes_x + LANE_GAP / 2;
        for i in 0..flow.lanes.len() {
            if i > 0 {
                at += if crossed[i - 1] {
                    LANE_GAP
                } else {
                    let label = LOOP_LABEL_DX + loops[i - 1] + LANE_BOX_MARGIN;
                    label.clamp(QUIET_LANE_GAP, LANE_GAP)
                };
            }
            lane_x.push(at);
        }
        let box_width = (0..flow.lanes.len())
            .map(|i| {
                let quiet_before = i > 0 && !crossed[i - 1];
                let quiet_after = crossed.get(i).is_some_and(|c| !c);
                if quiet_before || quiet_after {
                    QUIET_BOX_WIDTH
                } else {
                    LANE_BOX_WIDTH
                }
            })
            .collect();
        let range_x = lane_x
            .last()
            .map_or(lanes_x + LANE_GAP, |x| x + LANE_GAP / 2);
        let pane_x = range_x + if ranges { RANGE_WIDTH } else { 0 };
        let right = pane_x + if opts.message_pane { PANE_WIDTH } else { 0 };
        Self {
            time_x,
            rail_x,
            lane_x,
            box_width,
            range_x,
            pane_x,
            width: (right + MARGIN).max(MIN_WIDTH),
        }
    }

    /// Center of lane `lane`.
    fn lane(&self, lane: usize) -> u32 {
        self.lane_x[lane]
    }

    /// Width of the name box of lane `lane`.
    fn box_width(&self, lane: usize) -> u32 {
        self.box_width[lane]
    }
}

/// One drawn row with its decoration and its top.
struct Placed<'a> {
    /// Position of the row in the whole flow, for its number.
    index: usize,
    /// The row drawn.
    row: &'a FlowRow,
    /// Its note, highlight and range.
    decor: RowDecor,
    /// Top edge of the row in the picture.
    top: u32,
}

/// The SVG picture of `flow` with its annotations, under `title`.
///
/// The width follows the lane count and the shown columns, the height the
/// rows and their notes (and the message pane when it is longer).
pub fn ladder_svg(flow: &Flow, opts: &SvgOptions, notes: &Annotations, title: &str) -> String {
    let look = if opts.dark { &DARK } else { &LIGHT };
    let decor = notes.decorate(&opts.fingerprints);
    let legs = opts.legs && has_legs(flow);
    let ranges = opts.ranges && decor.iter().any(|d| d.range.is_some());
    let cols = Columns::new(flow, opts, legs, ranges);
    let box_height = if opts.addresses {
        LANE_BOX_HEIGHT
    } else {
        LANE_BOX_HEIGHT_BARE
    };
    let rows_top = LANE_TOP + box_height + LANE_BOX_GAP;
    let placed = place_rows(flow, opts, notes, decor, rows_top);
    let rows_bottom = placed
        .last()
        .map_or(rows_top, |p| p.top + row_height(&p.decor, opts));
    let pane_bottom = pane_lines(opts).len() as u32 * PANE_LINE + rows_top + PANE_LINE;
    let bottom = if opts.message_pane {
        rows_bottom.max(pane_bottom)
    } else {
        rows_bottom
    };
    let height = bottom + MARGIN;

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{height}\" \
         viewBox=\"0 0 {w} {height}\" font-family=\"{FONT_FAMILY}\" font-size=\"{FONT_SIZE}\">",
        w = cols.width,
    );
    let _ = writeln!(
        svg,
        "<rect class=\"background\" width=\"100%\" height=\"100%\" fill=\"{}\"/>",
        xterm_hex(look.background)
    );
    write_heading(&mut svg, flow, opts, title, look);
    write_lanes(&mut svg, flow, opts, &cols, look, rows_top, bottom);
    for p in &placed {
        write_row(&mut svg, p, opts, &cols, look, legs);
    }
    if ranges {
        write_ranges(&mut svg, &placed, &cols, look);
    }
    if opts.message_pane {
        write_pane(&mut svg, opts, &cols, look, rows_top);
    }
    svg.push_str("</svg>\n");
    svg
}

/// Height of a row with its note.
fn row_height(decor: &RowDecor, opts: &SvgOptions) -> u32 {
    let note = opts.notes && decor.note.is_some();
    ROW_HEIGHT + if note { NOTE_HEIGHT } else { 0 }
}

/// The selected rows with their decorations and tops, from `top` down.
fn place_rows<'a>(
    flow: &'a Flow,
    opts: &SvgOptions,
    notes: &Annotations,
    decor: Vec<RowDecor>,
    top: u32,
) -> Vec<Placed<'a>> {
    let mut y = top;
    selected_rows(flow, opts, notes)
        .into_iter()
        .map(|index| {
            let decor = decor.get(index).cloned().unwrap_or_default();
            let placed = Placed {
                index,
                row: &flow.rows[index],
                decor,
                top: y,
            };
            y += row_height(&placed.decor, opts);
            placed
        })
        .collect()
}

/// The title and the subtitle `<capture> · call <n> · legwork`.
fn write_heading(svg: &mut String, flow: &Flow, opts: &SvgOptions, title: &str, look: &Look) {
    let _ = writeln!(
        svg,
        "<text class=\"title\" x=\"{MARGIN}\" y=\"{TITLE_Y}\" font-size=\"{TITLE_SIZE}\" \
         font-weight=\"bold\" fill=\"{}\">{}</text>",
        xterm_hex(look.ink),
        escape(title)
    );
    let mut parts = Vec::new();
    if !opts.capture.is_empty() {
        parts.push(opts.capture.clone());
    }
    parts.push(format!("call {}", flow.call + 1));
    parts.push(APP_NAME.to_string());
    let _ = writeln!(
        svg,
        "<text class=\"subtitle\" x=\"{MARGIN}\" y=\"{SUBTITLE_Y}\" fill=\"{}\">{}</text>",
        xterm_hex(look.muted),
        escape(&parts.join(SUBTITLE_JOIN))
    );
}

/// The lane boxes with name and address, and the lane lines down to
/// `bottom`.
fn write_lanes(
    svg: &mut String,
    flow: &Flow,
    opts: &SvgOptions,
    cols: &Columns,
    look: &Look,
    rows_top: u32,
    bottom: u32,
) {
    let box_height = rows_top - LANE_BOX_GAP - LANE_TOP;
    for (i, lane) in flow.lanes.iter().enumerate() {
        let x = cols.lane(i);
        let box_width = cols.box_width(i);
        let _ = writeln!(svg, "<g class=\"lane\">");
        let _ = writeln!(
            svg,
            "<rect x=\"{}\" y=\"{LANE_TOP}\" width=\"{box_width}\" height=\"{box_height}\" \
             rx=\"4\" fill=\"{}\" stroke=\"{}\"/>",
            x - box_width / 2,
            xterm_hex(look.lane_fill),
            xterm_hex(look.faint)
        );
        let _ = writeln!(
            svg,
            "<text x=\"{x}\" y=\"{}\" text-anchor=\"middle\" font-weight=\"bold\" fill=\"{}\">{}</text>",
            LANE_TOP + 16,
            xterm_hex(look.ink),
            escape(&fit(&lane.name, box_width))
        );
        if opts.addresses {
            let _ = writeln!(
                svg,
                "<text class=\"address\" x=\"{x}\" y=\"{}\" text-anchor=\"middle\" fill=\"{}\">{}</text>",
                LANE_TOP + 32,
                xterm_hex(look.muted),
                escape(&fit(&lane.addr.to_string(), box_width))
            );
        }
        let _ = writeln!(
            svg,
            "<line x1=\"{x}\" y1=\"{}\" x2=\"{x}\" y2=\"{bottom}\" stroke=\"{}\" stroke-width=\"{LANE_STROKE_WIDTH}\" stroke-dasharray=\"{DASH_LANE}\"/>",
            LANE_TOP + box_height,
            xterm_hex(look.muted)
        );
        svg.push_str("</g>\n");
    }
}

/// Stroke color and dash pattern of a row's arrow.
fn arrow_stroke(row: &FlowRow, look: &Look) -> (u8, Option<&'static str>) {
    let dash = match row.style {
        ArrowStyle::Request => None,
        ArrowStyle::Response => Some(DASH_RESPONSE),
        ArrowStyle::Diameter | ArrowStyle::Dns => Some(DASH_DOTTED),
    };
    let color = match (row.failed, row.style) {
        (true, _) => look.failure,
        (false, ArrowStyle::Dns) => look.muted,
        (false, _) => look.ink,
    };
    (color, dash)
}

/// One message: band, rail, time, arrow, label and note.
fn write_row(
    svg: &mut String,
    p: &Placed,
    opts: &SvgOptions,
    cols: &Columns,
    look: &Look,
    legs: bool,
) {
    let height = row_height(&p.decor, opts);
    let _ = writeln!(svg, "<g class=\"message\">");
    if let Some(h) = p.decor.highlight.filter(|_| opts.highlights) {
        let _ = writeln!(
            svg,
            "<rect class=\"band\" x=\"{MARGIN}\" y=\"{}\" width=\"{}\" height=\"{height}\" \
             fill=\"{}\" fill-opacity=\"{BAND_OPACITY}\"/>",
            p.top,
            cols.range_x - MARGIN,
            xterm_hex(band_index(h))
        );
    }
    if legs {
        let color = xterm_hex(leg_index(opts, p.row.key_index));
        let _ = writeln!(
            svg,
            "<rect class=\"rail\" x=\"{}\" y=\"{}\" width=\"{RAIL_BAR}\" height=\"{height}\" fill=\"{color}\"/>",
            cols.rail_x + 2,
            p.top,
        );
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"{color}\">{}</text>",
            cols.rail_x + 2 + RAIL_BAR + 3,
            p.top + LABEL_DY,
            theme::leg_letter(p.row.key_index)
        );
    }
    if opts.times {
        let _ = writeln!(
            svg,
            "<text class=\"time\" x=\"{}\" y=\"{}\" fill=\"{}\">{}</text>",
            cols.time_x,
            p.top + ARROW_DY + 4,
            xterm_hex(look.muted),
            escape(&p.row.time)
        );
    }
    write_arrow(svg, p, opts, cols, look);
    if let Some(note) = p.decor.note.as_deref().filter(|_| opts.notes) {
        let x = cols.lane(p.row.from.min(p.row.to)) + 6;
        let _ = writeln!(
            svg,
            "<text class=\"note\" x=\"{x}\" y=\"{}\" font-style=\"italic\" fill=\"{}\">{}</text>",
            p.top + ROW_HEIGHT + NOTE_HEIGHT - 6,
            xterm_hex(look.note),
            escape(&fit(note, cols.range_x.saturating_sub(x)))
        );
    }
    svg.push_str("</g>\n");
}

/// For each lane, the width of its widest loopback label as drawn (see
/// `write_arrow`, numbered by flow row), 0 for a lane without loopbacks.
fn loop_label_widths(flow: &Flow, opts: &SvgOptions) -> Vec<u32> {
    let mut widths = vec![0; flow.lanes.len()];
    for (i, row) in flow.rows.iter().enumerate().filter(|(_, r)| r.from == r.to) {
        if let Some(widest) = widths.get_mut(row.from) {
            *widest = (*widest).max(text_width(&fit(&row_label(row, i, opts), LANE_GAP)));
        }
    }
    widths
}

/// Width of `text` drawn in the ordinary monospace font, rounded up.
fn text_width(text: &str) -> u32 {
    let chars = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
    chars.saturating_mul(CHAR_WIDTH_TENTHS).div_ceil(10)
}

/// The arrow of a row with its label above it, or a loop beside the lane
/// for a message to its own lane.
fn write_arrow(svg: &mut String, p: &Placed, opts: &SvgOptions, cols: &Columns, look: &Look) {
    let (color, dash) = arrow_stroke(p.row, look);
    let stroke = xterm_hex(color);
    let dash = dash.map_or_else(String::new, |d| format!(" stroke-dasharray=\"{d}\""));
    let y = p.top + ARROW_DY;
    let (x1, x2) = (cols.lane(p.row.from), cols.lane(p.row.to));
    let span = if x1 == x2 { LANE_GAP } else { x1.abs_diff(x2) };
    let label = escape(&fit(&row_label(p.row, p.index, opts), span));
    if x1 == x2 {
        let right = x1 + LOOP_WIDTH;
        let end = y + HEAD;
        let _ = writeln!(
            svg,
            "<path class=\"loop\" d=\"M {x1} {y} H {right} V {end} H {x1}\" fill=\"none\" \
             stroke=\"{stroke}\"{dash}/>"
        );
        let _ = writeln!(
            svg,
            "<polygon class=\"loop-head\" points=\"{x1},{end} {},{} {},{}\" fill=\"{stroke}\"/>",
            x1 + HEAD,
            end - HEAD / 2,
            x1 + HEAD,
            end + HEAD / 2
        );
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"{stroke}\">{label}</text>",
            x1 + LOOP_LABEL_DX,
            p.top + LABEL_DY - 4
        );
        return;
    }
    let _ = writeln!(
        svg,
        "<line x1=\"{x1}\" y1=\"{y}\" x2=\"{x2}\" y2=\"{y}\" stroke=\"{stroke}\"{dash}/>"
    );
    let back = if x2 > x1 { x2 - HEAD } else { x2 + HEAD };
    let _ = writeln!(
        svg,
        "<polygon points=\"{x2},{y} {back},{} {back},{}\" fill=\"{stroke}\"/>",
        y - HEAD / 2,
        y + HEAD / 2
    );
    let _ = writeln!(
        svg,
        "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" fill=\"{stroke}\">{label}</text>",
        (x1 + x2) / 2,
        p.top + LABEL_DY
    );
}

/// The range brackets with their labels, right of the lanes: one bracket
/// per run of rows that show the same range, opened on its first row.
fn write_ranges(svg: &mut String, placed: &[Placed], cols: &Columns, look: &Look) {
    let color = xterm_hex(look.range);
    let x = cols.range_x + 12;
    let mut open: Option<(u32, String)> = None;
    for (i, p) in placed.iter().enumerate() {
        let Some(range) = &p.decor.range else {
            continue;
        };
        if open.is_none() || range.first {
            open = Some((p.top + 4, range.label.clone()));
        }
        let next_continues = placed
            .get(i + 1)
            .and_then(|n| n.decor.range.as_ref())
            .is_some_and(|r| !r.first && r.label == range.label);
        if next_continues && !range.last {
            continue;
        }
        let Some((top, label)) = open.take() else {
            continue;
        };
        let bottom = p.top + ROW_HEIGHT - 4;
        let _ = writeln!(svg, "<g class=\"range\">");
        let _ = writeln!(
            svg,
            "<path d=\"M {} {top} H {x} V {bottom} H {}\" fill=\"none\" stroke=\"{color}\"/>",
            x - 6,
            x - 6
        );
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{}\" fill=\"{color}\">{}</text>",
            x + 6,
            top + 10,
            escape(&label)
        );
        svg.push_str("</g>\n");
    }
}

/// The lines of the message pane, cut to the drawn size.
fn pane_lines(opts: &SvgOptions) -> Vec<String> {
    opts.pane_text
        .lines()
        .take(PANE_MAX_LINES)
        .map(|l| l.chars().take(PANE_MAX_CHARS).collect())
        .collect()
}

/// The message pane right of the ladder: a framed box of text lines.
fn write_pane(svg: &mut String, opts: &SvgOptions, cols: &Columns, look: &Look, top: u32) {
    let lines = pane_lines(opts);
    let x = cols.pane_x + 8;
    let height = u32::try_from(lines.len()).unwrap_or(0) * PANE_LINE + PANE_LINE;
    let _ = writeln!(svg, "<g class=\"pane\">");
    let _ = writeln!(
        svg,
        "<rect x=\"{}\" y=\"{top}\" width=\"{}\" height=\"{height}\" rx=\"4\" fill=\"{}\" stroke=\"{}\"/>",
        cols.pane_x,
        PANE_WIDTH - 8,
        xterm_hex(look.lane_fill),
        xterm_hex(look.faint)
    );
    for (i, line) in lines.iter().enumerate() {
        let y = top + PANE_LINE * (u32::try_from(i).unwrap_or(0) + 1);
        let _ = writeln!(
            svg,
            "<text x=\"{}\" y=\"{y}\" xml:space=\"preserve\" fill=\"{}\">{}</text>",
            x,
            xterm_hex(look.ink),
            escape(line)
        );
    }
    svg.push_str("</g>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annotations::Range;
    use crate::app::Lane;

    fn lane(i: u8, name: &str) -> Lane {
        Lane {
            addr: format!("10.0.0.{i}:5060").parse().unwrap(),
            name: name.to_string(),
            folded: false,
            source: 0,
        }
    }

    fn row(from: usize, to: usize, style: ArrowStyle, label: &str, tx: &str) -> FlowRow {
        FlowRow {
            message_id: 0,
            time: "10:00:00.000".to_string(),
            from,
            to,
            label: label.to_string(),
            style,
            is_request: matches!(style, ArrowStyle::Request)
                || (style == ArrowStyle::Diameter && label.contains('R')),
            transaction: tx.to_string(),
            key: "sip:a".to_string(),
            key_index: 0,
            failed: false,
            retransmission: false,
            fingerprint: String::new(),
        }
    }

    /// REGISTER, 401, MAR, MAA, failed 403, on three lanes.
    fn flow() -> Flow {
        let mut rows = vec![
            row(0, 1, ArrowStyle::Request, "REGISTER", "1 REGISTER"),
            row(1, 0, ArrowStyle::Response, "401 Unauthorized", "1 REGISTER"),
            row(1, 2, ArrowStyle::Diameter, "MAR", "77"),
            row(2, 1, ArrowStyle::Diameter, "MAA 2001", "77"),
            row(1, 0, ArrowStyle::Response, "403 Forbidden", "2 REGISTER"),
        ];
        rows[3].is_request = false;
        rows[4].failed = true;
        Flow {
            call: 2,
            lanes: vec![lane(1, "UE"), lane(2, "Ingress"), lane(3, "DB")],
            rows,
        }
    }

    fn fps(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("fp{i}")).collect()
    }

    fn opts() -> SvgOptions {
        SvgOptions {
            capture: "reg.pcap".to_string(),
            fingerprints: fps(5),
            ..SvgOptions::default()
        }
    }

    fn svg(flow: &Flow, opts: &SvgOptions, notes: &Annotations) -> String {
        ladder_svg(flow, opts, notes, "REGISTER \u{b7} reg.pcap")
    }

    #[test]
    fn defaults_are_on_except_pane_and_dark() {
        let o = SvgOptions::default();
        assert!(o.notes && o.highlights && o.ranges && o.times && o.numbers);
        assert!(o.response_methods && o.addresses && o.legs);
        assert!(!o.message_pane && !o.dark);
        assert_eq!(o.range, None);
    }

    #[test]
    fn xterm_hex_matches_the_palette() {
        assert_eq!(xterm_hex(16), "#000000");
        assert_eq!(xterm_hex(73), "#5fafaf");
        assert_eq!(xterm_hex(160), "#d70000");
        assert_eq!(xterm_hex(231), "#ffffff");
        assert_eq!(xterm_hex(232), "#080808");
        assert_eq!(xterm_hex(255), "#eeeeee");
    }

    #[test]
    fn looks_use_fixed_indexes_only() {
        for look in [&LIGHT, &DARK] {
            for i in [
                look.background,
                look.ink,
                look.muted,
                look.faint,
                look.lane_fill,
                look.failure,
                look.note,
                look.range,
            ] {
                assert!(i >= 16, "{i}");
            }
        }
        for h in [Highlight::Red, Highlight::Green, Highlight::Blue] {
            assert!(band_index(h) >= 16);
        }
    }

    #[test]
    fn is_a_self_contained_svg_document() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert!(s.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(s.trim_end().ends_with("</svg>"));
        assert!(s.contains("monospace"));
        assert!(!s.contains("href"));
        assert!(!s.contains("url("));
    }

    #[test]
    fn lane_lines_are_bold_enough_to_see_in_both_looks() {
        for dark in [false, true] {
            let o = SvgOptions { dark, ..opts() };
            let s = svg(&flow(), &o, &Annotations::default());
            let look = if dark { DARK } else { LIGHT };
            let line = s
                .lines()
                .find(|l| l.contains("stroke-dasharray=\"4 3\""))
                .expect("a lane line");
            assert!(
                line.contains(&format!("stroke=\"{}\"", xterm_hex(look.muted))),
                "{line}"
            );
            assert!(line.contains("stroke-width=\"1.5\""), "{line}");
        }
    }

    #[test]
    fn draws_every_lane_with_name_and_address() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert_eq!(s.matches("<g class=\"lane\">").count(), 3);
        for name in ["UE", "Ingress", "DB"] {
            assert!(s.contains(&format!(">{name}</text>")), "{name}");
        }
        assert!(s.contains(">10.0.0.2:5060</text>"));
        let bare = SvgOptions {
            addresses: false,
            ..opts()
        };
        assert!(!svg(&flow(), &bare, &Annotations::default()).contains("10.0.0.2:5060"));
    }

    #[test]
    fn width_follows_lanes_and_height_follows_rows() {
        let two = Flow {
            lanes: flow().lanes[..2].to_vec(),
            rows: flow().rows[..2].to_vec(),
            ..flow()
        };
        let size = |s: &str| {
            let w: u32 = s
                .split("width=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            let h: u32 = s
                .split("height=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            (w, h)
        };
        let (w3, h5) = size(&svg(&flow(), &opts(), &Annotations::default()));
        let (w2, h2) = size(&svg(&two, &opts(), &Annotations::default()));
        assert_eq!(w3 - w2, LANE_GAP);
        assert_eq!(h5 - h2, 3 * ROW_HEIGHT);
    }

    #[test]
    fn messages_are_numbered_with_request_methods_on_responses() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert_eq!(s.matches("<g class=\"message\">").count(), 5);
        assert!(s.contains(">1. REGISTER</text>"));
        assert!(s.contains(">2. 401 Unauthorized (REGISTER)</text>"));
        assert!(s.contains(">3. MAR</text>"));
        assert!(s.contains(">4. MAA 2001 (MAR)</text>"));
        let plain = SvgOptions {
            numbers: false,
            response_methods: false,
            ..opts()
        };
        let s = svg(&flow(), &plain, &Annotations::default());
        assert!(s.contains(">401 Unauthorized</text>"));
        assert!(!s.contains("(REGISTER)"));
    }

    #[test]
    fn retransmissions_carry_the_mark() {
        let mut f = flow();
        f.rows[1].retransmission = true;
        let s = svg(&f, &opts(), &Annotations::default());
        assert!(
            s.contains(">2. \u{21bb} 401 Unauthorized (REGISTER)</text>"),
            "{s}"
        );
        assert!(s.contains(">1. REGISTER</text>"));
    }

    #[test]
    fn response_method_of_diameter_answers_keeps_the_cc_suffix() {
        let mut r = row(1, 0, ArrowStyle::Diameter, "CCA-I 2001", "5");
        r.is_request = false;
        assert_eq!(response_method(&r).as_deref(), Some("CCR-I"));
        r.label = "Cmd 9999 2001".to_string();
        assert_eq!(response_method(&r), None);
    }

    #[test]
    fn times_show_unless_turned_off() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert_eq!(s.matches(">10:00:00.000</text>").count(), 5);
        let off = SvgOptions {
            times: false,
            ..opts()
        };
        assert!(!svg(&flow(), &off, &Annotations::default()).contains("10:00:00.000"));
    }

    #[test]
    fn responses_are_dashed_diameter_dotted_failures_red() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert!(s.contains(&format!("stroke-dasharray=\"{DASH_RESPONSE}\"")));
        assert!(s.contains(&format!("stroke-dasharray=\"{DASH_DOTTED}\"")));
        let red = xterm_hex(LIGHT.failure);
        assert!(s.contains(&format!(
            "fill=\"{red}\">5. 403 Forbidden (REGISTER)</text>"
        )));
    }

    #[test]
    fn light_and_dark_looks_differ() {
        let light = svg(&flow(), &opts(), &Annotations::default());
        let dark_opts = SvgOptions {
            dark: true,
            ..opts()
        };
        let dark = svg(&flow(), &dark_opts, &Annotations::default());
        let bg = |look: &Look| format!("fill=\"{}\"", xterm_hex(look.background));
        assert!(light.contains(&bg(&LIGHT)));
        assert!(dark.contains(&bg(&DARK)));
        assert!(!dark.contains(&format!(
            "class=\"background\" width=\"100%\" height=\"100%\" {}",
            bg(&LIGHT)
        )));
        assert!(dark.contains(&format!("fill=\"{}\">1. REGISTER", xterm_hex(DARK.ink))));
    }

    #[test]
    fn leg_rails_take_leg_colors() {
        let mut f = flow();
        for r in &mut f.rows[2..] {
            r.key = "dia:s".to_string();
            r.key_index = 1;
        }
        let o = SvgOptions {
            leg_colors: vec![None, Some(196)],
            ..opts()
        };
        let s = svg(&f, &o, &Annotations::default());
        assert_eq!(s.matches("class=\"rail\"").count(), 5);
        assert!(s.contains(&format!("class=\"rail\" x=\"{}\"", MARGIN + TIME_WIDTH + 2)));
        assert!(s.contains(&xterm_hex(73)));
        assert!(s.contains(&xterm_hex(196)));
        let off = SvgOptions {
            legs: false,
            ..o.clone()
        };
        assert!(!svg(&f, &off, &Annotations::default()).contains("class=\"rail\""));
        assert!(!svg(&flow(), &opts(), &Annotations::default()).contains("class=\"rail\""));
    }

    fn annotated() -> Annotations {
        let mut a = Annotations::default();
        a.set_note("fp1", "challenge <ok> & \"expected\"");
        a.highlights.insert("fp4".to_string(), Highlight::Red);
        a.ranges.push(Range {
            from: "fp2".to_string(),
            to: "fp3".to_string(),
            label: "auth vectors".to_string(),
            highlight: Some(Highlight::Blue),
        });
        a
    }

    #[test]
    fn notes_bands_and_ranges_are_drawn() {
        let s = svg(&flow(), &opts(), &annotated());
        assert!(s.contains("class=\"note\""));
        assert!(s.contains(">challenge &lt;ok&gt; &amp; &quot;expected&quot;</text>"));
        assert_eq!(s.matches("class=\"band\"").count(), 3);
        assert!(s.contains(&xterm_hex(band_index(Highlight::Red))));
        assert!(s.contains(&xterm_hex(band_index(Highlight::Blue))));
        assert_eq!(s.matches("<g class=\"range\">").count(), 1);
        assert!(s.contains(">auth vectors</text>"));
        let off = SvgOptions {
            notes: false,
            highlights: false,
            ranges: false,
            ..opts()
        };
        let s = svg(&flow(), &off, &annotated());
        assert!(!s.contains("challenge"));
        assert!(!s.contains("class=\"band\""));
        assert!(!s.contains("auth vectors"));
    }

    #[test]
    fn a_note_adds_height() {
        let h = |s: &str| -> u32 {
            s.split("height=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        let mut a = Annotations::default();
        a.set_note("fp0", "x");
        assert_eq!(
            h(&svg(&flow(), &opts(), &a)) - h(&svg(&flow(), &opts(), &Annotations::default())),
            NOTE_HEIGHT
        );
    }

    #[test]
    fn every_text_is_escaped() {
        let mut f = flow();
        f.lanes[0].name = "<UE & co>".to_string();
        f.rows[0].label = "INVITE \"x\" <y>".to_string();
        let s = ladder_svg(&f, &opts(), &Annotations::default(), "a < b & 'c'");
        assert!(s.contains(">&lt;UE &amp; co&gt;</text>"));
        assert!(s.contains(">1. INVITE &quot;x&quot; &lt;y&gt;</text>"));
        assert!(s.contains(">a &lt; b &amp; &apos;c&apos;</text>"));
        assert!(!s.contains("<UE"));
    }

    #[test]
    fn title_and_subtitle() {
        let s = svg(&flow(), &opts(), &Annotations::default());
        assert!(s.contains(">REGISTER \u{b7} reg.pcap</text>"));
        assert!(s.contains(">reg.pcap \u{b7} call 3 \u{b7} legwork</text>"));
    }

    #[test]
    fn range_only_export_keeps_the_range_rows_and_their_numbers() {
        let o = SvgOptions {
            range: Some(0),
            ..opts()
        };
        let s = svg(&flow(), &o, &annotated());
        assert_eq!(s.matches("<g class=\"message\">").count(), 2);
        assert!(s.contains(">3. MAR</text>"));
        assert!(s.contains(">4. MAA 2001 (MAR)</text>"));
        assert!(!s.contains("REGISTER</text>\n"));
        assert!(!s.contains("401 Unauthorized"));
        let missing = SvgOptions {
            range: Some(5),
            ..opts()
        };
        assert_eq!(
            svg(&flow(), &missing, &annotated())
                .matches("<g class=\"message\">")
                .count(),
            0
        );
    }

    #[test]
    fn message_pane_shows_escaped_text_only_when_on() {
        let o = SvgOptions {
            message_pane: true,
            pane_text: "REGISTER sip:a SIP/2.0\nTo: <sip:a>".to_string(),
            ..opts()
        };
        let s = svg(&flow(), &o, &Annotations::default());
        assert!(s.contains("class=\"pane\""));
        assert!(s.contains(">To: &lt;sip:a&gt;</text>"));
        assert!(!svg(&flow(), &opts(), &Annotations::default()).contains("class=\"pane\""));
    }

    #[test]
    fn line_breaks_in_notes_and_labels_become_spaces() {
        let mut f = flow();
        f.rows[0].label = "REG\r\nISTER".to_string();
        let mut a = Annotations::default();
        a.set_note("fp1", "first\nsecond\rthird");
        let s = svg(&f, &opts(), &a);
        assert!(s.contains(">1. REG  ISTER</text>"));
        assert!(s.contains(">first second third</text>"));
    }

    #[test]
    fn long_labels_and_notes_are_cut_with_an_ellipsis() {
        let mut f = flow();
        f.rows[0].label = "X".repeat(200);
        let mut a = Annotations::default();
        a.set_note("fp0", &"n".repeat(500));
        let s = svg(&f, &opts(), &a);
        let label_chars = (LANE_GAP * 10 / CHAR_WIDTH_TENTHS) as usize;
        let label = format!("1. {}\u{2026}", "X".repeat(label_chars - 4));
        assert!(s.contains(&format!(">{label}</text>")), "{s}");
        let note = s.split("class=\"note\"").nth(1).unwrap();
        let text = note.split('>').nth(1).unwrap().split('<').next().unwrap();
        assert!(text.ends_with('\u{2026}'));
        assert!(text.chars().count() < 120);
    }

    #[test]
    fn self_message_draws_a_loop() {
        let mut f = flow();
        f.rows[0].to = 0;
        let s = svg(&f, &opts(), &Annotations::default());
        assert!(s.contains("<path class=\"loop\""));
        let after = s.split("<path class=\"loop\"").nth(1).unwrap();
        assert!(after
            .trim_start()
            .split('\n')
            .nth(1)
            .unwrap()
            .starts_with("<polygon class=\"loop-head\""));
    }

    /// `(left edge, width)` of each lane name box, in lane order.
    fn lane_boxes(svg: &str) -> Vec<(u32, u32)> {
        let attr = |tag: &str, name: &str| -> u32 {
            tag.split(&format!(" {name}=\""))
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        svg.split("<g class=\"lane\">")
            .skip(1)
            .map(|g| {
                let rect = g.split("<rect").nth(1).unwrap().split("/>").next().unwrap();
                (attr(rect, "x"), attr(rect, "width"))
            })
            .collect()
    }

    fn quiet_flow() -> Flow {
        Flow {
            call: 0,
            lanes: vec![
                lane(1, "UE"),
                lane(2, "ingress-ext"),
                lane(3, "ingress-0"),
                lane(4, "relay-1"),
            ],
            rows: vec![
                row(0, 1, ArrowStyle::Request, "INVITE", "1 INVITE"),
                row(2, 3, ArrowStyle::Request, "INVITE", "2 INVITE"),
            ],
        }
    }

    #[test]
    fn a_quiet_gap_is_narrowed_without_the_lane_boxes_touching() {
        let s = svg(&quiet_flow(), &opts(), &Annotations::default());
        let boxes = lane_boxes(&s);
        assert_eq!(boxes.len(), 4);
        let centers: Vec<u32> = boxes.iter().map(|(x, w)| x + w / 2).collect();
        assert_eq!(centers[1] - centers[0], LANE_GAP);
        assert_eq!(centers[3] - centers[2], LANE_GAP);
        let quiet = centers[2] - centers[1];
        assert!((QUIET_LANE_GAP..LANE_GAP).contains(&quiet), "{quiet}");
        for pair in boxes.windows(2) {
            let (left, right) = (pair[0], pair[1]);
            assert!(left.0 + left.1 + LANE_BOX_MARGIN <= right.0, "{boxes:?}");
        }
    }

    #[test]
    fn a_loopback_label_widens_the_quiet_gap_on_its_right_to_fit() {
        let plain = lane_boxes(&svg(&quiet_flow(), &opts(), &Annotations::default()));
        let mut f = quiet_flow();
        let label = "SUBSCRIBE sip:reg";
        f.rows
            .push(row(1, 1, ArrowStyle::Request, label, "3 SUBSCRIBE"));
        let s = svg(&f, &opts(), &Annotations::default());
        let boxes = lane_boxes(&s);
        let centers: Vec<u32> = boxes.iter().map(|(x, w)| x + w / 2).collect();
        let plain_gap = plain[2].0 + plain[2].1 / 2 - (plain[1].0 + plain[1].1 / 2);
        let gap = centers[2] - centers[1];
        assert!(gap > plain_gap, "{gap} {plain_gap}");
        assert!(gap <= LANE_GAP);
        let text = s
            .split("<text x=\"")
            .find(|t| t.contains(label))
            .expect("the loop label");
        let x: u32 = text.split('"').next().unwrap().parse().unwrap();
        let shown = format!("3. {label}").chars().count() as u32;
        let end = x + (shown * CHAR_WIDTH_TENTHS).div_ceil(10);
        assert!(end < centers[2], "{end} {}", centers[2]);
    }

    #[test]
    fn a_gap_an_arrow_crosses_keeps_the_full_lane_gap_and_boxes() {
        let mut f = quiet_flow();
        f.rows
            .push(row(1, 2, ArrowStyle::Request, "INVITE", "3 INVITE"));
        let s = svg(&f, &opts(), &Annotations::default());
        let boxes = lane_boxes(&s);
        assert!(boxes.iter().all(|b| b.1 == LANE_BOX_WIDTH), "{boxes:?}");
        assert_eq!(boxes[2].0 - boxes[1].0, LANE_GAP);
    }
}
