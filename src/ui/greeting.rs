//! The greeting screen: a turning 3D skull beside, or above, the app's
//! name, its version, how many tabs were restored and the keys.
//!
//! The skull is drawn with half blocks: each cell holds two pixels, the
//! top one in the foreground color of `▀` and the bottom one in its
//! background. Pixels where no bone was hit keep the terminal's own
//! background.

use std::f32::consts::TAU;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, BorderType, Paragraph, Widget};
use ratatui::Frame;

use super::theme;
use crate::app::{App, Screen};
use crate::render3d::math::Mat3;
use crate::render3d::mesh::Mesh;
use crate::render3d::raster::{
    rasterize, shade, shade_hologram, Camera, GBuffer, Hologram, Lighting,
};
use crate::skull;

/// What the greeting shows, apart from the skull's mesh.
#[derive(Debug, Clone, PartialEq)]
pub struct GreetingView {
    /// How many tabs were restored from the last run.
    pub restored: usize,
    /// File names of the most recent captures, newest first.
    pub recent: Vec<String>,
    /// The skull's turn about its vertical axis, in radians.
    pub angle: f32,
    /// The animation frame, which places the scanline, the shimmer and
    /// the glitches.
    pub frame: u64,
    /// Whether the terminal shows 24-bit color.
    pub truecolor: bool,
    /// The quit screen: the same scene asking `Quit legwork?` in place of
    /// the tagline, version, tab count and recent captures.
    pub quit: bool,
}

/// Brightness per pixel of a rendered skull, row by row; `None` where no
/// bone was hit.
#[derive(Debug, Clone, PartialEq)]
pub struct SkullImage {
    /// Width in pixels.
    pub width: usize,
    /// Height in pixels, twice the rows of cells it fills.
    pub height: usize,
    /// Brightness from 0 to 1 per pixel.
    pub pixels: Vec<Option<f32>>,
}

/// Where each part of the greeting goes on the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreetingLayout {
    /// The rounded frame around everything; empty when the screen is too
    /// small for one.
    pub frame: Rect,
    /// The cells the skull and its projector glow fill, or `None` when the
    /// screen is too small.
    pub skull: Option<Rect>,
    /// The block with the title, tagline, version and recent captures.
    pub text: Rect,
    /// The title's cells, at the top of `text`.
    pub title: Rect,
    /// The braille title's scale, 1 or 2 font pixels per dot pair; `None`
    /// when the title is plain bold text.
    pub title_scale: Option<u16>,
}

/// Seconds for one full turn of the skull.
const TURN_SECONDS: f32 = 11.0;
/// How far the skull is tipped towards the viewer, in radians. None: any
/// tip lifts the chin when the face is turned away and drops it when the
/// face is turned near, so the jaw seems to change size as it turns.
const TILT: f32 = 0.0;
/// Distance from the camera to the skull's axis, in centimetres: a long
/// lens, so the side turned away is within about 5% of the size of the
/// side turned near and the jaw does not shrink as it turns away.
const CAMERA_DISTANCE: f32 = 400.0;
/// Room left around the turning skull, as a share of its size.
const FIT_MARGIN: f32 = 0.03;
/// Below this many columns there is no skull and the title is plain text.
const MIN_WIDTH: u16 = 40;
/// Below this many rows there is no skull and the title is plain text.
const MIN_HEIGHT: u16 = 16;
/// From this many columns the title is drawn at double scale.
const BIG_TITLE_WIDTH: u16 = 110;
/// From this many rows the title is drawn at double scale.
const BIG_TITLE_HEIGHT: u16 = 30;
/// The smallest screen that still gets the frame.
const FRAME_MIN: (u16, u16) = (20, 6);
/// The smallest skull worth drawing, in pixel rows.
const MIN_SKULL_PIXELS: u16 = 20;
/// Columns between the skull and the text beside it.
const GAP: u16 = 5;
/// Columns kept clear inside the frame on the left and right.
const MARGIN_X: u16 = 3;
/// Rows kept clear inside the frame at the top and bottom.
const MARGIN_Y: u16 = 1;
/// The narrowest the text block gets, so the tagline fits.
const TEXT_MIN_WIDTH: u16 = 30;
/// The line under the title.
pub const TAGLINE: &str = "SIP and Diameter call flows";
/// How many recent captures the greeting lists.
const MAX_RECENT: usize = 3;
/// The quit screen's question.
pub const QUIT_QUESTION: &str = "Quit legwork?";
/// The title's plain text form.
const TITLE: &str = "legwork";

/// The colour steps of the hologram in the fixed palette, dim to bright
/// cyan.
pub const HOLO_RAMP: [u8; 9] = [23, 30, 37, 44, 51, 87, 123, 159, 195];
/// Rows under the skull kept for the projector's glow.
pub const GLOW_ROWS: usize = 2;

/// One cell of the skull: which of its eight braille dots are lit and the
/// brightness of the brightest, 0 to 1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DotCell {
    /// The lit dots as a braille bit mask.
    pub mask: u8,
    /// The brightest lit dot's glow.
    pub level: f32,
}

/// A frame's glitch: a band of cell rows shifted sideways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Glitch {
    /// Where the band starts, in thousandths of the skull's height.
    pub start: u16,
    /// How many cell rows shift.
    pub rows: u16,
    /// How far they shift, in cells; negative is left.
    pub shift: i16,
}

/// The skull's turn after `elapsed` of the greeting.
pub fn angle_at(elapsed: Duration) -> f32 {
    elapsed.as_secs_f32() / TURN_SECONDS * TAU
}

/// The skull's orientation at turn `angle`: turned about its vertical
/// axis, then tipped slightly towards the viewer so the crown shows.
pub fn view_rotation(angle: f32) -> Mat3 {
    Mat3::rotation_x(TILT) * Mat3::rotation_y(angle)
}

/// What the camera must keep in view at every turn of the tipped skull.
struct TurnExtents {
    /// The farthest any vertex gets from the turning axis, or towards the
    /// camera once tipped.
    radius: f32,
    /// The lowest a vertex gets at any turn.
    bottom: f32,
    /// The highest a vertex gets at any turn.
    top: f32,
}

/// The extents of `mesh` over a whole turn. Tipping mixes a vertex's
/// height with its depth, so each vertex reaches its height plus or minus
/// its distance from the axis times the tilt.
fn turn_extents(mesh: &Mesh) -> TurnExtents {
    let (sin, cos) = TILT.sin_cos();
    let mut e = TurnExtents {
        radius: 0.0,
        bottom: 0.0,
        top: 0.0,
    };
    for p in &mesh.positions {
        let r = p.x.hypot(p.z);
        e.radius = e.radius.max(r).max(p.y * sin + r * cos);
        e.bottom = e.bottom.min(p.y * cos - r * sin);
        e.top = e.top.max(p.y * cos + r * sin);
    }
    let pad = (e.top - e.bottom) * FIT_MARGIN;
    e.radius *= 1.0 + FIT_MARGIN;
    e.bottom -= pad;
    e.top += pad;
    e
}

/// The width the turning skull needs per pixel of height.
fn pixel_aspect(e: &TurnExtents) -> f32 {
    let nearest = CAMERA_DISTANCE - e.radius;
    let middle = (e.top + e.bottom) / 2.0;
    let up = e.top / nearest - middle / CAMERA_DISTANCE;
    let down = middle / CAMERA_DISTANCE - e.bottom / nearest;
    let width = 2.0 * e.radius / nearest;
    width / (up + down).max(f32::EPSILON)
}

/// The camera that fits the turning `mesh` in a `width` by `height`
/// pixel image.
pub fn skull_camera(mesh: &Mesh, width: usize, height: usize) -> Camera {
    let e = turn_extents(mesh);
    Camera::fit(CAMERA_DISTANCE, e.radius, e.bottom, e.top, width, height)
}

/// The skull turned by `angle`, lit, in a `width` by `height` pixel image.
pub fn render_skull(mesh: &Mesh, angle: f32, width: usize, height: usize) -> SkullImage {
    let camera = skull_camera(mesh, width, height);
    let mut buffer = GBuffer::new(width, height);
    rasterize(mesh, view_rotation(angle), &camera, &mut buffer);
    SkullImage {
        width,
        height,
        pixels: shade(&buffer, &Lighting::default()),
    }
}

/// `rect` of `width` by `height` centred in `area`, clipped to it.
fn centred(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

/// The skull's size in cells for a height of `pixels` pixel rows, given
/// the width it needs per pixel of height.
fn skull_size(pixels: u16, aspect: f32) -> (u16, u16) {
    let width = (f32::from(pixels) * aspect).ceil() as u16;
    (width, pixels / 2)
}

/// The tallest skull, in pixel rows, that fits `width` by `height` cells.
fn fitting_pixels(width: u16, height: u16, aspect: f32) -> u16 {
    let by_width = (f32::from(width) / aspect).floor();
    let by_height = f32::from(height.saturating_mul(2));
    // Whole cells only, so the image has no half-used row.
    let pixels = by_width.min(by_height).max(0.0) as u16;
    pixels - pixels % 2
}

/// The text block's width and height for a title of `title` cells.
fn text_size(title: (u16, u16), recent: usize) -> (u16, u16) {
    let recent_rows = if recent == 0 { 0 } else { 2 + recent as u16 };
    (title.0.max(TEXT_MIN_WIDTH), title.1 + 4 + recent_rows)
}

/// Lays the greeting out in `area`: a frame, and inside it the skull with
/// the text block beside it or under it, whichever lets the skull be
/// bigger, the pair centred. The keys are not part of it: they are in the
/// app's hint bar. `recent` is how many recent captures are listed.
pub fn layout(area: Rect, mesh: &Mesh, recent: usize) -> GreetingLayout {
    let recent = recent.min(MAX_RECENT);
    let framed = area.width >= FRAME_MIN.0 && area.height >= FRAME_MIN.1;
    let (frame, inner) = if framed {
        let inner = Rect::new(area.x + 1, area.y + 1, area.width - 2, area.height - 2);
        (area, inner)
    } else {
        (Rect::new(area.x, area.y, 0, 0), area)
    };
    let content = if framed {
        Rect::new(
            inner.x + MARGIN_X,
            inner.y + MARGIN_Y,
            inner.width.saturating_sub(2 * MARGIN_X),
            inner.height.saturating_sub(2 * MARGIN_Y),
        )
    } else {
        inner
    };
    let roomy = area.width >= MIN_WIDTH && area.height >= MIN_HEIGHT;
    let wanted = if !roomy {
        None
    } else if area.width >= BIG_TITLE_WIDTH && area.height >= BIG_TITLE_HEIGHT {
        Some(2)
    } else {
        Some(1)
    };
    // Drop to a smaller title when the bigger one does not fit.
    let title_scale = wanted.and_then(|s| {
        (1..=s).rev().find(|&s| {
            let (w, h) = text_size(title_cells_size(s), recent);
            w <= content.width && h <= content.height
        })
    });
    let title = title_scale.map_or((TITLE.len() as u16, 1), title_cells_size);
    let (tw, th) = text_size(title, recent);
    let text_alone = centred(content, tw, th);
    let place = |text: Rect, skull: Option<Rect>| GreetingLayout {
        frame,
        skull,
        text,
        title: Rect::new(
            text.x,
            text.y,
            title.0.min(text.width),
            title.1.min(text.height),
        ),
        title_scale,
    };
    if title_scale.is_none() {
        return place(text_alone, None);
    }
    let aspect = pixel_aspect(&turn_extents(mesh));
    let beside = fitting_pixels(
        content.width.saturating_sub(tw + GAP),
        content.height,
        aspect,
    );
    let under = fitting_pixels(content.width, content.height.saturating_sub(th + 1), aspect);
    let pixels = beside.max(under);
    if pixels < MIN_SKULL_PIXELS {
        return place(text_alone, None);
    }
    let (sw, sh) = skull_size(pixels, aspect);
    if beside >= under {
        let group = centred(content, sw + GAP + tw, sh.max(th));
        let skull = Rect::new(group.x, content.y + (content.height - sh) / 2, sw, sh);
        let text = Rect::new(
            skull.right() + GAP,
            content.y + (content.height - th) / 2,
            tw,
            th,
        );
        return place(text, Some(skull));
    }
    let group = centred(content, sw.max(tw), sh + 1 + th);
    let skull = Rect::new(content.x + (content.width - sw) / 2, group.y, sw, sh);
    let text = Rect::new(
        content.x + (content.width - tw) / 2,
        skull.bottom() + 1,
        tw,
        th,
    );
    place(text, Some(skull))
}

/// Draws the greeting, or the quit screen when it is up, of `app` in
/// `area`.
pub fn draw(frame: &mut Frame, area: Rect, app: &App) {
    let elapsed = app.animation_elapsed().unwrap_or_default();
    let quit = app.screen() == Screen::Quit;
    let recent = app
        .recent
        .iter()
        .take(MAX_RECENT)
        .map(|p| {
            p.file_name().map_or_else(
                || p.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            )
        })
        .filter(|_| !quit)
        .collect();
    let view = GreetingView {
        restored: app.open_tab_count(),
        recent,
        angle: angle_at(elapsed),
        frame: frame_at(elapsed),
        truecolor: theme::truecolor(),
        quit,
    };
    draw_view(frame.buffer_mut(), area, skull::mesh(), &view);
}

/// Draws the greeting described by `view` with the skull `mesh` into
/// `buf`.
pub fn draw_view(buf: &mut Buffer, area: Rect, mesh: &Mesh, view: &GreetingView) {
    let area = area.intersection(buf.area);
    let parts = layout(area, mesh, view.recent.len());
    if !parts.frame.is_empty() {
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(theme::MUTED))
            .render(parts.frame, buf);
    }
    if let Some(skull_area) = parts.skull {
        let cells = skull_cells(
            mesh,
            view,
            usize::from(skull_area.width),
            usize::from(skull_area.height),
        );
        paint(buf, skull_area, &cells, view);
    }
    match parts.title_scale {
        Some(scale) => {
            let cells = title_cells(scale, view.frame);
            paint_cells(
                buf,
                parts.title,
                &cells,
                usize::from(title_cells_size(scale).0),
                view,
            );
        }
        None => {
            let bold = Style::new().add_modifier(Modifier::BOLD);
            Paragraph::new(Line::styled(TITLE, bold)).render(parts.title, buf);
        }
    }
    let below = Rect::new(
        parts.text.x,
        parts.title.bottom(),
        parts.text.width,
        parts.text.bottom().saturating_sub(parts.title.bottom()),
    );
    Paragraph::new(text_lines(view, parts.text.width)).render(below, buf);
}

/// The lines under the title: the tagline, the version, how many tabs
/// were restored and the recent captures; on the quit screen only the
/// question.
fn text_lines(view: &GreetingView, width: u16) -> Vec<Line<'static>> {
    let muted = Style::new().fg(theme::MUTED);
    if view.quit {
        let bold = Style::new().add_modifier(Modifier::BOLD);
        return vec![Line::default(), Line::styled(QUIT_QUESTION, bold)];
    }
    let restored = match view.restored {
        0 => "no tabs restored".to_string(),
        1 => "1 tab restored".to_string(),
        n => format!("{n} tabs restored"),
    };
    let mut lines = vec![
        Line::default(),
        Line::styled(TAGLINE, muted),
        Line::styled(format!("v{}", env!("CARGO_PKG_VERSION")), muted),
        Line::styled(restored, muted),
    ];
    if !view.recent.is_empty() {
        lines.push(Line::default());
        lines.push(Line::styled("recent", Style::new().fg(theme::HEADING)));
        for name in view.recent.iter().take(MAX_RECENT) {
            let shown: String = name
                .chars()
                .take(usize::from(width.saturating_sub(2)))
                .collect();
            lines.push(Line::styled(format!("  {shown}"), muted));
        }
    }
    lines
}

/// The title font's height in pixels: ascenders above the x-height and a
/// descender below it.
const FONT_HEIGHT: usize = 14;
/// The title font: the letters of `legwork`, drawn with one-pixel strokes
/// so that at braille resolution, two dots per pixel, they are two dots
/// thick. `#` is ink.
const FONT: [(char, [&str; FONT_HEIGHT]); 7] = [
    (
        'l',
        [
            "##", "##", "##", "##", "##", "##", "##", "##", "##", "##", ".#", "..", "..", "..",
        ],
    ),
    (
        'e',
        [
            "......", "......", "......", ".####.", "#....#", "#....#", "#....#", "######",
            "#.....", "#.....", ".#####", "......", "......", "......",
        ],
    ),
    (
        'g',
        [
            "......", "......", "......", ".#####", "#....#", "#....#", "#....#", "#....#",
            "#....#", ".#####", ".....#", ".....#", ".....#", ".####.",
        ],
    ),
    (
        'w',
        [
            ".......", ".......", ".......", "#.....#", "#.....#", "#..#..#", "#..#..#", "#..#..#",
            "#..#..#", "#.#.#.#", ".#...#.", ".......", ".......", ".......",
        ],
    ),
    (
        'o',
        [
            "......", "......", "......", ".####.", "#....#", "#....#", "#....#", "#....#",
            "#....#", "#....#", ".####.", "......", "......", "......",
        ],
    ),
    (
        'r',
        [
            ".....", ".....", ".....", "#.###", "##...", "#....", "#....", "#....", "#....",
            "#....", "#....", ".....", ".....", ".....",
        ],
    ),
    (
        'k',
        [
            "#....", "#....", "#....", "#...#", "#..#.", "#.#..", "#.#..", "##...", "#.#..",
            "#..#.", "#...#", ".....", ".....", ".....",
        ],
    ),
];
/// Font pixels between letters.
const LETTER_SPACING: usize = 1;
/// The glow of the title's ink before the shimmer and scanline.
const TITLE_GLOW: f32 = 0.7;
/// Frames between shimmer sweeps across the title: 3.5 seconds.
const SHIMMER_PERIOD: u64 = 70;
/// Half the shimmer band's width, in dots along the diagonal.
const SHIMMER_HALF_WIDTH: f32 = 5.0;
/// Glow the shimmer adds at its centre.
const SHIMMER_LIFT: f32 = 0.35;

/// The title's bitmap: rows of ink flags, and its width in font pixels.
fn title_bitmap() -> (usize, Vec<Vec<bool>>) {
    let mut rows = vec![Vec::new(); FONT_HEIGHT];
    for (i, letter) in TITLE.chars().enumerate() {
        let glyph = FONT.iter().find(|(c, _)| *c == letter).map(|(_, g)| g);
        let Some(glyph) = glyph else { continue };
        for (row, line) in rows.iter_mut().zip(glyph.iter()) {
            if i > 0 {
                row.extend(std::iter::repeat_n(false, LETTER_SPACING));
            }
            row.extend(line.chars().map(|c| c == '#'));
        }
    }
    (rows[0].len(), rows)
}

/// The title's dots at `scale`: its width and height in dots and the
/// ink flags row by row. Every font pixel covers `scale` by `scale` dots,
/// then the ink is thickened right and down so every stroke is at least
/// two dots wide and three tall, solid even where braille dots are small.
pub fn title_dots(scale: u16) -> (usize, usize, Vec<bool>) {
    let (width, bitmap) = title_bitmap();
    let scale = usize::from(scale.max(1));
    let extra_x = 2usize.saturating_sub(scale);
    let extra_y = 3usize.saturating_sub(scale);
    let w = width * scale + extra_x;
    let h = FONT_HEIGHT * scale + extra_y;
    let mut dots = vec![false; w * h];
    for (fy, row) in bitmap.iter().enumerate() {
        for (fx, &ink) in row.iter().enumerate() {
            if !ink {
                continue;
            }
            for y in fy * scale..(fy + 1) * scale + extra_y {
                for x in fx * scale..(fx + 1) * scale + extra_x {
                    dots[y * w + x] = true;
                }
            }
        }
    }
    (w, h, dots)
}

/// The title's size in cells at `scale`.
fn title_cells_size(scale: u16) -> (u16, u16) {
    let (w, h, _) = title_dots(scale);
    (w.div_ceil(2) as u16, h.div_ceil(4) as u16)
}

/// The title's braille cells at `scale` for `frame`, row by row: every
/// ink dot is lit, brightened by the shimmer's diagonal sweep and the
/// scanline, every other row dimmed.
pub fn title_cells(scale: u16, frame: u64) -> Vec<Option<DotCell>> {
    let (dots_w, dots_h, dots) = title_dots(scale);
    let (cols, rows) = (dots_w.div_ceil(2), dots_h.div_ceil(4));
    let sweep = (frame % SHIMMER_PERIOD) as f32 / SHIMMER_PERIOD as f32;
    let shimmer = sweep * (dots_w + dots_h) as f32 * 1.6 - 2.0 * SHIMMER_HALF_WIDTH;
    let scan = scan_row(frame, dots_h);
    let mut cells = vec![None; cols * rows];
    for y in 0..dots_h {
        for x in 0..dots_w {
            if !dots[y * dots_w + x] {
                continue;
            }
            let diagonal = (x + y) as f32;
            let shine = (1.0 - (diagonal - shimmer).abs() / SHIMMER_HALF_WIDTH).max(0.0);
            let band = (1.0 - (y as f32 - scan).abs() / SCAN_HALF_WIDTH).max(0.0);
            let dim = if (y / 4) % 2 == 1 { ROW_DIM } else { 1.0 };
            let glow = (TITLE_GLOW + SHIMMER_LIFT * shine + SCAN_LIFT * band) * dim;
            let cell = cells[(y / 4) * cols + x / 2].get_or_insert(DotCell {
                mask: 0,
                level: 0.0,
            });
            cell.mask |= BRAILLE_BITS[y % 4][x % 2];
            cell.level = cell.level.max(glow.min(1.0));
        }
    }
    cells
}

/// Milliseconds per animation frame: 20 frames a second.
const FRAME_MS: u128 = 50;
/// Frames the scanline takes to sweep down the skull once: 4 seconds.
const SCAN_PERIOD: u64 = 80;
/// Half the scanline band's height, in dot rows.
const SCAN_HALF_WIDTH: f32 = 3.0;
/// How much the scanline multiplies the glow at its centre.
const SCAN_BOOST: f32 = 0.7;
/// Glow added at the scanline's centre, so dark dots light up too.
const SCAN_LIFT: f32 = 0.12;
/// Every other cell row is dimmed to this share, like a CRT.
const ROW_DIM: f32 = 0.86;
/// Frames per glitch window: at most one glitch in each.
const GLITCH_WINDOW: u64 = 100;
/// Glitches fall in the first this many frames of their window, so two
/// are always at least this far apart.
const GLITCH_SPREAD: u64 = 50;
/// Mixed into the glitch hash, so its pattern is not the frame counter's.
const GLITCH_SEED: u64 = 0x05ee_d1e9_0c0d;
/// The 4x4 ordered-dither thresholds, in sixteenths.
const BAYER: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];
/// The braille bit for the dot in each row and column of a cell.
const BRAILLE_BITS: [[u8; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
/// The first braille pattern, with no dots.
const BRAILLE_BLANK: u32 = 0x2800;
/// The projector's glow glyph.
const GLOW_DOT: &str = ".";
/// Truecolor cyan from dim to a near-white core, as (level, RGB) stops.
const CYAN_STOPS: [(f32, (u8, u8, u8)); 4] = [
    (0.0, (0, 45, 55)),
    (0.5, (0, 175, 200)),
    (0.85, (90, 235, 250)),
    (1.0, (215, 255, 255)),
];

/// The animation frame after `elapsed` of the greeting.
pub fn frame_at(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis() / FRAME_MS).unwrap_or(u64::MAX)
}

/// A well-mixed hash of `x` (splitmix64).
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The glitch on `frame`, if any. Half the glitch windows have one, on a
/// frame picked by hashing the window, so glitches are rare, never closer
/// than [`GLITCH_SPREAD`] frames, and the same every time.
pub fn glitch_at(frame: u64) -> Option<Glitch> {
    let h = mix((frame / GLITCH_WINDOW) ^ GLITCH_SEED);
    if h & 1 == 0 || frame % GLITCH_WINDOW != (h >> 8) % GLITCH_SPREAD {
        return None;
    }
    let size = 1 + ((h >> 40) % 2) as i16;
    Some(Glitch {
        start: ((h >> 16) % 1000) as u16,
        rows: 2 + ((h >> 32) % 2) as u16,
        shift: if (h >> 48) & 1 == 0 { size } else { -size },
    })
}

/// The dot row the scanline's centre is on at `frame`, for a skull
/// `dot_rows` dots tall. It enters above the top and leaves below the
/// bottom once every [`SCAN_PERIOD`] frames.
pub fn scan_row(frame: u64, dot_rows: usize) -> f32 {
    let travel = dot_rows as f32 + 4.0 * SCAN_HALF_WIDTH;
    let progress = (frame % SCAN_PERIOD) as f32 / SCAN_PERIOD as f32;
    progress * travel - 2.0 * SCAN_HALF_WIDTH
}

/// The hologram glow of the skull turned by `angle`, per braille dot, in a
/// `width` by `height` dot image.
pub fn render_glow(mesh: &Mesh, angle: f32, width: usize, height: usize) -> SkullImage {
    let camera = skull_camera(mesh, width, height);
    let mut buffer = GBuffer::new(width, height);
    rasterize(mesh, view_rotation(angle), &camera, &mut buffer);
    SkullImage {
        width,
        height,
        pixels: shade_hologram(&buffer, &Hologram::default()),
    }
}

/// The skull's cells for `view`, `cols` by `rows` with the bottom
/// [`GLOW_ROWS`] empty: dithered dots, the scanline, the row dimming and
/// any glitch.
pub fn skull_cells(
    mesh: &Mesh,
    view: &GreetingView,
    cols: usize,
    rows: usize,
) -> Vec<Option<DotCell>> {
    let mut cells = vec![None; cols * rows];
    let skull_rows = rows.saturating_sub(GLOW_ROWS);
    if cols == 0 || skull_rows == 0 {
        return cells;
    }
    let image = render_glow(mesh, view.angle, cols * 2, skull_rows * 4);
    let scan = scan_row(view.frame, image.height);
    for cy in 0..skull_rows {
        let dim = if cy % 2 == 1 { ROW_DIM } else { 1.0 };
        for cx in 0..cols {
            let mut cell = DotCell {
                mask: 0,
                level: 0.0,
            };
            for (dy, bits) in BRAILLE_BITS.iter().enumerate() {
                let y = cy * 4 + dy;
                let band = (1.0 - (y as f32 - scan).abs() / SCAN_HALF_WIDTH).max(0.0);
                for (dx, bit) in bits.iter().enumerate() {
                    let x = cx * 2 + dx;
                    let Some(glow) = image.pixels[y * image.width + x] else {
                        continue;
                    };
                    let glow = (glow * (1.0 + SCAN_BOOST * band) + SCAN_LIFT * band) * dim;
                    let threshold = (f32::from(BAYER[y % 4][x % 4]) + 0.5) / 16.0;
                    if glow > threshold {
                        cell.mask |= bit;
                        cell.level = cell.level.max(glow.min(1.0));
                    }
                }
            }
            if cell.mask != 0 {
                cells[cy * cols + cx] = Some(cell);
            }
        }
    }
    if let Some(g) = glitch_at(view.frame) {
        let first = usize::from(g.start) * skull_rows / 1000;
        for cy in first..(first + usize::from(g.rows)).min(skull_rows) {
            let row = &mut cells[cy * cols..(cy + 1) * cols];
            let by = usize::from(g.shift.unsigned_abs()).min(cols);
            if g.shift > 0 {
                row.rotate_right(by);
                row[..by].fill(None);
            } else {
                row.rotate_left(by);
                row[cols - by..].fill(None);
            }
        }
    }
    cells
}

/// Paints the skull's dots and the projector glow under it into `area`.
fn paint(buf: &mut Buffer, area: Rect, cells: &[Option<DotCell>], view: &GreetingView) {
    paint_cells(buf, area, cells, usize::from(area.width), view);
    paint_glow(buf, area, view);
}

/// Paints braille `cells`, `cols` to a row, into `area`, clipped to it.
fn paint_cells(
    buf: &mut Buffer,
    area: Rect,
    cells: &[Option<DotCell>],
    cols: usize,
    view: &GreetingView,
) {
    for (i, cell) in cells.iter().enumerate() {
        let Some(cell) = cell else { continue };
        let (col, row) = ((i % cols) as u16, (i / cols) as u16);
        if col >= area.width || row >= area.height {
            continue;
        }
        let x = area.x + col;
        let y = area.y + row;
        let symbol = char::from_u32(BRAILLE_BLANK + u32::from(cell.mask)).unwrap_or(' ');
        buf[(x, y)]
            .set_char(symbol)
            .set_fg(holo_color(cell.level, view.truecolor))
            .set_bg(Color::Reset);
    }
}

/// The projector's glow: a dim ellipse of dots in the rows under the
/// skull, its far edge sparse and its near edge solid, fading outwards.
fn paint_glow(buf: &mut Buffer, area: Rect, view: &GreetingView) {
    let rows = usize::from(area.height);
    if rows < GLOW_ROWS {
        return;
    }
    let centre = f32::from(area.width) / 2.0;
    let half = f32::from(area.width) * 0.3;
    for (r, (reach, strength)) in [(0.75, 0.28), (1.0, 0.4)].into_iter().enumerate() {
        let y = area.y + (rows - GLOW_ROWS + r) as u16;
        for col in 0..area.width {
            let dx = (f32::from(col) + 0.5 - centre) / (half * reach);
            let sparse = r == 0 && col % 2 == 1;
            if dx.abs() > 1.0 || sparse {
                continue;
            }
            let level = strength * (1.0 - 0.6 * dx.abs());
            buf[(area.x + col, y)]
                .set_symbol(GLOW_DOT)
                .set_fg(holo_color(level, view.truecolor))
                .set_bg(Color::Reset);
        }
    }
}

/// The hologram colour for `level` from 0 to 1: the nearest step of
/// [`HOLO_RAMP`], or a smooth cyan with truecolor.
fn holo_color(level: f32, truecolor: bool) -> Color {
    let level = level.clamp(0.0, 1.0);
    if !truecolor {
        let step = (level * (HOLO_RAMP.len() - 1) as f32).round() as usize;
        return Color::Indexed(HOLO_RAMP[step.min(HOLO_RAMP.len() - 1)]);
    }
    let upper = CYAN_STOPS
        .iter()
        .position(|&(at, _)| at >= level)
        .unwrap_or(CYAN_STOPS.len() - 1)
        .max(1);
    let (a0, c0) = CYAN_STOPS[upper - 1];
    let (a1, c1) = CYAN_STOPS[upper];
    let t = ((level - a0) / (a1 - a0)).clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color::Rgb(mix(c0.0, c1.0), mix(c0.1, c1.1), mix(c0.2, c1.2))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The half block the old solid look drew with; never used now.
    const HALF_BLOCK: &str = "\u{2580}";

    /// A greeting with `restored` tabs at a three-quarter turn, on a frame
    /// with no glitch.
    fn view(restored: usize, truecolor: bool) -> GreetingView {
        GreetingView {
            restored,
            recent: vec!["ims-register.pcap".into(), "volte-call.pcapng".into()],
            angle: 0.4,
            frame: 7,
            truecolor,
            quit: false,
        }
    }

    /// Whether the two rectangles share any cell.
    fn overlap(a: Rect, b: Rect) -> bool {
        !a.intersection(b).is_empty()
    }

    /// The greeting `v` drawn into a `width` by `height` buffer.
    fn drawn(width: u16, height: u16, v: &GreetingView) -> Buffer {
        let area = Rect::new(0, 0, width, height);
        let mut buf = Buffer::empty(area);
        draw_view(&mut buf, area, skull::mesh(), v);
        buf
    }

    /// The buffer's symbols, one line per row.
    fn text_of(buf: &Buffer) -> String {
        let area = buf.area;
        (0..area.height)
            .map(|y| {
                (0..area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether `symbol` is a braille pattern.
    fn is_braille(symbol: &str) -> bool {
        symbol
            .chars()
            .next()
            .is_some_and(|c| ('\u{2800}'..='\u{28ff}').contains(&c))
    }

    /// The cells of the skull's rectangle in a `width` by `height` draw.
    fn skull_cells_of(buf: &Buffer) -> Vec<&ratatui::buffer::Cell> {
        let rect = layout(buf.area, skull::mesh(), 2).skull.unwrap();
        let mut cells = Vec::new();
        for y in rect.top()..rect.bottom() {
            for x in rect.left()..rect.right() {
                cells.push(&buf[(x, y)]);
            }
        }
        cells
    }

    /// The glow of the dot where `point` lands at angle 0.
    fn glow_at(image: &SkullImage, point: crate::render3d::math::Vec3) -> f32 {
        let cam = skull_camera(skull::mesh(), image.width, image.height);
        let p = cam.project(view_rotation(0.0).apply(skull::to_mesh(point)));
        image.pixels[p.y as usize * image.width + p.x as usize].unwrap_or(0.0)
    }

    /// Sum of the levels in cell row `row` of `cells`, `cols` wide.
    fn row_level(cells: &[Option<DotCell>], cols: usize, row: usize) -> f32 {
        cells[row * cols..(row + 1) * cols]
            .iter()
            .flatten()
            .map(|c| c.level * c.mask.count_ones() as f32)
            .sum()
    }

    #[test]
    fn one_turn_takes_ten_to_twelve_seconds_at_twenty_frames_a_second() {
        assert_eq!(angle_at(Duration::ZERO), 0.0);
        let turn = std::f32::consts::TAU;
        assert!(angle_at(Duration::from_secs(10)) < turn);
        assert!(angle_at(Duration::from_secs(12)) >= turn);
        assert_eq!(frame_at(Duration::from_secs(1)), 20);
    }

    #[test]
    fn the_far_side_shows_and_silhouettes_glow_brighter_than_the_forehead() {
        let image = render_glow(skull::mesh(), 0.0, 120, 144);
        let forehead = glow_at(&image, skull::FOREHEAD);
        assert!(forehead > 0.0);
        let row = 30;
        let silhouette = (0..image.width)
            .find_map(|x| image.pixels[row * image.width + x])
            .unwrap();
        assert!(
            silhouette > forehead,
            "edge {silhouette} vs forehead {forehead}"
        );
        for eye in skull::EYE_SOCKETS {
            let socket = glow_at(&image, eye);
            assert!(socket < forehead, "socket {socket} vs forehead {forehead}");
        }
        assert!(image.pixels[0].is_none(), "the corner is empty");
    }

    /// The cell, in a `cols` by `rows` skull, where `point` lands at
    /// angle 0.
    fn cell_of(point: crate::render3d::math::Vec3, cols: usize, rows: usize) -> (usize, usize) {
        let (w, h) = (cols * 2, (rows - GLOW_ROWS) * 4);
        let p = skull_camera(skull::mesh(), w, h)
            .project(view_rotation(0.0).apply(skull::to_mesh(point)));
        (p.x as usize / 2, p.y as usize / 4)
    }

    /// Mean lit dots per cell in the 3 by 3 cells around (`x`, `y`).
    fn density(cells: &[Option<DotCell>], cols: usize, (x, y): (usize, usize)) -> f32 {
        let mut dots = 0;
        for cy in y - 1..=y + 1 {
            for cx in x - 1..=x + 1 {
                dots += cells[cy * cols + cx].map_or(0, |c| c.mask.count_ones());
            }
        }
        dots as f32 / 9.0
    }

    #[test]
    fn the_orbits_read_as_holes_with_bright_rims() {
        let (cols, rows) = (70, 50);
        // Frame 0: the scanline is still above the skull, and no glitch.
        let v = GreetingView {
            restored: 0,
            recent: Vec::new(),
            angle: 0.0,
            frame: 0,
            truecolor: false,
            quit: false,
        };
        assert!(glitch_at(0).is_none());
        let cells = skull_cells(skull::mesh(), &v, cols, rows);
        let forehead_at = cell_of(skull::FOREHEAD, cols, rows);
        let forehead = density(&cells, cols, forehead_at);
        let forehead_level = cells[forehead_at.1 * cols + forehead_at.0].map_or(0.0, |c| c.level);
        assert!(forehead > 2.0, "forehead density {forehead}");
        for eye in skull::EYE_SOCKETS {
            let at = cell_of(eye, cols, rows);
            let inside = density(&cells, cols, at);
            assert!(
                inside < forehead * 0.25,
                "orbit {inside} vs forehead {forehead}"
            );
            let rim = (1..8)
                .filter_map(|up| cells[(at.1 - up) * cols + at.0])
                .map(|c| c.level)
                .fold(0.0, f32::max);
            assert!(
                rim > forehead_level,
                "rim {rim} vs forehead {forehead_level}"
            );
        }
    }

    /// The hit extent of `image`: first and last hit column and row.
    fn extent(image: &SkullImage) -> (usize, usize, usize, usize) {
        let (mut x0, mut x1, mut y0, mut y1) = (usize::MAX, 0, usize::MAX, 0);
        for (i, p) in image.pixels.iter().enumerate() {
            if p.is_some() {
                let (x, y) = (i % image.width, i / image.width);
                (x0, x1, y0, y1) = (x0.min(x), x1.max(x), y0.min(y), y1.max(y));
            }
        }
        (x0, x1, y0, y1)
    }

    /// The width of the hits in row `y` of `image`.
    fn row_width(image: &SkullImage, y: usize) -> usize {
        let row = &image.pixels[y * image.width..(y + 1) * image.width];
        let first = row.iter().position(Option::is_some).unwrap_or(0);
        let last = row.iter().rposition(Option::is_some).unwrap_or(0);
        last.saturating_sub(first)
    }

    #[test]
    fn the_skull_keeps_its_size_and_place_as_it_turns() {
        use std::f32::consts::PI;
        let (w, h) = (120, 160);
        let frames: Vec<SkullImage> = (0..12)
            .map(|i| render_glow(skull::mesh(), i as f32 * TAU / 12.0, w, h))
            .collect();
        let heights: Vec<f32> = frames
            .iter()
            .map(|f| {
                let (_, _, y0, y1) = extent(f);
                (y1 - y0) as f32
            })
            .collect();
        let (lo, hi) = heights
            .iter()
            .fold((f32::MAX, 0.0f32), |(a, b), &v| (a.min(v), b.max(v)));
        assert!(hi / lo <= 1.05, "heights {heights:?}");
        let centres: Vec<f32> = frames
            .iter()
            .map(|f| {
                let (x0, x1, _, _) = extent(f);
                (x0 + x1) as f32 / 2.0
            })
            .collect();
        let (lo, hi) = centres
            .iter()
            .fold((f32::MAX, 0.0f32), |(a, b), &v| (a.min(v), b.max(v)));
        assert!(hi - lo <= 2.0, "centres move more than a cell: {centres:?}");
        // The jaw's width at chin height, measured on the row where a point
        // on the spin axis at that height lands, the same in every view.
        let chin_height = crate::render3d::math::vec3(0.0, -8.0, 0.0);
        let cam = skull_camera(skull::mesh(), w, h);
        let chin = |f: &SkullImage, angle: f32| {
            let row = cam.project(view_rotation(angle).apply(chin_height)).y as usize;
            row_width(f, row)
        };
        let (a, b) = (chin(&frames[0], 0.0) as f32, chin(&frames[6], PI) as f32);
        assert!(
            (a - b).abs() / a.max(b) <= 0.08,
            "jaw {a} front vs {b} back"
        );
    }

    /// The surface point met marching out from the cranium's centre
    /// towards `target`, in model coordinates.
    fn surface_toward(target: crate::render3d::math::Vec3) -> crate::render3d::math::Vec3 {
        let from = skull::CRANIUM_CENTRE;
        let dir = (target - from).normalize();
        let mut t = 0.0;
        while skull::distance(from + dir * t) < 0.0 {
            t += 0.02;
        }
        from + dir * t
    }

    #[test]
    fn sutures_and_temporal_lines_are_darker_dotted_grooves() {
        use crate::render3d::math::Vec3;
        let (cols, rows) = (100, 64);
        let cam = skull_camera(skull::mesh(), cols * 2, (rows - GLOW_ROWS) * 4);
        for g in skull::suture_points() {
            // Turn the skull so the line faces the viewer.
            let out = g.point - skull::CRANIUM_CENTRE;
            let angle = (-out.x).atan2(out.z);
            let v = GreetingView {
                restored: 0,
                recent: Vec::new(),
                angle,
                frame: 0,
                truecolor: false,
                quit: false,
            };
            let cells = skull_cells(skull::mesh(), &v, cols, rows);
            let cell = |p: Vec3| {
                let q = cam.project(view_rotation(angle).apply(skull::to_mesh(p)));
                (q.x as usize / 2, q.y as usize / 4)
            };
            // Lit dots in the cells along the line through `p` in
            // direction `along`, a centimetre either way.
            let strip = |p: Vec3, along: Vec3| -> u32 {
                [-1.0, 0.0, 1.0]
                    .iter()
                    .map(|&k| {
                        let (x, y) = cell(surface_toward(p + along * k));
                        cells[y * cols + x].map_or(0, |c| c.mask.count_ones())
                    })
                    .sum()
            };
            let groove = strip(g.point, g.along);
            let beside = strip(g.point + g.across * 2.0, g.along)
                .min(strip(g.point - g.across * 2.0, g.along));
            assert!(
                (groove as f32) < beside as f32 * 0.75,
                "groove at {:?} has {groove} dots, the vault beside {beside}",
                g.point
            );
        }
    }

    #[test]
    fn front_teeth_show_as_bright_crowns_between_dark_gaps_at_120x40() {
        let mesh = skull::build_mesh(128);
        let parts = layout(Rect::new(0, 0, 120, 40), &mesh, 2);
        let rect = parts.skull.unwrap();
        let (w, h) = (
            usize::from(rect.width) * 2,
            (usize::from(rect.height) - GLOW_ROWS) * 4,
        );
        let image = render_glow(&mesh, 0.0, w, h);
        let cam = skull_camera(&mesh, w, h);
        let at = |p: crate::render3d::math::Vec3| {
            cam.project(view_rotation(0.0).apply(skull::to_mesh(p)))
        };
        let teeth = skull::upper_front_teeth();
        let row = at(teeth[0]).y as usize;
        let (x0, x1) = (at(teeth[4]).x as usize, at(teeth[5]).x as usize);
        // The brightest glow in each dot column across the crowns' height.
        let glow: Vec<f32> = (x0.min(x1)..=x0.max(x1))
            .map(|x| {
                (row - 2..=row + 2)
                    .map(|y| image.pixels[y * w + x].unwrap_or(0.0))
                    .fold(0.0, f32::max)
            })
            .collect();
        let mut gaps = 0;
        let mut in_gap = false;
        for i in 1..glow.len().saturating_sub(1) {
            let left = glow[i.saturating_sub(4)..i]
                .iter()
                .fold(0.0f32, |a, &b| a.max(b));
            let right = glow[i + 1..(i + 5).min(glow.len())]
                .iter()
                .fold(0.0f32, |a, &b| a.max(b));
            let dark = glow[i] < 0.6 * left.min(right);
            if dark && !in_gap {
                gaps += 1;
            }
            in_gap = dark;
        }
        assert!(
            gaps >= 4,
            "only {gaps} dark gaps across the front teeth: {glow:?}"
        );
    }

    #[test]
    fn title_strokes_are_two_dots_wide_and_three_tall() {
        for scale in [1, 2] {
            let (w, h, dots) = title_dots(scale);
            let ink = |x: usize, y: usize| dots[y * w + x];
            let mut runs = Vec::new();
            for y in 0..h {
                let mut run = 0;
                for x in 0..=w {
                    if x < w && ink(x, y) {
                        run += 1;
                    } else if run > 0 {
                        runs.push(run);
                        run = 0;
                    }
                }
            }
            assert!(runs.iter().all(|&r| r >= 2), "scale {scale}: thin row run");
            let mut runs = Vec::new();
            for x in 0..w {
                let mut run = 0;
                for y in 0..=h {
                    if y < h && ink(x, y) {
                        run += 1;
                    } else if run > 0 {
                        runs.push(run);
                        run = 0;
                    }
                }
            }
            assert!(
                runs.iter().all(|&r| r >= 3),
                "scale {scale}: thin column run"
            );
        }
    }

    #[test]
    fn frames_at_two_angles_differ() {
        let a = render_glow(skull::mesh(), 0.0, 40, 48);
        let b = render_glow(skull::mesh(), 1.0, 40, 48);
        assert_ne!(a.pixels, b.pixels);
    }

    #[test]
    fn the_skull_is_braille_dots_over_a_dot_glow_never_half_blocks() {
        let buf = drawn(120, 40, &view(2, false));
        assert!(!text_of(&buf).contains(HALF_BLOCK));
        let cells = skull_cells_of(&buf);
        let braille = cells.iter().filter(|c| is_braille(c.symbol())).count();
        assert!(braille > 200, "only {braille} braille cells");
        for c in &cells {
            let sym = c.symbol();
            assert!(is_braille(sym) || sym == " " || sym == ".", "{sym:?}");
        }
        assert!(cells.iter().any(|c| c.symbol() == "."), "no projector glow");
    }

    #[test]
    fn every_coloured_cell_is_on_the_cyan_ramp() {
        let buf = drawn(120, 40, &view(2, false));
        for c in skull_cells_of(&buf) {
            assert_eq!(c.bg, Color::Reset);
            if c.symbol() != " " {
                assert!(
                    matches!(c.fg, Color::Indexed(i) if HOLO_RAMP.contains(&i)),
                    "{:?} is not on the ramp",
                    c.fg
                );
            }
        }
        let buf = drawn(120, 40, &view(2, true));
        let rgb = skull_cells_of(&buf)
            .iter()
            .filter(|c| is_braille(c.symbol()))
            .all(|c| matches!(c.fg, Color::Rgb(..)));
        assert!(rgb, "truecolor shades are RGB");
    }

    #[test]
    fn the_scanline_moves_down_and_brightens_the_rows_it_passes() {
        let (cols, rows) = (60, 30);
        let at = |frame: u64| GreetingView {
            restored: 0,
            recent: Vec::new(),
            angle: 0.0,
            frame,
            truecolor: false,
            quit: false,
        };
        let (a, b) = (30, 50);
        assert!(glitch_at(a).is_none() && glitch_at(b).is_none());
        let dot_rows = (rows - GLOW_ROWS) * 4;
        let row_a = scan_row(a, dot_rows);
        let row_b = scan_row(b, dot_rows);
        assert!(row_b > row_a + 8.0, "{row_a} then {row_b}");
        let cell_row = (row_a / 4.0) as usize;
        let cells_a = skull_cells(skull::mesh(), &at(a), cols, rows);
        let cells_b = skull_cells(skull::mesh(), &at(b), cols, rows);
        assert!(row_level(&cells_a, cols, cell_row) > row_level(&cells_b, cols, cell_row));
    }

    #[test]
    fn glitches_are_rare_short_and_deterministic() {
        let glitches: Vec<u64> = (0..4000).filter(|&f| glitch_at(f).is_some()).collect();
        assert!(glitches.len() >= 10, "{} glitches", glitches.len());
        for pair in glitches.windows(2) {
            assert!(pair[1] - pair[0] >= 50, "glitches at {pair:?} too close");
        }
        for &f in &glitches {
            let g = glitch_at(f).unwrap();
            assert_eq!(Some(g), glitch_at(f));
            assert!((1..=2).contains(&g.shift.unsigned_abs()), "{g:?}");
        }
        let f = glitches[0];
        let v = GreetingView {
            restored: 0,
            recent: Vec::new(),
            angle: 0.3,
            frame: f,
            truecolor: false,
            quit: false,
        };
        let one = skull_cells(skull::mesh(), &v, 60, 30);
        assert_eq!(one, skull_cells(skull::mesh(), &v, 60, 30));
        let calm = GreetingView {
            frame: f + 1,
            ..v.clone()
        };
        assert!(glitch_at(f + 1).is_none());
        assert_ne!(one, skull_cells(skull::mesh(), &calm, 60, 30));
    }

    #[test]
    fn wide_screens_put_the_title_beside_and_narrow_ones_under() {
        let wide = layout(Rect::new(0, 0, 200, 50), skull::mesh(), 2);
        let skull_area = wide.skull.unwrap();
        assert!(wide.text.x >= skull_area.right(), "{wide:?}");
        let tall = layout(Rect::new(0, 0, 70, 90), skull::mesh(), 2);
        let skull_area = tall.skull.unwrap();
        assert!(tall.text.y >= skull_area.bottom(), "{tall:?}");
        assert!(skull_area.height > 25, "the skull is as big as fits");
    }

    #[test]
    fn the_title_grows_with_the_terminal_and_falls_back_to_plain_text() {
        let big = layout(Rect::new(0, 0, 200, 60), skull::mesh(), 2);
        let small = layout(Rect::new(0, 0, 80, 24), skull::mesh(), 2);
        let tiny = layout(Rect::new(0, 0, 38, 15), skull::mesh(), 2);
        assert_eq!(big.title_scale, Some(2));
        assert_eq!(small.title_scale, Some(1));
        assert_eq!(tiny.title_scale, None);
        assert!((6..=8).contains(&big.title.height), "{:?}", big.title);
        assert!(big.title.height > small.title.height);
        let text = text_of(&drawn(38, 15, &view(2, true)));
        assert!(text.contains("legwork"), "plain title: {text}");
    }

    #[test]
    fn the_title_is_braille_on_the_cyan_ramp() {
        let buf = drawn(120, 40, &view(2, false));
        let title = layout(buf.area, skull::mesh(), 2).title;
        let mut lit = 0;
        for y in title.top()..title.bottom() {
            for x in title.left()..title.right() {
                let c = &buf[(x, y)];
                if c.symbol() == " " {
                    continue;
                }
                assert!(is_braille(c.symbol()), "{:?} in the title", c.symbol());
                assert!(
                    matches!(c.fg, Color::Indexed(i) if HOLO_RAMP.contains(&i)),
                    "{:?}",
                    c.fg
                );
                lit += 1;
            }
        }
        assert!(lit > 40, "only {lit} title cells");
    }

    #[test]
    fn the_start_screen_is_framed_with_recents_and_no_overlap() {
        for (w, h) in [(80, 24), (120, 40), (200, 60)] {
            let buf = drawn(w, h, &view(2, false));
            let text = text_of(&buf);
            assert_eq!(buf[(0, 0)].symbol(), "\u{256d}", "{w}x{h} frame corner");
            assert_eq!(buf[(w - 1, h - 1)].symbol(), "\u{256f}", "{w}x{h}");
            for needle in [
                "2 tabs restored",
                TAGLINE,
                env!("CARGO_PKG_VERSION"),
                "ims-register.pcap",
                "volte-call.pcapng",
            ] {
                assert!(text.contains(needle), "{w}x{h} misses {needle}:\n{text}");
            }
            let parts = layout(buf.area, skull::mesh(), 2);
            let skull_area = parts.skull.expect("a skull");
            assert!(!overlap(skull_area, parts.text), "{w}x{h} {parts:?}");
            assert!(
                !text.contains("enter continue"),
                "the keys are in the app's bar"
            );
            let inner = Rect::new(1, 1, w - 2, h - 2);
            for r in [skull_area, parts.text] {
                assert_eq!(r.intersection(inner), r, "{w}x{h} {r:?} leaves the frame");
            }
            assert!(parts.text.contains(parts.title.as_position()));
        }
    }

    #[test]
    fn the_quit_view_asks_instead_of_listing() {
        let v = GreetingView {
            quit: true,
            ..view(2, false)
        };
        let text = text_of(&drawn(120, 40, &v));
        assert!(text.contains(QUIT_QUESTION), "{text}");
        for gone in [TAGLINE, "ims-register.pcap", "tabs restored"] {
            assert!(!text.contains(gone), "{gone} still shows:\n{text}");
        }
    }

    #[test]
    fn the_restored_count_reads_naturally() {
        let one = text_of(&drawn(120, 40, &view(1, true)));
        assert!(one.contains("1 tab restored"), "{one}");
        let none = text_of(&drawn(120, 40, &view(0, true)));
        assert!(none.contains("no tabs restored"), "{none}");
    }

    #[test]
    fn tiny_terminals_show_only_the_text_and_do_not_panic() {
        let buf = drawn(38, 15, &view(2, true));
        let text = text_of(&buf);
        assert!(text.contains("legwork"), "{text}");
        assert!(
            !buf.content().iter().any(|c| is_braille(c.symbol())),
            "{text}"
        );
        for (w, h) in [(0, 0), (1, 1), (5, 2), (12, 3), (40, 1), (40, 16)] {
            drawn(w, h, &view(2, false));
        }
    }
}
