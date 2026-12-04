//! Times the greeting's skull and optionally writes frames to look at.
//!
//! `cargo run --release --example greeting_frames [DIR]` prints how long
//! the mesh takes to build and how long a 200x60 greeting frame takes to
//! draw. With `DIR`, it also writes a few views there: `.ans` files with
//! ANSI colors for `cat`, `.html` pages showing a 120x50 terminal in the
//! 256-color palette, and `.ppm` images of the solid shaded model.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use legwork::app::App;
use legwork::ui::greeting::{draw_view, render_skull, GreetingView};
use legwork::{skull, ui};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::Terminal;
use std::path::PathBuf;

/// The terminal size the frame budget is measured at.
const COLUMNS: u16 = 200;
/// Rows of the measured terminal.
const ROWS: u16 = 60;
/// Frames drawn for the timing, one full turn.
const TIMED_FRAMES: usize = 120;
/// Views written for inspection: name and angle in radians.
const VIEWS: [(&str, f32); 4] = [
    ("front", 0.0),
    ("three_quarter", 0.75),
    ("side", std::f32::consts::FRAC_PI_2),
    ("back", std::f32::consts::PI),
];
/// The frame the views are drawn on: the scanline is a third of the way
/// down the skull and there is no glitch.
const VIEW_FRAME: u64 = 30;
/// Columns of the terminal the `.html` views show.
const PREVIEW_COLUMNS: u16 = 120;
/// Rows of the terminal the `.html` views show.
const PREVIEW_ROWS: u16 = 50;

/// The SGR parameters selecting `c` as foreground (`ground` 38) or
/// background (48).
fn sgr(c: Color, ground: u8) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("{ground};2;{r};{g};{b}"),
        Color::Indexed(i) => format!("{ground};5;{i}"),
        _ => format!("{}", ground + 1),
    }
}

/// The buffer as text with ANSI color escapes, one line per row.
fn ansi(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            let _ = write!(
                out,
                "\u{1b}[0;{};{}m{}",
                sgr(cell.fg, 38),
                sgr(cell.bg, 48),
                cell.symbol()
            );
        }
        out.push_str("\u{1b}[0m\n");
    }
    out
}

/// Writes the skull's pixels at `angle` as a grey PPM image.
fn write_ppm(path: &Path, angle: f32, width: usize, height: usize) {
    let image = render_skull(skull::mesh(), angle, width, height);
    let mut bytes = format!("P6 {width} {height} 255\n").into_bytes();
    for p in &image.pixels {
        let v = p.map_or([24, 24, 32], |b| {
            let g = (b * 255.0).round() as u8;
            [g, g, g]
        });
        bytes.extend_from_slice(&v);
    }
    fs::write(path, bytes).expect("cannot write the image");
}

/// The CSS colour of `c`, or `None` for the terminal's default.
fn css(c: Color) -> Option<String> {
    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let (r, g, b) = match c {
        Color::Rgb(r, g, b) => (r, g, b),
        Color::Indexed(i) if i >= 232 => {
            let v = 8 + 10 * (i - 232);
            (v, v, v)
        }
        Color::Indexed(i) if i >= 16 => {
            let j = usize::from(i - 16);
            (LEVELS[j / 36], LEVELS[j / 6 % 6], LEVELS[j % 6])
        }
        _ => return None,
    };
    Some(format!("#{r:02x}{g:02x}{b:02x}"))
}

/// The buffer as an HTML page that looks like a terminal window: one
/// fixed-size cell per character on a dark background.
fn html(buf: &Buffer, title: &str) -> String {
    let mut out = format!(
        "<!doctype html><meta charset=utf-8><style>\
body{{margin:0;background:#1b1d1f}}\
.w{{display:inline-block;margin:12px;background:#0a0c0d;border:1px solid #333;border-radius:7px}}\
.t{{font:12px Menlo,monospace;color:#8a8f94;padding:5px 10px;border-bottom:1px solid #26292b}}\
.g{{padding:8px 10px}}.r{{height:16px;white-space:pre}}\
.r span{{display:inline-block;width:8px;height:16px;line-height:16px;\
font:13px Menlo,'Apple Braille',monospace;text-align:center;color:#c5c8c6}}\
</style><div class=w><div class=t>legwork - {title} - {}x{}</div><div class=g>",
        buf.area.width, buf.area.height
    );
    for y in 0..buf.area.height {
        out.push_str("<div class=r>");
        for x in 0..buf.area.width {
            let cell = &buf[(x, y)];
            let sym = match cell.symbol() {
                "<" => "&lt;",
                "&" => "&amp;",
                s => s,
            };
            let bold = cell.modifier.contains(ratatui::style::Modifier::BOLD);
            let mut style = css(cell.fg)
                .map(|c| format!("color:{c};"))
                .unwrap_or_default();
            if bold {
                style.push_str("font-weight:bold;");
            }
            let _ = write!(out, "<span style=\"{style}\">{sym}</span>");
        }
        out.push_str("</div>");
    }
    out.push_str("</div></div>");
    out
}

/// Draws one greeting frame at `angle` into a fresh `width` by `height`
/// buffer.
fn frame_sized(angle: f32, truecolor: bool, width: u16, height: u16) -> Buffer {
    let area = Rect::new(0, 0, width, height);
    let mut buf = Buffer::empty(area);
    let view = GreetingView {
        restored: 2,
        recent: sample_recent(),
        angle,
        frame: VIEW_FRAME,
        truecolor,
        quit: false,
    };
    draw_view(&mut buf, area, skull::mesh(), &view);
    buf
}

/// Recent capture names for the previews.
fn sample_recent() -> Vec<String> {
    [
        "ims-register.pcap",
        "volte-mo-call.pcapng",
        "ro-ccr-update.pcap",
    ]
    .map(String::from)
    .to_vec()
}

/// Draws one greeting frame at `angle` at the measured size.
fn frame(angle: f32, truecolor: bool) -> Buffer {
    frame_sized(angle, truecolor, COLUMNS, ROWS)
}

/// The whole app as it starts, greeting and bars, in a `width` by
/// `height` terminal, with settings kept in a folder under `dir`; with
/// `quit`, the quit screen instead.
fn whole_app(dir: &Path, width: u16, height: u16, quit: bool) -> Buffer {
    let data = dir.join("appdata");
    let mut app = App::new(data, dir.to_path_buf());
    app.recent = sample_recent().into_iter().map(PathBuf::from).collect();
    app.show_greeting();
    if quit {
        app.handle_key(crossterm::event::KeyEvent::from(
            crossterm::event::KeyCode::Enter,
        ));
        app.handle_key(crossterm::event::KeyEvent::from(
            crossterm::event::KeyCode::Esc,
        ));
    }
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal.draw(|f| ui::draw(f, &app)).expect("draw");
    terminal.backend().buffer().clone()
}

/// Prints the timings and, given a folder, writes the frames.
fn main() {
    let started = Instant::now();
    let mesh = skull::mesh();
    let build = started.elapsed();
    println!(
        "mesh: {} grid points tall, {} vertices, {} triangles, built in {:.1} ms",
        skull::MESH_POINTS,
        mesh.positions.len(),
        mesh.triangles.len(),
        build.as_secs_f64() * 1000.0
    );

    let mut times = Vec::with_capacity(TIMED_FRAMES);
    for i in 0..TIMED_FRAMES {
        let angle = i as f32 / TIMED_FRAMES as f32 * std::f32::consts::TAU;
        let t = Instant::now();
        let view = GreetingView {
            restored: 2,
            recent: sample_recent(),
            angle,
            frame: i as u64,
            truecolor: true,
            quit: false,
        };
        let area = Rect::new(0, 0, COLUMNS, ROWS);
        let mut buf = Buffer::empty(area);
        draw_view(&mut buf, area, skull::mesh(), &view);
        std::hint::black_box(buf);
        times.push(t.elapsed());
    }
    let total: Duration = times.iter().sum();
    let worst = times.iter().max().copied().unwrap_or_default();
    println!(
        "frame at {COLUMNS}x{ROWS}: mean {:.2} ms, worst {:.2} ms over {TIMED_FRAMES} frames",
        total.as_secs_f64() * 1000.0 / TIMED_FRAMES as f64,
        worst.as_secs_f64() * 1000.0
    );

    let Some(dir) = std::env::args().nth(1) else {
        return;
    };
    let dir = Path::new(&dir);
    fs::create_dir_all(dir).expect("cannot create the output folder");
    for (name, angle) in VIEWS {
        fs::write(dir.join(format!("{name}.ans")), ansi(&frame(angle, true))).expect("write");
        fs::write(
            dir.join(format!("{name}_256.ans")),
            ansi(&frame(angle, false)),
        )
        .expect("write");
        let preview = frame_sized(angle, false, PREVIEW_COLUMNS, PREVIEW_ROWS);
        fs::write(dir.join(format!("B_{name}.html")), html(&preview, name)).expect("write");
        write_ppm(&dir.join(format!("{name}_large.ppm")), angle, 400, 480);
    }
    for (w, h) in [(120, 40), (200, 60)] {
        let buf = whole_app(dir, w, h, false);
        let name = format!("B_app_{w}x{h}.html");
        fs::write(dir.join(name), html(&buf, &format!("app {w}x{h}"))).expect("write");
    }
    let buf = whole_app(dir, 120, 40, true);
    fs::write(dir.join("B_quit_120x40.html"), html(&buf, "quit 120x40")).expect("write");
    println!("frames written to {}", dir.display());
}
