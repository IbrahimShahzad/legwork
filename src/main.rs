//! Terminal entry point: raw mode, alternate screen, and the event loop.

use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use legwork::app::{Action, App};
use legwork::{clipboard, fzf, settings, skull, ui};

const FALLBACK_DATA_DIR: &str = "./.legwork";
/// Time between greeting frames: 20 frames a second.
const GREETING_FRAME: Duration = Duration::from_millis(50);

/// Puts the terminal back the way it was. Safe to call more than once.
fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
}

/// Restores the terminal when dropped, on normal exit, error or unwind.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
}

fn start_dir() -> Result<PathBuf> {
    let dir = std::env::current_dir().context("cannot read the current directory")?;
    std::path::absolute(&dir).context("cannot make the current directory absolute")
}

/// Sends text queued for the clipboard to the terminal, as `delivery` asks.
/// A write failure is shown in the status line.
fn flush_clipboard(app: &mut App, delivery: clipboard::Delivery) {
    let Some(text) = app.take_clipboard() else {
        return;
    };
    if let Err(e) = clipboard::write_osc52(&mut io::stdout(), &text, delivery) {
        app.set_error(format!("cannot copy: {e}"));
    }
}

/// Runs fzf on the real terminal: leaves raw mode and the alternate screen
/// so fzf can draw, then restores both and redraws from scratch.
struct TerminalFzf<'a> {
    terminal: &'a mut Terminal<CrosstermBackend<Stdout>>,
}

impl fzf::Handoff for TerminalFzf<'_> {
    fn leave_raw_mode(&mut self) -> io::Result<()> {
        disable_raw_mode()
    }

    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show)
    }

    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        execute!(io::stdout(), EnterAlternateScreen)
    }

    fn enter_raw_mode(&mut self) -> io::Result<()> {
        enable_raw_mode()
    }

    fn redraw(&mut self) -> io::Result<()> {
        self.terminal.clear()
    }
}

impl fzf::FzfRunner for TerminalFzf<'_> {
    /// Runs fzf with the terminal handed over; see [`fzf::hand_off`].
    fn run(&mut self, candidates: &[String]) -> io::Result<Vec<String>> {
        fzf::hand_off(self, || fzf::spawn(candidates))
    }
}

/// The event loop. The clipboard is flushed before each draw so a write
/// failure shows in the status line of the very next frame. While the
/// greeting or the quit screen shows, waiting for a key times out after one frame so the
/// skull keeps turning; otherwise the loop sleeps until an event.
fn run(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> Result<()> {
    let delivery = clipboard::detect_delivery();
    loop {
        flush_clipboard(app, delivery);
        terminal.draw(|frame| ui::draw(frame, app))?;
        let animating = app.animation_elapsed().is_some();
        if animating && !event::poll(GREETING_FRAME)? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => match app.handle_key(key) {
                Action::Quit => return Ok(()),
                Action::RunFzf(candidates) => {
                    app.run_fzf(&candidates, &mut TerminalFzf { terminal });
                }
                Action::Continue => {}
            },
            _ => {}
        }
    }
}

/// Copies settings from the old `sipflow` data directory when the new one is
/// missing. Returns a status message when the copy fails.
fn migrate_old_settings(new: &Path) -> Option<String> {
    let old = dirs::data_dir()?.join("sipflow");
    match settings::migrate_data_dir(&old, new) {
        Ok(_) => None,
        Err(e) => Some(format!("could not copy sipflow settings: {e}")),
    }
}

fn main() -> Result<()> {
    // The skull's mesh takes a moment to build; start it now so it is ready
    // by the first frame.
    std::thread::spawn(|| {
        skull::mesh();
    });
    let data_dir = settings::data_dir().unwrap_or_else(|| PathBuf::from(FALLBACK_DATA_DIR));
    let migration_status = migrate_old_settings(&data_dir);
    let mut app = App::new(data_dir, start_dir()?);
    app.fzf_available = fzf::installed();
    app.restore_tabs();
    app.show_greeting();
    if let Some(text) = migration_status {
        app.add_error(text);
    }

    install_panic_hook();
    enable_raw_mode().context("cannot enter raw mode")?;
    let _guard = TerminalGuard;
    execute!(io::stdout(), EnterAlternateScreen).context("cannot enter the alternate screen")?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    run(&mut terminal, &mut app)
}
