//! Terminal entry point: raw mode, alternate screen, and the event loop.

use std::ffi::OsString;
use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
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
/// Exit status for a path that cannot be used.
const EXIT_BAD_PATH: u8 = 1;
/// Exit status for a command line that cannot be understood.
const EXIT_USAGE: u8 = 2;
const USAGE: &str = "\
Usage: legwork [PATH]

PATH is a capture file or a folder to start in.

Options:
  -h, --help     show this help
  -V, --version  show the version";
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

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// Start the interface, optionally at a path.
    Run(Option<PathBuf>),
    Version,
    Help,
    /// The command line is wrong; the text says why.
    Invalid(String),
}

/// Reads the arguments after the program name. `--help` and `--version`
/// win at once, an unknown option or a second path is invalid, and
/// everything after `--` is a path.
fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Command {
    let mut path: Option<PathBuf> = None;
    let mut only_paths = false;
    for arg in args {
        let text = arg.to_string_lossy();
        if !only_paths && text == "--" {
            only_paths = true;
            continue;
        }
        if !only_paths && text.starts_with('-') && text != "-" {
            match text.as_ref() {
                "-h" | "--help" => return Command::Help,
                "-V" | "--version" => return Command::Version,
                _ => return Command::Invalid(format!("unknown option: {text}")),
            }
        }
        if path.is_some() {
            return Command::Invalid("only one path is accepted".to_string());
        }
        path = Some(PathBuf::from(arg));
    }
    Command::Run(path)
}

/// Where to start: the folder to browse, and a capture to open when the
/// path named a file.
#[derive(Debug, PartialEq, Eq)]
struct Start {
    dir: PathBuf,
    capture: Option<PathBuf>,
}

/// Turns the path argument into a [`Start`]. A missing path is an error.
/// With no path the current directory is used.
fn resolve_start(path: Option<PathBuf>) -> Result<Start> {
    let Some(path) = path else {
        return Ok(Start {
            dir: current_dir()?,
            capture: None,
        });
    };
    let full = std::path::absolute(&path)
        .with_context(|| format!("cannot make {} absolute", path.display()))?;
    let meta =
        std::fs::metadata(&full).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.is_dir() {
        return Ok(Start {
            dir: full,
            capture: None,
        });
    }
    let dir = full.parent().map(Path::to_path_buf).unwrap_or_default();
    Ok(Start {
        dir,
        capture: Some(full),
    })
}

/// The current directory, as an absolute path.
fn current_dir() -> Result<PathBuf> {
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

/// Parses the command line and prints what is asked for before the terminal
/// is touched. Returns the start, or the exit code when the program should
/// end here.
fn start_from_args() -> Result<Start, ExitCode> {
    match parse_args(std::env::args_os().skip(1)) {
        Command::Version => {
            println!("legwork {}", env!("CARGO_PKG_VERSION"));
            Err(ExitCode::SUCCESS)
        }
        Command::Help => {
            println!("{USAGE}");
            Err(ExitCode::SUCCESS)
        }
        Command::Invalid(why) => {
            eprintln!("legwork: {why}\n\n{USAGE}");
            Err(ExitCode::from(EXIT_USAGE))
        }
        Command::Run(path) => resolve_start(path).map_err(|e| {
            eprintln!("legwork: {e:#}");
            ExitCode::from(EXIT_BAD_PATH)
        }),
    }
}

fn main() -> Result<ExitCode> {
    let start = match start_from_args() {
        Ok(start) => start,
        Err(code) => return Ok(code),
    };
    // The skull's mesh takes a moment to build; start it now so it is ready
    // by the first frame.
    std::thread::spawn(|| {
        skull::mesh();
    });
    let data_dir = settings::data_dir().unwrap_or_else(|| PathBuf::from(FALLBACK_DATA_DIR));
    let migration_status = migrate_old_settings(&data_dir);
    let mut app = App::new(data_dir, start.dir);
    app.fzf_available = fzf::installed();
    app.restore_tabs();
    // A capture named on the command line skips the greeting: the user
    // asked for that capture.
    match &start.capture {
        Some(capture) => app.open_at_start(capture),
        None => app.show_greeting(),
    }
    if let Some(text) = migration_status {
        app.add_error(text);
    }

    install_panic_hook();
    enable_raw_mode().context("cannot enter raw mode")?;
    let _guard = TerminalGuard;
    execute!(io::stdout(), EnterAlternateScreen).context("cannot enter the alternate screen")?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    run(&mut terminal, &mut app)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Command {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_run_in_the_current_directory() {
        assert_eq!(parse(&[]), Command::Run(None));
    }

    #[test]
    fn one_path_runs_there() {
        assert_eq!(
            parse(&["call.pcap"]),
            Command::Run(Some(PathBuf::from("call.pcap")))
        );
    }

    #[test]
    fn version_flags_ask_for_the_version() {
        assert_eq!(parse(&["-V"]), Command::Version);
        assert_eq!(parse(&["--version"]), Command::Version);
    }

    #[test]
    fn help_flags_ask_for_help() {
        assert_eq!(parse(&["-h"]), Command::Help);
        assert_eq!(parse(&["--help"]), Command::Help);
    }

    #[test]
    fn an_unknown_option_is_invalid() {
        let Command::Invalid(why) = parse(&["--bogus"]) else {
            panic!("expected invalid");
        };
        assert!(why.contains("--bogus"), "{why}");
        assert!(matches!(parse(&["-x", "a.pcap"]), Command::Invalid(_)));
    }

    #[test]
    fn two_paths_are_invalid() {
        assert!(matches!(parse(&["a.pcap", "b.pcap"]), Command::Invalid(_)));
    }

    #[test]
    fn help_wins_over_a_later_bad_argument() {
        assert_eq!(parse(&["--help", "a", "b"]), Command::Help);
    }

    #[test]
    fn after_a_double_dash_a_dash_name_is_a_path() {
        assert_eq!(
            parse(&["--", "-odd.pcap"]),
            Command::Run(Some(PathBuf::from("-odd.pcap")))
        );
    }

    #[test]
    fn a_lone_dash_is_a_path() {
        assert_eq!(parse(&["-"]), Command::Run(Some(PathBuf::from("-"))));
    }

    #[test]
    fn a_file_starts_in_its_folder_and_opens() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("call.pcap");
        std::fs::write(&file, b"x").unwrap();
        let start = resolve_start(Some(file.clone())).unwrap();
        assert_eq!(start.dir, dir.path());
        assert_eq!(start.capture, Some(file));
    }

    #[test]
    fn a_folder_starts_there_and_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let start = resolve_start(Some(dir.path().to_path_buf())).unwrap();
        assert_eq!(start.dir, dir.path());
        assert_eq!(start.capture, None);
    }

    #[test]
    fn a_missing_path_is_an_error_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.pcap");
        let err = resolve_start(Some(missing)).unwrap_err();
        assert!(format!("{err:#}").contains("nope.pcap"), "{err:#}");
    }

    #[test]
    fn no_path_starts_in_the_current_directory_without_a_capture() {
        let start = resolve_start(None).unwrap();
        assert!(start.dir.is_absolute());
        assert_eq!(start.capture, None);
    }
}
