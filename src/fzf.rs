//! Handing the Open picker's candidate list to an external `fzf`.
//!
//! The App never touches the terminal: it asks for an fzf run with
//! [`crate::app::Action::RunFzf`], `main` leaves the alternate screen and
//! runs a [`FzfRunner`], and the lines fzf printed go back through
//! [`crate::app::App::run_fzf`]. Tests pass a fake runner.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// Name of the fzf executable looked up on `PATH`.
const FZF: &str = "fzf";

/// Lets fzf pick more than one line with tab.
const MULTI_FLAG: &str = "--multi";

/// fzf exit code when nothing matched the query (fzf man page, EXIT STATUS).
const EXIT_NO_MATCH: i32 = 1;

/// fzf exit code when the user aborted with esc or ctrl-c.
const EXIT_INTERRUPTED: i32 = 130;

/// Runs fzf on a list of candidates and returns the lines picked.
pub trait FzfRunner {
    /// Offers `candidates` and returns the picked ones; an empty list means
    /// nothing was picked.
    fn run(&mut self, candidates: &[String]) -> io::Result<Vec<String>>;
}

impl<F> FzfRunner for F
where
    F: FnMut(&[String]) -> io::Result<Vec<String>>,
{
    fn run(&mut self, candidates: &[String]) -> io::Result<Vec<String>> {
        self(candidates)
    }
}

/// Whether an `fzf` file is in one of the folders of `path_var` (a `PATH`
/// value).
pub fn on_path(path_var: Option<&OsStr>) -> bool {
    let Some(path_var) = path_var else {
        return false;
    };
    std::env::split_paths(path_var).any(|dir| is_file(&dir.join(FZF)))
}

/// Whether `fzf` is on this process's `PATH`.
pub fn installed() -> bool {
    on_path(std::env::var_os("PATH").as_deref())
}

/// Whether `path` is a regular file, following links.
fn is_file(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file())
}

/// The bytes written to fzf's standard input: one candidate per line.
pub fn input(candidates: &[String]) -> Vec<u8> {
    let mut text = candidates.join("\n");
    text.push('\n');
    text.into_bytes()
}

/// The lines fzf printed, without line endings or blank lines.
pub fn parse_output(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Runs `fzf --multi` with `candidates` on its standard input and returns
/// the lines it printed. fzf draws on the terminal itself, so the caller
/// must have left raw mode and the alternate screen. Exiting with no match
/// or an abort is an empty list, not an error.
pub fn spawn(candidates: &[String]) -> io::Result<Vec<String>> {
    let mut child = Command::new(FZF)
        .arg(MULTI_FLAG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no fzf stdin"))?;
    let data = input(candidates);
    let writer = std::thread::spawn(move || {
        // fzf may exit before reading everything; a broken pipe is fine.
        let _ = stdin.write_all(&data);
    });
    let output = child.wait_with_output()?;
    let _ = writer.join();
    match output.status.code() {
        Some(0) => Ok(parse_output(&output.stdout)),
        Some(EXIT_NO_MATCH | EXIT_INTERRUPTED) => Ok(Vec::new()),
        _ => Err(io::Error::other(format!(
            "fzf exited with {}",
            output.status
        ))),
    }
}

/// The terminal steps around an fzf run, so the order and the restore
/// can be tested without a real terminal.
pub trait Handoff {
    /// Leaves raw mode.
    fn leave_raw_mode(&mut self) -> io::Result<()>;
    /// Leaves the alternate screen and shows the cursor.
    fn leave_alternate_screen(&mut self) -> io::Result<()>;
    /// Enters the alternate screen again.
    fn enter_alternate_screen(&mut self) -> io::Result<()>;
    /// Enters raw mode again.
    fn enter_raw_mode(&mut self) -> io::Result<()>;
    /// Clears the screen so the next draw repaints everything.
    fn redraw(&mut self) -> io::Result<()>;
}

/// Hands the terminal to `run` and takes it back. Every restore step runs
/// whatever failed before it, so the app never continues on the main
/// screen or outside raw mode. When leaving fails, `run` is skipped and
/// that error is returned; otherwise `run`'s result is.
pub fn hand_off<H: Handoff>(
    term: &mut H,
    run: impl FnOnce() -> io::Result<Vec<String>>,
) -> io::Result<Vec<String>> {
    let left = term
        .leave_raw_mode()
        .and_then(|()| term.leave_alternate_screen());
    let result = left.and_then(|()| run());
    let _ = term.enter_alternate_screen();
    let _ = term.enter_raw_mode();
    let _ = term.redraw();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records the steps and fails the ones named in `fail`.
    #[derive(Default)]
    struct Recorder {
        steps: Vec<&'static str>,
        fail: Vec<&'static str>,
    }

    impl Recorder {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.steps.push(name);
            match self.fail.contains(&name) {
                true => Err(io::Error::other(name)),
                false => Ok(()),
            }
        }
    }

    impl Handoff for Recorder {
        fn leave_raw_mode(&mut self) -> io::Result<()> {
            self.step("leave raw")
        }
        fn leave_alternate_screen(&mut self) -> io::Result<()> {
            self.step("leave alt")
        }
        fn enter_alternate_screen(&mut self) -> io::Result<()> {
            self.step("enter alt")
        }
        fn enter_raw_mode(&mut self) -> io::Result<()> {
            self.step("enter raw")
        }
        fn redraw(&mut self) -> io::Result<()> {
            self.step("redraw")
        }
    }

    const ALL_STEPS: [&str; 5] = ["leave raw", "leave alt", "enter alt", "enter raw", "redraw"];

    #[test]
    fn hand_off_restores_in_order_and_returns_the_picks() {
        let mut term = Recorder::default();
        let picked = hand_off(&mut term, || Ok(vec!["a".to_string()])).unwrap();
        assert_eq!(picked, vec!["a".to_string()]);
        assert_eq!(term.steps, ALL_STEPS);
    }

    #[test]
    fn hand_off_restores_after_a_failed_run_or_restore_step() {
        let mut term = Recorder {
            fail: vec!["enter alt"],
            ..Recorder::default()
        };
        let err = hand_off(&mut term, || Err(io::Error::other("fzf"))).unwrap_err();
        assert_eq!(err.to_string(), "fzf");
        assert_eq!(term.steps, ALL_STEPS);
    }

    #[test]
    fn hand_off_skips_fzf_when_leaving_fails_but_still_restores() {
        let mut term = Recorder {
            fail: vec!["leave alt"],
            ..Recorder::default()
        };
        let mut ran = false;
        let err = hand_off(&mut term, || {
            ran = true;
            Ok(Vec::new())
        })
        .unwrap_err();
        assert!(!ran);
        assert_eq!(err.to_string(), "leave alt");
        assert_eq!(term.steps, ALL_STEPS);
    }

    #[test]
    fn on_path_finds_fzf_in_any_folder() {
        let empty = tempfile::tempdir().unwrap();
        let with = tempfile::tempdir().unwrap();
        std::fs::write(with.path().join("fzf"), b"").unwrap();
        let joined = std::env::join_paths([empty.path(), with.path()]).unwrap();
        assert!(on_path(Some(&joined)));
        let only_empty = std::env::join_paths([empty.path()]).unwrap();
        assert!(!on_path(Some(&only_empty)));
        assert!(!on_path(None));
    }

    #[test]
    fn a_folder_named_fzf_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("fzf")).unwrap();
        let joined = std::env::join_paths([dir.path()]).unwrap();
        assert!(!on_path(Some(&joined)));
    }

    #[test]
    fn input_is_one_candidate_per_line() {
        let lines = vec!["a.pcap".to_string(), "sub/b.pcapng".to_string()];
        assert_eq!(input(&lines), b"a.pcap\nsub/b.pcapng\n");
    }

    #[test]
    fn output_drops_line_endings_and_blank_lines() {
        assert_eq!(
            parse_output(b"a.pcap\r\nsub/b.pcap\n\n"),
            vec!["a.pcap".to_string(), "sub/b.pcap".to_string()]
        );
        assert!(parse_output(b"").is_empty());
    }

    #[test]
    fn closures_are_runners() {
        let mut runner = |c: &[String]| Ok(c.to_vec());
        let picked = FzfRunner::run(&mut runner, &["x".to_string()]).unwrap();
        assert_eq!(picked, vec!["x".to_string()]);
    }
}
