//! Copying text to the system clipboard through the OSC 52 terminal escape.
//!
//! Inside tmux the escape can reach the outer terminal two ways. When tmux's
//! `allow-passthrough` option is on, the escape is wrapped in a tmux
//! passthrough sequence and tmux hands it to the outer terminal unchanged.
//! When the option is off, tmux drops passthrough sequences, so the plain
//! escape is sent instead and tmux's own `set-clipboard` option forwards it.
//! The option is read once at start with `tmux show -gv allow-passthrough`.

use std::io::{self, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use thiserror::Error;

/// Largest text, in bytes, that one copy may carry. Terminals commonly drop
/// longer OSC 52 payloads.
pub const MAX_COPY_BYTES: usize = 100_000;

/// Why a copy could not be turned into an escape sequence.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClipboardError {
    /// The text is longer than [`MAX_COPY_BYTES`].
    #[error("too large to copy: {len} bytes, the limit is {max}")]
    TooLarge {
        /// Size of the text in bytes.
        len: usize,
        /// The limit, [`MAX_COPY_BYTES`].
        max: usize,
    },
}

/// How the clipboard escape is sent to the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The plain OSC 52 escape: outside tmux, or inside tmux with
    /// passthrough off, where tmux's `set-clipboard` option forwards it.
    Plain,
    /// The escape wrapped in a tmux passthrough with every ESC doubled.
    TmuxPassthrough,
}

/// Builds the OSC 52 sequence that sets the clipboard to `text`, wrapped as
/// `delivery` asks.
pub fn osc52(text: &str, delivery: Delivery) -> Result<String, ClipboardError> {
    if text.len() > MAX_COPY_BYTES {
        return Err(ClipboardError::TooLarge {
            len: text.len(),
            max: MAX_COPY_BYTES,
        });
    }
    let sequence = format!("\x1b]52;c;{}\x07", STANDARD.encode(text));
    if delivery == Delivery::Plain {
        return Ok(sequence);
    }
    Ok(format!(
        "\x1bPtmux;{}\x1b\\",
        sequence.replace('\x1b', "\x1b\x1b")
    ))
}

/// True when the process runs inside tmux.
pub fn running_in_tmux() -> bool {
    std::env::var_os("TMUX").is_some()
}

/// True when the output of `tmux show -gv allow-passthrough` says
/// passthrough is allowed (`on` or `all`).
pub fn passthrough_allowed(option_value: &str) -> bool {
    matches!(option_value.trim(), "on" | "all")
}

/// Picks the delivery from whether tmux is running and the value of its
/// `allow-passthrough` option (None when it could not be read).
pub fn delivery_for(in_tmux: bool, allow_passthrough: Option<&str>) -> Delivery {
    if !in_tmux {
        return Delivery::Plain;
    }
    match allow_passthrough {
        Some(value) if passthrough_allowed(value) => Delivery::TmuxPassthrough,
        _ => Delivery::Plain,
    }
}

/// Reads tmux's `allow-passthrough` option, or None when tmux cannot be run
/// or reports a failure.
fn read_allow_passthrough() -> Option<String> {
    let output = std::process::Command::new("tmux")
        .args(["show", "-gv", "allow-passthrough"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Decides once, at start, how clipboard escapes are sent. Runs tmux only
/// when the process is inside tmux.
pub fn detect_delivery() -> Delivery {
    if !running_in_tmux() {
        return Delivery::Plain;
    }
    delivery_for(true, read_allow_passthrough().as_deref())
}

/// Writes the clipboard sequence for `text` to `out`, sent as `delivery`
/// asks, and flushes it.
pub fn write_osc52(out: &mut impl Write, text: &str, delivery: Delivery) -> io::Result<()> {
    let sequence =
        osc52(text, delivery).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    out.write_all(sequence.as_bytes())?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{App, StatusKind};

    fn app() -> App {
        let dir = tempfile::tempdir().unwrap();
        App::new(dir.path().to_path_buf(), dir.path().to_path_buf())
    }

    #[test]
    fn plain_sequence() {
        assert_eq!(
            osc52("hello", Delivery::Plain).unwrap(),
            "\x1b]52;c;aGVsbG8=\x07"
        );
    }

    #[test]
    fn tmux_sequence_wraps_and_doubles_escape() {
        assert_eq!(
            osc52("hello", Delivery::TmuxPassthrough).unwrap(),
            "\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\"
        );
    }

    #[test]
    fn multibyte_utf8_is_encoded_as_bytes() {
        assert_eq!(
            osc52("héé", Delivery::Plain).unwrap(),
            "\x1b]52;c;aMOpw6k=\x07"
        );
    }

    #[test]
    fn over_limit_is_an_error() {
        let text = "a".repeat(MAX_COPY_BYTES + 1);
        assert!(matches!(
            osc52(&text, Delivery::Plain),
            Err(ClipboardError::TooLarge { .. })
        ));
        assert!(osc52(&"a".repeat(MAX_COPY_BYTES), Delivery::Plain).is_ok());
    }

    #[test]
    fn passthrough_values() {
        assert!(passthrough_allowed("on\n"));
        assert!(passthrough_allowed("all\n"));
        assert!(!passthrough_allowed("off\n"));
        assert!(!passthrough_allowed(""));
    }

    #[test]
    fn delivery_outside_tmux_is_plain() {
        assert_eq!(delivery_for(false, Some("on")), Delivery::Plain);
    }

    #[test]
    fn delivery_in_tmux_follows_allow_passthrough() {
        assert_eq!(delivery_for(true, Some("on\n")), Delivery::TmuxPassthrough);
        assert_eq!(delivery_for(true, Some("all")), Delivery::TmuxPassthrough);
        assert_eq!(delivery_for(true, Some("off\n")), Delivery::Plain);
        assert_eq!(delivery_for(true, None), Delivery::Plain);
    }

    #[test]
    fn write_sends_plain_sequence_when_passthrough_is_off() {
        let mut out = Vec::new();
        write_osc52(&mut out, "hello", delivery_for(true, Some("off"))).unwrap();
        assert_eq!(out, b"\x1b]52;c;aGVsbG8=\x07");
    }

    #[test]
    fn copy_sets_pending_and_info_status() {
        let mut app = app();
        app.copy("message", "héé".to_string());
        assert_eq!(app.take_clipboard().as_deref(), Some("héé"));
        let status = app.status.unwrap();
        assert_eq!(status.text, "copied message (3 characters)");
        assert_eq!(status.kind, StatusKind::Info);
    }

    #[test]
    fn copy_over_limit_shows_red_status_and_nothing_pending() {
        let mut app = app();
        app.copy("message", "a".repeat(MAX_COPY_BYTES + 1));
        assert_eq!(app.take_clipboard(), None);
        assert_eq!(app.status.unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn take_clipboard_drains() {
        let mut app = app();
        app.copy("message", "x".to_string());
        assert!(app.take_clipboard().is_some());
        assert!(app.take_clipboard().is_none());
    }
}
