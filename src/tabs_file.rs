//! The saved tabs: what `tabs.json` in the data directory holds, so the
//! next start can open the same tabs again.
//!
//! A tab is saved by its capture files (paths and hashes), how they were
//! merged and the view it showed, never by decoded data. Restoring opens
//! the captures again and finds the cursor by call key and message
//! fingerprint, so a tab is only restored while its files are unchanged.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::calls::capture_hash;
use crate::filter::ComponentFilter;
use crate::merge::MergeOptions;
use crate::settings::{write_atomic, DecodeSettings};

/// Name of the file inside the data directory.
pub const TABS_FILE: &str = "tabs.json";

/// Why the tabs file could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum TabsFileError {
    /// The file or its folder could not be read or written.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The file is not valid tabs JSON.
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

/// The screen a saved tab returns to. The Diff is not saved: it comes back
/// as the Flow of its A side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedScreen {
    /// The Call List, cursor on `call_key`.
    #[default]
    CallList,
    /// The Call Flow of the call holding `call_key`.
    Flow,
    /// The Message screen of the flow message at the cursor.
    Message,
}

/// One saved tab.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedTab {
    /// Absolute paths of the capture files.
    pub paths: Vec<PathBuf>,
    /// SHA-256 hex of each file when the tab was saved, in `paths` order.
    pub hashes: Vec<String>,
    /// How several captures were merged, including the names they were
    /// captured on.
    pub merge: MergeOptions,
    /// Hash of the decode-relevant settings (see [`decode_fingerprint`]).
    /// A restore decodes with the settings in force at start and tells when
    /// they differ in a way that changes decoding. No names, hosts or
    /// folders are saved.
    pub decode: Option<String>,
    /// The screen to return to.
    pub screen: SavedScreen,
    /// First key of the call under the cursor (Call List) or open (Flow,
    /// Message).
    pub call_key: Option<String>,
    /// Fingerprint of the message the Flow or Message cursor was on.
    pub fingerprint: Option<String>,
    /// Call List filter text.
    pub filter: String,
    /// The Call Flow components filter.
    pub components: ComponentFilter,
    /// Whether the message pane was shown.
    pub show_raw: bool,
    /// Whether the ladder had one lane per port.
    pub lanes_per_port: bool,
}

impl Default for SavedTab {
    /// A tab with no files, on the Call List, with the pane shown.
    fn default() -> SavedTab {
        SavedTab {
            paths: Vec::new(),
            hashes: Vec::new(),
            merge: MergeOptions::default(),
            decode: None,
            screen: SavedScreen::CallList,
            call_key: None,
            fingerprint: None,
            filter: String::new(),
            components: ComponentFilter::default(),
            show_raw: true,
            lanes_per_port: false,
        }
    }
}

/// Every saved tab and which one was active.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TabsFile {
    /// Index into `tabs` of the active tab.
    pub active: usize,
    /// The tabs in strip order.
    pub tabs: Vec<SavedTab>,
}

/// The tabs file as read: each tab is kept as raw JSON so one tab that
/// does not parse (an unknown screen, say) skips only that tab. The raw
/// entry can then be written back unchanged.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct RawTabs {
    /// Index of the active tab among `tabs`.
    pub active: usize,
    /// The tabs, unparsed.
    pub tabs: Vec<serde_json::Value>,
}

/// Parses one raw tab entry.
pub fn parse_tab(raw: &serde_json::Value) -> Result<SavedTab, TabsFileError> {
    Ok(SavedTab::deserialize(raw)?)
}

/// Hash of the settings that change how captures decode: the SIP and
/// Diameter ports and protocol detection. Names, the message filter and
/// folders are left out, so nothing private reaches `tabs.json`.
pub fn decode_fingerprint(settings: &DecodeSettings) -> String {
    let text = format!(
        "{:?}|{:?}|{}",
        settings.sip_ports, settings.diameter_ports, settings.detect
    );
    capture_hash(text.as_bytes())
}

/// Reads the tabs file at `path`; a missing file is `None`.
pub fn load(path: &Path) -> Result<Option<RawTabs>, TabsFileError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Writes `file` to `path` atomically (see [`write_atomic`]), followed by
/// the raw entries in `kept`: tabs of an earlier run that could not be
/// restored, preserved unchanged.
pub fn save(path: &Path, file: &TabsFile, kept: &[serde_json::Value]) -> Result<(), TabsFileError> {
    let mut tabs = file
        .tabs
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()?;
    tabs.extend(kept.iter().cloned());
    let out = serde_json::json!({ "active": file.active, "tabs": tabs });
    write_atomic(path, &serde_json::to_vec_pretty(&out)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two tabs: a plain one with a filter and a merged one on the Message
    /// screen with every option off its default.
    fn sample() -> TabsFile {
        TabsFile {
            active: 1,
            tabs: vec![
                SavedTab {
                    paths: vec![PathBuf::from("/c/a.pcap")],
                    hashes: vec!["aa".to_string()],
                    filter: "invite".to_string(),
                    ..SavedTab::default()
                },
                SavedTab {
                    paths: vec![PathBuf::from("/c/a.pcap"), PathBuf::from("/c/b.pcap")],
                    hashes: vec!["aa".to_string(), "bb".to_string()],
                    merge: MergeOptions {
                        captured_on: vec!["x".to_string(), "y".to_string()],
                        ..MergeOptions::default()
                    },
                    screen: SavedScreen::Message,
                    call_key: Some("sip:a@h".to_string()),
                    fingerprint: Some("ff#2".to_string()),
                    show_raw: false,
                    lanes_per_port: true,
                    ..SavedTab::default()
                },
            ],
        }
    }

    #[test]
    fn a_saved_file_loads_back_equal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TABS_FILE);
        save(&path, &sample(), &[]).unwrap();
        let raw = load(&path).unwrap().unwrap();
        assert_eq!(raw.active, 1);
        let tabs: Vec<SavedTab> = raw.tabs.iter().map(|t| parse_tab(t).unwrap()).collect();
        assert_eq!(tabs, sample().tabs);
    }

    #[test]
    fn kept_entries_are_written_back_unchanged_after_the_live_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TABS_FILE);
        let kept = serde_json::json!({"paths": ["/gone"], "screen": "future_screen"});
        save(&path, &sample(), std::slice::from_ref(&kept)).unwrap();
        let raw = load(&path).unwrap().unwrap();
        assert_eq!(raw.tabs.len(), 3);
        assert_eq!(raw.tabs[2], kept);
        assert!(parse_tab(&raw.tabs[2]).is_err());
        assert!(parse_tab(&raw.tabs[0]).is_ok());
    }

    #[test]
    fn the_decode_fingerprint_follows_ports_and_ignores_names() {
        let base = DecodeSettings::default();
        let mut named = base.clone();
        named
            .hosts
            .insert("10.0.0.1".parse().unwrap(), "ingress".to_string());
        named.export_dir = Some(PathBuf::from("/x"));
        assert_eq!(decode_fingerprint(&base), decode_fingerprint(&named));
        let mut ported = base.clone();
        ported.sip_ports.insert(9999);
        assert_ne!(decode_fingerprint(&base), decode_fingerprint(&ported));
    }

    #[test]
    fn a_missing_file_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&dir.path().join(TABS_FILE)).unwrap().is_none());
    }

    #[test]
    fn a_corrupt_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TABS_FILE);
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(matches!(load(&path), Err(TabsFileError::Json(_))));
    }

    #[test]
    fn missing_fields_take_their_defaults() {
        let file: TabsFile = serde_json::from_str(r#"{"tabs":[{"paths":["/a"]}]}"#).unwrap();
        assert_eq!(file.tabs[0].screen, SavedScreen::CallList);
        assert!(file.tabs[0].show_raw);
    }
}
