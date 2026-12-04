//! Decode settings and their persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::filter::MessageFilter;

/// Default SIP port (RFC 3261).
const DEFAULT_SIP_PORT: u16 = 5060;
/// Default Diameter port (RFC 6733).
const DEFAULT_DIAMETER_PORT: u16 = 3868;
/// Longest accepted alias name, in characters.
const MAX_ALIAS_CHARS: usize = 64;

/// Errors from validating, loading or saving settings.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("port 0 is not allowed")]
    ZeroPort,
    #[error("port {0} is configured for both SIP and Diameter")]
    PortInBoth(u16),
    #[error("alias name must be 1 to 64 characters: {0:?}")]
    BadAlias(String),
    #[error("settings I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// User-configurable decoding options.
///
/// Fields missing from a saved file take their default values, so settings
/// written by an older version still load.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DecodeSettings {
    pub sip_ports: BTreeSet<u16>,
    pub diameter_ports: BTreeSet<u16>,
    /// Names for single endpoints (`ip:port`).
    pub aliases: BTreeMap<SocketAddr, String>,
    /// Names for whole servers, covering every port of the address.
    pub hosts: BTreeMap<IpAddr, String>,
    pub detect: bool,
    /// Which message kinds the ladder hides; never changes decoding.
    pub messages: MessageFilter,
    /// Folder SVG exports go to by default; the capture's folder when
    /// unset. Never changes decoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_dir: Option<PathBuf>,
    /// Preferred order of lane names, applied to every capture: listed
    /// lanes come first in this order, the others follow in order of first
    /// appearance, the folded `other` lane stays last. Never changes
    /// decoding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lane_order: Vec<String>,
}

impl Default for DecodeSettings {
    fn default() -> Self {
        Self {
            sip_ports: BTreeSet::from([DEFAULT_SIP_PORT]),
            diameter_ports: BTreeSet::from([DEFAULT_DIAMETER_PORT]),
            aliases: BTreeMap::new(),
            hosts: BTreeMap::new(),
            detect: false,
            messages: MessageFilter::default(),
            export_dir: None,
            lane_order: Vec::new(),
        }
    }
}

impl DecodeSettings {
    /// Checks that ports and alias names are usable.
    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.sip_ports.contains(&0) || self.diameter_ports.contains(&0) {
            return Err(SettingsError::ZeroPort);
        }
        if let Some(port) = self.sip_ports.intersection(&self.diameter_ports).next() {
            return Err(SettingsError::PortInBoth(*port));
        }
        for name in self.aliases.values().chain(self.hosts.values()) {
            let chars = name.chars().count();
            if chars == 0 || chars > MAX_ALIAS_CHARS {
                return Err(SettingsError::BadAlias(name.clone()));
            }
        }
        Ok(())
    }

    /// Whether captures decode the same under `other`: only the names
    /// (`hosts` and `aliases`), the message filter, the export folder and the
    /// lane order may differ, since they never change decoding.
    pub fn decodes_like(&self, other: &DecodeSettings) -> bool {
        let unnamed = |s: &DecodeSettings| DecodeSettings {
            aliases: BTreeMap::new(),
            hosts: BTreeMap::new(),
            messages: MessageFilter::default(),
            export_dir: None,
            lane_order: Vec::new(),
            ..s.clone()
        };
        unnamed(self) == unnamed(other)
    }

    /// Loads settings from `path`. A missing file yields the defaults.
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes settings to `path` atomically (see [`write_atomic`]), creating
    /// parent directories as needed.
    pub fn save(&self, path: &Path) -> Result<(), SettingsError> {
        write_atomic(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

/// Merges the lane order chosen for one flow into the saved preferred list.
///
/// The positions (slots) the flow's names hold in `saved` are filled with
/// `current` in its order; names of `current` left over once the slots run
/// out are appended. So the flow's names always end up in the order of
/// `current`, even when a name that was not saved moves above saved ones,
/// and saved names that are not in `current` never move. A name appears at
/// most once in the result.
pub fn merge_lane_order(saved: &[String], current: &[String]) -> Vec<String> {
    let in_current: BTreeSet<&str> = current.iter().map(String::as_str).collect();
    let mut fill = current.iter();
    let mut merged: Vec<String> = Vec::with_capacity(saved.len() + current.len());
    for name in saved {
        if !in_current.contains(name.as_str()) {
            merged.push(name.clone());
        } else if let Some(next) = fill.next() {
            merged.push(next.clone());
        }
    }
    merged.extend(fill.cloned());
    let mut seen = BTreeSet::new();
    merged.retain(|name| seen.insert(name.clone()));
    merged
}

/// Writes `bytes` to `path` without ever leaving a half-written file: the
/// bytes go to `<path>.tmp` first, which is then renamed over `path`. Parent
/// directories are created as needed. On failure `path` keeps its old
/// contents.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    std::fs::write(&temp, bytes)?;
    std::fs::rename(&temp, path)
}

/// Returns the application data directory, `<platform data dir>/legwork`.
pub fn data_dir() -> Option<PathBuf> {
    dirs::data_dir().map(|dir| dir.join("legwork"))
}

/// Copies the files of the old data directory into `new` when `old` exists
/// and `new` does not. Returns true when files were copied. Copies files
/// only, recursively, and never deletes or changes `old`.
pub fn migrate_data_dir(old: &Path, new: &Path) -> Result<bool, std::io::Error> {
    if new.exists() || !old.is_dir() {
        return Ok(false);
    }
    copy_dir_files(old, new)?;
    Ok(true)
}

/// Recursively copies regular files and directories from `src` into `dst`.
fn copy_dir_files(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_dir_files(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddr;

    #[test]
    fn data_dir_is_named_legwork() {
        assert!(data_dir().unwrap().ends_with("legwork"));
    }

    fn write_old_tree(old: &Path) {
        std::fs::create_dir_all(old.join("links")).unwrap();
        std::fs::write(old.join("settings.json"), b"{\"a\":1}").unwrap();
        std::fs::write(old.join("links/abc.json"), b"[1,2,3]").unwrap();
    }

    #[test]
    fn migrate_copies_old_files_when_new_is_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let (old, new) = (tmp.path().join("old"), tmp.path().join("new"));
        write_old_tree(&old);
        assert!(migrate_data_dir(&old, &new).unwrap());
        assert_eq!(
            std::fs::read(new.join("settings.json")).unwrap(),
            b"{\"a\":1}"
        );
        assert_eq!(
            std::fs::read(new.join("links/abc.json")).unwrap(),
            b"[1,2,3]"
        );
        assert!(old.join("settings.json").exists());
    }

    #[test]
    fn migrate_does_nothing_when_new_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let (old, new) = (tmp.path().join("old"), tmp.path().join("new"));
        write_old_tree(&old);
        std::fs::create_dir_all(&new).unwrap();
        assert!(!migrate_data_dir(&old, &new).unwrap());
        assert!(!new.join("settings.json").exists());
    }

    #[test]
    fn migrate_does_nothing_without_old() {
        let tmp = tempfile::tempdir().unwrap();
        let (old, new) = (tmp.path().join("old"), tmp.path().join("new"));
        assert!(!migrate_data_dir(&old, &new).unwrap());
        assert!(!new.exists());
    }

    #[test]
    fn migrate_reports_error_when_new_cannot_be_created() {
        let tmp = tempfile::tempdir().unwrap();
        let old = tmp.path().join("old");
        write_old_tree(&old);
        let file = tmp.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        assert!(migrate_data_dir(&old, &file.join("new")).is_err());
    }

    #[test]
    fn default_ports() {
        let s = DecodeSettings::default();
        assert_eq!(s.sip_ports, BTreeSet::from([5060]));
        assert_eq!(s.diameter_ports, BTreeSet::from([3868]));
        assert!(!s.detect);
    }

    #[test]
    fn json_round_trip_with_alias() {
        let addr: SocketAddr = "10.0.1.5:5060".parse().unwrap();
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060, 7060]),
            diameter_ports: BTreeSet::from([3868]),
            aliases: BTreeMap::from([(addr, "Ingress".to_string())]),
            hosts: BTreeMap::from([("192.0.2.173".parse().unwrap(), "GATE".to_string())]),
            detect: false,
            messages: MessageFilter::default(),
            export_dir: None,
            lane_order: Vec::new(),
        };
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(
            json,
            r#"{"sip_ports":[5060,6060,7060],"diameter_ports":[3868],"aliases":{"10.0.1.5:5060":"Ingress"},"hosts":{"192.0.2.173":"GATE"},"detect":false,"messages":{"hidden_methods":[],"hidden_responses":[],"hidden_commands":[],"show_dns":false}}"#
        );
        let back: DecodeSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn settings_file_without_hosts_still_loads() {
        let old = r#"{"sip_ports":[5060,6066],"diameter_ports":[3868],"aliases":{},"detect":true}"#;
        let s: DecodeSettings = serde_json::from_str(old).unwrap();
        assert!(s.hosts.is_empty());
        assert_eq!(s.sip_ports, BTreeSet::from([5060, 6066]));
        assert!(s.detect);
    }

    #[test]
    fn bad_host_name_is_rejected() {
        let mut s = DecodeSettings::default();
        s.hosts.insert("10.0.0.1".parse().unwrap(), String::new());
        assert!(matches!(s.validate(), Err(SettingsError::BadAlias(_))));
    }

    #[test]
    fn port_in_both_sets_is_rejected() {
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060]),
            diameter_ports: BTreeSet::from([5060]),
            ..DecodeSettings::default()
        };
        assert!(matches!(s.validate(), Err(SettingsError::PortInBoth(5060))));
    }

    #[test]
    fn zero_port_is_rejected() {
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([0]),
            ..DecodeSettings::default()
        };
        assert!(matches!(s.validate(), Err(SettingsError::ZeroPort)));
    }

    #[test]
    fn bad_alias_is_rejected() {
        let addr: SocketAddr = "10.0.1.5:5060".parse().unwrap();
        for name in [String::new(), "x".repeat(65)] {
            let s = DecodeSettings {
                aliases: BTreeMap::from([(addr, name)]),
                ..DecodeSettings::default()
            };
            assert!(matches!(s.validate(), Err(SettingsError::BadAlias(_))));
        }
        let ok = DecodeSettings {
            aliases: BTreeMap::from([(addr, "x".repeat(64))]),
            ..DecodeSettings::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn missing_file_loads_default() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = DecodeSettings::load(&dir.path().join("nope.json")).unwrap();
        assert_eq!(loaded, DecodeSettings::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("settings.json");
        let addr: SocketAddr = "[::1]:3868".parse().unwrap();
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 5080]),
            aliases: BTreeMap::from([(addr, "DB".to_string())]),
            detect: true,
            ..DecodeSettings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(DecodeSettings::load(&path).unwrap(), s);
    }

    #[test]
    fn failed_save_leaves_the_old_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"old").unwrap();
        std::fs::create_dir(dir.path().join("settings.json.tmp")).unwrap();
        assert!(DecodeSettings::default().save(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.json");
        std::fs::write(&path, b"old").unwrap();
        write_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!dir.path().join("f.json.tmp").exists());
    }

    #[test]
    fn invalid_json_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(matches!(
            DecodeSettings::load(&path),
            Err(SettingsError::Json(_))
        ));
    }

    #[test]
    fn names_do_not_change_how_captures_decode() {
        let base = DecodeSettings::default();
        let mut named = base.clone();
        named.hosts.insert("10.0.0.1".parse().unwrap(), "UE".into());
        named
            .aliases
            .insert("10.0.0.2:5060".parse().unwrap(), "P".into());
        assert!(base.decodes_like(&named));
        let mut ports = named.clone();
        ports.sip_ports.insert(6060);
        assert!(!base.decodes_like(&ports));
        let mut diameter = base.clone();
        diameter.diameter_ports.insert(3869);
        assert!(!base.decodes_like(&diameter));
        let mut detect = base.clone();
        detect.detect = true;
        assert!(!base.decodes_like(&detect));
    }

    #[test]
    fn settings_file_without_messages_still_loads() {
        let old = r#"{"sip_ports":[5060],"diameter_ports":[3868],"aliases":{},"hosts":{},"detect":false}"#;
        let s: DecodeSettings = serde_json::from_str(old).unwrap();
        assert_eq!(s.messages, MessageFilter::default());
    }

    #[test]
    fn export_folder_round_trips_and_does_not_change_decoding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let s = DecodeSettings {
            export_dir: Some(PathBuf::from("/tmp/ladders")),
            ..DecodeSettings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(DecodeSettings::load(&path).unwrap(), s);
        assert!(DecodeSettings::default().decodes_like(&s));
    }

    #[test]
    fn settings_file_without_export_folder_still_loads() {
        let old = r#"{"sip_ports":[5060],"diameter_ports":[3868],"aliases":{},"hosts":{},"detect":false}"#;
        let s: DecodeSettings = serde_json::from_str(old).unwrap();
        assert_eq!(s.export_dir, None);
    }

    #[test]
    fn message_filter_does_not_change_how_captures_decode() {
        let base = DecodeSettings::default();
        let mut filtered = base.clone();
        filtered.messages.hidden_methods.insert("OPTIONS".into());
        filtered.messages.show_dns = true;
        assert!(base.decodes_like(&filtered));
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn lane_order_defaults_to_empty_and_old_files_load() {
        assert!(DecodeSettings::default().lane_order.is_empty());
        let loaded: DecodeSettings = serde_json::from_str("{\"detect\":true}").unwrap();
        assert!(loaded.lane_order.is_empty());
    }

    #[test]
    fn lane_order_round_trips_through_json() {
        let settings = DecodeSettings {
            lane_order: names(&["relay", "ingress"]),
            ..DecodeSettings::default()
        };
        let json = serde_json::to_string(&settings).unwrap();
        let back: DecodeSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(back.lane_order, names(&["relay", "ingress"]));
    }

    #[test]
    fn an_empty_lane_order_is_not_written() {
        let json = serde_json::to_string(&DecodeSettings::default()).unwrap();
        assert!(!json.contains("lane_order"), "{json}");
    }

    #[test]
    fn lane_order_never_changes_decoding() {
        let ordered = DecodeSettings {
            lane_order: names(&["b", "a"]),
            ..DecodeSettings::default()
        };
        assert!(ordered.decodes_like(&DecodeSettings::default()));
        assert_ne!(ordered, DecodeSettings::default());
    }

    #[test]
    fn merge_with_nothing_saved_takes_the_popup_order() {
        assert_eq!(
            merge_lane_order(&[], &names(&["b", "a"])),
            names(&["b", "a"])
        );
    }

    #[test]
    fn merge_puts_the_flow_names_in_the_new_order_in_place() {
        let saved = names(&["db", "ingress", "relay", "router"]);
        let merged = merge_lane_order(&saved, &names(&["relay", "ingress"]));
        assert_eq!(merged, names(&["db", "relay", "ingress", "router"]));
    }

    #[test]
    fn merge_keeps_names_outside_the_flow_in_their_saved_order() {
        let saved = names(&["x", "a", "y", "b", "z"]);
        let merged = merge_lane_order(&saved, &names(&["b", "a"]));
        let outside: Vec<_> = merged
            .iter()
            .filter(|n| ["x", "y", "z"].contains(&n.as_str()))
            .collect();
        assert_eq!(outside, ["x", "y", "z"]);
        assert_eq!(merged, names(&["x", "b", "y", "a", "z"]));
    }

    #[test]
    fn merge_with_the_flow_order_unchanged_changes_nothing() {
        let saved = names(&["x", "a", "y", "b", "z"]);
        assert_eq!(merge_lane_order(&saved, &names(&["a", "b"])), saved);
    }

    #[test]
    fn merge_fills_the_slots_in_the_popup_order() {
        let saved = names(&["x", "a", "y", "b"]);
        let merged = merge_lane_order(&saved, &names(&["n", "b", "a"]));
        assert_eq!(merged, names(&["x", "n", "y", "b", "a"]));
    }

    #[test]
    fn an_unsaved_lane_moved_above_a_saved_one_stays_above_it() {
        let saved = names(&["relay"]);
        let merged = merge_lane_order(&saved, &names(&["ingress", "relay"]));
        assert_eq!(merged, names(&["ingress", "relay"]));
        assert_eq!(
            merge_lane_order(&merged, &names(&["ingress", "relay"])),
            merged
        );
    }

    #[test]
    fn merge_appends_flow_names_that_were_not_saved() {
        let saved = names(&["db"]);
        assert_eq!(
            merge_lane_order(&saved, &names(&["b", "a"])),
            names(&["db", "b", "a"])
        );
    }

    #[test]
    fn merge_drops_duplicates() {
        let saved = names(&["a", "x", "a"]);
        assert_eq!(
            merge_lane_order(&saved, &names(&["a", "a"])),
            names(&["a", "x"])
        );
    }
}
