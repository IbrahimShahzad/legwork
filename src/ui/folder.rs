//! Reading folders for the Open picker: one folder at a time, with the
//! size and date of each capture, and the deeper walk that fzf searches.

use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Datelike, Local};

/// Deepest folder level walked below the start folder.
pub const MAX_DEPTH: usize = 6;

/// Most directory entries looked at in one walk.
pub const MAX_ENTRIES: usize = 20_000;

/// Folders never walked into.
const SKIPPED_DIRS: [&str; 3] = [".git", "node_modules", "target"];

/// Capture file extensions the loader reads, compared case-insensitively.
const CAPTURE_EXTENSIONS: [&str; 3] = ["pcap", "pcapng", "cap"];

/// Extensions of a compressed capture, such as `a.pcap.gz`, compared
/// case-insensitively.
const COMPRESSED_EXTENSIONS: [&str; 2] = ["gz", "zst"];

/// Most entries read from one browsed folder.
pub const BROWSE_MAX_ENTRIES: usize = 5_000;

/// Label of the row that goes up one folder.
const PARENT_LABEL: &str = "..";

/// Bytes in one step up the size units.
const SIZE_STEP: u64 = 1024;

/// Size units, each [`SIZE_STEP`] times the one before.
const SIZE_UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];

/// Sizes below this many units show one decimal.
const DECIMAL_BELOW_UNITS: u64 = 10;

/// Date of a file changed this year, as `ls -l` shows it.
const DATE_THIS_YEAR: &str = "%b %e %H:%M";

/// Date of a file changed in another year, as `ls -l` shows it.
const DATE_OTHER_YEAR: &str = "%b %e  %Y";

/// What a row of a folder listing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// The `..` row, one folder up.
    Parent,
    /// A folder.
    Folder,
    /// A capture file.
    Capture,
}

/// One row of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The file or folder.
    pub path: PathBuf,
    /// What the list shows and the filter matches: the name, `name/` for a
    /// folder, `..` for the parent, or a `~` path for a recent capture.
    pub label: String,
    pub kind: EntryKind,
    /// Whether the capture is one of the recent captures.
    pub recent: bool,
    /// Size in bytes, for captures that can be read.
    pub size: Option<u64>,
    /// When the file or folder last changed, when known.
    pub modified: Option<SystemTime>,
}

/// One folder as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<Entry>,
    /// Why the folder could not be read, when it could not.
    pub error: Option<String>,
}

/// The rows of `dir`: `..` when it has a parent, then its folders, then its
/// captures, each sorted by name ignoring case. At most
/// [`BROWSE_MAX_ENTRIES`] directory entries are read. Names that are not
/// UTF-8 are skipped. A link to a folder counts as a folder.
pub fn list_folder(dir: &Path, recent: &[PathBuf]) -> Listing {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) => {
            return Listing {
                entries: Vec::new(),
                error: Some(e.to_string()),
            }
        }
    };
    let mut folders = Vec::new();
    let mut captures = Vec::new();
    for entry in read.take(BROWSE_MAX_ENTRIES).flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let is_dir = match entry.file_type() {
            Ok(t) if t.is_symlink() => path.is_dir(),
            Ok(t) => t.is_dir(),
            Err(_) => false,
        };
        if is_dir {
            folders.push((name, path));
        } else if is_capture_name(&path) {
            captures.push((name, path));
        }
    }
    folders.sort_by_cached_key(|(name, _)| name.to_lowercase());
    captures.sort_by_cached_key(|(name, _)| name.to_lowercase());
    let mut entries: Vec<Entry> = dir.parent().map(parent_entry).into_iter().collect();
    entries.extend(
        folders
            .into_iter()
            .map(|(name, path)| folder_entry(format!("{name}/"), path)),
    );
    entries.extend(captures.into_iter().map(|(name, path)| {
        let is_recent = recent.contains(&path);
        capture_entry(name, path, is_recent)
    }));
    Listing {
        entries,
        error: None,
    }
}

/// One row per recent capture, in order, labelled with its `~` path.
/// A capture that is gone has no size or date.
pub fn recent_entries(recent: &[PathBuf], home: Option<&Path>) -> Vec<Entry> {
    recent
        .iter()
        .map(|path| capture_entry(tilde(path, home), path.clone(), true))
        .collect()
}

fn parent_entry(parent: &Path) -> Entry {
    Entry {
        path: parent.to_path_buf(),
        label: PARENT_LABEL.to_string(),
        kind: EntryKind::Parent,
        recent: false,
        size: None,
        modified: None,
    }
}

fn folder_entry(label: String, path: PathBuf) -> Entry {
    let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    Entry {
        path,
        label,
        kind: EntryKind::Folder,
        recent: false,
        size: None,
        modified,
    }
}

fn capture_entry(label: String, path: PathBuf, recent: bool) -> Entry {
    let metadata = std::fs::metadata(&path).ok();
    Entry {
        size: metadata.as_ref().map(std::fs::Metadata::len),
        modified: metadata.and_then(|m| m.modified().ok()),
        path,
        label,
        kind: EntryKind::Capture,
        recent,
    }
}

/// `path` with the home folder shown as `~`.
pub fn tilde(path: &Path, home: Option<&Path>) -> String {
    let Some(rest) = home.and_then(|home| path.strip_prefix(home).ok()) else {
        return path.display().to_string();
    };
    if rest.as_os_str().is_empty() {
        return "~".to_string();
    }
    format!("~/{}", rest.display())
}

/// `bytes` in the largest unit up to GB that it reaches, with one decimal
/// below 10 of that unit: `1023 B`, `1.5 KB`, `310 KB`, `5.0 GB`.
pub fn format_size(bytes: u64) -> String {
    let mut unit = 1;
    let mut index = 0;
    while index + 1 < SIZE_UNITS.len() && bytes >= unit * SIZE_STEP {
        unit *= SIZE_STEP;
        index += 1;
    }
    let name = SIZE_UNITS[index];
    if index == 0 {
        return format!("{bytes} {name}");
    }
    if bytes < DECIMAL_BELOW_UNITS * unit {
        let tenths = bytes * 10 / unit;
        return format!("{}.{} {name}", tenths / 10, tenths % 10);
    }
    format!("{} {name}", bytes / unit)
}

/// The date `ls -l` would show for a file changed at `modified`: the time
/// when it is in the same year as `now`, else the year.
pub fn format_date(modified: DateTime<Local>, now: DateTime<Local>) -> String {
    let pattern = match modified.year() == now.year() {
        true => DATE_THIS_YEAR,
        false => DATE_OTHER_YEAR,
    };
    modified.format(pattern).to_string()
}

/// Whether `path` names a capture the loader reads: a plain one, or a
/// gzip or zstd compressed one such as `a.pcap.gz`.
pub fn is_capture_name(path: &Path) -> bool {
    if has_capture_extension(path.extension()) {
        return true;
    }
    has_extension_in(path.extension(), &COMPRESSED_EXTENSIONS)
        && path
            .file_stem()
            .is_some_and(|stem| has_capture_extension(Path::new(stem).extension()))
}

/// Whether `ext` is one of [`CAPTURE_EXTENSIONS`].
fn has_capture_extension(ext: Option<&std::ffi::OsStr>) -> bool {
    has_extension_in(ext, &CAPTURE_EXTENSIONS)
}

/// Whether `ext` is one of `allowed`, ignoring case.
fn has_extension_in(ext: Option<&std::ffi::OsStr>, allowed: &[&str]) -> bool {
    ext.and_then(|e| e.to_str())
        .is_some_and(|ext| allowed.iter().any(|a| a.eq_ignore_ascii_case(ext)))
}

/// Capture files (plain and compressed) in `root` and up to [`MAX_DEPTH`] folder
/// levels below it, sorted. Skips [`SKIPPED_DIRS`], does not follow links
/// to folders and stops after [`MAX_ENTRIES`] directory entries.
pub fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in listing.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                found.sort();
                return found;
            }
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && depth < MAX_DEPTH && !is_skipped(&path) {
                pending.push((path, depth + 1));
            } else if !is_dir && is_capture_name(&path) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Whether the folder `path` is one of [`SKIPPED_DIRS`].
fn is_skipped(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| SKIPPED_DIRS.contains(&n))
}

/// `path` with links and `..` resolved; when it cannot be resolved on
/// disk, `.` and `..` are folded without touching the file system.
pub fn normalise(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| lexical_normalise(path))
}

/// Folds `.` and `..` components of `path` without touching the file
/// system; `..` above the root stays at the root.
pub fn lexical_normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push(part);
                }
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn touch(root: &Path, rel: &str) -> PathBuf {
        touch_bytes(root, rel, b"x")
    }

    fn touch_bytes(root: &Path, rel: &str, data: &[u8]) -> PathBuf {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, data).unwrap();
        path
    }

    fn labels(listing: &Listing) -> Vec<&str> {
        listing.entries.iter().map(|e| e.label.as_str()).collect()
    }

    #[test]
    fn format_size_uses_one_decimal_below_ten() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(10239), "9.9 KB");
        assert_eq!(format_size(10240), "10 KB");
        assert_eq!(format_size(310 * 1024 + 500), "310 KB");
        assert_eq!(format_size(1_310_720), "1.2 MB");
        assert_eq!(format_size(5 << 30), "5.0 GB");
        assert_eq!(format_size(2048 << 30), "2048 GB");
    }

    #[test]
    fn format_date_shows_the_time_this_year_and_the_year_otherwise() {
        let now = Local.with_ymd_and_hms(2026, 12, 4, 10, 0, 0).unwrap();
        let at = |y, m, d, h, min| Local.with_ymd_and_hms(y, m, d, h, min, 0).unwrap();
        assert_eq!(format_date(at(2026, 11, 28, 14, 2), now), "Nov 28 14:02");
        assert_eq!(format_date(at(2026, 3, 5, 9, 10), now), "Mar  5 09:10");
        assert_eq!(format_date(at(2025, 11, 28, 14, 2), now), "Nov 28  2025");
    }

    #[test]
    fn tilde_shortens_the_home_folder() {
        let home = Path::new("/home/u");
        assert_eq!(
            tilde(Path::new("/home/u/caps/a.pcap"), Some(home)),
            "~/caps/a.pcap"
        );
        assert_eq!(tilde(Path::new("/home/u"), Some(home)), "~");
        assert_eq!(
            tilde(Path::new("/home/u2/a.pcap"), Some(home)),
            "/home/u2/a.pcap"
        );
        assert_eq!(tilde(Path::new("/srv/a.pcap"), Some(home)), "/srv/a.pcap");
        assert_eq!(tilde(Path::new("/srv/a.pcap"), None), "/srv/a.pcap");
    }

    #[test]
    fn a_folder_lists_parent_then_folders_then_captures_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for folder in ["B", "a", ".hidden"] {
            std::fs::create_dir(root.join(folder)).unwrap();
        }
        for file in ["z.pcap", "Y.pcapng.gz", "m.cap.zst", "notes.txt", "x.gz"] {
            touch(root, file);
        }
        let listing = list_folder(root, &[]);
        assert_eq!(listing.error, None);
        assert_eq!(
            labels(&listing),
            [
                "..",
                ".hidden/",
                "a/",
                "B/",
                "m.cap.zst",
                "Y.pcapng.gz",
                "z.pcap"
            ]
        );
        let kinds: Vec<EntryKind> = listing.entries.iter().map(|e| e.kind).collect();
        assert_eq!(kinds[0], EntryKind::Parent);
        assert_eq!(listing.entries[0].path, root.parent().unwrap());
        assert!(kinds[1..4].iter().all(|&k| k == EntryKind::Folder));
        assert!(kinds[4..].iter().all(|&k| k == EntryKind::Capture));
        assert_eq!(listing.entries[1].path, root.join(".hidden"));
        assert_eq!(listing.entries[6].path, root.join("z.pcap"));
    }

    #[test]
    fn captures_carry_size_date_and_recent_and_folders_only_a_date() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let z = touch_bytes(root, "z.pcap", &[0u8; 2000]);
        touch(root, "other.pcap");
        std::fs::create_dir(root.join("a")).unwrap();
        let listing = list_folder(root, std::slice::from_ref(&z));
        let entry = |label: &str| {
            listing
                .entries
                .iter()
                .find(|e| e.label == label)
                .unwrap_or_else(|| panic!("{label}"))
        };
        let capture = entry("z.pcap");
        assert_eq!(capture.size, Some(2000));
        assert!(capture.modified.is_some());
        assert!(capture.recent);
        assert!(!entry("other.pcap").recent);
        let folder = entry("a/");
        assert_eq!(folder.size, None);
        assert!(folder.modified.is_some());
        let parent = entry("..");
        assert_eq!(parent.size, None);
        assert_eq!(parent.modified, None);
    }

    #[test]
    fn the_root_folder_has_no_parent_row() {
        let listing = list_folder(Path::new("/"), &[]);
        assert!(listing.entries.iter().all(|e| e.kind != EntryKind::Parent));
    }

    #[test]
    fn an_unreadable_folder_gives_its_error_and_no_rows() {
        let listing = list_folder(Path::new("/no/such/folder"), &[]);
        assert!(listing.entries.is_empty());
        assert!(listing.error.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_folder_is_listed_as_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::create_dir_all(root.join("list")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("list/link")).unwrap();
        let listing = list_folder(&root.join("list"), &[]);
        assert_eq!(labels(&listing), ["..", "link/"]);
        assert_eq!(listing.entries[1].kind, EntryKind::Folder);
    }

    #[test]
    fn recent_entries_keep_order_and_show_missing_files_without_info() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let present = touch_bytes(home, "caps/a.pcap", &[0u8; 10]);
        let missing = PathBuf::from("/no/such/b.pcap");
        let entries = recent_entries(&[present.clone(), missing.clone()], Some(home));
        let labels: Vec<&str> = entries.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, ["~/caps/a.pcap", "/no/such/b.pcap"]);
        assert!(entries
            .iter()
            .all(|e| e.kind == EntryKind::Capture && e.recent));
        assert_eq!(entries[0].path, present);
        assert_eq!(entries[0].size, Some(10));
        assert!(entries[0].modified.is_some());
        assert_eq!(entries[1].path, missing);
        assert_eq!(entries[1].size, None);
        assert_eq!(entries[1].modified, None);
    }

    #[test]
    fn walk_lists_captures_below_and_skips_noise() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        touch(root, "a.pcap");
        touch(root, "sub/b.PCAPNG");
        touch(root, "sub/deeper/c.cap");
        touch(root, "z.pcap.gz");
        touch(root, "w.PCAPNG.ZST");
        touch(root, "notes.txt");
        touch(root, "archive.gz");
        touch(root, "archive.zst");
        touch(root, "notes.txt.gz");
        touch(root, ".git/x.pcap");
        touch(root, "node_modules/x.pcap");
        touch(root, "target/x.pcap");
        let found: Vec<String> = walk(root)
            .iter()
            .map(|p| p.strip_prefix(root).unwrap().display().to_string())
            .collect();
        assert_eq!(
            found,
            vec![
                "a.pcap",
                "sub/b.PCAPNG",
                "sub/deeper/c.cap",
                "w.PCAPNG.ZST",
                "z.pcap.gz"
            ]
        );
    }

    #[test]
    fn every_capture_and_compressed_name_is_a_capture() {
        for name in [
            "a.pcap",
            "a.pcapng",
            "a.cap",
            "a.pcap.gz",
            "a.pcapng.gz",
            "a.cap.gz",
            "a.pcap.zst",
            "a.pcapng.zst",
            "a.cap.zst",
            "A.PCAP.GZ",
        ] {
            assert!(is_capture_name(Path::new(name)), "{name}");
        }
        for name in [
            "a.gz",
            "a.zst",
            "a.txt.gz",
            "a.txt.zst",
            "a.pcap.zip",
            "pcap.gz",
            "a",
        ] {
            assert!(!is_capture_name(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn walk_stops_below_the_maximum_depth() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let deep = |levels: usize| {
            let folders: Vec<&str> = std::iter::repeat_n("d", levels).collect();
            format!("{}/x{levels}.pcap", folders.join("/"))
        };
        touch(root, &deep(MAX_DEPTH));
        touch(root, &deep(MAX_DEPTH + 1));
        let found = walk(root);
        assert_eq!(found, vec![root.join(deep(MAX_DEPTH))]);
    }

    #[test]
    fn lexical_normalise_folds_dots() {
        assert_eq!(
            lexical_normalise(Path::new("/a/b/../c/./d")),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(lexical_normalise(Path::new("/..")), PathBuf::from("/"));
        assert_eq!(
            normalise(Path::new("/no/such/x/../y")),
            PathBuf::from("/no/such/y")
        );
    }
}
