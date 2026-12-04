//! Application state and key handling, independent of the terminal.
//!
//! Rendering only reads [`App`]; every key press is a state transition in
//! [`App::handle_key`], so all behavior is testable without a terminal.

use std::cell::{Cell, Ref, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::annotations::{self, AnnotationForm, AnnotationTarget, Annotations, Removed};
use crate::calls::{capture_hash, links_path, Call, CallsError, Cluster, Links, Store};
use crate::capture::{decompress_if_needed, DecompressError};
use crate::diff::{diff_in, DiffError, DiffRow, Scope, Status};
use crate::filter::{ComponentFilter, Others};
use crate::fzf::FzfRunner;
use crate::merge::{
    has_several_capture_points, loopback_lane, report_refs, split_capture_refs, MergeOptions,
    MergeReport,
};
use crate::model::{
    from_tag, load_capture, load_capture_from, load_captures, Decoded, HostNames, LoadError,
    Message, Payload, Stats,
};
use crate::nav::{Letters, Nav};
use crate::rules::RuleSet;
use crate::settings::{merge_lane_order, DecodeSettings, SettingsError};
use crate::sip::StartLine;
use crate::tabs_file::{self, SavedScreen, SavedTab, TabsFile, TABS_FILE};
use crate::ui::cleanup::{CleanupForm, CleanupOutcome};
use crate::ui::components::{ComponentRow, ComponentsForm, ComponentsOutcome};
use crate::ui::copy::{CopyForm, CopyOutcome, CopySource};
use crate::ui::export::{ExportForm, ExportOutcome};
use crate::ui::filter::{FilterForm, FilterOutcome, MessageCounts};
use crate::ui::lanes::{LaneEdit, LaneRow, LanesForm, LanesOutcome};
use crate::ui::merge::{MergeForm, MergeOutcome};
use crate::ui::open_picker::{OpenPicker, PickerOutcome};

/// Largest capture accepted, in bytes (1 GiB).
pub const MAX_CAPTURE_BYTES: u64 = 1 << 30;
/// Most entries kept in `recent.json`.
const MAX_RECENT: usize = 10;
/// Rows moved by one PgUp or PgDn press; `ctrl-d` and `ctrl-u` move half
/// as many.
const PAGE_ROWS: usize = 10;
/// Columns moved by one Left or Right press in the flow ladder.
const FLOW_SCROLL_STEP: u16 = 4;
/// Columns moved by one Left or Right press (or h, l) on the Message screen.
const MESSAGE_SCROLL_STEP: u16 = 4;
const SETTINGS_FILE: &str = "settings.json";
/// The optional file of user-defined Call-ID rules, next to the settings.
const RULES_FILE: &str = "call_id_rules.json";
/// Shown when restored tabs were saved under other decode settings.
const SETTINGS_CHANGED_INFO: &str =
    "tabs restored with the current decode settings, which differ from when they were saved";
const RECENT_FILE: &str = "recent.json";
/// Characters of a correlation id value shown in the Call List.
const SHORT_ID_CHARS: usize = 8;
/// First SIP status code of a final response (RFC 3261 section 7.2).
const SIP_FIRST_FINAL: u16 = 200;
/// Origin-Host AVP code (RFC 6733 section 6.3).
const AVP_ORIGIN_HOST: u32 = 264;
/// Destination-Realm AVP code (RFC 6733 section 6.6).
const AVP_DESTINATION_REALM: u32 = 283;
/// Destination-Host AVP code (RFC 6733 section 6.5).
const AVP_DESTINATION_HOST: u32 = 293;

/// Errors from opening a capture or applying settings.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("capture is {size} bytes, the limit is 1 GiB")]
    TooLarge { size: u64 },
    #[error("captures total {size} bytes, the limit is 1 GiB")]
    TooLargeTotal { size: u64 },
    #[error(transparent)]
    Decompress(#[from] DecompressError),
    #[error("no capture selected")]
    NoCaptures,
    #[error("{paths} captures but {hashes} expected hashes")]
    HashCount { paths: usize, hashes: usize },
    #[error("{} changed on disk since it was selected", path.display())]
    Changed { path: PathBuf },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Load(#[from] LoadError),
    #[error("{0}")]
    Settings(#[from] SettingsError),
    #[error("no capture is open")]
    NoCapture,
}

/// The screen being shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    CallList,
    Flow,
    Message,
    Diff,
    /// The greeting shown at start, in front of every tab. It belongs to
    /// the app, not to a tab: no tab's `screen` is ever set to it, so
    /// `tabs.json` never records it.
    Greeting,
    /// The quit screen: the greeting's skull asking `Quit legwork?`. Like
    /// the greeting it belongs to the app, never to a tab.
    Quit,
}

/// A popup drawn over the current screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Popup {
    None,
    /// The fuzzy file picker; the state is `App::open_picker`.
    Open,
    /// Confirming a link of calls that share no correlation id; the state
    /// is `App::link_plan`.
    ConfirmLink,
    Keys,
    Settings(SettingsPage),
    /// Naming the sender or receiver of the Flow cursor message; the state
    /// is `App::name_form`.
    Name,
    /// Picking the color of the cursor row's leg; the state is
    /// `App::leg_color_form`.
    LegColor,
    /// Choosing which message kinds the ladder shows; the state is
    /// `App::filter_form`.
    Filter,
    /// Choosing which components the ladder focuses on; the state is
    /// `App::components_form`.
    Components,
    /// Choosing the order of the Call Flow's lanes; the state is
    /// `App::lanes_form`.
    Lanes,
    /// Choosing what to copy from the current screen; the state is
    /// `App::copy_form`.
    Copy,
    /// Typing a note or a range label; the state is `App::annotation_form`.
    Annotation,
    /// Setting hosts, duplicates and clock alignment before several
    /// captures open as one; the state is `App::merge_form`.
    Merge,
    /// Cleaning up a single capture that holds several capture points; the
    /// state is `App::cleanup_form`.
    Cleanup,
    /// Exporting the Call Flow as SVG; the state is `App::export_form`.
    Export,
}

/// Calls about to be linked into one, kept while `Popup::ConfirmLink`
/// asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPlan {
    /// Keys of each joined call, calls in first message order.
    pub calls: Vec<Vec<String>>,
    /// The icid-value of each joined call, from its earliest message that
    /// carries one.
    pub icids: Vec<Option<String>>,
    /// Every joined key in first message order: its position is the leg it
    /// becomes.
    pub keys: Vec<String>,
    /// `Call::id` the joined call takes: the earliest joined call's.
    pub call: usize,
}

/// Columns of the leg color swatch grid.
pub const COLOR_COLUMNS: usize = 6;

/// Swatches in the leg color grid: the leg palette.
pub const COLOR_SWATCHES: usize = 12;

/// The leg color popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegColorForm {
    /// Key of the leg being colored.
    pub key: String,
    /// Position of the key in its call; picks the letter and the default.
    pub leg: usize,
    /// Swatch under the cursor, row by row.
    pub cursor: usize,
    /// Palette index the leg shows now: the stored color or the default.
    pub current: u8,
}

/// The page shown by the Settings popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPage {
    /// The list of settings with their current values.
    Menu,
    SipPorts,
    DiameterPorts,
    Names,
}

/// Rows of the Settings menu: SIP ports, Diameter ports, Names, Detect,
/// Show messages, Export folder, Capture cleanup.
pub const SETTINGS_MENU_ROWS: usize = 7;

/// Menu row of the SIP ports page.
pub const MENU_SIP_PORTS_ROW: usize = 0;
/// Menu row of the Diameter ports page.
pub const MENU_DIAMETER_PORTS_ROW: usize = 1;
/// Menu row of the Names page.
pub const MENU_NAMES_ROW: usize = 2;
/// Menu row of the Detect toggle.
pub const MENU_DETECT_ROW: usize = 3;
/// Menu row of the Show messages popup.
pub const MENU_MESSAGES_ROW: usize = 4;
/// Menu row of the Export folder, typed in the menu.
pub const MENU_EXPORT_DIR_ROW: usize = 5;
/// Menu row of the Capture cleanup popup.
pub const MENU_CLEANUP_ROW: usize = 6;

/// Status when the Clean up popup is asked for without a capture.
const CLEANUP_NO_CAPTURE: &str = "open a capture first, then D cleans it up";

/// Status when the Clean up popup is asked for with several captures merged.
const CLEANUP_SEVERAL_CAPTURES: &str =
    "clean up works on a single capture; merged captures were set up in the Merge popup";

/// How the status line shows a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    /// Instructions and confirmations, drawn muted.
    Info,
    /// Failures to load, save, decode or validate, drawn red.
    Error,
}

/// A one-line message for the status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    pub text: String,
    pub kind: StatusKind,
}

/// Separates two messages joined on the status line.
const STATUS_JOIN: &str = " \u{b7} ";
/// Status line when the current screen offers nothing to copy.
const NOTHING_TO_COPY: &str = "nothing to copy here";
/// Status line after the first `v` of a range.
const RANGE_STARTED_INFO: &str =
    "range starts here \u{b7} move and press v again \u{b7} esc cancel";
/// Status line when esc drops a started range.
const RANGE_CANCELLED_INFO: &str = "range cancelled";
/// Status line when `x` finds nothing at the cursor.
const NOTHING_TO_REMOVE: &str = "nothing to remove here";

/// What the terminal loop should do after a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Continue,
    Quit,
    /// Leave the alternate screen, run fzf on these candidate labels and
    /// hand what it printed to [`App::run_fzf`].
    RunFzf(Vec<String>),
}

/// The open capture: one file, or several merged into one view. The file
/// bytes are not kept: re-decoding reads every file again and checks each
/// still has its hash in `hashes`.
pub struct Session {
    /// Absolute paths of the capture files; a message's `source` indexes it.
    pub paths: Vec<PathBuf>,
    /// SHA-256 hex of each file's bytes, in `paths` order.
    pub hashes: Vec<String>,
    /// Names the links file: the file's own hash for one capture, the
    /// combined hash for several (see [`combined_hash`]).
    pub hash: String,
    /// How several captures were merged; `captured_on` names loopback lanes.
    pub merge_options: MergeOptions,
    /// What the merge did; `None` for a single capture.
    pub report: Option<MergeReport>,
    pub stats: Stats,
    /// Host names from DNS answers in the capture.
    pub hosts: HostNames,
    pub store: Store,
    /// The settings `store` was decoded with. It lags `App::settings` after
    /// a re-decode that was unavailable.
    pub decode_settings: DecodeSettings,
    /// Links, colors and notes of the capture, shared with every other
    /// session on the same combined hash.
    record: RecordRef,
    /// Times the captures were decoded again with new settings.
    #[cfg(test)]
    redecodes: usize,
}

/// What the user recorded about one capture, kept by its combined hash:
/// links, leg colors and notes, and whether each may be saved. Every
/// session on the capture points at one record, whatever its merge options
/// or decode settings, so a save from any of them keeps what the others
/// changed.
pub struct CaptureRecord {
    /// Combined hash of the capture; names the links and notes files.
    pub hash: String,
    /// The record of truth for the capture's links, including keys absent
    /// from the current decode. Every store is built from it and saving
    /// writes it.
    known_links: Links,
    /// False when a corrupt links file could not be moved aside, so saving
    /// would overwrite it.
    links_saving: bool,
    /// Notes, highlights and ranges of the capture, including those of
    /// messages absent from the current decode; saving writes all of them.
    pub annotations: Annotations,
    /// False when a corrupt notes file could not be moved aside.
    annotations_saving: bool,
}

/// A capture record shared by every session on its capture.
pub type RecordRef = Rc<RefCell<CaptureRecord>>;

/// Values derived from the open capture's store. Building them reads every
/// message, so they are rebuilt only when the decode, the links or the
/// filter change, never per key; rendering and cursor clamping read them.
#[derive(Debug, Default)]
struct Views {
    /// `Store::calls()`; a call's id is its position.
    calls: Vec<Call>,
    /// `Store::clusters(calls)`; `CallRow::cluster` indexes it.
    clusters: Vec<Cluster>,
    /// Every Call List row, unfiltered: clusters in order, then calls in
    /// cluster order, then keys in call order.
    all_rows: Vec<CallRow>,
    /// `all_rows` narrowed by the filter.
    rows: Vec<CallRow>,
    /// Messages the message filter hides.
    hidden_messages: usize,
    /// Every decoded message.
    total_messages: usize,
    /// Times `calls` and `all_rows` were rebuilt.
    #[cfg(test)]
    rebuilds: usize,
    /// Times `rows` was rebuilt.
    #[cfg(test)]
    refilters: usize,
}

/// Outcome of reading the captures again for a re-decode.
enum Redecode {
    /// The new decode and, for several captures, the new merge report.
    Decoded(Decoded, Option<MergeReport>),
    /// A file is gone, unreadable or no longer the opened capture.
    Unavailable(String),
}

/// Where a row sits within a run of rows: its call's keys or its
/// cluster's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallPos {
    /// The run has one row.
    Only,
    First,
    Middle,
    Last,
}

impl CallPos {
    /// Position of row `i` in a run of `len` rows.
    fn of(i: usize, len: usize) -> CallPos {
        match (i, len) {
            (_, 0 | 1) => CallPos::Only,
            (0, _) => CallPos::First,
            (i, len) if i + 1 == len => CallPos::Last,
            _ => CallPos::Middle,
        }
    }
}

/// What ties a row's key to other keys. Ids are shortened by [`short_id`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shares {
    /// Nothing: the call is alone in its cluster and has one key.
    None,
    /// The key shares this id with another key of its call.
    Linked(String),
    /// The call is linked but the key shares no id with its other keys.
    Manual,
    /// The cluster holds more than one call and this id ties the row's call
    /// to the others; linking is only suggested.
    Suggested(String),
}

/// One Call List row: one key (Call-ID or Session-Id).
///
/// `idx` and `call` are 0-based internal numbers; the Call List does not
/// show them and the search does not match them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRow {
    /// Position among all rows before filtering: clusters in order, then
    /// calls in cluster order, then keys in call order.
    pub idx: usize,
    /// `Call::id` of the call this key belongs to.
    pub call: usize,
    pub linked: bool,
    pub msgs: usize,
    pub source: String,
    pub destination: String,
    pub key: String,
    /// `HH:MM:SS.mmm` of the key's first message, local time.
    pub time: String,
    /// Label of the key's first message (`INVITE`, `CCR-I`).
    pub kind: String,
    /// `<sender lane> → <receiver lane>` of the key's first message.
    pub route: String,
    /// SIP From tag of the key's first message; `-` for Diameter or none.
    pub from_tag: String,
    /// Label of the final response or answer to the key's first request;
    /// empty when there is none.
    pub state: String,
    /// True when `state` reports a failure.
    pub failed: bool,
    /// Index into the clusters of the Call List.
    pub cluster: usize,
    /// Position of the key among its call's keys.
    pub leg: usize,
    /// Position among the rows of the same call.
    pub call_pos: CallPos,
    /// Position among the rows of the same cluster.
    pub cluster_pos: CallPos,
    pub shares: Shares,
    /// Not shown, only searched: From and To URIs of the key's first
    /// message for SIP; Origin-Host, Destination-Host and
    /// Destination-Realm for Diameter, those present, space separated.
    pub parties: String,
}

impl CallRow {
    /// True when any column contains `needle`, which must be lowercase.
    fn matches(&self, needle: &str) -> bool {
        let msgs = self.msgs.to_string();
        let texts = [
            &self.source,
            &self.destination,
            &self.key,
            &self.kind,
            &self.route,
            &self.from_tag,
            &self.state,
            &self.parties,
        ];
        let contains = |col: &String| col.to_lowercase().contains(needle);
        contains(&msgs) || texts.into_iter().any(contains)
    }
}

/// How a flow arrow is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrowStyle {
    /// SIP request, solid.
    Request,
    /// SIP response, dashed.
    Response,
    /// Diameter, dotted.
    Diameter,
    /// DNS, dotted and faint.
    Dns,
}

/// One column of the ladder: a host, or one endpoint when per-port lanes
/// are on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    /// First endpoint seen in this lane; with host lanes, every other port
    /// of the same address shares it.
    pub addr: SocketAddr,
    pub name: String,
    /// Whether this is the lane that folds every unchecked component; its
    /// name is `other` but it never matches a host lane of that name.
    pub folded: bool,
    /// Capture point the first endpoint was seen at. Loopback lanes of a
    /// merged session match on it, so each capture point's loopback stays
    /// apart.
    pub source: u16,
}

/// One message in the ladder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRow {
    pub message_id: usize,
    /// `HH:MM:SS.mmm`, local time.
    pub time: String,
    /// Lane index of the sender.
    pub from: usize,
    /// Lane index of the receiver.
    pub to: usize,
    pub label: String,
    pub style: ArrowStyle,
    /// The message is a request (for Diameter, the R flag is set).
    pub is_request: bool,
    /// Identifies the request/answer exchange: the normalised CSeq for SIP,
    /// the hop-by-hop identifier for Diameter; empty when absent.
    pub transaction: String,
    pub key: String,
    /// Position of `key` in the call's key list; the leg tag (A, B, ...).
    pub key_index: usize,
    /// The message reports a failure (see `Message::is_failure`).
    pub failed: bool,
    /// The message is a UDP SIP retransmission; the view marks its label.
    pub retransmission: bool,
    /// The message's annotation fingerprint, cached from the store so
    /// drawing never hashes.
    pub fingerprint: String,
}

/// The ladder of one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub call: usize,
    pub lanes: Vec<Lane>,
    pub rows: Vec<FlowRow>,
}

/// The list a Settings page edits. Detect is a menu toggle, not a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsField {
    SipPorts,
    DiameterPorts,
    Aliases,
}

/// One server the Name popup can name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    /// The server's address.
    pub ip: IpAddr,
    /// Name of the ladder lane the server falls in.
    pub lane: String,
    /// Capture point of the first message seen on this lane, which names
    /// a loopback lane after its captured-on host.
    pub capture_point: u16,
}

/// The Name popup state: which server of the open flow is being named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameForm {
    /// Every server of the open flow, in lane order.
    pub servers: Vec<NameServer>,
    /// Index into `servers` of the server being named.
    pub selected: usize,
    /// The name being typed.
    pub input: String,
    /// Why the last save failed, shown in the popup.
    pub error: Option<String>,
}

impl NameForm {
    /// The server being named.
    pub fn ip(&self) -> IpAddr {
        self.server().ip
    }

    /// The selected row of the server list.
    pub fn server(&self) -> &NameServer {
        &self.servers[self.selected]
    }
}

/// The Settings popup state: an editable copy of the settings.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsForm {
    pub draft: DecodeSettings,
    pub field: SettingsField,
    /// Highlighted row of the menu.
    pub menu: usize,
    /// Highlighted entry in the focused list.
    pub entry: usize,
    /// Text being typed after `a`; `None` when not adding.
    pub input: Option<String>,
    /// Validation error shown inside the popup.
    pub error: Option<String>,
}

impl SettingsForm {
    pub fn new(draft: DecodeSettings) -> Self {
        Self {
            draft,
            field: SettingsField::SipPorts,
            menu: 0,
            entry: 0,
            input: None,
            error: None,
        }
    }

    /// Number of entries in the focused list.
    pub fn entry_count(&self) -> usize {
        match self.field {
            SettingsField::SipPorts => self.draft.sip_ports.len(),
            SettingsField::DiameterPorts => self.draft.diameter_ports.len(),
            SettingsField::Aliases => self.draft.hosts.len() + self.draft.aliases.len(),
        }
    }

    /// The Aliases list as shown: server names (`ip = name`) first, then
    /// endpoint aliases (`ip:port = name`). Entry indexes follow this order.
    pub fn alias_entries(&self) -> Vec<(String, String)> {
        let hosts = self
            .draft
            .hosts
            .iter()
            .map(|(ip, n)| (ip.to_string(), n.clone()));
        let endpoints = self
            .draft
            .aliases
            .iter()
            .map(|(a, n)| (a.to_string(), n.clone()));
        hosts.chain(endpoints).collect()
    }

    /// Removes the highlighted entry and keeps the highlight in the list.
    fn remove_entry(&mut self) {
        let entry = self.entry;
        match self.field {
            SettingsField::SipPorts => remove_nth_port(&mut self.draft.sip_ports, entry),
            SettingsField::DiameterPorts => remove_nth_port(&mut self.draft.diameter_ports, entry),
            SettingsField::Aliases => {
                let hosts = self.draft.hosts.len();
                if entry < hosts {
                    if let Some(ip) = self.draft.hosts.keys().nth(entry).copied() {
                        self.draft.hosts.remove(&ip);
                    }
                } else if let Some(addr) = self.draft.aliases.keys().nth(entry - hosts).copied() {
                    self.draft.aliases.remove(&addr);
                }
            }
        }
        self.entry = entry.min(self.entry_count().saturating_sub(1));
    }

    /// Adds the typed entry to the focused list, or sets `error`.
    fn commit_input(&mut self, text: &str) {
        let result = match self.field {
            SettingsField::SipPorts => parse_port(text).map(|p| {
                self.draft.sip_ports.insert(p);
            }),
            SettingsField::DiameterPorts => parse_port(text).map(|p| {
                self.draft.diameter_ports.insert(p);
            }),
            SettingsField::Aliases => parse_alias(text).map(|(target, name)| match target {
                AliasTarget::Host(ip) => {
                    self.draft.hosts.insert(ip, name);
                }
                AliasTarget::Endpoint(addr) => {
                    self.draft.aliases.insert(addr, name);
                }
            }),
        };
        self.error = result.err();
    }
}

fn remove_nth_port(ports: &mut BTreeSet<u16>, n: usize) {
    if let Some(port) = ports.iter().nth(n).copied() {
        ports.remove(&port);
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    match text.trim().parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(format!("not a port (1 to 65535): {text:?}")),
    }
}

/// What an alias names: one endpoint or a whole server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasTarget {
    Endpoint(SocketAddr),
    Host(IpAddr),
}

/// Parses `ip=name` (a whole server, every port) or `ip:port=name` (one
/// endpoint). IPv6 servers are written bare (`fddf::1=UE`), IPv6 endpoints
/// in brackets (`[fddf::1]:5060=UE`).
fn parse_alias(text: &str) -> Result<(AliasTarget, String), String> {
    let usage = || format!("expected ip=name or ip:port=name, got {text:?}");
    let (addr, name) = text.split_once('=').ok_or_else(usage)?;
    let addr = addr.trim();
    let target = if let Ok(endpoint) = addr.parse::<SocketAddr>() {
        AliasTarget::Endpoint(endpoint)
    } else if let Ok(ip) = addr.parse::<IpAddr>() {
        AliasTarget::Host(ip)
    } else {
        return Err(usage());
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(usage());
    }
    Ok((target, name.to_string()))
}

/// A session shared by every tab that shows its capture, so two tabs on
/// one capture hold one decoded store. Links, colors and re-decodes change
/// it in place, which every tab holding it then sees.
pub type SessionRef = Rc<RefCell<Session>>;

/// Where diff side A is marked: a message of one tab. Kept valid as tabs
/// close; see [`App::close_tab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkRef {
    /// Index of the tab in [`App::tabs`].
    pub tab: usize,
    /// Id of the message in that tab's session.
    pub message: usize,
}

/// One side of an open diff, as its header names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffSide {
    /// Index of the tab the side was marked in, kept as tabs close; `None`
    /// once that tab is closed.
    pub tab: Option<usize>,
    /// The file names of the side's captures, as [`Tab::capture_name`]
    /// gives them.
    pub file: String,
    /// The file stems of the side's captures joined with `+`.
    pub stem: String,
    /// `HH:MM:SS.mmm label` of the message, as [`App::message_heading`]
    /// gives it.
    pub heading: String,
    /// The message's label, such as `INVITE`.
    pub label: String,
}

/// One open view of a capture: its session, screen, cursors, picks, flow,
/// filters, diff and notes. Several tabs may share one session.
pub struct Tab {
    /// The capture this tab shows; see [`Tab::session`].
    session: Option<SessionRef>,
    /// The links and notes record of `session`, kept here so
    /// [`Tab::annotations`] can lend it; set together with `session`.
    record: Option<RecordRef>,
    /// The screen keys and rendering go to.
    pub screen: Screen,
    /// Call List filter text; change it with [`App::set_filter`].
    filter: String,
    /// The filter is being typed: keys edit it instead of moving the list.
    pub filter_editing: bool,
    /// Cursor into `call_rows()`.
    pub list_cursor: usize,
    /// Picked calls, each by its first key; [`App::is_picked`] tells
    /// whether a row's call is picked.
    pub picked_calls: BTreeSet<String>,
    /// The ladder of the call the Flow and Message screens show, if open.
    pub flow: Option<Flow>,
    /// Cursor into `flow.rows`.
    pub flow_cursor: usize,
    /// Horizontal ladder scroll in columns; rendering clamps it.
    pub flow_scroll: u16,
    /// The message pane beside the ladder; shown unless toggled off with `t`.
    pub show_raw: bool,
    /// One lane per `ip:port` instead of one per host; toggled with `p`.
    pub lanes_per_port: bool,
    /// Which components the Call Flow shows; reset when a capture opens.
    pub components: ComponentFilter,
    /// Every row of the open diff, before the hide-per-run and only-changes
    /// toggles; see [`App::visible_diff_rows`].
    pub diff_rows: Vec<DiffRow>,
    /// Message ids of diff sides A and B. A is in this tab's session, B
    /// may be in another tab's; see `diff_sides`.
    pub diff_pair: Option<(usize, usize)>,
    /// The tab, file and message of each diff side, for the header and
    /// the tab label.
    pub diff_sides: Option<[DiffSide; 2]>,
    /// Cursor into `visible_diff_rows()`.
    pub diff_cursor: usize,
    /// The diff leaves out the per-run rows; toggled with `z`, off by
    /// default.
    pub diff_hide_per_run: bool,
    /// The diff shows only changed rows; toggled with `d`.
    pub diff_only_changes: bool,
    /// Fingerprint of the message a range started with `v` begins at.
    pub range_start: Option<String>,
    /// Keys move the message pane's line cursor instead of the ladder
    /// cursor; `tab` toggles it.
    pub pane_focus: bool,
    /// Line of the cursor message's display text under the pane cursor.
    pub pane_line: usize,
    /// Columns the Message screen is scrolled sideways, so long lines can be
    /// read past the right edge.
    pub message_hscroll: u16,
    /// Id of the message `pane_line` points into.
    pane_message: Option<usize>,
    /// Calls and Call List rows derived from the session's store, rebuilt
    /// only when the decode, the links or the filter change.
    views: Views,
}

impl Default for Tab {
    /// An empty tab on the Call List, with no capture open.
    fn default() -> Tab {
        Tab {
            session: None,
            record: None,
            screen: Screen::CallList,
            filter: String::new(),
            filter_editing: false,
            list_cursor: 0,
            picked_calls: BTreeSet::new(),
            flow: None,
            flow_cursor: 0,
            flow_scroll: 0,
            show_raw: true,
            lanes_per_port: false,
            components: ComponentFilter::default(),
            diff_rows: Vec::new(),
            diff_pair: None,
            diff_sides: None,
            diff_cursor: 0,
            diff_hide_per_run: false,
            diff_only_changes: false,
            range_start: None,
            pane_focus: false,
            pane_line: 0,
            message_hscroll: 0,
            pane_message: None,
            views: Views::default(),
        }
    }
}

impl Tab {
    /// The open capture, borrowed for reading. Drop the guard before
    /// anything links, colors or re-decodes the session.
    pub fn session(&self) -> Option<Ref<'_, Session>> {
        self.session.as_ref().map(|s| s.borrow())
    }

    /// The shared handle of the open capture, to compare or clone it.
    pub fn session_ref(&self) -> Option<&SessionRef> {
        self.session.as_ref()
    }

    /// Whether this tab and `other` show the same session.
    fn shares_session(&self, other: &SessionRef) -> bool {
        self.session.as_ref().is_some_and(|s| Rc::ptr_eq(s, other))
    }

    /// The notes of the open capture, shared with every tab and session on
    /// it; `None` without a capture.
    pub fn annotations(&self) -> Option<Ref<'_, Annotations>> {
        let record = self.record.as_ref()?.borrow();
        Some(Ref::map(record, |r| &r.annotations))
    }

    /// The shared links and notes record of the open capture.
    pub fn record_ref(&self) -> Option<&RecordRef> {
        self.record.as_ref()
    }

    /// Whether this tab's capture keeps its links and notes in `record`.
    fn shares_record(&self, record: &RecordRef) -> bool {
        self.record.as_ref().is_some_and(|r| Rc::ptr_eq(r, record))
    }

    /// The Call List filter text.
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Call List rows, clusters in order, then calls in cluster order, then
    /// keys in call order, narrowed by the filter.
    pub fn call_rows(&self) -> &[CallRow] {
        &self.views.rows
    }

    /// The tab's name in the tab strip and the status line: the view's
    /// title (screen and call key or method), at most [`MAX_TAB_LABEL`]
    /// characters.
    pub fn label(&self) -> String {
        tab_label(&self.view_title())
    }

    /// The file names of the tab's captures joined with ` + `, or
    /// `no capture`.
    pub fn capture_name(&self) -> String {
        self.session()
            .and_then(|s| crate::ui::bars::capture_names(&s.paths))
            .unwrap_or_else(|| NO_CAPTURE_NAME.to_string())
    }

    /// The untruncated title of the view: `Call List`, the call's method
    /// and short key on the Flow, the cursor message's on the Message
    /// screen, `diff` and both sides on the Diff, `empty` without a capture.
    fn view_title(&self) -> String {
        if self.session.is_none() {
            return EMPTY_TAB_TITLE.to_string();
        }
        match self.screen {
            Screen::CallList => CALL_LIST_TITLE.to_string(),
            Screen::Flow => self.flow_title(self.flow.as_ref().and_then(|f| f.rows.first())),
            Screen::Message => self.flow_title(
                self.flow
                    .as_ref()
                    .and_then(|f| f.rows.get(self.flow_cursor)),
            ),
            Screen::Diff => self.diff_title(),
            Screen::Greeting | Screen::Quit => CALL_LIST_TITLE.to_string(),
        }
    }

    /// `<label of row> <short call key>`, then ` linked` when the open
    /// call is made of several keys.
    fn flow_title(&self, row: Option<&FlowRow>) -> String {
        let call = self
            .flow
            .as_ref()
            .and_then(|f| self.views.calls.get(f.call));
        let key = call
            .and_then(|c| c.keys.first())
            .map(|k| tab_key(k))
            .unwrap_or_default();
        let method = row.map_or("", |r| r.label.as_str());
        let mut title = [method, key.as_str()]
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        if call.is_some_and(|c| c.linked) {
            title.push_str(" linked");
        }
        title
    }

    /// `diff <method> <stem of A>` and the stem of B joined by
    /// [`SIDES_JOIN`] when the sides are known,
    /// else `diff <label of A> <label of B>`, the labels taken from the
    /// open flow's rows.
    fn diff_title(&self) -> String {
        if let Some([a, b]) = &self.diff_sides {
            return format!(
                "{DIFF_TAB_TITLE} {} {}{SIDES_JOIN}{}",
                a.label, a.stem, b.stem
            );
        }
        let Some((a, b)) = self.diff_pair else {
            return DIFF_TAB_TITLE.to_string();
        };
        let label = |id: usize| {
            self.flow
                .as_ref()
                .and_then(|f| f.rows.iter().find(|r| r.message_id == id))
                .map_or_else(String::new, |r| r.label.clone())
        };
        format!("{DIFF_TAB_TITLE} {} {}", label(a), label(b))
            .trim_end()
            .to_string()
    }

    /// The tab as saved in `tabs.json`; `None` without a capture. The
    /// Diff is saved as the Flow of its A side.
    fn snapshot(&self) -> Option<SavedTab> {
        let session = self.session()?;
        let mut saved = SavedTab {
            paths: session.paths.clone(),
            hashes: session.hashes.clone(),
            merge: session.merge_options.clone(),
            decode: Some(tabs_file::decode_fingerprint(&session.decode_settings)),
            filter: self.filter.clone(),
            components: self.components.clone(),
            show_raw: self.show_raw,
            lanes_per_port: self.lanes_per_port,
            ..SavedTab::default()
        };
        let flow = self
            .flow
            .as_ref()
            .filter(|_| self.screen != Screen::CallList);
        let Some(flow) = flow else {
            saved.call_key = self.views.rows.get(self.list_cursor).map(|r| r.key.clone());
            return Some(saved);
        };
        saved.call_key = self
            .views
            .calls
            .get(flow.call)
            .and_then(|c| c.keys.first().cloned());
        let fingerprint = match (self.screen, self.diff_pair) {
            (Screen::Diff, Some((a, _))) => session.store.fingerprint(a).to_string(),
            _ => flow
                .rows
                .get(self.flow_cursor)
                .map(|r| r.fingerprint.clone())
                .unwrap_or_default(),
        };
        saved.fingerprint = Some(fingerprint).filter(|f| !f.is_empty());
        saved.screen = match self.screen {
            Screen::Message => SavedScreen::Message,
            _ => SavedScreen::Flow,
        };
        Some(saved)
    }

    /// A new tab on the same capture showing the same view: screen, call,
    /// cursors, filters and diff. Picks, a range being picked and the pane
    /// focus stay with this tab; mark A is app-wide and is not part of a
    /// tab. Its calls and rows are rebuilt by the caller.
    fn view_copy(&self) -> Tab {
        Tab {
            session: self.session.clone(),
            record: self.record.clone(),
            screen: self.screen,
            filter: self.filter.clone(),
            list_cursor: self.list_cursor,
            flow: self.flow.clone(),
            flow_cursor: self.flow_cursor,
            flow_scroll: self.flow_scroll,
            show_raw: self.show_raw,
            lanes_per_port: self.lanes_per_port,
            components: self.components.clone(),
            diff_rows: self.diff_rows.clone(),
            diff_pair: self.diff_pair,
            diff_sides: self.diff_sides.clone(),
            diff_cursor: self.diff_cursor,
            diff_hide_per_run: self.diff_hide_per_run,
            diff_only_changes: self.diff_only_changes,
            ..Tab::default()
        }
    }
}

/// Longest tab label in characters; longer ones end in an ellipsis.
pub const MAX_TAB_LABEL: usize = 24;
/// Title of a tab without a capture.
const EMPTY_TAB_TITLE: &str = "empty";
/// Title of a tab on the Call List.
const CALL_LIST_TITLE: &str = "Call List";
/// First word of the title of a tab on the Diff.
const DIFF_TAB_TITLE: &str = "diff";
/// Joins the file stems of the two sides in the title of a Diff tab.
const SIDES_JOIN: char = '\u{2194}';
/// Capture name of a tab without a capture, in the tab status.
const NO_CAPTURE_NAME: &str = "no capture";
/// Marks a label cut short.
const LABEL_ELLIPSIS: char = '\u{2026}';

/// `text` cut to [`MAX_TAB_LABEL`] characters.
fn tab_label(text: &str) -> String {
    shorten(text, MAX_TAB_LABEL)
}

/// `text` when it has at most `max` characters, else its first `max - 1`
/// characters and an ellipsis. A `max` of 0 gives an empty string.
pub(crate) fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let Some(kept) = max.checked_sub(1) else {
        return String::new();
    };
    let mut cut: String = text.chars().take(kept).collect();
    cut.push(LABEL_ELLIPSIS);
    cut
}

/// A call key as a tab shows it: SIP and Diameter keys without their
/// prefix and host part, at most [`SHORT_ID_CHARS`] characters; other keys
/// as [`short_id`] shows them.
fn tab_key(key: &str) -> String {
    let Some(rest) = key
        .strip_prefix("sip:")
        .or_else(|| key.strip_prefix("dia:"))
    else {
        return short_id(key);
    };
    let local = rest.split('@').next().unwrap_or(rest);
    local.chars().take(SHORT_ID_CHARS).collect()
}

/// The whole UI state: app-wide settings, popups and status, and the open
/// tabs, of which one is active.
pub struct App {
    pub popup: Popup,
    /// First line shown in the Keys popup.
    pub keys_scroll: u16,
    /// Rows the Keys popup showed when last drawn; bounds `keys_scroll`.
    pub keys_visible: Cell<u16>,
    pub settings: DecodeSettings,
    /// The Call-ID rules, loaded once at start; empty when the file is
    /// missing or invalid.
    rules: RuleSet,
    /// Recently opened captures, newest first, at most 10.
    pub recent: Vec<PathBuf>,
    /// One-line message for the status line; cleared on the next key.
    pub status: Option<StatusLine>,
    /// The folder the Open picker opens on: the start folder, then the
    /// folder it was last in.
    pub open_dir: PathBuf,
    /// The open Open picker's state, if any. Kept while the Quit popup
    /// asks, so declining returns to it.
    pub open_picker: Option<OpenPicker>,
    /// The Merge popup's state while it is open. The Open picker keeps its
    /// own state underneath, so Esc returns to it with its selection.
    pub merge_form: Option<MergeForm>,
    /// The Clean up popup's state while it is open.
    pub cleanup_form: Option<CleanupForm>,
    /// Whether `fzf` is installed, so the picker offers `ctrl-f`; `main`
    /// sets it.
    pub fzf_available: bool,
    /// The calls `Popup::ConfirmLink` asks about, while it is open.
    pub link_plan: Option<LinkPlan>,
    pub settings_form: SettingsForm,
    /// The open Name popup's state, if any.
    pub name_form: Option<NameForm>,
    /// The open leg color popup's state, if any.
    pub leg_color_form: Option<LegColorForm>,
    /// The open Show messages popup's state, if any.
    pub filter_form: Option<FilterForm>,
    /// The open Components popup's state, if any.
    pub components_form: Option<ComponentsForm>,
    /// The open Lane order popup's state, if any.
    pub lanes_form: Option<LanesForm>,
    /// The open copy menu's state, if any.
    pub copy_form: Option<CopyForm>,
    /// The open Export popup's state, if any.
    pub export_form: Option<ExportForm>,
    /// The open note or range label popup's state, if any.
    pub annotation_form: Option<AnnotationForm>,
    /// Text waiting to be sent to the clipboard; `main` drains it after a draw.
    pending_clipboard: Option<String>,
    data_dir: PathBuf,
    /// The open tabs; never empty.
    tabs: Vec<Tab>,
    /// Index of the tab keys and rendering go to.
    active: usize,
    /// The message marked as diff side A, in any tab.
    pub mark_a: Option<MarkRef>,
    /// A `g` was pressed where letters move: a digit 1 to 9 next jumps to
    /// that tab and a second `g` goes to the top.
    pending_go: bool,
    /// The Merge popup was opened with `ctrl-t`, so the merged captures
    /// open in a new tab.
    merge_in_new_tab: bool,
    /// Raw `tabs.json` entries of an earlier run that could not be
    /// restored. They are written back after the live tabs until the user
    /// opens a capture.
    kept_tabs: Vec<serde_json::Value>,
    /// Set while [`App::restore_tabs`] runs: opening a capture then neither
    /// saves the tabs nor touches the recent list.
    restoring: bool,
    /// The last write of `tabs.json` failed; switching tabs does not try
    /// again until a tab is opened or closed.
    tabs_save_failed: bool,
    /// False when an unreadable `tabs.json` could not be moved aside, so
    /// saving would overwrite it.
    tabs_saving: bool,
    /// When the greeting was shown, while it is in front of the tabs.
    greeting: Option<Instant>,
    /// When the quit screen was shown, and the popup it covers, while it
    /// is up.
    quitting: Option<(Instant, Popup)>,
}

impl App {
    /// Loads settings and recent files from `data_dir` and starts with the
    /// Open picker on the captures below `start_dir`.
    pub fn new(data_dir: PathBuf, start_dir: PathBuf) -> App {
        let (settings, settings_error) = match DecodeSettings::load(&data_dir.join(SETTINGS_FILE)) {
            Ok(s) => (s, None),
            Err(e) => (
                DecodeSettings::default(),
                Some(format!("settings not loaded, using defaults: {e}")),
            ),
        };
        let (rules, rules_error) = match RuleSet::load(&data_dir.join(RULES_FILE)) {
            Ok(r) => (r, None),
            Err(e) => (
                RuleSet::default(),
                Some(format!("call-id rules not loaded: {e}")),
            ),
        };
        let errors: Vec<String> = settings_error.into_iter().chain(rules_error).collect();
        let status = (!errors.is_empty()).then(|| StatusLine {
            text: errors.join("; "),
            kind: StatusKind::Error,
        });
        let recent = load_recent(&data_dir.join(RECENT_FILE));
        let mut app = App {
            popup: Popup::None,
            keys_scroll: 0,
            keys_visible: Cell::new(0),
            settings_form: SettingsForm::new(settings.clone()),
            settings,
            rules,
            name_form: None,
            merge_form: None,
            cleanup_form: None,
            leg_color_form: None,
            filter_form: None,
            components_form: None,
            lanes_form: None,
            copy_form: None,
            export_form: None,
            annotation_form: None,
            recent,
            status,
            open_dir: start_dir,
            open_picker: None,
            fzf_available: false,
            link_plan: None,
            pending_clipboard: None,
            data_dir,
            tabs: vec![Tab::default()],
            active: 0,
            mark_a: None,
            pending_go: false,
            merge_in_new_tab: false,
            kept_tabs: Vec::new(),
            restoring: false,
            tabs_save_failed: false,
            tabs_saving: true,
            greeting: None,
            quitting: None,
        };
        app.show_open_picker();
        app
    }

    /// Opens a capture named on the command line, as the Open picker does
    /// for a capture opened in a new tab: after the restored tabs, or in
    /// the empty first tab when none restored. A restored tab that already
    /// shows exactly that capture is made active instead. A failure goes to
    /// the status line and no tab is added.
    pub fn open_at_start(&mut self, path: &Path) {
        if let Some(index) = self.tab_showing(path) {
            self.switch_to(index);
            return;
        }
        self.open_picked_in_new_tab(&[path.to_path_buf()]);
    }

    /// The tab whose capture is the single file `path`, if one is open.
    fn tab_showing(&self, path: &Path) -> Option<usize> {
        let wanted = std::path::absolute(path).ok()?;
        self.tabs.iter().position(|tab| {
            tab.session()
                .is_some_and(|s| matches!(s.paths.as_slice(), [only] if *only == wanted))
        })
    }

    /// Puts the greeting in front of the tabs, as at start, closing the
    /// start-up Open picker behind it.
    pub fn show_greeting(&mut self) {
        self.greeting = Some(Instant::now());
        if self.popup == Popup::Open {
            self.close_open_picker();
        }
    }

    /// How long the greeting has been shown, or `None` when it is not.
    pub fn greeting_elapsed(&self) -> Option<Duration> {
        self.greeting.map(|shown| shown.elapsed())
    }

    /// The screen being shown: the quit screen or the greeting while one
    /// is up, otherwise the active tab's.
    pub fn screen(&self) -> Screen {
        if self.quitting.is_some() {
            return Screen::Quit;
        }
        match self.greeting {
            Some(_) => Screen::Greeting,
            None => self.tab().screen,
        }
    }

    /// Shows the quit screen in front of everything, remembering the popup
    /// it covers so `n` can bring it back.
    pub fn show_quit(&mut self) {
        self.quitting = Some((Instant::now(), self.popup));
        self.popup = Popup::None;
    }

    /// How long the animated skull has been shown, on the greeting or the
    /// quit screen; `None` when neither is up.
    pub fn animation_elapsed(&self) -> Option<Duration> {
        match self.quitting {
            Some((shown, _)) => Some(shown.elapsed()),
            None => self.greeting_elapsed(),
        }
    }

    /// Keys of the quit screen: `y` saves the tabs and quits; `n` or Esc
    /// go back to exactly where the user was. Every other key does
    /// nothing.
    fn quit_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Continue;
        }
        match key.code {
            KeyCode::Char('y' | 'Y') => {
                self.save_tabs();
                return Action::Quit;
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                if let Some((_, popup)) = self.quitting.take() {
                    self.popup = popup;
                }
            }
            _ => {}
        }
        Action::Continue
    }

    /// The number of tabs with a capture open.
    pub fn open_tab_count(&self) -> usize {
        self.tabs.iter().filter(|t| t.session.is_some()).count()
    }

    /// Keys of the greeting: `enter` shows the tabs, or the Open picker
    /// when none has a capture; `o` opens the picker, `?` the keys and `q`
    /// quits. Every other key does nothing.
    fn greeting_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Continue;
        }
        match key.code {
            KeyCode::Enter => {
                self.greeting = None;
                if self.open_tab_count() == 0 {
                    self.show_open_picker();
                }
            }
            KeyCode::Char('o') => {
                self.greeting = None;
                self.show_open_picker();
            }
            KeyCode::Char('?') => {
                self.popup = Popup::Keys;
                self.keys_scroll = 0;
            }
            KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::Continue
    }

    /// The active tab.
    pub fn tab(&self) -> &Tab {
        &self.tabs[self.active]
    }

    /// The active tab, for changing it.
    pub fn tab_mut(&mut self) -> &mut Tab {
        &mut self.tabs[self.active]
    }

    /// Every open tab, in strip order.
    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }

    /// Index of the active tab in [`App::tabs`].
    pub fn active(&self) -> usize {
        self.active
    }

    /// A handle on the active tab's session, so it can be borrowed while
    /// `self` changes.
    fn session_rc(&self) -> Option<SessionRef> {
        self.tab().session.clone()
    }

    /// Makes tab `index` active, the last one when `index` is past the end,
    /// and says in the status line which tab now shows and, on its Flow,
    /// in which tab mark A is.
    pub fn switch_to(&mut self, index: usize) {
        self.active = index.min(self.tabs.len() - 1);
        self.announce_tab();
        self.announce_mark();
        self.save_tabs_on_switch();
    }

    /// Adds where mark A is to the status line when the active tab shows
    /// the Flow and A is in another tab, as the status line shows it once
    /// it is empty (see [`crate::ui::flow::mark_status`]).
    fn announce_mark(&mut self) {
        if self.tab().screen != Screen::Flow {
            return;
        }
        if let Some(text) = crate::ui::flow::mark_status(self) {
            self.add_info(text);
        }
    }

    /// `tab <i> of <n> · <label> · <capture>` for the active tab, as info.
    fn announce_tab(&mut self) {
        let tab = self.tab();
        let text = format!(
            "tab {} of {}{SEP}{}{SEP}{}",
            self.active + 1,
            self.tabs.len(),
            tab.label(),
            tab.capture_name(),
            SEP = crate::ui::bars::SEPARATOR,
        );
        self.set_info(text);
    }

    /// Makes the next tab active, or the previous one, wrapping around.
    fn step_tab(&mut self, forward: bool) {
        let len = self.tabs.len();
        let next = match forward {
            true => (self.active + 1) % len,
            false => (self.active + len - 1) % len,
        };
        self.switch_to(next);
    }

    /// Makes tab `index` (from 0) active; a tab that is not open is
    /// reported and nothing changes.
    fn go_to_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            self.set_info(format!("no tab {}, {} open", index + 1, self.tabs.len()));
            return;
        }
        self.switch_to(index);
    }

    /// Closes the active tab and activates its right neighbour, or the left
    /// one when it was the last. Closing the only tab leaves one empty tab
    /// and opens the Open picker. Closing the tab of mark A clears the mark
    /// and says so.
    fn close_tab(&mut self) {
        self.tabs_save_failed = false;
        let closed = self.active;
        self.tabs.remove(closed);
        let mark_cleared = self.forget_tab(closed);
        if self.tabs.is_empty() {
            self.tabs.push(Tab::default());
            self.active = 0;
            self.show_open_picker();
            self.save_tabs();
        } else {
            self.switch_to(self.active);
        }
        if mark_cleared {
            self.add_info(MARK_CLEARED_INFO.to_string());
        }
    }

    /// Updates the tab indexes held by mark A and by the diff sides after
    /// tab `closed` was removed: later tabs move one down, the closed one is
    /// dropped. Returns whether mark A was in the closed tab and so cleared.
    fn forget_tab(&mut self, closed: usize) -> bool {
        for tab in &mut self.tabs {
            for side in tab.diff_sides.iter_mut().flatten() {
                side.tab = side.tab.and_then(|t| index_after_close(t, closed));
            }
        }
        let Some(mark) = self.mark_a else {
            return false;
        };
        self.mark_a = index_after_close(mark.tab, closed).map(|tab| MarkRef { tab, ..mark });
        self.mark_a.is_none()
    }

    /// Clears mark A when it is in the active tab, whose flow or capture is
    /// about to change.
    fn clear_mark_here(&mut self) {
        if self.mark_a.is_some_and(|m| m.tab == self.active) {
            self.mark_a = None;
        }
    }

    /// Opens what is under the cursor in a new tab on the same capture:
    /// on the Call List the cursor row's call flow, elsewhere the same
    /// view (the Flow with its cursor message, the Message, the Diff).
    fn open_view_in_new_tab(&mut self) {
        if self.tab().session.is_none() {
            self.set_info(NO_CAPTURE_FOR_TAB_INFO.to_string());
            return;
        }
        let call = match self.tab().screen {
            Screen::CallList => {
                let Some(call) = self
                    .tab()
                    .views
                    .rows
                    .get(self.tab().list_cursor)
                    .map(|r| r.call)
                else {
                    self.set_info(NO_CALL_FOR_TAB_INFO.to_string());
                    return;
                };
                if self.build_flow(call).rows.is_empty() {
                    self.set_info(COMPONENTS_HIDE_CALL_INFO.to_string());
                    return;
                }
                Some(call)
            }
            _ => None,
        };
        let tab = self.tab().view_copy();
        self.open_tab(tab);
        self.rebuild_views();
        if let Some(call) = call {
            self.open_flow(call);
        }
        self.announce_tab();
        self.save_tabs();
    }

    /// Runs `open` on a new empty tab made active. When it fails the tab
    /// is dropped and the previous tab is active again.
    fn in_new_tab(
        &mut self,
        open: impl FnOnce(&mut App) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let previous = self.active;
        self.open_tab(Tab::default());
        let result = open(self);
        if result.is_err() {
            self.tabs.pop();
            self.active = previous;
        }
        result
    }

    /// The tab keys: `T` new tab, `{` `}` previous and next, `ctrl-w` to
    /// close. `g` then a digit to jump is read by [`App::read_key`]. They
    /// are text while the Call List filter is typed. Returns whether the
    /// key was used.
    fn tab_key(&mut self, key: KeyEvent) -> bool {
        if self.tab().screen == Screen::CallList && self.tab().filter_editing {
            return false;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('w') if ctrl => self.close_tab(),
            _ if ctrl => return false,
            KeyCode::Char('T') => self.open_view_in_new_tab(),
            KeyCode::Char('{') => self.step_tab(false),
            KeyCode::Char('}') => self.step_tab(true),
            _ => return false,
        }
        true
    }

    /// Reads a raw key as the popups and screens see it, through
    /// [`Nav::read`]: where letters move, `j` comes out as the down arrow
    /// and so on, and in a text field `ctrl-n` and `ctrl-p` come out as the
    /// arrows. Where letters move a `g` is held for the next key: `g` again
    /// is Home, a digit 1 to 9 with no popup open jumps to that tab, and
    /// anything else drops the `g` and is read as usual. Returns `None` for
    /// a key used up here.
    fn read_key(&mut self, key: KeyEvent) -> Option<KeyEvent> {
        let after_go = std::mem::take(&mut self.pending_go);
        let letters = self.letters();
        let plain = !key.modifiers.contains(KeyModifiers::CONTROL);
        let moving = letters == Letters::Move && plain;
        if moving && key.code == KeyCode::Char('g') {
            self.pending_go = !after_go;
            return after_go.then(|| Nav::Top.key());
        }
        if moving && after_go && self.popup == Popup::None {
            if let Some(digit) = tab_digit(key.code) {
                self.status = None;
                self.go_to_tab(digit - 1);
                return None;
            }
        }
        match Nav::read(key, letters) {
            // An arrow or page key passes as it is, modifiers and all, so
            // shift with an arrow still moves a lane.
            Some(nav) if Nav::of(key) != Some(nav) => Some(nav.key()),
            _ => Some(key),
        }
    }

    /// What letters mean for the next key: text while a text field has
    /// the keys (the Open picker, Name, note, the typed fields of Export,
    /// Merge, Clean up and Settings, the Show messages search and the Call
    /// List filter), moves everywhere else.
    fn letters(&self) -> Letters {
        let typing = match self.popup {
            Popup::Open | Popup::Name | Popup::Annotation => true,
            Popup::Export => self
                .export_form
                .as_ref()
                .is_some_and(|f| f.editing || f.picker.is_some()),
            Popup::Merge => self
                .merge_form
                .as_ref()
                .is_some_and(|f| f.editing.is_some()),
            Popup::Cleanup => self
                .cleanup_form
                .as_ref()
                .is_some_and(|f| f.editing.is_some()),
            Popup::Filter => self.filter_form.as_ref().is_some_and(|f| f.searching),
            Popup::Settings(_) => self.settings_form.input.is_some(),
            Popup::None => self.tab().screen == Screen::CallList && self.tab().filter_editing,
            Popup::ConfirmLink
            | Popup::Keys
            | Popup::LegColor
            | Popup::Components
            | Popup::Lanes
            | Popup::Copy => false,
        };
        match typing {
            true => Letters::Text,
            false => Letters::Move,
        }
    }

    /// Adds `tab` after the last tab and makes it active.
    pub fn open_tab(&mut self, tab: Tab) {
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    /// The tabs file in the data directory.
    fn tabs_path(&self) -> PathBuf {
        self.data_dir.join(TABS_FILE)
    }

    /// Writes the open tabs to `tabs.json`, then the entries kept from an
    /// earlier run. A tab with no capture is not saved. A failure is an
    /// error status; callers go on, so quitting is never blocked.
    pub fn save_tabs(&mut self) {
        self.tabs_save_failed = false;
        if let Err(e) = self.write_tabs() {
            self.set_error(format!("cannot save tabs: {e}"));
        }
    }

    /// Saves after a tab switch. A failure is added to the announcement as
    /// a short suffix, and nothing is tried again until a tab is opened or
    /// closed.
    fn save_tabs_on_switch(&mut self) {
        if self.tabs_save_failed {
            return;
        }
        if let Err(e) = self.write_tabs() {
            let shown = self.status.take().map(|s| s.text).unwrap_or_default();
            self.set_error(format!("{shown}{STATUS_JOIN}cannot save tabs: {e}"));
        }
    }

    /// Writes `tabs.json`; remembers a failure in `tabs_save_failed`.
    fn write_tabs(&mut self) -> Result<(), tabs_file::TabsFileError> {
        if !self.tabs_saving {
            return Ok(());
        }
        let saved: Vec<(usize, SavedTab)> = self
            .tabs
            .iter()
            .enumerate()
            .filter_map(|(i, tab)| tab.snapshot().map(|saved| (i, saved)))
            .collect();
        let active = saved.iter().take_while(|(i, _)| *i < self.active).count();
        let file = TabsFile {
            active,
            tabs: saved.into_iter().map(|(_, tab)| tab).collect(),
        };
        let result = tabs_file::save(&self.tabs_path(), &file, &self.kept_tabs);
        self.tabs_save_failed = result.is_err();
        result
    }

    /// Moves an unreadable `tabs.json` to `tabs.json.corrupt` so the next
    /// save cannot destroy it; when that fails, tabs are not saved this
    /// session.
    fn set_corrupt_tabs_aside(&mut self) {
        let path = self.tabs_path();
        if fs::rename(&path, path.with_extension("json.corrupt")).is_err() {
            self.tabs_saving = false;
        }
    }

    /// Opens the tabs saved by the last run, as the first thing after
    /// start. Each tab opens through [`App::open_captures_expecting`], so
    /// tabs on one capture share a session and a missing or changed file
    /// skips its tab. Every tab's status is kept, changed decode settings
    /// add an info note, and one error lists everything skipped, all
    /// joined on one status line. Skipped entries stay in
    /// `kept_tabs`, and an unreadable file is moved aside, so a start that
    /// restored less never overwrites what was saved. When no tab restores
    /// the app is left as it started.
    pub fn restore_tabs(&mut self) {
        if self.tabs.len() != 1 || self.tab().session.is_some() {
            return;
        }
        let file = match tabs_file::load(&self.tabs_path()) {
            Ok(Some(file)) => file,
            Ok(None) => return,
            Err(e) => {
                self.set_corrupt_tabs_aside();
                self.add_error(format!("tabs not restored: {e}"));
                return;
            }
        };
        self.restoring = true;
        let fingerprint = tabs_file::decode_fingerprint(&self.settings);
        let mut restored = Vec::new();
        let mut problems = Vec::new();
        let mut settings_changed = false;
        for (i, raw) in file.tabs.iter().enumerate() {
            let saved = match tabs_file::parse_tab(raw) {
                Ok(saved) => saved,
                Err(e) => {
                    problems.push(format!("tab {}: {e}", i + 1));
                    self.kept_tabs.push(raw.clone());
                    continue;
                }
            };
            match self.restore_tab(&saved) {
                Ok(()) => {
                    restored.push(i);
                    let was = saved.decode.as_deref();
                    settings_changed |= was.is_some_and(|d| d != fingerprint);
                }
                Err(e) => {
                    problems.push(format!("{}: {e}", paths_label(&saved.paths)));
                    self.kept_tabs.push(raw.clone());
                }
            }
        }
        self.restoring = false;
        if !restored.is_empty() {
            self.tabs.remove(0);
            self.active = restored
                .iter()
                .position(|&i| i >= file.active)
                .unwrap_or(restored.len() - 1);
            self.open_picker = None;
            self.popup = Popup::None;
        }
        if settings_changed {
            self.add_info(SETTINGS_CHANGED_INFO.to_string());
        }
        if !problems.is_empty() {
            self.add_error(format!("tabs skipped: {}", problems.join("; ")));
        }
    }

    /// Opens one saved tab as a new active tab and puts its view back.
    fn restore_tab(&mut self, saved: &SavedTab) -> Result<(), AppError> {
        self.in_new_tab(|app| {
            let opts = saved.merge.clone();
            app.open_captures_expecting(&saved.paths, &saved.hashes, opts)
        })?;
        self.seat_tab(saved);
        Ok(())
    }

    /// Puts the active tab's filter, view options and cursor back. The
    /// Call List cursor goes to the call key, also for the Flow and
    /// Message screens, which then open that call and seat the cursor on
    /// the message fingerprint. A call gone from the capture, or hidden by
    /// the components filter, leaves the Call List with an info status.
    fn seat_tab(&mut self, saved: &SavedTab) {
        self.tab_mut().components = saved.components.clone();
        self.tab_mut().show_raw = saved.show_raw;
        self.tab_mut().lanes_per_port = saved.lanes_per_port;
        self.rebuild_views();
        self.set_filter(&saved.filter);
        let Some(key) = saved.call_key.as_deref() else {
            return;
        };
        let at = self.tab().views.rows.iter().position(|r| r.key == key);
        if let Some(at) = at {
            self.tab_mut().list_cursor = at;
        }
        if saved.screen == SavedScreen::CallList {
            return;
        }
        let call = self
            .calls()
            .iter()
            .find(|c| c.keys.iter().any(|k| k == key))
            .map(|c| c.id);
        let Some(call) = call else {
            self.set_info(format!("call {key} is no longer in the capture"));
            return;
        };
        self.open_flow(call);
        let rows = self.tab().flow.as_ref().map(|f| f.rows.as_slice());
        let has_rows = rows.is_some_and(|r| !r.is_empty());
        let at = rows.and_then(|rows| {
            let fingerprint = saved.fingerprint.as_deref()?;
            rows.iter().position(|r| r.fingerprint == fingerprint)
        });
        if let Some(at) = at {
            self.tab_mut().flow_cursor = at;
        }
        if saved.screen == SavedScreen::Message && has_rows {
            self.tab_mut().pane_line = 0;
            self.tab_mut().screen = Screen::Message;
        }
    }

    /// Reads and decodes a capture, loads its links and shows the Call List.
    /// The one-file case of [`App::open_captures`].
    pub fn open_capture(&mut self, path: &Path) -> Result<(), AppError> {
        self.open_captures(&[path.to_path_buf()], MergeOptions::default())
    }

    /// Reads, decodes and merges several captures into one view (see
    /// [`load_captures`]), loads the links of the combined hash and shows
    /// the Call List. Their summed size is capped at 1 GiB. On error
    /// nothing changes.
    pub fn open_captures(&mut self, paths: &[PathBuf], opts: MergeOptions) -> Result<(), AppError> {
        self.open_verified(paths, None, opts)
    }

    /// Like [`App::open_captures`], first checking that each file still has
    /// the SHA-256 in `hashes` (same order as `paths`) it had when it was
    /// selected. A file that changed is an [`AppError::Changed`] and nothing
    /// opens.
    pub fn open_captures_expecting(
        &mut self,
        paths: &[PathBuf],
        hashes: &[String],
        opts: MergeOptions,
    ) -> Result<(), AppError> {
        self.open_verified(paths, Some(hashes), opts)
    }

    /// Opens `paths` as one session, checking them against `expected`
    /// hashes when given.
    fn open_verified(
        &mut self,
        paths: &[PathBuf],
        expected: Option<&[String]>,
        opts: MergeOptions,
    ) -> Result<(), AppError> {
        if paths.is_empty() {
            return Err(AppError::NoCaptures);
        }
        if let Some(expected) = expected.filter(|e| e.len() != paths.len()) {
            return Err(AppError::HashCount {
                paths: paths.len(),
                hashes: expected.len(),
            });
        }
        let kept = distinct_indices(paths);
        let mut opts = opts;
        if paths.len() > 1 {
            opts.captured_on = kept_hosts(&opts.captured_on, &kept);
        }
        let (paths, expected) = distinct_captures(paths, expected, &kept);
        let paths = paths.as_slice();
        let data = read_all_capped(paths)?;
        let hashes: Vec<String> = data.iter().map(|d| capture_hash(d)).collect();
        if let Some(expected) = &expected {
            check_unchanged(paths, &hashes, expected)?;
        }
        let hash = combined_hash(&hashes);
        let paths: Vec<PathBuf> = paths
            .iter()
            .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()))
            .collect();
        let (session, links_status, fresh) = match self.shared_session(&hash, &opts) {
            Some(shared) => (shared, None, false),
            None => {
                let (decoded, report) = load_captures(&data, &self.settings, &opts)?;
                let (record, links_status, fresh) = match self.shared_record(&hash) {
                    Some(record) => (record, None, false),
                    None => {
                        let (record, links_status) = self.new_record(&hash);
                        (record, links_status, true)
                    }
                };
                let links = record.borrow().known_links.clone();
                let session = Session {
                    paths: paths.clone(),
                    hashes,
                    hash,
                    merge_options: opts,
                    report,
                    stats: decoded.stats,
                    hosts: decoded.hosts,
                    store: Store::with_rules(decoded.messages, links, &self.rules),
                    decode_settings: self.settings.clone(),
                    record,
                    #[cfg(test)]
                    redecodes: 0,
                };
                (Rc::new(RefCell::new(session)), links_status, fresh)
            }
        };
        drop(data);
        let record = session.borrow().record.clone();
        self.tab_mut().session = Some(session);
        self.tab_mut().record = Some(record);
        self.tab_mut().filter.clear();
        self.tab_mut().filter_editing = false;
        self.tab_mut().components = ComponentFilter::default();
        self.reset_capture_views();
        self.rebuild_views();
        self.tab_mut().screen = Screen::CallList;
        self.open_picker = None;
        self.show_links_status(links_status);
        self.annotation_form = None;
        self.tab_mut().range_start = None;
        if fresh {
            self.load_annotations();
        }
        self.remember_recent(&paths);
        self.hint_cleanup();
        if !self.restoring {
            self.kept_tabs.clear();
            self.save_tabs();
        }
        Ok(())
    }

    /// Shows the links status of a capture just opened, or clears the
    /// status when there is none. While tabs are being restored it is added
    /// to what earlier tabs reported, so no tab's status is lost.
    fn show_links_status(&mut self, links_status: Option<String>) {
        match (links_status, self.restoring) {
            (Some(text), true) => self.add_error(text),
            (Some(text), false) => self.set_error(text),
            (None, true) => {}
            (None, false) => self.status = None,
        }
    }

    /// The session another tab already holds for the captures with combined
    /// hash `hash`, merged with `opts` and decoded like the current
    /// settings, so a second tab on one capture shares its store. The
    /// active tab's session is never reused, even when another tab shares
    /// it: opening again in the active tab decodes again.
    fn shared_session(&self, hash: &str, opts: &MergeOptions) -> Option<SessionRef> {
        self.other_sessions().into_iter().find(|s| {
            let s = s.borrow();
            s.hash == hash
                && s.merge_options == *opts
                && self.settings.decodes_like(&s.decode_settings)
        })
    }

    /// The links and notes record any session already holds for the
    /// capture with combined hash `hash`, so sessions on one capture with
    /// other merge options or decode settings share it. Unlike
    /// [`App::shared_session`], the active tab's session counts too: a tab
    /// that opens its capture again keeps the one record of that hash, so
    /// its notes are not read again from disk over unsaved ones.
    fn shared_record(&self, hash: &str) -> Option<RecordRef> {
        self.distinct_sessions()
            .iter()
            .map(|s| s.borrow().record.clone())
            .find(|r| r.borrow().hash == hash)
    }

    /// Every distinct session the tabs hold except the active tab's.
    fn other_sessions(&self) -> Vec<SessionRef> {
        let active = self.tab().session_ref();
        self.distinct_sessions()
            .into_iter()
            .filter(|s| !active.is_some_and(|a| Rc::ptr_eq(a, s)))
            .collect()
    }

    /// A record for the capture with combined hash `hash`, its links read
    /// from disk (see [`App::load_links`]) and its notes still empty, and
    /// the links status to show.
    fn new_record(&self, hash: &str) -> (RecordRef, Option<String>) {
        let (links, links_saving, links_status) = self.load_links(hash);
        let record = CaptureRecord {
            hash: hash.to_string(),
            known_links: links,
            links_saving,
            annotations: Annotations::default(),
            annotations_saving: true,
        };
        (Rc::new(RefCell::new(record)), links_status)
    }

    /// Tells in the status line that the open capture holds duplicates or
    /// several capture points, when it is a single capture shown as it was
    /// read and nothing else is on the status line.
    fn hint_cleanup(&mut self) {
        if self.status.is_some() {
            return;
        }
        let Some(session_rc) = self.session_rc() else {
            return;
        };
        let session = session_rc.borrow();
        if session.report.is_some() {
            return;
        }
        let [path] = session.paths.as_slice() else {
            return;
        };
        let messages = session.store.messages();
        if !has_several_capture_points(messages) {
            return;
        }
        let report = report_refs(&split_capture_refs(messages), &MergeOptions::default());
        if report.per_source.len() < 2 {
            return;
        }
        let file = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let text = format!(
            "{} has {} duplicate packets and {} capture sources \u{b7} D clean up",
            file.unwrap_or_default(),
            report.duplicates,
            report.per_source.len()
        );
        self.set_info(text);
    }

    /// Loads the links for `hash`. An unreadable file is renamed to
    /// `<hash>.json.corrupt` and the capture opens without links; if the
    /// rename fails, saving is disabled so the file is never overwritten.
    /// Returns the links, whether saving is allowed, and a status message.
    fn load_links(&self, hash: &str) -> (Links, bool, Option<String>) {
        let path = links_path(&self.data_dir, hash);
        let error = match Links::load(&path) {
            Ok(links) => return (links, true, None),
            Err(e) => e,
        };
        let corrupt = path.with_extension("json.corrupt");
        let (saving, outcome) = match fs::rename(&path, &corrupt) {
            Ok(()) => (true, format!("moved to {}", corrupt.display())),
            Err(e) => (
                false,
                format!("cannot move it aside ({e}), links will not be saved this session"),
            ),
        };
        let status = format!(
            "links file {} unreadable ({error}), opened without links; {outcome}",
            path.display()
        );
        (Links::default(), saving, Some(status))
    }

    /// Validates and saves `settings`, then re-decodes every open capture
    /// keeping every known link. On error nothing changes.
    ///
    /// Each capture is read again from its path, once however many tabs
    /// show it, and every tab showing it is refreshed. When a file is gone
    /// or its SHA-256 no longer matches, the settings still apply but the
    /// previous decode of that capture is kept and `status` says why.
    /// When only the names or the message filter changed, nothing is decoded
    /// again: see [`App::apply_view_settings`].
    pub fn apply_settings(&mut self, settings: DecodeSettings) -> Result<(), AppError> {
        settings.validate()?;
        let sessions = self.distinct_sessions();
        let stale: Vec<SessionRef> = sessions
            .iter()
            .filter(|s| !settings.decodes_like(&s.borrow().decode_settings))
            .cloned()
            .collect();
        let decoded_like = if sessions.is_empty() {
            settings.decodes_like(&self.settings)
        } else {
            stale.is_empty()
        };
        if decoded_like {
            return self.apply_view_settings(settings);
        }
        let mut redecodes = Vec::with_capacity(stale.len());
        for session in stale {
            let outcome = redecode(&session.borrow(), &settings)?;
            redecodes.push((session, outcome));
        }
        let renamed =
            settings.hosts != self.settings.hosts || settings.aliases != self.settings.aliases;
        settings.save(&self.data_dir.join(SETTINGS_FILE))?;
        self.settings = settings;
        let active = self.active;
        let redecoded: Vec<SessionRef> = redecodes.iter().map(|(s, _)| s.clone()).collect();
        let mut reported = false;
        for (session, outcome) in redecodes {
            self.apply_redecode(&session, outcome, &mut reported);
        }
        for index in 0..self.tabs.len() {
            let tab = &self.tabs[index];
            if redecoded.iter().any(|s| tab.shares_session(s)) {
                continue;
            }
            self.active = index;
            self.refresh_view(renamed);
        }
        self.active = active;
        Ok(())
    }

    /// Every distinct session the tabs hold, each once, in tab order.
    fn distinct_sessions(&self) -> Vec<SessionRef> {
        let mut sessions: Vec<SessionRef> = Vec::new();
        for session in self.tabs.iter().filter_map(Tab::session_ref) {
            if !sessions.iter().any(|s| Rc::ptr_eq(s, session)) {
                sessions.push(session.clone());
            }
        }
        sessions
    }

    /// Puts the outcome of re-decoding `session` in place and refreshes
    /// every tab showing it: a new decode resets the tab's cursors and
    /// picks and reopens its flow; an unavailable one keeps the previous
    /// decode and says why: the first such report replaces the status and
    /// later ones, flagged by `reported`, are added to it. A new decode
    /// closes every Diff with a side on `session`, see
    /// [`App::close_stale_diff`], and says so when it clears mark A. Leaves
    /// the last tab showing `session` active.
    fn apply_redecode(&mut self, session: &SessionRef, outcome: Redecode, reported: &mut bool) {
        let popup = self.popup;
        let decoded = matches!(outcome, Redecode::Decoded(..));
        let marked = self.mark_a.is_some();
        match outcome {
            Redecode::Decoded(decoded, report) => {
                let links = session.borrow().record.borrow().known_links.clone();
                let mut session = session.borrow_mut();
                session.store = Store::with_rules(decoded.messages, links, &self.rules);
                session.stats = decoded.stats;
                session.hosts = decoded.hosts;
                session.report = report;
                session.decode_settings = self.settings.clone();
                #[cfg(test)]
                {
                    session.redecodes += 1;
                }
            }
            Redecode::Unavailable(reason) => {
                let text = format!(
                    "{reason}; kept the previous decode, reopen the file to decode it again"
                );
                if *reported {
                    self.add_error(text);
                } else {
                    self.set_error(text);
                }
                *reported = true;
            }
        }
        let mut persisted = false;
        for index in 0..self.tabs.len() {
            if !self.tabs[index].shares_session(session) {
                continue;
            }
            self.active = index;
            let open_flow = self.open_flow_anchor();
            let on_diff = self.tab().screen == Screen::Diff;
            if decoded {
                self.reset_capture_views();
                self.popup = popup;
            }
            if decoded && !persisted {
                self.persist_links();
                persisted = true;
            }
            self.rebuild_views();
            if let Some(anchor) = open_flow {
                self.restore_flow(anchor);
            }
            if decoded && on_diff {
                self.close_stale_diff(index);
            }
        }
        if decoded {
            self.close_diffs_against(session);
        }
        if marked && self.mark_a.is_none() {
            self.add_info(MARK_REDECODED_INFO.to_string());
        }
    }

    /// Takes tab `index`, the active one, off a Diff whose messages were
    /// decoded again: back to its Flow, or the Call List when its call is
    /// gone, with an info note naming the tab.
    fn close_stale_diff(&mut self, index: usize) {
        if self.tab().screen == Screen::Diff {
            self.tab_mut().screen = Screen::Flow;
        }
        let tab = self.tab_mut();
        tab.diff_rows.clear();
        tab.diff_pair = None;
        tab.diff_sides = None;
        tab.diff_cursor = 0;
        self.add_info(format!("the diff in tab {} {DIFF_CLOSED_INFO}", index + 1));
    }

    /// Closes every Diff whose B side is in a tab on `session`, just decoded
    /// again, when the Diff's own tab is on another session: its B message
    /// id no longer names the same message. The tab keeps its Flow.
    fn close_diffs_against(&mut self, session: &SessionRef) {
        let active = self.active;
        for index in 0..self.tabs.len() {
            let tab = &self.tabs[index];
            if tab.screen != Screen::Diff || tab.shares_session(session) {
                continue;
            }
            let b_tab = tab.diff_sides.as_ref().and_then(|[_, b]| b.tab);
            let stale = b_tab
                .and_then(|b| self.tabs.get(b))
                .is_some_and(|b| b.shares_session(session));
            if stale {
                self.active = index;
                self.close_stale_diff(index);
            }
        }
        self.active = active;
    }

    /// Rebuilds the active tab after a link, unlink or color change made in
    /// another tab on its capture, keeping its open flow, also the one under
    /// a Diff, on the same call and message.
    fn refresh_after_session_change(&mut self) {
        let open_flow = self.open_flow_anchor();
        self.rebuild_views();
        if let Some(anchor) = open_flow {
            self.restore_flow(anchor);
        }
    }

    /// Refreshes every other tab on the active tab's capture, whichever
    /// session it holds, after a change to the capture's links or colors
    /// (see [`App::refresh_after_session_change`]). The active tab stays
    /// active.
    fn refresh_sibling_tabs(&mut self) {
        let Some(record) = self.tab().record.clone() else {
            return;
        };
        let active = self.active;
        for index in 0..self.tabs.len() {
            if index == active || !self.tabs[index].shares_record(&record) {
                continue;
            }
            self.active = index;
            self.refresh_after_session_change();
        }
        self.active = active;
    }

    /// Saves settings that differ from the current ones only in how the
    /// decode is shown: names and the message filter. The capture is not
    /// read again. Picks, mark and scroll stay where they were; the open
    /// flow is rebuilt and keeps its cursor on the same message, see
    /// [`App::refresh_open_flow`]. A change of names renames lanes, so an
    /// active components filter, which holds lane names, is cleared.
    fn apply_view_settings(&mut self, settings: DecodeSettings) -> Result<(), AppError> {
        let renamed =
            settings.hosts != self.settings.hosts || settings.aliases != self.settings.aliases;
        settings.save(&self.data_dir.join(SETTINGS_FILE))?;
        self.settings = settings;
        let active = self.active;
        for index in 0..self.tabs.len() {
            self.active = index;
            self.refresh_view(renamed);
        }
        self.active = active;
        Ok(())
    }

    /// Refreshes the active tab after a view-only settings change: clears
    /// its components filter when names changed, rebuilds its rows and its
    /// open flow.
    fn refresh_view(&mut self, renamed: bool) {
        if renamed {
            self.clear_components();
        }
        self.rebuild_views();
        self.refresh_open_flow();
    }

    /// Clears an active components filter after its lane names changed,
    /// saying so in the status line. An inactive filter is left alone.
    fn clear_components(&mut self) {
        if !self.tab().components.active() {
            return;
        }
        self.tab_mut().components = ComponentFilter::default();
        self.set_info(COMPONENTS_CLEARED_INFO.to_string());
    }

    /// Rebuilds the open flow after a view-only change. The cursor stays on
    /// its message when it is still shown. A flow left without messages is
    /// dropped; when it was on screen, the screen goes back to the Call List
    /// with a status line.
    fn refresh_open_flow(&mut self) {
        let Some(old) = self.tab_mut().flow.take() else {
            return;
        };
        let flow = self.build_flow(old.call);
        if flow.rows.is_empty() {
            if matches!(self.tab().screen, Screen::Flow | Screen::Message) {
                self.tab_mut().screen = Screen::CallList;
                self.set_info(ALL_HIDDEN_INFO.to_string());
            }
            return;
        }
        let ids = |f: &Flow| f.rows.iter().map(|r| r.message_id).collect::<Vec<_>>();
        self.tab_mut().flow_cursor =
            settled_cursor(&ids(&old), self.tab().flow_cursor, &ids(&flow));
        self.tab_mut().flow = Some(flow);
        self.sync_pane();
    }

    /// The call keys and message id the Flow, Message or Diff screen is
    /// showing, so a re-decode or a link can reopen the same flow.
    fn open_flow_anchor(&self) -> Option<(Vec<String>, Option<usize>)> {
        if self.tab().screen == Screen::CallList {
            return None;
        }
        let flow = self.tab().flow.as_ref()?;
        let call = self.tab().views.calls.get(flow.call)?;
        let message = flow.rows.get(self.tab().flow_cursor).map(|r| r.message_id);
        Some((call.keys.clone(), message))
    }

    /// Rebuilds the flow of the call that holds one of `keys`, keeping the
    /// cursor on `message` when it is still there. Without such a call the
    /// screen falls back to the Call List; so it does, with a status line,
    /// when the components filter hides every message of the call.
    fn restore_flow(&mut self, (keys, message): (Vec<String>, Option<usize>)) {
        let call = self
            .tab()
            .views
            .calls
            .iter()
            .position(|c| c.keys.iter().any(|k| keys.contains(k)));
        let Some(call) = call else {
            self.tab_mut().screen = Screen::CallList;
            return;
        };
        let flow = self.build_flow(call);
        if flow.rows.is_empty() {
            self.tab_mut().flow = None;
            self.tab_mut().screen = Screen::CallList;
            self.set_info(COMPONENTS_HIDE_CALL_INFO.to_string());
            return;
        }
        self.tab_mut().flow_cursor = message
            .and_then(|id| flow.rows.iter().position(|r| r.message_id == id))
            .unwrap_or(0);
        self.tab_mut().flow = Some(flow);
        // A re-decode may give the same id to another message.
        self.tab_mut().pane_line = 0;
        self.tab_mut().pane_message = self.current_message().map(|m| m.id);
    }

    /// Applies a link, unlink or color change of the active capture:
    /// `store_change` to the store of every session on the capture's record
    /// and `links_change` once to the record's links. Saving and refreshing
    /// the tabs are left to the caller. False without a capture.
    fn change_links(
        &mut self,
        store_change: impl Fn(&mut Store),
        links_change: impl FnOnce(&mut Links),
    ) -> bool {
        let Some(record) = self.tab().record.clone() else {
            return false;
        };
        for session in self.distinct_sessions() {
            let mut session = session.borrow_mut();
            if Rc::ptr_eq(&session.record, &record) {
                store_change(&mut session.store);
            }
        }
        links_change(&mut record.borrow_mut().known_links);
        true
    }

    /// Links `keys` into one call, merging any known groups that contain
    /// them, and saves the links.
    pub fn link(&mut self, keys: &[String]) {
        let linked = self.change_links(
            |store| {
                for pair in keys.windows(2) {
                    store.link(&pair[0], &pair[1]);
                }
            },
            |links| link_groups(links, keys),
        );
        if !linked {
            return;
        }
        self.persist_links();
        self.rebuild_views();
        self.refresh_sibling_tabs();
    }

    /// Removes `key` from its linked call and saves the links. A known group
    /// left with one key dissolves, even when its other keys are hidden.
    /// When `key` was the first key of a picked call, the pick moves to the
    /// call's next key, so the rest of the call stays picked and `key` does
    /// not.
    pub fn unlink(&mut self, key: &str) {
        if self.tab().session.is_none() {
            return;
        }
        self.move_pick_off(key);
        self.change_links(|store| store.unlink(key), |links| unlink_key(links, key));
        self.persist_links();
        self.rebuild_views();
        self.refresh_sibling_tabs();
    }

    /// Before `key` leaves its call: when it is the first key of a picked
    /// call with other keys, the pick moves to the next key. A call with
    /// only this key keeps its pick, since nothing gets unlinked.
    fn move_pick_off(&mut self, key: &str) {
        let tab = self.tab_mut();
        let Some(call) = tab
            .views
            .calls
            .iter()
            .find(|call| call.keys.first().is_some_and(|k| k == key))
        else {
            return;
        };
        let Some(next) = call.keys.get(1) else {
            return;
        };
        if tab.picked_calls.remove(key) {
            tab.picked_calls.insert(next.clone());
        }
    }

    /// Call List rows, clusters in order, then calls in cluster order, then
    /// keys in call order, narrowed by the filter.
    pub fn call_rows(&self) -> &[CallRow] {
        &self.tab().views.rows
    }

    /// The cluster of the highlighted Call List row.
    pub fn cluster_of_cursor(&self) -> Option<&Cluster> {
        let row = self.tab().views.rows.get(self.tab().list_cursor)?;
        self.tab().views.clusters.get(row.cluster)
    }

    /// Every call of the open capture; a call's id is its position.
    pub fn calls(&self) -> &[Call] {
        &self.tab().views.calls
    }

    /// Every cluster of the open capture; `CallRow::cluster` indexes it.
    pub fn clusters(&self) -> &[Cluster] {
        &self.tab().views.clusters
    }

    /// True when the call of `row` is picked.
    pub fn is_picked(&self, row: &CallRow) -> bool {
        self.tab()
            .views
            .calls
            .get(row.call)
            .and_then(|call| call.keys.first())
            .is_some_and(|key| self.tab().picked_calls.contains(key))
    }

    /// The Call List filter text.
    pub fn filter(&self) -> &str {
        &self.tab().filter
    }

    /// Replaces the Call List filter and narrows the rows.
    pub fn set_filter(&mut self, text: &str) {
        self.tab_mut().filter = text.to_string();
        self.refilter();
    }

    /// `HH:MM:SS.mmm label` of a message, as its flow row shows it.
    pub fn message_heading(&self, id: usize) -> Option<String> {
        let session = self.tab().session()?;
        let m = session.store.messages().get(id)?;
        Some(format!("{} {}", local_time(m.ts), m.label()))
    }

    /// The ladder of call `call`, lanes in the saved lane order; empty when
    /// there is no such call.
    pub fn build_flow(&self, call: usize) -> Flow {
        self.flow_in_lane_order(call, &self.settings.lane_order)
    }

    /// The ladder of call `call` with lanes ordered by `preferred`, see
    /// [`order_lanes`]; no names gives first-appearance order.
    fn flow_in_lane_order(&self, call: usize, preferred: &[String]) -> Flow {
        let mut flow = Flow {
            call,
            lanes: Vec::new(),
            rows: Vec::new(),
        };
        let Some(session_rc) = self.session_rc() else {
            return flow;
        };
        let session = session_rc.borrow();
        let Some(found) = self.tab().views.calls.get(call) else {
            return flow;
        };
        let messages = session.store.messages();
        let hide_retransmissions = !session.merge_options.keep_retransmissions_visible;
        let shown = |m: &&Message| {
            self.settings.messages.shows(m)
                && self.components_show(m)
                && !(hide_retransmissions && m.retransmission)
        };
        for m in found
            .message_ids
            .iter()
            .filter_map(|&id| messages.get(id))
            .filter(shown)
        {
            let from = self.lane_index(&mut flow.lanes, m.src, m.capture_point);
            let to = self.lane_index(&mut flow.lanes, m.dst, m.capture_point);
            let key = m.key().unwrap_or_default();
            let key_index = found.keys.iter().position(|k| *k == key).unwrap_or(0);
            flow.rows.push(FlowRow {
                message_id: m.id,
                time: local_time(m.ts),
                from,
                to,
                label: m.label(),
                style: arrow_style(m),
                is_request: is_request(m),
                transaction: transaction_id(m),
                key,
                key_index,
                failed: m.is_failure(),
                retransmission: m.retransmission,
                fingerprint: session.store.fingerprint(m.id).to_string(),
            });
        }
        if self.settings.messages.show_dns {
            self.add_dns_rows(&mut flow, found, &session.store);
        }
        order_lanes(&mut flow, preferred);
        flow
    }

    /// Adds the DNS messages that touch a lane of `flow` and fall between
    /// the first and last message of `call`, in time order among its rows.
    /// A DNS row takes the key and leg of the row before it (the first
    /// row's, when it leads), so it does not split a leg's rail.
    fn add_dns_rows(&self, flow: &mut Flow, call: &Call, store: &Store) {
        let messages = store.messages();
        let (Some(first), Some(last)) = (
            call.message_ids.first().and_then(|&id| messages.get(id)),
            call.message_ids.last().and_then(|&id| messages.get(id)),
        ) else {
            return;
        };
        let in_window = |m: &&Message| first.ts <= m.ts && m.ts <= last.ts;
        let on_a_lane = |m: &&Message| {
            [m.src, m.dst].iter().any(|&addr| {
                self.find_lane(&flow.lanes, addr, m.capture_point)
                    .0
                    .is_some()
            })
        };
        let dns: Vec<&Message> = messages
            .iter()
            .filter(|m| matches!(m.payload, Payload::Dns(_)))
            .filter(in_window)
            .filter(|m| self.components_show(m))
            .filter(on_a_lane)
            .collect();
        if dns.is_empty() {
            return;
        }
        for m in dns {
            let from = self.lane_index(&mut flow.lanes, m.src, m.capture_point);
            let to = self.lane_index(&mut flow.lanes, m.dst, m.capture_point);
            flow.rows.push(FlowRow {
                message_id: m.id,
                time: local_time(m.ts),
                from,
                to,
                label: m.label(),
                style: ArrowStyle::Dns,
                is_request: is_request(m),
                transaction: transaction_id(m),
                key: String::new(),
                key_index: 0,
                failed: m.is_failure(),
                retransmission: false,
                fingerprint: store.fingerprint(m.id).to_string(),
            });
        }
        flow.rows.sort_by_key(|r| r.message_id);
        inherit_legs(&mut flow.rows);
    }

    /// Replaces the components filter and rebuilds the open flow without
    /// decoding the capture again.
    pub fn set_components(&mut self, filter: ComponentFilter) {
        self.tab_mut().components = filter;
        self.refresh_open_flow();
    }

    /// Whether the components filter lets `m` through.
    fn components_show(&self, m: &Message) -> bool {
        if !self.tab().components.active() {
            return true;
        }
        self.tab().components.shows(
            &self.raw_lane_name(m.src, m.capture_point),
            &self.raw_lane_name(m.dst, m.capture_point),
        )
    }

    /// The lane name of `addr`, seen at `capture_point`, before any
    /// folding into `other`. A loopback address of a capture point with a
    /// captured-on host is named after that host (`host:port` with per-port
    /// lanes), ahead of any alias.
    fn raw_lane_name(&self, addr: SocketAddr, capture_point: u16) -> String {
        match self.tab().lanes_per_port {
            true => self.source_endpoint_name(addr, capture_point),
            false => self.host_lane_name(addr.ip(), capture_point),
        }
    }

    /// Display name of an endpoint seen at `capture_point`: a loopback
    /// address of a capture point with a captured-on host shows as
    /// `host:port`, anything else as [`App::endpoint_name`].
    fn source_endpoint_name(&self, addr: SocketAddr, capture_point: u16) -> String {
        self.loopback_name(addr.ip(), capture_point)
            .map(|host| format!("{host}:{}", addr.port()))
            .unwrap_or_else(|| self.endpoint_name(addr))
    }

    /// Whether the open session holds more than one source after merging:
    /// several captures, or one capture split by interface.
    fn is_merged(&self) -> bool {
        self.tab()
            .session()
            .is_some_and(|s| s.report.as_ref().is_some_and(|r| r.per_source.len() > 1))
    }

    /// The host `capture_point` was taken on, when `ip` is a loopback
    /// address: each host has its own loopback, so it gets its own lane.
    /// `None` for other addresses or a capture point without a host name.
    fn loopback_name(&self, ip: IpAddr, capture_point: u16) -> Option<String> {
        let session = self.tab().session()?;
        let captured_on = &session.merge_options.captured_on;
        loopback_lane(ip, capture_point, captured_on).filter(|host| !host.is_empty())
    }

    /// `(hidden, all)`: how many decoded messages the message filter hides,
    /// out of how many were decoded.
    pub fn hidden_messages(&self) -> (usize, usize) {
        (
            self.tab().views.hidden_messages,
            self.tab().views.total_messages,
        )
    }

    /// The message under the flow cursor.
    pub fn current_message(&self) -> Option<Ref<'_, Message>> {
        let tab = self.tab();
        let row = tab.flow.as_ref()?.rows.get(tab.flow_cursor)?;
        let session = tab.session()?;
        Ref::filter_map(session, |s| s.store.messages().get(row.message_id)).ok()
    }

    /// Diff rows after applying the hide-per-run and only-changes toggles;
    /// per-run rows that differ always stay.
    pub fn visible_diff_rows(&self) -> Vec<&DiffRow> {
        self.tab()
            .diff_rows
            .iter()
            .filter(|r| !r.hidden_as_per_run(self.tab().diff_hide_per_run))
            .filter(|r| !self.tab().diff_only_changes || r.status != Status::Same)
            .collect()
    }

    /// Shows an instruction or confirmation, replacing any current status.
    pub fn set_info(&mut self, text: String) {
        self.status = Some(StatusLine {
            text,
            kind: StatusKind::Info,
        });
    }

    /// Shows a failure, replacing any current status.
    pub fn set_error(&mut self, text: String) {
        self.status = Some(StatusLine {
            text,
            kind: StatusKind::Error,
        });
    }

    /// Queues `text` for the clipboard and confirms it in the status line;
    /// text over the copy limit is refused with an error.
    pub fn copy(&mut self, what: &str, text: String) {
        if let Err(e) = crate::clipboard::osc52(&text, crate::clipboard::Delivery::Plain) {
            self.set_error(format!("cannot copy {what}: {e}"));
            return;
        }
        self.set_info(format!(
            "copied {what} ({} characters)",
            text.chars().count()
        ));
        self.pending_clipboard = Some(text);
    }

    /// Takes the text queued by [`App::copy`], leaving nothing queued.
    pub fn take_clipboard(&mut self) -> Option<String> {
        self.pending_clipboard.take()
    }

    /// Adds an instruction or confirmation after the current status, joined
    /// with ` · `; an error already shown keeps the line an error.
    pub fn add_info(&mut self, text: String) {
        match self.status.take() {
            Some(current) => {
                let text = format!("{}{STATUS_JOIN}{text}", current.text);
                self.status = Some(StatusLine { text, ..current });
            }
            None => self.set_info(text),
        }
    }

    /// Shows a failure after the current status, joined with ` · `, so an
    /// earlier message is not lost.
    pub fn add_error(&mut self, text: String) {
        let text = match self.status.take() {
            Some(current) => format!("{}{STATUS_JOIN}{text}", current.text),
            None => text,
        };
        self.set_error(text);
    }

    /// Applies one key press. Errors land in `status` or the settings form.
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.kind == KeyEventKind::Release {
            return Action::Continue;
        }
        if self.quitting.is_some() {
            return self.quit_key(key);
        }
        // The status line keeps what the restore said until the tabs show.
        if self.greeting.is_some() && self.popup == Popup::None {
            return self.greeting_key(key);
        }
        // The first g of gg or g3 does not act, so the status line stays
        // until a key that acts.
        let Some(key) = self.read_key(key) else {
            self.clamp_cursors();
            self.keep_range_hint();
            return Action::Continue;
        };
        self.status = None;
        let action = match self.popup {
            Popup::Open => self.open_picker_key(key),
            Popup::ConfirmLink => {
                self.confirm_link_key(key);
                Action::Continue
            }
            Popup::Keys => {
                self.keys_key(key);
                Action::Continue
            }
            Popup::Settings(page) => {
                self.settings_key(page, key);
                Action::Continue
            }
            Popup::Name => {
                self.name_key(key);
                Action::Continue
            }
            Popup::LegColor => {
                self.leg_color_key(key);
                Action::Continue
            }
            Popup::Filter => {
                self.message_filter_key(key);
                Action::Continue
            }
            Popup::Components => {
                self.components_key(key);
                Action::Continue
            }
            Popup::Lanes => {
                self.lanes_key(key);
                Action::Continue
            }
            Popup::Copy => {
                self.copy_key(key);
                Action::Continue
            }
            Popup::Annotation => {
                self.annotation_key(key);
                Action::Continue
            }
            Popup::Merge => {
                self.merge_key(key);
                Action::Continue
            }
            Popup::Cleanup => {
                self.cleanup_key(key);
                Action::Continue
            }
            Popup::Export => {
                self.export_key(key);
                Action::Continue
            }
            Popup::None => {
                self.no_popup_key(key);
                Action::Continue
            }
        };
        self.clamp_cursors();
        self.keep_range_hint();
        action
    }

    /// Routes a key pressed with no popup open: the tab keys first, then
    /// `?` for the Keys popup, then the shown screen.
    fn no_popup_key(&mut self, key: KeyEvent) {
        if self.tab_key(key) {
            return;
        }
        if self.opens_keys(key) {
            self.popup = Popup::Keys;
            self.keys_scroll = 0;
            return;
        }
        self.screen_key(key);
    }

    /// Shows the range hint again while a range is being picked on the
    /// Call Flow and the key left no other status.
    fn keep_range_hint(&mut self) {
        let picking = self.tab().screen == Screen::Flow && self.popup == Popup::None;
        if picking && self.tab().range_start.is_some() && self.status.is_none() {
            self.set_info(RANGE_STARTED_INFO.to_string());
        }
    }

    /// Whether `key` opens the Keys popup. `?` is text while the Call List
    /// filter is being typed. Settings is a popup and handles its own keys.
    fn opens_keys(&self, key: KeyEvent) -> bool {
        if key.code != KeyCode::Char('?') || key.modifiers.contains(KeyModifiers::CONTROL) {
            return false;
        }
        !(self.tab().screen == Screen::CallList && self.tab().filter_editing)
    }

    /// Closes the popup on `?` or Esc; scrolls it with the arrow keys.
    fn keys_key(&mut self, key: KeyEvent) {
        if matches!(key.code, KeyCode::Char('?') | KeyCode::Esc) {
            self.popup = Popup::None;
            return;
        }
        let total = crate::ui::keys::keys_for(self.screen()).len();
        let visible = usize::from(self.keys_visible.get());
        let last_first = total.saturating_sub(visible);
        let mut first = usize::from(self.keys_scroll).min(last_first);
        move_cursor(&mut first, last_first + 1, key);
        self.keys_scroll = u16::try_from(first).unwrap_or(u16::MAX);
    }

    /// Routes a key to the shown screen.
    fn screen_key(&mut self, key: KeyEvent) {
        match self.tab().screen {
            Screen::CallList => self.call_list_key(key),
            Screen::Flow => self.flow_key(key),
            Screen::Message => self.message_key(key),
            Screen::Diff => self.diff_key(key),
            Screen::Greeting | Screen::Quit => {}
        }
    }

    /// Keeps every cursor inside its list (0 when the list is empty), since
    /// links, filters and re-decodes can shrink lists by several rows.
    fn clamp_cursors(&mut self) {
        let tab = self.tab_mut();
        clamp(&mut tab.list_cursor, tab.views.rows.len());
        let flow_rows = self.tab().flow.as_ref().map_or(0, |f| f.rows.len());
        clamp(&mut self.tab_mut().flow_cursor, flow_rows);
        let diff_rows = self.visible_diff_rows().len();
        clamp(&mut self.tab_mut().diff_cursor, diff_rows);
        let entries = self.settings_form.entry_count();
        clamp(&mut self.settings_form.entry, entries);
        self.sync_pane();
    }

    /// `y` links the planned calls; `n` or Esc closes the popup without
    /// linking.
    fn confirm_link_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y' | 'Y') => {
                if let Some(plan) = self.link_plan.take() {
                    self.link_calls(&plan);
                }
                self.popup = Popup::None;
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                self.link_plan = None;
                self.popup = Popup::None;
            }
            _ => {}
        }
    }

    /// Opens the Open picker on the start folder, walking it once.
    pub fn show_open_picker(&mut self) {
        self.open_picker = Some(OpenPicker::new(self.open_dir.clone(), &self.recent));
        self.popup = Popup::Open;
    }

    /// Closes the Open picker and drops its state.
    fn close_open_picker(&mut self) {
        self.open_picker = None;
        self.popup = Popup::None;
    }

    /// Routes a key to the Open picker. Esc closes it, or asks to quit when
    /// no capture is open.
    fn open_picker_key(&mut self, key: KeyEvent) -> Action {
        let fzf = self.fzf_available;
        let Some(picker) = self.open_picker.as_mut() else {
            self.popup = Popup::None;
            return Action::Continue;
        };
        let outcome = picker.key(key, fzf);
        self.open_dir = picker.dir.clone();
        match outcome {
            PickerOutcome::Stay => {}
            PickerOutcome::Close if self.tab().session_ref().is_none() => self.show_quit(),
            PickerOutcome::Close => self.close_open_picker(),
            PickerOutcome::Open(paths) => self.open_picked(&paths),
            PickerOutcome::OpenInNewTab(paths) => self.open_picked_in_new_tab(&paths),
            PickerOutcome::RunFzf(candidates) => return Action::RunFzf(candidates),
        }
        Action::Continue
    }

    /// Opens the picked captures: one directly, several through the Merge
    /// popup ([`App::open_several`]). A failure goes to the status and the
    /// picker stays open.
    fn open_picked(&mut self, paths: &[PathBuf]) {
        self.merge_in_new_tab = false;
        let result = match paths {
            [one] => self.open_capture(one).map(|()| self.open_picker = None),
            several => self.open_several(several),
        };
        if let Err(e) = result {
            self.set_error(format!("{}: {e}", paths_label(paths)));
        }
    }

    /// Like [`App::open_picked`], in a new tab; the empty tab of a start
    /// without a capture is used instead. A failure goes to the status, the
    /// picker stays open and no tab is added.
    fn open_picked_in_new_tab(&mut self, paths: &[PathBuf]) {
        if self.tab().session.is_none() {
            self.open_picked(paths);
            return;
        }
        let result = match paths {
            [one] => self
                .in_new_tab(|app| app.open_capture(one))
                .map(|()| self.open_picker = None),
            several => self
                .open_several(several)
                .map(|()| self.merge_in_new_tab = true),
        };
        match result {
            Ok(()) => self.save_tabs(),
            Err(e) => self.set_error(format!("{}: {e}", paths_label(paths))),
        }
    }

    /// Reads and decodes the picked captures once for a dry run and shows
    /// the Merge popup over the picker, which keeps its selection. The
    /// files' hashes travel with the form so [`App::merge_key`] refuses a
    /// file that changed meanwhile. On error nothing changes.
    fn open_several(&mut self, paths: &[PathBuf]) -> Result<(), AppError> {
        let kept = distinct_indices(paths);
        let paths: Vec<PathBuf> = kept.iter().map(|&i| paths[i].clone()).collect();
        let data = read_all_capped(&paths)?;
        let hashes: Vec<String> = data.iter().map(|d| capture_hash(d)).collect();
        let mut decoded = Vec::with_capacity(data.len());
        for (index, bytes) in data.iter().enumerate() {
            let source = u16::try_from(index).map_err(|_| LoadError::TooManyCaptures)?;
            decoded.push(load_capture_from(bytes, &self.settings, source)?);
        }
        self.merge_form = Some(MergeForm::new(paths, hashes, decoded));
        self.popup = Popup::Merge;
        Ok(())
    }

    /// Routes a key to the Merge popup: enter merges, esc returns to the
    /// picker.
    fn merge_key(&mut self, key: KeyEvent) {
        let Some(form) = self.merge_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            MergeOutcome::Stay => {}
            MergeOutcome::Back => self.close_merge(),
            MergeOutcome::Open => self.open_merged(),
        }
    }

    /// Closes the Merge popup, back to the picker when it is still open.
    fn close_merge(&mut self) {
        self.merge_form = None;
        self.merge_in_new_tab = false;
        self.popup = match self.open_picker {
            Some(_) => Popup::Open,
            None => Popup::None,
        };
    }

    /// Opens the captures of the Merge popup with its options. This reads
    /// the files again to check their hashes against the dry run. A
    /// failure, such as a changed file, shows in red in the popup, which
    /// stays.
    fn open_merged(&mut self) {
        let Some(form) = self.merge_form.as_ref() else {
            return;
        };
        let (paths, hashes, opts) = (form.paths.clone(), form.hashes.clone(), form.options());
        let result = match self.merge_in_new_tab && self.tab().session.is_some() {
            true => self.in_new_tab(|app| app.open_captures_expecting(&paths, &hashes, opts)),
            false => self.open_captures_expecting(&paths, &hashes, opts),
        };
        match result {
            Ok(()) => {
                self.merge_form = None;
                self.merge_in_new_tab = false;
                self.open_picker = None;
                self.popup = Popup::None;
                self.save_tabs();
            }
            Err(e) => {
                if let Some(form) = self.merge_form.as_mut() {
                    form.error = Some(format!("{}: {e}", paths_label(&paths)));
                }
            }
        }
    }

    /// Opens the Clean up popup for the open capture. It reads the file
    /// again for the decode before any merge, so it needs a single capture
    /// that has not changed on disk; otherwise the status says why.
    fn open_cleanup(&mut self) {
        match self.cleanup_form_for_session() {
            Ok(form) => {
                self.cleanup_form = Some(form);
                self.popup = Popup::Cleanup;
            }
            Err(text) => {
                self.popup = Popup::None;
                self.set_info(text);
            }
        }
    }

    /// The Clean up form of the open single capture, or the reason there
    /// is none. A capture shown as it was read is cleaned up from the
    /// session's own messages, borrowed; one already cleaned up is decoded
    /// again and the decode dropped once the form is built.
    fn cleanup_form_for_session(&self) -> Result<CleanupForm, String> {
        let session = self.tab().session().ok_or(CLEANUP_NO_CAPTURE)?;
        let ([path], [hash]) = (session.paths.as_slice(), session.hashes.as_slice()) else {
            return Err(CLEANUP_SEVERAL_CAPTURES.to_string());
        };
        let form = |messages: &[Message], hosts: &HostNames| {
            CleanupForm::new(
                path.clone(),
                hash.clone(),
                messages,
                hosts,
                &session.merge_options,
            )
        };
        if session.report.is_none() {
            return Ok(form(session.store.messages(), &session.hosts));
        }
        let (messages, hosts) = self.reread_capture(path, hash)?;
        Ok(form(&messages, &hosts))
    }

    /// Reads `path` again and decodes it without any merge, after checking
    /// it still has `hash`.
    fn reread_capture(&self, path: &Path, hash: &str) -> Result<(Vec<Message>, HostNames), String> {
        let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let data = read_all_capped(&[path.to_path_buf()]).map_err(|e| failed(&e))?;
        if capture_hash(&data[0]) != hash {
            return Err(failed(&AppError::Changed {
                path: path.to_path_buf(),
            }));
        }
        let decoded = load_capture(&data[0], &self.settings).map_err(|e| failed(&e))?;
        Ok((decoded.messages, decoded.hosts))
    }

    /// Routes a key to the Clean up popup: enter re-opens the capture with
    /// its options, esc keeps it as it is.
    fn cleanup_key(&mut self, key: KeyEvent) {
        let Some(form) = self.cleanup_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            CleanupOutcome::Stay => {}
            CleanupOutcome::Close => self.close_cleanup(),
            CleanupOutcome::Apply => self.apply_cleanup(),
        }
    }

    /// Closes the Clean up popup without changing the capture.
    fn close_cleanup(&mut self) {
        self.cleanup_form = None;
        self.popup = Popup::None;
    }

    /// Re-opens the capture with the options of the Clean up popup. The
    /// view starts fresh, as for any newly opened capture: cursors, picks
    /// and filters are reset. A failure goes to the status and the popup
    /// stays.
    fn apply_cleanup(&mut self) {
        let Some(form) = self.cleanup_form.as_ref() else {
            return;
        };
        let paths = [form.path.clone()];
        let hashes = [form.hash.clone()];
        match self.open_captures_expecting(&paths, &hashes, form.options()) {
            Ok(()) => self.close_cleanup(),
            Err(e) => self.set_error(format!("{}: {e}", paths_label(&paths))),
        }
    }

    /// Runs fzf through `runner` on `candidates` (from
    /// [`Action::RunFzf`]), picks what it printed in the Open picker and
    /// opens it like enter: one capture directly, several through the Merge
    /// popup. Nothing picked, or fzf missing, keeps the picker as it was
    /// without a message; any other failure goes to the status.
    pub fn run_fzf(&mut self, candidates: &[String], runner: &mut dyn FzfRunner) {
        let picked = match runner.run(candidates) {
            Ok(picked) => picked,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                self.set_error(format!("fzf failed: {e}"));
                return;
            }
        };
        let Some(picker) = self.open_picker.as_mut() else {
            return;
        };
        if picker.select_labels(&picked) == 0 {
            return;
        }
        let paths = picker.picked.clone();
        self.open_picked(&paths);
    }

    /// Keys of the Call List, or of its filter while one is being typed.
    fn call_list_key(&mut self, key: KeyEvent) {
        if self.tab().filter_editing {
            self.filter_key(key);
            return;
        }
        let len = self.tab().views.rows.len();
        if move_cursor(&mut self.tab_mut().list_cursor, len, key) {
            return;
        }
        let current = self
            .tab()
            .views
            .rows
            .get(self.tab().list_cursor)
            .map(|row| (row.call, row.key.clone()));
        match key.code {
            KeyCode::Enter => {
                if let Some((call, _)) = current {
                    self.open_flow(call);
                }
            }
            KeyCode::Char(' ') => {
                if let Some((call, _)) = current {
                    self.toggle_pick(call);
                }
            }
            KeyCode::Char('L') => self.start_link(),
            KeyCode::Char('u') => {
                if let Some((_, key)) = current {
                    self.unlink(&key);
                }
            }
            KeyCode::Char('U') => {
                if let Some((call, _)) = current {
                    self.split(call);
                }
            }
            KeyCode::Char('D') => self.open_cleanup(),
            KeyCode::Char('C') => self.open_list_leg_color(),
            KeyCode::Char('f') => self.open_message_filter(false),
            KeyCode::Char('c') => self.open_components(),
            KeyCode::Char('/') => self.tab_mut().filter_editing = true,
            KeyCode::Char('y') => self.open_copy(),
            KeyCode::Char('s') => self.open_settings(),
            KeyCode::Char('o') => self.show_open_picker(),
            KeyCode::Esc | KeyCode::Char('q') => self.show_quit(),
            _ => {}
        }
    }

    /// Typing the filter: Enter keeps it and stops typing, Esc clears it.
    fn filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.tab_mut().filter.push(c);
                self.tab_mut().list_cursor = 0;
                self.refilter();
            }
            KeyCode::Backspace => {
                self.tab_mut().filter.pop();
                self.tab_mut().list_cursor = 0;
                self.refilter();
            }
            KeyCode::Enter => self.tab_mut().filter_editing = false,
            KeyCode::Esc => {
                self.tab_mut().filter.clear();
                self.tab_mut().filter_editing = false;
                self.tab_mut().list_cursor = 0;
                self.refilter();
            }
            _ => {}
        }
    }

    /// Picks or unpicks call `call` and moves the cursor to the first row
    /// after the call's rows.
    fn toggle_pick(&mut self, call: usize) {
        let tab = self.tab_mut();
        let Some(first) = tab.views.calls.get(call).and_then(|c| c.keys.first()) else {
            return;
        };
        if !tab.picked_calls.remove(first) {
            tab.picked_calls.insert(first.clone());
        }
        let rows = &self.tab().views.rows;
        let last_of_call = rows
            .iter()
            .rposition(|row| row.call == call)
            .unwrap_or(self.tab().list_cursor);
        self.tab_mut().list_cursor = (last_of_call + 1).min(rows.len().saturating_sub(1));
    }

    /// Ids of the calls `L` joins: the picked calls, or without picks the
    /// calls of the cursor's cluster. Ascending.
    fn calls_to_link(&self) -> Vec<usize> {
        if !self.tab().picked_calls.is_empty() {
            return self
                .tab()
                .views
                .calls
                .iter()
                .filter(|call| {
                    call.keys
                        .first()
                        .is_some_and(|k| self.tab().picked_calls.contains(k))
                })
                .map(|call| call.id)
                .collect();
        }
        self.cluster_of_cursor()
            .map(|cluster| cluster.calls.clone())
            .unwrap_or_default()
    }

    /// `L`: links the picked calls, or the cursor's cluster without picks.
    /// Calls that do not all tie together by a shared id are confirmed
    /// first with `Popup::ConfirmLink`.
    fn start_link(&mut self) {
        let Some(session_rc) = self.session_rc() else {
            return;
        };
        let session = session_rc.borrow();
        let ids = self.calls_to_link();
        if ids.len() < 2 {
            let hint = if self.tab().picked_calls.is_empty() {
                "this call shares no id with another; pick calls with space, then press L"
            } else {
                "pick at least two calls with space, then press L"
            };
            self.set_info(hint.into());
            return;
        }
        let calls: Vec<&Call> = ids
            .iter()
            .filter_map(|&id| self.tab().views.calls.get(id))
            .collect();
        let ids = calls_correlation_ids(&session.store, &calls);
        let plan = link_plan(&session.store, &calls, &ids);
        // Linking changes the session, so the read borrow ends here.
        drop(session);
        if calls_tie_together(&ids) {
            self.link_calls(&plan);
            return;
        }
        self.link_plan = Some(plan);
        self.popup = Popup::ConfirmLink;
    }

    /// Links the calls of `plan` into one, clears the picks and confirms,
    /// unless saving the links failed: that error stays in the status.
    fn link_calls(&mut self, plan: &LinkPlan) {
        self.status = None;
        self.link(&plan.keys);
        self.tab_mut().picked_calls.clear();
        if self.status.is_none() {
            self.set_info(format!("linked {} calls into one", plan.calls.len()));
        }
    }

    /// Splits call `call` into single keys, unpicks it and saves the links.
    /// A call of one key is left alone.
    fn split(&mut self, call: usize) {
        let Some(keys) = self.tab().views.calls.get(call).map(|c| c.keys.clone()) else {
            return;
        };
        if keys.len() < 2 {
            return;
        }
        if self.tab().session.is_none() {
            return;
        }
        if let Some(first) = keys.first() {
            self.tab_mut().picked_calls.remove(first);
        }
        self.change_links(
            |store| keys.iter().for_each(|key| store.unlink(key)),
            |links| keys.iter().for_each(|key| unlink_key(links, key)),
        );
        self.persist_links();
        self.rebuild_views();
        self.refresh_sibling_tabs();
    }

    /// Shows the Call Flow of `call` from its first message. When the
    /// components filter hides every message of the call, the screen stays
    /// on the Call List and the status line says why.
    fn open_flow(&mut self, call: usize) {
        let flow = self.build_flow(call);
        if flow.rows.is_empty() {
            self.set_info(COMPONENTS_HIDE_CALL_INFO.to_string());
            return;
        }
        self.tab_mut().flow = Some(flow);
        self.tab_mut().flow_cursor = 0;
        self.tab_mut().flow_scroll = 0;
        self.clear_mark_here();
        self.tab_mut().range_start = None;
        self.tab_mut().pane_focus = false;
        self.tab_mut().pane_line = 0;
        self.tab_mut().screen = Screen::Flow;
    }

    /// Keys of the Call Flow.
    fn flow_key(&mut self, key: KeyEvent) {
        if self.tab().pane_focus && self.pane_key(key) {
            return;
        }
        let len = self.tab().flow.as_ref().map_or(0, |f| f.rows.len());
        if move_cursor(&mut self.tab_mut().flow_cursor, len, key) {
            self.tab_mut().pane_line = 0;
            return;
        }
        match key.code {
            KeyCode::Enter if len > 0 => self.open_message_screen(),
            KeyCode::Char(' ') => self.mark_message(),
            KeyCode::Char('=') => self.jump_to_match(),
            KeyCode::Char('s') => self.open_settings(),
            KeyCode::Char('n') => self.open_name(),
            KeyCode::Char('C') => self.open_flow_leg_color(),
            KeyCode::Char('f') => self.open_message_filter(false),
            KeyCode::Char('c') => self.open_components(),
            KeyCode::Char('O') => self.open_lanes(),
            KeyCode::Char('t') => {
                self.tab_mut().show_raw = !self.tab().show_raw;
                self.leave_pane();
            }
            KeyCode::Tab if self.tab().show_raw && len > 0 => self.tab_mut().pane_focus = true,
            KeyCode::Char('y') => self.open_copy(),
            KeyCode::Char('p') => self.toggle_lanes_per_port(),
            KeyCode::Char('[') => self.jump_leg(false),
            KeyCode::Char(']') => self.jump_leg(true),
            KeyCode::Char('a') => self.open_note(),
            KeyCode::Char('m') => self.cycle_highlight(),
            KeyCode::Char('v') => self.range_key(),
            KeyCode::Char('x') => self.remove_annotation(),
            KeyCode::Char('e') if len > 0 => self.open_export(),
            KeyCode::Esc if self.tab().range_start.is_some() => {
                self.tab_mut().range_start = None;
                self.set_info(RANGE_CANCELLED_INFO.to_string());
            }
            KeyCode::Left => {
                self.tab_mut().flow_scroll = self.tab().flow_scroll.saturating_sub(FLOW_SCROLL_STEP)
            }
            KeyCode::Right => {
                self.tab_mut().flow_scroll = self.tab().flow_scroll.saturating_add(FLOW_SCROLL_STEP)
            }
            KeyCode::Esc => {
                self.clear_mark_here();
                self.tab_mut().screen = Screen::CallList;
            }
            _ => {}
        }
    }

    /// Keys of the focused message pane: the arrows move the pane cursor,
    /// `tab` or esc give the keys back to the ladder. Returns false for keys
    /// the ladder handles.
    fn pane_key(&mut self, key: KeyEvent) -> bool {
        if matches!(key.code, KeyCode::Tab | KeyCode::Esc) {
            self.leave_pane();
            return true;
        }
        let lines = self
            .current_message()
            .map_or(0, |m| m.display_text().lines().count());
        move_cursor(&mut self.tab_mut().pane_line, lines, key)
    }

    /// Gives the keys back to the ladder and puts the pane cursor back on
    /// the first line, so the copy menu never offers a line not marked.
    fn leave_pane(&mut self) {
        self.tab_mut().pane_focus = false;
        self.tab_mut().pane_line = 0;
    }

    /// Puts the pane cursor back on the first line when the cursor message
    /// is no longer the one it was on (filter change, refresh, re-decode).
    fn sync_pane(&mut self) {
        let shown = self.current_message().map(|m| m.id);
        if shown != self.tab().pane_message {
            self.tab_mut().pane_message = shown;
            self.tab_mut().pane_line = 0;
        }
    }

    /// Opens the copy menu of the current screen; a screen with nothing to
    /// copy says so in the status line.
    fn open_copy(&mut self) {
        match crate::ui::copy::menu(self) {
            Some(form) => {
                self.copy_form = Some(form);
                self.popup = Popup::Copy;
            }
            None => self.set_info(NOTHING_TO_COPY.to_string()),
        }
    }

    /// Routes a key to the copy menu: a chosen item is copied and the menu
    /// closes.
    fn copy_key(&mut self, key: KeyEvent) {
        let Some(form) = self.copy_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        let outcome = form.key(key);
        if outcome == CopyOutcome::Stay {
            return;
        }
        self.copy_form = None;
        self.popup = Popup::None;
        let CopyOutcome::Copy { what, source } = outcome else {
            return;
        };
        if source == CopySource::FlowSvg {
            self.copy_flow_svg();
            return;
        }
        let produced = crate::ui::copy::produce(self, &source);
        match produced.text {
            Some(text) => self.copy_with_note(&what, text, produced.note),
            None => self.set_error(format!("no {what} to copy here")),
        }
    }

    /// Copies `text` and adds `note` to the confirmation when there is one.
    fn copy_with_note(&mut self, what: &str, text: String, note: Option<String>) {
        self.copy(what, text);
        let (Some(note), Some(status)) = (note, self.status.as_ref()) else {
            return;
        };
        if status.kind == StatusKind::Info {
            let confirmed = format!("{}{STATUS_JOIN}{note}", status.text);
            self.set_info(confirmed);
        }
    }

    /// Moves the cursor to the first row of the next (`forward`) or previous
    /// leg run and names the leg in the status line. Stays put at the ends.
    fn jump_leg(&mut self, forward: bool) {
        let Some(flow) = &self.tab().flow else {
            return;
        };
        let Some(target) =
            crate::ui::flow::adjacent_run_start(flow, self.tab().flow_cursor, forward)
        else {
            return;
        };
        let row = &flow.rows[target];
        let text = format!(
            "leg {} \u{b7} {}",
            crate::ui::flow::leg_tag(row.key_index),
            row.key
        );
        self.tab_mut().flow_cursor = target;
        self.tab_mut().pane_line = 0;
        self.set_info(text);
    }

    /// Switches between one lane per host and one per endpoint. Lane names
    /// change, so an active components filter is cleared; the open flow is
    /// rebuilt with the cursor kept on its message, see
    /// [`App::refresh_open_flow`].
    fn toggle_lanes_per_port(&mut self) {
        self.tab_mut().lanes_per_port = !self.tab().lanes_per_port;
        self.tab_mut().flow_scroll = 0;
        self.clear_components();
        self.refresh_open_flow();
    }

    /// First Space marks A, Space on A again clears it, Space on another
    /// message, in this tab or another, opens the diff of A against it.
    fn mark_message(&mut self) {
        let Some(id) = self.current_message().map(|m| m.id) else {
            return;
        };
        let here = MarkRef {
            tab: self.active,
            message: id,
        };
        match self.mark_a {
            None => self.mark_a = Some(here),
            Some(a) if a == here => self.mark_a = None,
            Some(a) => {
                self.mark_a = None;
                self.open_diff(a, here);
            }
        }
    }

    /// Opens the Diff of messages `a` and `b`, or sets an error when they
    /// cannot be compared and an info status when a side is gone. Two
    /// messages of one tab are compared in place, so Esc returns to its
    /// Flow; a message of another tab opens the Diff in a new tab, see
    /// [`App::open_diff_in_new_tab`].
    fn open_diff(&mut self, a: MarkRef, b: MarkRef) {
        let rows = match self.diff_rows_of(a, b) {
            Some(Ok(rows)) => rows,
            Some(Err(e)) => {
                self.set_error(e.to_string());
                return;
            }
            None => {
                self.set_info(DIFF_SIDE_GONE_INFO.to_string());
                return;
            }
        };
        if a.tab == b.tab {
            let tab = self.tab_mut();
            tab.diff_sides = None;
            show_diff(tab, rows, (a.message, b.message));
            return;
        }
        self.open_diff_in_new_tab(a, b, rows);
    }

    /// The diff rows of messages `a` and `b`, with the SDP values that differ
    /// per run marked as per-run when they come from different captures. `None`
    /// when a tab or message is gone.
    fn diff_rows_of(&self, a: MarkRef, b: MarkRef) -> Option<Result<Vec<DiffRow>, DiffError>> {
        let (sa, sb) = (self.tab_session(a.tab)?, self.tab_session(b.tab)?);
        let (session_a, session_b) = (sa.borrow(), sb.borrow());
        let ma = session_a.store.messages().get(a.message)?;
        let mb = session_b.store.messages().get(b.message)?;
        let scope = match session_a.hash == session_b.hash {
            true => Scope::SameCapture,
            false => Scope::AcrossCaptures,
        };
        Some(diff_in(ma, mb, scope))
    }

    /// Opens a new tab, a copy of A's tab with its cursor on A, showing
    /// `rows`, the Diff of `a` against `b` of another tab. Its header and
    /// label name both sides.
    fn open_diff_in_new_tab(&mut self, a: MarkRef, b: MarkRef, rows: Vec<DiffRow>) {
        let (Some(side_a), Some(side_b)) = (self.diff_side(a), self.diff_side(b)) else {
            self.set_info(DIFF_SIDE_GONE_INFO.to_string());
            return;
        };
        let mut tab = self.tabs[a.tab].view_copy();
        if let Some(row) = tab
            .flow
            .as_ref()
            .and_then(|f| f.rows.iter().position(|r| r.message_id == a.message))
        {
            tab.flow_cursor = row;
        }
        tab.diff_sides = Some([side_a, side_b]);
        show_diff(&mut tab, rows, (a.message, b.message));
        self.open_tab(tab);
        self.rebuild_views();
        self.announce_tab();
        self.save_tabs();
    }

    /// The session of tab `index`.
    fn tab_session(&self, index: usize) -> Option<SessionRef> {
        self.tabs.get(index)?.session.clone()
    }

    /// The header and label facts of the diff side marked at `mark`.
    fn diff_side(&self, mark: MarkRef) -> Option<DiffSide> {
        let tab = self.tabs.get(mark.tab)?;
        let session = tab.session()?;
        let m = session.store.messages().get(mark.message)?;
        let stem = session
            .paths
            .iter()
            .filter_map(|p| p.file_stem())
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(STEMS_JOIN);
        Some(DiffSide {
            tab: Some(mark.tab),
            file: tab.capture_name(),
            stem,
            heading: format!("{} {}", local_time(m.ts), m.label()),
            label: m.label(),
        })
    }

    /// Moves the Flow cursor to the message that matches mark A, see
    /// [`App::match_of_mark`]; an info status when nothing is marked or
    /// nothing matches.
    fn jump_to_match(&mut self) {
        let Some(mark) = self.mark_a else {
            self.set_info(NO_MARK_INFO.to_string());
            return;
        };
        let row = match self.match_of_mark(mark) {
            Ok(row) => row,
            Err(MatchMiss::Hidden) => {
                self.set_info(format!("A is hidden by a filter in tab {}", mark.tab + 1));
                return;
            }
            Err(MatchMiss::NoMatch { lanes_unnamed }) => {
                let text = match lanes_unnamed {
                    true => format!("{NO_MATCH_INFO}{STATUS_JOIN}{LANE_NAMES_HINT}"),
                    false => NO_MATCH_INFO.to_string(),
                };
                self.set_info(text);
                return;
            }
        };
        self.tab_mut().flow_cursor = row;
        self.tab_mut().pane_line = 0;
    }

    /// The row of this tab's flow that matches mark A: the same method or
    /// command, the same sender and receiver lane names, and the same
    /// position among such messages of the call. [`MatchMiss::Hidden`] when
    /// a filter hides A from the call open in its tab, else
    /// [`MatchMiss::NoMatch`] when A is not in its tab's flow or this flow
    /// has no such message.
    fn match_of_mark(&self, mark: MarkRef) -> Result<usize, MatchMiss> {
        let no_match = MatchMiss::NoMatch {
            lanes_unnamed: false,
        };
        let a_tab = self.tabs.get(mark.tab).ok_or(no_match)?;
        let a_flow = a_tab.flow.as_ref().ok_or(no_match)?;
        let a_session = a_tab.session().ok_or(no_match)?;
        let a_messages = a_session.store.messages();
        let Some(at) = a_flow
            .rows
            .iter()
            .position(|r| r.message_id == mark.message)
        else {
            let in_call = a_tab
                .views
                .calls
                .get(a_flow.call)
                .is_some_and(|c| c.message_ids.contains(&mark.message));
            return Err(if in_call { MatchMiss::Hidden } else { no_match });
        };
        let wanted = row_match_key(a_flow, &a_flow.rows[at], a_messages).ok_or(no_match)?;
        let nth = a_flow.rows[..at]
            .iter()
            .filter(|r| row_match_key(a_flow, r, a_messages).as_ref() == Some(&wanted))
            .count();
        let flow = self.tab().flow.as_ref().ok_or(no_match)?;
        let session = self.tab().session().ok_or(no_match)?;
        let messages = session.store.messages();
        flow.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| row_match_key(flow, r, messages).as_ref() == Some(&wanted))
            .nth(nth)
            .map(|(i, _)| i)
            .ok_or(MatchMiss::NoMatch {
                lanes_unnamed: lanes_differ_unnamed(&wanted, flow),
            })
    }

    /// Shows the full Message screen of the cursor message. Its line cursor
    /// starts on the pane cursor line when the pane has the keys, else on
    /// the first line.
    fn open_message_screen(&mut self) {
        self.tab_mut().message_hscroll = 0;
        if !self.tab().pane_focus {
            self.tab_mut().pane_line = 0;
        }
        self.tab_mut().screen = Screen::Message;
    }

    /// Goes back from the Message screen to the Call Flow. The pane cursor
    /// stays on the line the Message screen cursor was on, unless the pane
    /// is hidden, which has no line to mark.
    fn close_message_screen(&mut self) {
        let marked = self.tab().show_raw && (self.tab().pane_focus || self.tab().pane_line > 0);
        self.tab_mut().pane_focus = marked;
        if !marked {
            self.tab_mut().pane_line = 0;
        }
        self.tab_mut().screen = Screen::Flow;
    }

    /// Keys of the full Message screen: the line cursor, copy, settings,
    /// Esc back. The cursor is the pane cursor, see [`Tab::pane_line`].
    fn message_key(&mut self, key: KeyEvent) {
        let lines = self
            .current_message()
            .map_or(0, |m| m.display_text().lines().count());
        if move_cursor(&mut self.tab_mut().pane_line, lines, key) {
            return;
        }
        match key.code {
            KeyCode::Left => self.scroll_message_sideways(false),
            KeyCode::Right => self.scroll_message_sideways(true),
            KeyCode::Esc => self.close_message_screen(),
            KeyCode::Char('s') => self.open_settings(),
            KeyCode::Char('y') => self.open_copy(),
            _ => {}
        }
    }

    /// Scrolls the Message screen one step left or right, never past the
    /// start nor beyond the last column of the longest line.
    fn scroll_message_sideways(&mut self, right: bool) {
        let longest = self.current_message().map_or(0, |m| {
            m.display_text()
                .lines()
                .map(|l| l.chars().count())
                .max()
                .unwrap_or(0)
        });
        let last = u16::try_from(longest.saturating_sub(1)).unwrap_or(u16::MAX);
        let now = self.tab().message_hscroll;
        let next = match right {
            true => now.saturating_add(MESSAGE_SCROLL_STEP).min(last),
            false => now.saturating_sub(MESSAGE_SCROLL_STEP),
        };
        self.tab_mut().message_hscroll = next;
    }

    /// Keys of the Diff screen.
    fn diff_key(&mut self, key: KeyEvent) {
        let len = self.visible_diff_rows().len();
        if move_cursor(&mut self.tab_mut().diff_cursor, len, key) {
            return;
        }
        match key.code {
            KeyCode::Char('z') => self.tab_mut().diff_hide_per_run = !self.tab().diff_hide_per_run,
            KeyCode::Char('d') => self.tab_mut().diff_only_changes = !self.tab().diff_only_changes,
            KeyCode::Esc => self.tab_mut().screen = Screen::Flow,
            KeyCode::Char('y') => {
                self.open_copy();
                return;
            }
            _ => return,
        }
        let len = self.visible_diff_rows().len();
        self.tab_mut().diff_cursor = self.tab().diff_cursor.min(len.saturating_sub(1));
    }

    /// Opens the leg color popup for the leg of the Flow cursor row.
    fn open_flow_leg_color(&mut self) {
        let Some(row) = self
            .tab()
            .flow
            .as_ref()
            .and_then(|f| f.rows.get(self.tab().flow_cursor))
        else {
            return;
        };
        let (key, leg) = (row.key.clone(), row.key_index);
        self.open_leg_color(key, leg);
    }

    /// Opens the leg color popup for the key of the Call List cursor row.
    fn open_list_leg_color(&mut self) {
        let Some(row) = self.tab().views.rows.get(self.tab().list_cursor) else {
            return;
        };
        let leg = self
            .tab()
            .views
            .calls
            .get(row.call)
            .and_then(|c| c.keys.iter().position(|k| *k == row.key))
            .unwrap_or(0);
        let key = row.key.clone();
        self.open_leg_color(key, leg);
    }

    /// Opens the popup on `key`, the cursor on its current color.
    fn open_leg_color(&mut self, key: String, leg: usize) {
        let Some(session_rc) = self.session_rc() else {
            return;
        };
        let session = session_rc.borrow();
        let default = crate::ui::leg_color::swatch_index(leg % COLOR_SWATCHES);
        let current = session.store.color(&key).unwrap_or(default);
        let cursor = (0..COLOR_SWATCHES)
            .find(|&i| crate::ui::leg_color::swatch_index(i) == current)
            .unwrap_or(leg % COLOR_SWATCHES);
        self.leg_color_form = Some(LegColorForm {
            key,
            leg,
            cursor,
            current,
        });
        self.popup = Popup::LegColor;
    }

    /// Closes the leg color popup without saving.
    fn close_leg_color(&mut self) {
        self.leg_color_form = None;
        self.popup = Popup::None;
    }

    /// Routes a key to the leg color popup: arrows pick, enter applies, `r`
    /// resets, esc cancels.
    fn leg_color_key(&mut self, key: KeyEvent) {
        let Some(form) = self.leg_color_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match key.code {
            KeyCode::Left if form.cursor % COLOR_COLUMNS > 0 => form.cursor -= 1,
            KeyCode::Right if form.cursor % COLOR_COLUMNS < COLOR_COLUMNS - 1 => {
                form.cursor += 1;
            }
            KeyCode::Up if form.cursor >= COLOR_COLUMNS => form.cursor -= COLOR_COLUMNS,
            KeyCode::Down if form.cursor + COLOR_COLUMNS < COLOR_SWATCHES => {
                form.cursor += COLOR_COLUMNS;
            }
            KeyCode::Enter => {
                let color = crate::ui::leg_color::swatch_index(form.cursor);
                self.save_leg_color(Some(color));
            }
            KeyCode::Char('r') => self.save_leg_color(None),
            KeyCode::Esc => self.close_leg_color(),
            _ => {}
        }
    }

    /// Stores, or with `None` removes, the color of the popup's key, saves
    /// the links and closes the popup.
    fn save_leg_color(&mut self, color: Option<u8>) {
        let Some(form) = self.leg_color_form.take() else {
            return;
        };
        self.popup = Popup::None;
        let key = form.key;
        let changed = self.change_links(
            |store| store.set_color(&key, color),
            |links| {
                match color {
                    Some(c) => links.colors.insert(key.clone(), c),
                    None => links.colors.remove(&key),
                };
            },
        );
        if !changed {
            return;
        }
        // Set before saving, so a failed save replaces it with the error.
        let letter = crate::ui::theme::leg_letter(form.leg);
        self.set_info(match color {
            Some(c) => format!("leg {letter} color {c} saved"),
            None => format!("leg {letter} color reset"),
        });
        self.persist_links();
        let anchor = self.open_flow_anchor();
        self.rebuild_views();
        if let Some(anchor) = anchor {
            self.restore_flow(anchor);
        }
        self.refresh_sibling_tabs();
    }

    /// The user's own name for `ip`, or empty; what the Name input starts as.
    fn own_name(&self, ip: IpAddr) -> String {
        self.settings.hosts.get(&ip).cloned().unwrap_or_default()
    }

    /// Every server of the open flow with its lane name, in lane order,
    /// a server once at its first appearance. Merged lanes list each of
    /// their addresses. A loopback address is listed once per lane, since
    /// each capture point has its own loopback lane.
    fn flow_servers(&self) -> Vec<NameServer> {
        let (Some(flow), Some(session_rc)) = (self.tab().flow.as_ref(), self.session_rc()) else {
            return Vec::new();
        };
        let session = session_rc.borrow();
        let messages = session.store.messages();
        let mut seen: Vec<(usize, IpAddr, u16)> = Vec::new();
        for row in &flow.rows {
            let Some(m) = messages.get(row.message_id) else {
                continue;
            };
            for (lane, ip) in [(row.from, m.src.ip()), (row.to, m.dst.ip())] {
                let known = seen
                    .iter()
                    .any(|&(l, known, _)| known == ip && (l == lane || !ip.is_loopback()));
                if !known {
                    seen.push((lane, ip, m.capture_point));
                }
            }
        }
        seen.sort_by_key(|&(lane, _, _)| lane);
        seen.into_iter()
            .map(|(lane, ip, capture_point)| NameServer {
                ip,
                lane: flow
                    .lanes
                    .get(lane)
                    .map(|l| l.name.clone())
                    .unwrap_or_default(),
                capture_point,
            })
            .collect()
    }

    /// Opens the Name popup on the sender of the Flow cursor message,
    /// listing every server of the open flow.
    fn open_name(&mut self) {
        let Some(id) = self
            .tab()
            .flow
            .as_ref()
            .and_then(|f| f.rows.get(self.tab().flow_cursor))
            .map(|r| r.message_id)
        else {
            return;
        };
        let sender = {
            let Some(session_rc) = self.session_rc() else {
                return;
            };
            let session = session_rc.borrow();
            let Some(m) = session.store.messages().get(id) else {
                return;
            };
            m.src.ip()
        };
        let servers = self.flow_servers();
        let lane = self
            .tab()
            .flow
            .as_ref()
            .and_then(|f| f.lanes.get(f.rows.get(self.tab().flow_cursor)?.from))
            .map(|l| l.name.clone());
        let on_lane = servers
            .iter()
            .position(|s| s.ip == sender && Some(&s.lane) == lane.as_ref());
        let Some(selected) = on_lane.or_else(|| servers.iter().position(|s| s.ip == sender)) else {
            return;
        };
        self.name_form = Some(NameForm {
            input: self.own_name(sender),
            servers,
            selected,
            error: None,
        });
        self.popup = Popup::Name;
    }

    /// Closes the Name popup without saving.
    fn close_name(&mut self) {
        self.name_form = None;
        self.popup = Popup::None;
    }

    /// Routes a key to the Name popup. Every character is text; control
    /// combinations are commands.
    fn name_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let Some(form) = self.name_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match key.code {
            KeyCode::Char('u') if ctrl => form.input.clear(),
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) => form.input.push(c),
            KeyCode::Backspace => {
                form.input.pop();
            }
            KeyCode::Up => self.pick_named_server(false),
            KeyCode::Down => self.pick_named_server(true),
            KeyCode::Enter => self.save_name(),
            KeyCode::Esc => self.close_name(),
            _ => return,
        }
        if let Some(form) = self.name_form.as_mut() {
            if !matches!(key.code, KeyCode::Up | KeyCode::Down | KeyCode::Enter) {
                form.error = None;
            }
        }
    }

    /// Moves the selection one server up or down, wrapping, and loads
    /// that server's name.
    fn pick_named_server(&mut self, down: bool) {
        let Some(form) = self.name_form.as_ref() else {
            return;
        };
        let count = form.servers.len();
        let selected = if down {
            (form.selected + 1) % count
        } else {
            (form.selected + count - 1) % count
        };
        let input = self.own_name(form.servers[selected].ip);
        if let Some(form) = self.name_form.as_mut() {
            form.selected = selected;
            form.input = input;
            form.error = None;
        }
    }

    /// Sets, or with an empty input removes, the server's name, then
    /// re-decodes. A failure keeps the popup open with its error.
    fn save_name(&mut self) {
        let Some(form) = self.name_form.as_ref() else {
            return;
        };
        let (ip, name) = (form.ip(), form.input.trim().to_string());
        if self.names_loopback_lane(form.server()) {
            self.close_name();
            self.set_info(LOOPBACK_NAME_INFO.to_string());
            return;
        }
        let mut settings = self.settings.clone();
        if name.is_empty() {
            settings.hosts.remove(&ip);
        } else {
            settings.hosts.insert(ip, name);
        }
        match self.apply_settings(settings) {
            Ok(()) => self.close_name(),
            Err(e) => {
                if let Some(form) = self.name_form.as_mut() {
                    form.error = Some(e.to_string());
                }
            }
        }
    }

    /// Whether naming `server` would rename a loopback lane of a merged
    /// session whose name comes from the captured-on host of the server's
    /// own capture point, where a server name has no effect.
    fn names_loopback_lane(&self, server: &NameServer) -> bool {
        self.is_merged()
            && self
                .loopback_name(server.ip, server.capture_point)
                .is_some()
    }

    /// Opens the Components popup on the current components filter. From
    /// the Flow it counts the open call's messages, from the Call List the
    /// whole capture's; messages the message filter hides are left out.
    fn open_components(&mut self) {
        let Some(session_rc) = self.session_rc() else {
            return;
        };
        let session = session_rc.borrow();
        let in_call = self.tab().screen == Screen::Flow;
        let all = session.store.messages();
        let scope: Vec<&Message> = match (in_call, self.tab().flow.as_ref()) {
            (true, Some(flow)) => self
                .tab()
                .views
                .calls
                .get(flow.call)
                .map(|c| c.message_ids.iter().filter_map(|&id| all.get(id)).collect())
                .unwrap_or_default(),
            _ => all.iter().collect(),
        };
        let pairs = scope
            .iter()
            .filter(|m| self.settings.messages.shows(m))
            .map(|m| {
                (
                    self.raw_lane_name(m.src, m.capture_point),
                    self.raw_lane_name(m.dst, m.capture_point),
                )
            })
            .collect();
        let rows = self.component_rows(all);
        let form = ComponentsForm::new(rows, pairs, in_call, self.tab().components.clone());
        self.components_form = Some(form.with_lane_order(&self.settings.lane_order));
        self.popup = Popup::Components;
    }

    /// One row per lane name in `messages`, in order of first appearance,
    /// with its addresses and how many messages touch it. Rows are found by
    /// name through a map, so the cost is one pass over the messages.
    fn component_rows(&self, messages: &[Message]) -> Vec<ComponentRow> {
        let mut rows: Vec<ComponentRow> = Vec::new();
        let mut row_of: HashMap<String, usize> = HashMap::new();
        for m in messages.iter().filter(|m| self.settings.messages.shows(m)) {
            let ends = [m.src, m.dst];
            let names = [
                self.raw_lane_name(m.src, m.capture_point),
                self.raw_lane_name(m.dst, m.capture_point),
            ];
            for (i, name) in names.iter().enumerate() {
                let at = *row_of.entry(name.clone()).or_insert_with(|| {
                    rows.push(ComponentRow {
                        name: name.clone(),
                        addresses: Vec::new(),
                        count: 0,
                    });
                    rows.len() - 1
                });
                let address = match self.tab().lanes_per_port {
                    true => ends[i].to_string(),
                    false => ends[i].ip().to_string(),
                };
                if !rows[at].addresses.contains(&address) {
                    rows[at].addresses.push(address);
                }
                if i == 0 || names[0] != names[1] {
                    rows[at].count += 1;
                }
            }
        }
        let preferred = &self.settings.lane_order;
        rows.sort_by_key(|row| lane_rank(preferred, &row.name));
        rows
    }

    /// Routes a key to the Components popup: enter applies, esc cancels.
    fn components_key(&mut self, key: KeyEvent) {
        let Some(form) = self.components_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            ComponentsOutcome::Stay => {}
            ComponentsOutcome::Apply => {
                let draft = form.draft.clone();
                self.close_components();
                self.set_components(draft);
            }
            ComponentsOutcome::Cancel => self.close_components(),
        }
    }

    /// Closes the Components popup and drops its state.
    fn close_components(&mut self) {
        self.components_form = None;
        self.popup = Popup::None;
    }

    /// Opens the Lane order popup on the lanes of the open flow, in the
    /// order the ladder draws them; `r` goes back to first-appearance
    /// order. The folded `other` lane is left out: it always stays last.
    fn open_lanes(&mut self) {
        let Some(flow) = self.tab().flow.as_ref() else {
            return;
        };
        let rows = self.flow_lane_rows(flow);
        if rows.is_empty() {
            return;
        }
        let natural = self.flow_in_lane_order(flow.call, &[]);
        let first_appearance = self.flow_lane_rows(&natural);
        self.lanes_form = Some(LanesForm::new(rows, first_appearance));
        self.popup = Popup::Lanes;
    }

    /// One row per lane of `flow` except the folded one, in lane order,
    /// with the addresses its messages were sent from or to. Rows are found
    /// by name through a map, so the cost is one pass over the flow's rows.
    fn flow_lane_rows(&self, flow: &Flow) -> Vec<LaneRow> {
        let mut rows: Vec<LaneRow> = flow
            .lanes
            .iter()
            .filter(|l| !l.folded)
            .map(|l| LaneRow {
                name: l.name.clone(),
                addresses: Vec::new(),
            })
            .collect();
        let at: HashMap<String, usize> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.name.clone(), i))
            .collect();
        let Some(session_rc) = self.session_rc() else {
            return rows;
        };
        let session = session_rc.borrow();
        let messages = session.store.messages();
        for m in flow.rows.iter().filter_map(|r| messages.get(r.message_id)) {
            for addr in [m.src, m.dst] {
                let Some(&i) = at.get(&self.raw_lane_name(addr, m.capture_point)) else {
                    continue;
                };
                let text = match self.tab().lanes_per_port {
                    true => addr.to_string(),
                    false => addr.ip().to_string(),
                };
                if !rows[i].addresses.contains(&text) {
                    rows[i].addresses.push(text);
                }
            }
        }
        rows
    }

    /// Routes a key to the Lane order popup: enter applies, esc cancels.
    fn lanes_key(&mut self, key: KeyEvent) {
        let Some(form) = self.lanes_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            LanesOutcome::Stay => {}
            LanesOutcome::Apply => {
                let (names, edit) = (form.names(), form.edit());
                self.apply_lane_order(&names, edit);
            }
            LanesOutcome::Cancel => self.close_lanes(),
        }
    }

    /// Applies what the popup edited, without decoding again: a new order
    /// is merged into the saved list (see `merge_lane_order`), a reset
    /// removes the flow's names from it, no edit changes nothing and saves
    /// nothing. A failed save keeps the popup open and says why in the
    /// status line; nothing changes.
    fn apply_lane_order(&mut self, names: &[String], edit: LaneEdit) {
        let saved = &self.settings.lane_order;
        let lane_order = match edit {
            LaneEdit::Unchanged => saved.clone(),
            LaneEdit::Order => merge_lane_order(saved, names),
            LaneEdit::Reset => saved
                .iter()
                .filter(|n| !names.contains(n))
                .cloned()
                .collect(),
        };
        if lane_order == *saved {
            self.close_lanes();
            return;
        }
        let mut settings = self.settings.clone();
        settings.lane_order = lane_order;
        match self.apply_settings(settings) {
            Ok(()) => self.close_lanes(),
            Err(e) => self.set_error(format!("cannot save the lane order: {e}")),
        }
    }

    /// Closes the Lane order popup and drops its state.
    fn close_lanes(&mut self) {
        self.lanes_form = None;
        self.popup = Popup::None;
    }

    /// Opens the Show messages popup on the current message filter, with
    /// the open capture's messages counted by kind. `from_settings` makes
    /// it return to the Settings menu when it closes.
    fn open_message_filter(&mut self, from_settings: bool) {
        let counts = self
            .tab()
            .session()
            .map(|s| MessageCounts::from_messages(s.store.messages()))
            .unwrap_or_default();
        let draft = self.settings.messages.clone();
        self.filter_form = Some(FilterForm::new(draft, counts, from_settings));
        self.popup = Popup::Filter;
    }

    /// Routes a key to the Show messages popup: enter applies, esc cancels.
    fn message_filter_key(&mut self, key: KeyEvent) {
        let Some(form) = self.filter_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            FilterOutcome::Stay => {}
            FilterOutcome::Apply => self.apply_message_filter(),
            FilterOutcome::Cancel => self.close_message_filter(),
        }
    }

    /// Applies the popup's filter without decoding again, then closes it;
    /// a failure to save keeps it open with the error in the status line.
    fn apply_message_filter(&mut self) {
        let Some(form) = self.filter_form.as_ref() else {
            return;
        };
        let mut settings = self.settings.clone();
        settings.messages = form.draft.clone();
        if let Err(e) = self.apply_settings(settings) {
            self.set_error(format!("cannot apply the message filter: {e}"));
            return;
        }
        self.close_message_filter();
    }

    /// Closes the Show messages popup, back to the Settings menu when it
    /// was opened from there.
    fn close_message_filter(&mut self) {
        let from_settings = self.filter_form.take().is_some_and(|f| f.from_settings);
        if !from_settings {
            self.popup = Popup::None;
            return;
        }
        let menu = self.settings_form.menu;
        self.settings_form = SettingsForm::new(self.settings.clone());
        self.settings_form.menu = menu;
        self.popup = Popup::Settings(SettingsPage::Menu);
    }

    /// Opens the Settings popup on its menu with a fresh draft of the
    /// current settings.
    pub fn open_settings(&mut self) {
        self.settings_form = SettingsForm::new(self.settings.clone());
        self.popup = Popup::Settings(SettingsPage::Menu);
    }

    /// Routes a key to the Settings menu, a page, or the input being typed.
    fn settings_key(&mut self, page: SettingsPage, key: KeyEvent) {
        match page {
            SettingsPage::Menu if self.settings_form.input.is_some() => {
                self.export_dir_input_key(key)
            }
            SettingsPage::Menu => self.settings_menu_key(key),
            _ if self.settings_form.input.is_some() => self.settings_input_key(key),
            _ => self.settings_page_key(key),
        }
    }

    /// Moves through the menu; Enter opens a page or flips Detect, Esc
    /// closes Settings.
    fn settings_menu_key(&mut self, key: KeyEvent) {
        let form = &mut self.settings_form;
        if move_cursor(&mut form.menu, SETTINGS_MENU_ROWS, key) {
            return;
        }
        match key.code {
            KeyCode::Enter if form.menu == MENU_DETECT_ROW => self.toggle_detect(),
            KeyCode::Enter if form.menu == MENU_MESSAGES_ROW => self.open_message_filter(true),
            KeyCode::Enter if form.menu == MENU_CLEANUP_ROW => self.open_cleanup(),
            KeyCode::Enter if form.menu == MENU_EXPORT_DIR_ROW => {
                let current = form.draft.export_dir.as_deref().map(Path::display);
                form.input = Some(current.map(|d| d.to_string()).unwrap_or_default());
                form.error = None;
            }
            KeyCode::Enter => self.open_settings_page(),
            KeyCode::Esc => self.popup = Popup::None,
            _ => {}
        }
    }

    /// Opens the list page of the highlighted menu row, cursor on its
    /// first entry.
    fn open_settings_page(&mut self) {
        let (page, field) = match self.settings_form.menu {
            MENU_SIP_PORTS_ROW => (SettingsPage::SipPorts, SettingsField::SipPorts),
            MENU_DIAMETER_PORTS_ROW => (SettingsPage::DiameterPorts, SettingsField::DiameterPorts),
            MENU_NAMES_ROW => (SettingsPage::Names, SettingsField::Aliases),
            _ => return,
        };
        let form = &mut self.settings_form;
        form.field = field;
        form.entry = 0;
        form.error = None;
        self.popup = Popup::Settings(page);
    }

    /// Flips Detect and applies at once; an invalid result is undone and
    /// its error shows in the menu.
    fn toggle_detect(&mut self) {
        let form = &mut self.settings_form;
        form.draft.detect = !form.draft.detect;
        form.error = None;
        let draft = form.draft.clone();
        if let Err(e) = self.apply_settings(draft) {
            let form = &mut self.settings_form;
            form.draft.detect = !form.draft.detect;
            form.error = Some(e.to_string());
        }
    }

    /// Keys of a list page while not typing: move, `a` add, `x` remove,
    /// Enter save, Esc back to the menu without saving.
    fn settings_page_key(&mut self, key: KeyEvent) {
        let form = &mut self.settings_form;
        let count = form.entry_count();
        if move_cursor(&mut form.entry, count, key) {
            return;
        }
        match key.code {
            KeyCode::Char('a') => {
                form.input = Some(String::new());
                form.error = None;
            }
            KeyCode::Char('x') => {
                form.remove_entry();
                form.error = None;
            }
            KeyCode::Enter => self.save_settings_page(),
            KeyCode::Esc => self.close_settings_page(),
            _ => {}
        }
    }

    /// Typing an entry: ports take digits only; Enter adds it to the draft,
    /// Esc drops it.
    fn settings_input_key(&mut self, key: KeyEvent) {
        let form = &mut self.settings_form;
        let digits_only = matches!(
            form.field,
            SettingsField::SipPorts | SettingsField::DiameterPorts
        );
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let Some(input) = form.input.as_mut() else {
            return;
        };
        match key.code {
            // Control combinations are commands, never text.
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) if c.is_ascii_digit() || !digits_only => input.push(c),
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Enter => {
                let text = std::mem::take(input);
                form.input = None;
                form.commit_input(&text);
            }
            KeyCode::Esc => form.input = None,
            _ => {}
        }
    }

    /// Applies the page's edits and returns to the menu; an invalid result
    /// keeps the page open with its error.
    fn save_settings_page(&mut self) {
        let draft = self.settings_form.draft.clone();
        match self.apply_settings(draft) {
            Ok(()) => self.back_to_settings_menu(),
            Err(e) => self.settings_form.error = Some(e.to_string()),
        }
    }

    /// Drops the page's edits and returns to the menu.
    fn close_settings_page(&mut self) {
        let menu = self.settings_form.menu;
        self.settings_form = SettingsForm::new(self.settings.clone());
        self.settings_form.menu = menu;
        self.back_to_settings_menu();
    }

    /// Shows the menu again, dropping any input and error.
    fn back_to_settings_menu(&mut self) {
        let form = &mut self.settings_form;
        form.error = None;
        form.input = None;
        self.popup = Popup::Settings(SettingsPage::Menu);
    }

    /// Puts every cursor, pick, mark and popup of the capture back to
    /// its start, for a newly opened or re-decoded capture.
    fn reset_capture_views(&mut self) {
        self.popup = Popup::None;
        self.tab_mut().list_cursor = 0;
        self.tab_mut().picked_calls.clear();
        self.link_plan = None;
        // Rows of the previous decode must not steer the cursor or the
        // picks of the next one.
        self.tab_mut().views.rows = Vec::new();
        self.tab_mut().views.all_rows = Vec::new();
        self.tab_mut().flow = None;
        self.tab_mut().flow_cursor = 0;
        self.tab_mut().flow_scroll = 0;
        self.clear_mark_here();
        self.tab_mut().diff_rows.clear();
        self.tab_mut().diff_pair = None;
        self.tab_mut().diff_sides = None;
        self.tab_mut().diff_cursor = 0;
    }

    /// Moves `paths` to the front of the recent files, the first of them
    /// first, and saves the list.
    fn remember_recent(&mut self, paths: &[PathBuf]) {
        if self.restoring {
            return;
        }
        self.recent.retain(|p| !paths.contains(p));
        self.recent.splice(0..0, paths.iter().cloned());
        self.recent.truncate(MAX_RECENT);
        if let Err(e) = save_recent(&self.data_dir.join(RECENT_FILE), &self.recent) {
            self.set_error(format!("cannot save recent files: {e}"));
        }
    }

    /// Saves `known_links` for the open capture unless saving is disabled.
    fn persist_links(&mut self) {
        let Some(record) = self.tab().record.clone() else {
            return;
        };
        let record = record.borrow();
        if !record.links_saving {
            return;
        }
        let path = links_path(&self.data_dir, &record.hash);
        if let Err(e) = record.known_links.save(&path) {
            self.set_error(format!("cannot save links to {}: {e}", path.display()));
        }
    }

    /// Rebuilds the calls and every Call List row from the store, then the
    /// filtered rows, and moves the picks and the cursor along. Called
    /// after an open, a re-decode, a link or an unlink.
    fn rebuild_views(&mut self) {
        #[cfg(test)]
        {
            self.tab_mut().views.rebuilds += 1;
        }
        let (calls, clusters, all_rows) = match self.tab().session() {
            Some(session) => {
                let calls = session.store.calls();
                let clusters = session.store.clusters(&calls);
                let rows = self.build_rows(&session.store, &calls, &clusters);
                (calls, clusters, rows)
            }
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        let cursor_key = self
            .tab()
            .views
            .rows
            .get(self.tab().list_cursor)
            .map(|row| row.key.clone());
        // A link or unlink can change a picked call's first key, so each
        // pick moves to the first key of the call now holding it.
        self.tab_mut().picked_calls = calls
            .iter()
            .filter(|call| {
                call.keys
                    .iter()
                    .any(|k| self.tab().picked_calls.contains(k))
            })
            .filter_map(|call| call.keys.first().cloned())
            .collect();
        self.tab_mut().views.calls = calls;
        self.tab_mut().views.clusters = clusters;
        self.tab_mut().views.all_rows = all_rows;
        let (hidden, total) = self.count_hidden_messages();
        let views = &mut self.tab_mut().views;
        (views.hidden_messages, views.total_messages) = (hidden, total);
        self.refilter();
        // Like the picks, the cursor stays on its key.
        if let Some(pos) =
            cursor_key.and_then(|key| self.tab().views.rows.iter().position(|row| row.key == key))
        {
            self.tab_mut().list_cursor = pos;
        }
    }

    /// How many decoded messages the message filter hides, and of how many.
    /// While DNS is off, DNS messages are in neither count: they are not
    /// hidden by a choice in the filter, just not looked at.
    fn count_hidden_messages(&self) -> (usize, usize) {
        let Some(session_rc) = self.session_rc() else {
            return (0, 0);
        };
        let session = session_rc.borrow();
        let filter = &self.settings.messages;
        let counted = session
            .store
            .messages()
            .iter()
            .filter(|m| filter.show_dns || !matches!(m.payload, Payload::Dns(_)));
        counted.fold((0, 0), |(hidden, total), m| {
            (hidden + usize::from(!filter.shows(m)), total + 1)
        })
    }

    /// Narrows the cached rows by the filter.
    fn refilter(&mut self) {
        #[cfg(test)]
        {
            self.tab_mut().views.refilters += 1;
        }
        let needle = self.tab().filter.to_lowercase();
        self.tab_mut().views.rows = self
            .tab()
            .views
            .all_rows
            .iter()
            .filter(|row| needle.is_empty() || row.matches(&needle))
            .cloned()
            .collect();
    }

    /// One row per key: clusters in order, then calls in cluster order,
    /// then keys in call order; `idx` is the position in that order.
    fn build_rows(&self, store: &Store, calls: &[Call], clusters: &[Cluster]) -> Vec<CallRow> {
        let by_key = key_positions(store);
        let mut rows = Vec::new();
        for (index, cluster) in clusters.iter().enumerate() {
            let cluster_start = rows.len();
            for call in cluster.calls.iter().filter_map(|&id| calls.get(id)) {
                let call_start = rows.len();
                for (leg, key) in call.keys.iter().enumerate() {
                    let positions = self.shown_positions(store, key, &by_key);
                    let Some(mut row) = self.key_row(store, call, leg, &positions) else {
                        continue;
                    };
                    row.cluster = index;
                    row.shares = key_shares(store, calls, cluster, call, key);
                    rows.push(row);
                }
                mark_positions(&mut rows[call_start..], |row, pos| row.call_pos = pos);
            }
            mark_positions(&mut rows[cluster_start..], |row, pos| row.cluster_pos = pos);
        }
        for (idx, row) in rows.iter_mut().enumerate() {
            row.idx = idx;
        }
        rows
    }

    /// Store positions of the messages of `key` the message filter shows.
    fn shown_positions(&self, store: &Store, key: &str, by_key: &[Vec<usize>]) -> Vec<usize> {
        let messages = store.messages();
        let all = store
            .key_index(key)
            .and_then(|i| by_key.get(i))
            .map_or(&[][..], Vec::as_slice);
        all.iter()
            .copied()
            .filter(|&pos| {
                messages
                    .get(pos)
                    .is_some_and(|m| self.settings.messages.shows(m))
            })
            .collect()
    }

    /// The row of `call.keys[leg]`, whose messages sit at `positions` in
    /// the store; `None` when the key has no message. Order, cluster and
    /// shares are left for [`App::build_rows`] to fill in.
    fn key_row(
        &self,
        store: &Store,
        call: &Call,
        leg: usize,
        positions: &[usize],
    ) -> Option<CallRow> {
        let messages = store.messages();
        let first = messages.get(*positions.first()?)?;
        let answer = final_answer(messages, positions);
        Some(CallRow {
            idx: 0,
            call: call.id,
            linked: call.linked,
            msgs: positions.len(),
            source: self.source_endpoint_name(first.src, first.capture_point),
            destination: self.source_endpoint_name(first.dst, first.capture_point),
            key: call.keys.get(leg)?.clone(),
            time: local_time(first.ts),
            kind: first.label(),
            route: format!(
                "{} \u{2192} {}",
                self.host_lane_name(first.src.ip(), first.capture_point),
                self.host_lane_name(first.dst.ip(), first.capture_point)
            ),
            from_tag: from_tag(first).unwrap_or_else(|| "-".to_string()),
            state: answer.map(Message::label).unwrap_or_default(),
            failed: answer.is_some_and(Message::is_failure),
            cluster: 0,
            leg,
            call_pos: CallPos::Only,
            cluster_pos: CallPos::Only,
            shares: Shares::None,
            parties: parties(first),
        })
    }

    /// Display name of an endpoint, first match wins:
    /// 1. the user's alias for this exact `ip:port`, shown as is;
    /// 2. the user's name for the server (`ip=name`), shown as `name:port`;
    /// 3. the host name a DNS answer in the capture gave the address, first
    ///    label only (`ingress.ims.example.org` shows as `ingress:5060`);
    /// 4. `ip:port`.
    fn endpoint_name(&self, addr: SocketAddr) -> String {
        if let Some(alias) = self.settings.aliases.get(&addr) {
            return alias.clone();
        }
        match self.server_name(addr.ip()) {
            Some(name) => format!("{name}:{}", addr.port()),
            None => addr.to_string(),
        }
    }

    /// The user's name for a server (`ip=name`), else the first label of the
    /// host name a DNS answer in the capture gave the address.
    fn server_name(&self, ip: IpAddr) -> Option<String> {
        let dns = || {
            let session = self.tab().session()?;
            let name = session.hosts.get(&ip)?;
            name.split('.')
                .next()
                .filter(|label| !label.is_empty())
                .map(str::to_string)
        };
        self.settings.hosts.get(&ip).cloned().or_else(dns)
    }

    /// The name shown beside a server in the Name popup.
    pub fn display_server_name(&self, ip: IpAddr) -> Option<String> {
        self.server_name(ip)
    }

    /// Name of a lane that holds every port of one host, for an address
    /// seen at `capture_point`: for loopback, the host that capture point
    /// was taken on; else the server name, else the user's alias for one of
    /// its endpoints, else the bare address.
    fn host_lane_name(&self, ip: IpAddr, capture_point: u16) -> String {
        if let Some(host) = self.loopback_name(ip, capture_point) {
            return host;
        }
        if let Some(name) = self.server_name(ip) {
            return name;
        }
        self.settings
            .aliases
            .iter()
            .find(|(addr, _)| addr.ip() == ip)
            .map(|(_, alias)| alias.clone())
            .unwrap_or_else(|| ip.to_string())
    }

    /// Lane for `addr`: one lane per host, so a client's ephemeral ports
    /// share its server's lane, and servers with the same name share one
    /// lane, unless per-port lanes are switched on.
    fn lane_index(&self, lanes: &mut Vec<Lane>, addr: SocketAddr, capture_point: u16) -> usize {
        let (found, lane) = self.find_lane(lanes, addr, capture_point);
        if let Some(i) = found {
            return i;
        }
        lanes.push(lane);
        lanes.len() - 1
    }

    /// The position of the lane holding `addr` (seen at `capture_point`)
    /// among `lanes`, if there is one, and the lane `addr` would get
    /// otherwise. A loopback address in a merged session, or one named after
    /// its captured-on host, matches by name and capture point only, never
    /// by address, so equal loopback addresses of two hosts stay apart.
    fn find_lane(
        &self,
        lanes: &[Lane],
        addr: SocketAddr,
        capture_point: u16,
    ) -> (Option<usize>, Lane) {
        let mut name = self.raw_lane_name(addr, capture_point);
        let own_loopback = addr.ip().is_loopback()
            && (self.is_merged() || self.loopback_name(addr.ip(), capture_point).is_some());
        let folded = self.tab().components.active()
            && self.tab().components.others == Others::Fold
            && !self.tab().components.checked.contains(&name);
        if folded {
            name = OTHER_LANE.to_string();
        }
        let same = |l: &Lane| match (folded, self.tab().lanes_per_port) {
            (true, _) => l.folded,
            (false, _) if own_loopback => !l.folded && l.source == capture_point && l.name == name,
            (false, true) => !l.folded && l.addr == addr,
            (false, false) => !l.folded && (l.addr.ip() == addr.ip() || l.name == name),
        };
        let found = lanes.iter().position(same);
        let lane = Lane {
            addr,
            name,
            folded,
            source: capture_point,
        };
        (found, lane)
    }
}

/// Status line when switching lane mode drops the components filter.
const COMPONENTS_CLEARED_INFO: &str = "components filter cleared (lanes changed)";

/// Status line when `n` would name a loopback lane of a merged session.
const LOOPBACK_NAME_INFO: &str = "loopback lanes are named after their capture (captured on)";

/// Name of the lane that holds every unchecked component when folding.
const OTHER_LANE: &str = "other";

/// Gives every DNS row the key and leg of the nearest row before it that is
/// not DNS, or of the first such row when DNS leads.
fn inherit_legs(rows: &mut [FlowRow]) {
    let mut leg = rows
        .iter()
        .find(|r| r.style != ArrowStyle::Dns)
        .map(|r| (r.key.clone(), r.key_index));
    for row in rows {
        if row.style != ArrowStyle::Dns {
            leg = Some((row.key.clone(), row.key_index));
            continue;
        }
        if let Some((key, key_index)) = &leg {
            row.key.clone_from(key);
            row.key_index = *key_index;
        }
    }
}

/// Sort key of a lane named `name`: its position in the `preferred` list,
/// after every listed name when it is not listed.
pub(crate) fn lane_rank(preferred: &[String], name: &str) -> usize {
    preferred
        .iter()
        .position(|p| p == name)
        .unwrap_or(usize::MAX)
}

/// Puts the lanes of `flow` in the order of `preferred`, a list of lane
/// names: listed lanes first in that order, the others after them in the
/// order they were in, the folded `other` lane last whatever the list says.
/// The rows' lane indexes are renumbered to match.
fn order_lanes(flow: &mut Flow, preferred: &[String]) {
    let mut order: Vec<usize> = (0..flow.lanes.len()).collect();
    order.sort_by_key(|&i| {
        let lane = &flow.lanes[i];
        (lane.folded, lane_rank(preferred, &lane.name))
    });
    if order.iter().enumerate().all(|(new, &old)| new == old) {
        return;
    }
    let mut new_index = vec![0; order.len()];
    for (new, &old) in order.iter().enumerate() {
        new_index[old] = new;
    }
    flow.lanes = order.iter().map(|&old| flow.lanes[old].clone()).collect();
    for row in &mut flow.rows {
        row.from = new_index[row.from];
        row.to = new_index[row.to];
    }
}

/// Status line when a filter change leaves the open call without messages.
const ALL_HIDDEN_INFO: &str = "all messages of this call are hidden";

/// Status line when a call opened or reopened has no message the components
/// filter lets through.
const COMPONENTS_HIDE_CALL_INFO: &str = "the components filter hides every message of this call";
/// Info when `T` is pressed without a capture open.
const NO_CAPTURE_FOR_TAB_INFO: &str = "no capture open, o opens one";
/// Info when `T` is pressed on an empty Call List.
const NO_CALL_FOR_TAB_INFO: &str = "no call under the cursor";
/// Said when closing a tab clears mark A.
const MARK_CLEARED_INFO: &str = "mark A cleared, its tab was closed";
/// Shown when a re-decode clears mark A, whose message id may now name
/// another message.
const MARK_REDECODED_INFO: &str = "mark A cleared, its capture was decoded again";
/// Ends the note shown when a re-decode closes the Diff of a tab.
const DIFF_CLOSED_INFO: &str = "closed, its messages were decoded again";
/// Said when `=` is pressed with nothing marked.
const NO_MARK_INFO: &str = "no message is marked as A, space marks one";
/// Said when `=` finds no message matching A in this flow.
const NO_MATCH_INFO: &str = "no match for A in this flow";
/// Added to `NO_MATCH_INFO` when lane names differ because servers are
/// unnamed.
const LANE_NAMES_HINT: &str = "name the servers (n) so lanes match across captures";
/// Info when a side of a diff is no longer there to compare.
const DIFF_SIDE_GONE_INFO: &str = "nothing to diff, a marked message or its tab is gone";
/// Joins the file stems of a merged capture in a Diff tab title.
const STEMS_JOIN: &str = "+";
/// Marks a Diameter request or answer in the kind `=` compares.
const DIAMETER_REQUEST_FLAG: &str = "R";
/// See [`DIAMETER_REQUEST_FLAG`].
const DIAMETER_ANSWER_FLAG: &str = "A";

/// Cursor position in `new` after the rows `old` became `new`: the row of
/// the same message id, else the nearest earlier row still present, else
/// the first row.
fn settled_cursor(old: &[usize], cursor: usize, new: &[usize]) -> usize {
    let upto = (cursor + 1).min(old.len());
    old[..upto]
        .iter()
        .rev()
        .find_map(|id| new.iter().position(|n| n == id))
        .unwrap_or(0)
}

/// The plan for joining `calls`, which must be in ascending id order;
/// `ids` holds each call's correlation ids from [`calls_correlation_ids`].
fn link_plan(store: &Store, calls: &[&Call], ids: &[Vec<String>]) -> LinkPlan {
    let mut keys: Vec<String> = calls.iter().flat_map(|c| c.keys.iter().cloned()).collect();
    keys.sort_by_key(|k| store.key_index(k));
    let icid = |list: &Vec<String>| {
        list.iter()
            .find_map(|id| id.strip_prefix("icid:").map(str::to_string))
    };
    LinkPlan {
        calls: calls.iter().map(|c| c.keys.clone()).collect(),
        icids: ids.iter().map(icid).collect(),
        keys,
        call: calls.first().map_or(0, |c| c.id),
    }
}

/// Every id each of `calls` carries (correlation ids and call-id rule ids,
/// see [`Store::message_ids`]), in message order without repeats. Unlike the
/// store's correlations, ids shared by more than
/// [`crate::calls::MAX_SUGGESTION_GROUP`] keys count.
fn calls_correlation_ids(store: &Store, calls: &[&Call]) -> Vec<Vec<String>> {
    let call_of_key: HashMap<usize, usize> = calls
        .iter()
        .enumerate()
        .flat_map(|(pos, call)| {
            call.keys
                .iter()
                .filter_map(|k| store.key_index(k))
                .map(move |k| (k, pos))
        })
        .collect();
    let mut ids: Vec<Vec<String>> = vec![Vec::new(); calls.len()];
    for pos in 0..store.messages().len() {
        let Some(&call) = store.message_key(pos).and_then(|k| call_of_key.get(&k)) else {
            continue;
        };
        for id in store.message_ids(pos) {
            if !ids[call].contains(id) {
                ids[call].push(id.clone());
            }
        }
    }
    ids
}

/// True when the calls form one connected graph, two calls being joined
/// when they carry a common correlation id. `ids` holds each call's ids.
fn calls_tie_together(ids: &[Vec<String>]) -> bool {
    let ties = |a: &Vec<String>, b: &Vec<String>| a.iter().any(|id| b.contains(id));
    let mut reached = vec![false; ids.len()];
    let mut stack = vec![0];
    while let Some(i) = stack.pop() {
        if reached.get(i).copied().unwrap_or(true) {
            continue;
        }
        reached[i] = true;
        let next = (0..ids.len()).filter(|&j| !reached[j] && ties(&ids[i], &ids[j]));
        stack.extend(next);
    }
    reached.iter().all(|&r| r)
}

/// Merges every group containing one of `keys`, plus `keys`, into one group.
/// Members keep their order: existing members first, then new keys.
fn link_groups(links: &mut Links, keys: &[String]) {
    let mut merged: Vec<String> = Vec::new();
    let mut kept = Vec::new();
    let mut insert_at = None;
    for group in std::mem::take(&mut links.groups) {
        if group.iter().any(|k| keys.contains(k)) {
            insert_at.get_or_insert(kept.len());
            merged.extend(group);
        } else {
            kept.push(group);
        }
    }
    for key in keys {
        if !merged.contains(key) {
            merged.push(key.clone());
        }
    }
    links.groups = kept;
    if merged.len() >= 2 {
        let at = insert_at.unwrap_or(links.groups.len());
        links.groups.insert(at, merged);
    }
}

/// Removes `key` from its group; a group left with one key dissolves.
fn unlink_key(links: &mut Links, key: &str) {
    for group in &mut links.groups {
        group.retain(|k| k != key);
    }
    links.groups.retain(|group| group.len() >= 2);
}

fn clamp(cursor: &mut usize, len: usize) {
    *cursor = (*cursor).min(len.saturating_sub(1));
}

/// Puts `tab` on the Diff of `pair` showing `rows`, cursor on the first
/// row and both toggles off.
fn show_diff(tab: &mut Tab, rows: Vec<DiffRow>, pair: (usize, usize)) {
    tab.diff_rows = rows;
    tab.diff_pair = Some(pair);
    tab.diff_cursor = 0;
    tab.diff_hide_per_run = false;
    tab.diff_only_changes = false;
    tab.screen = Screen::Diff;
}

/// What `=` compares between two flows: the message kind and the names of
/// the sender and receiver lanes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MatchKey {
    kind: String,
    from: String,
    to: String,
}

/// Why mark A has no match in a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchMiss {
    /// A filter hides A from the call open in its tab.
    Hidden,
    /// No row matches A; `lanes_unnamed` when a lane of A is missing from
    /// the flow and some of the lanes involved are bare addresses.
    NoMatch { lanes_unnamed: bool },
}

/// Whether a lane of `wanted` is missing from `flow` while some lane of
/// either side is still named by its address, so naming the servers could
/// make the lanes match.
fn lanes_differ_unnamed(wanted: &MatchKey, flow: &Flow) -> bool {
    let names: Vec<&str> = flow.lanes.iter().map(|l| l.name.as_str()).collect();
    let missing = [&wanted.from, &wanted.to]
        .iter()
        .any(|lane| !names.contains(&lane.as_str()));
    let unnamed = [wanted.from.as_str(), wanted.to.as_str()]
        .into_iter()
        .chain(names.iter().copied())
        .any(is_address);
    missing && unnamed
}

/// Whether a lane name is a bare address, `ip` or `ip:port`, as a lane of
/// an unnamed server is shown.
fn is_address(name: &str) -> bool {
    name.parse::<IpAddr>().is_ok() || name.parse::<SocketAddr>().is_ok()
}

/// The match key of `row` of `flow`; `None` when its message is not in
/// `messages`.
fn row_match_key(flow: &Flow, row: &FlowRow, messages: &[Message]) -> Option<MatchKey> {
    let lane = |i: usize| flow.lanes.get(i).map(|l| l.name.clone());
    Some(MatchKey {
        kind: message_kind(messages.get(row.message_id)?),
        from: lane(row.from)?,
        to: lane(row.to)?,
    })
}

/// The method or command of a message: the method of a SIP request, the
/// status code and CSeq method of a SIP response, the command code, R
/// flag and CC-Request-Type (RFC 4006 section 8.3) of a Diameter message,
/// so CCR-I, CCR-U and CCR-T only match their own kind, and for DNS query
/// or answer with the QTYPE of the first question (RFC 1035 section 4.1.2),
/// leaving out the name and the answer count, which differ per run.
fn message_kind(m: &Message) -> String {
    match &m.payload {
        Payload::Sip(s) => match &s.start {
            StartLine::Request { method, .. } => method.to_ascii_uppercase(),
            StartLine::Response { code, .. } => {
                let method = s
                    .header("CSeq")
                    .and_then(|v| v.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                format!("{code} {method}")
            }
        },
        Payload::Diameter(d) => {
            let flag = match d.is_request() {
                true => DIAMETER_REQUEST_FLAG,
                false => DIAMETER_ANSWER_FLAG,
            };
            match d.cc_request_type() {
                Some(kind) => format!("{} {flag} {kind}", d.command_code),
                None => format!("{} {flag}", d.command_code),
            }
        }
        Payload::Dns(d) => {
            let side = if d.response { "answer" } else { "query" };
            let qtype = d.questions.first().map_or("", |(_, kind)| kind.as_str());
            format!("DNS {side} {qtype}")
        }
    }
}

/// Index `index` once tab `closed` is gone: the same before it, one less
/// after it, `None` for the closed tab itself.
fn index_after_close(index: usize, closed: usize) -> Option<usize> {
    match index.cmp(&closed) {
        std::cmp::Ordering::Less => Some(index),
        std::cmp::Ordering::Equal => None,
        std::cmp::Ordering::Greater => Some(index - 1),
    }
}

/// The tab number 1 to 9 that `code` types, if any.
fn tab_digit(code: KeyCode) -> Option<usize> {
    let KeyCode::Char(c) = code else {
        return None;
    };
    let digit = c.to_digit(10)?;
    (digit >= 1).then_some(digit as usize)
}

/// Moves a list cursor for the keys of [`Nav::of`]: the up and down
/// arrows, the page keys, Home, End and the half pages. The vim forms come
/// in as these keys from [`App::read_key`]. Returns false for other keys,
/// the side arrows included.
pub(crate) fn move_cursor(cursor: &mut usize, len: usize, key: KeyEvent) -> bool {
    let Some(moved) = Nav::of(key).and_then(|nav| nav.step(*cursor, len, PAGE_ROWS)) else {
        return false;
    };
    *cursor = moved;
    true
}

/// Reads the session's captures again and decodes them with `settings`,
/// merging several with the session's options. A file that cannot be read
/// or whose SHA-256 changed is `Unavailable`.
fn redecode(session: &Session, settings: &DecodeSettings) -> Result<Redecode, AppError> {
    let data = match read_all_capped(&session.paths) {
        Ok(data) => data,
        Err(e) => {
            return Ok(Redecode::Unavailable(format!(
                "cannot read {} again: {e}",
                paths_label(&session.paths)
            )))
        }
    };
    let changed = session
        .paths
        .iter()
        .zip(&data)
        .zip(&session.hashes)
        .find(|((_, bytes), hash)| capture_hash(bytes) != **hash);
    if let Some(((path, _), _)) = changed {
        return Ok(Redecode::Unavailable(format!(
            "{} changed on disk since it was opened",
            path.display()
        )));
    }
    let (decoded, report) = load_captures(&data, settings, &session.merge_options)?;
    Ok(Redecode::Decoded(decoded, report))
}

/// The path itself for one capture, `the captures` for several, whose
/// read errors name the file.
fn paths_label(paths: &[PathBuf]) -> String {
    match paths {
        [only] => only.display().to_string(),
        _ => "the captures".to_string(),
    }
}

/// The hash naming the links file: a single capture's own hash, so its
/// existing links file still loads; for several, the SHA-256 of their
/// hashes sorted and joined with newlines, so the order they were picked
/// in does not matter.
fn combined_hash(hashes: &[String]) -> String {
    if let [only] = hashes {
        return only.clone();
    }
    let mut sorted = hashes.to_vec();
    sorted.sort();
    capture_hash(sorted.join("\n").as_bytes())
}

/// The `paths` at the `kept` indices (see [`distinct_indices`]),
/// with the `expected` hashes that go with them.
fn distinct_captures(
    paths: &[PathBuf],
    expected: Option<&[String]>,
    kept: &[usize],
) -> (Vec<PathBuf>, Option<Vec<String>>) {
    let kept_paths = kept.iter().map(|&i| paths[i].clone()).collect();
    let kept_hashes = expected.map(|e| kept.iter().map(|&i| e[i].clone()).collect());
    (kept_paths, kept_hashes)
}

/// Indices of `paths` without repeats (same canonical path), first
/// occurrence kept, in order.
fn distinct_indices(paths: &[PathBuf]) -> Vec<usize> {
    let mut seen = BTreeSet::new();
    (0..paths.len())
        .filter(|&i| {
            let path = &paths[i];
            seen.insert(fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
        })
        .collect()
}

/// `captured_on` keeping only the hosts at `kept` indices, so each stays
/// with its capture after repeats are dropped. Indices past its end are
/// skipped.
fn kept_hosts(captured_on: &[String], kept: &[usize]) -> Vec<String> {
    kept.iter()
        .filter_map(|&i| captured_on.get(i).cloned())
        .collect()
}

/// Fails with [`AppError::Changed`] for the first file whose hash is not
/// the expected one.
fn check_unchanged(
    paths: &[PathBuf],
    hashes: &[String],
    expected: &[String],
) -> Result<(), AppError> {
    let changed = paths
        .iter()
        .zip(hashes)
        .enumerate()
        .find(|(i, (_, hash))| expected.get(*i) != Some(*hash));
    match changed {
        Some((_, (path, _))) => Err(AppError::Changed { path: path.clone() }),
        None => Ok(()),
    }
}

/// Reads every file, refusing a total over `MAX_CAPTURE_BYTES`. Sizes are
/// checked before anything is read. With several files, a read error names
/// the file.
fn read_all_capped(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, AppError> {
    let named = |path: &Path, e: io::Error| match paths.len() {
        1 => e,
        _ => io::Error::new(e.kind(), format!("{}: {e}", path.display())),
    };
    let mut total: u64 = 0;
    for path in paths {
        let size = fs::metadata(path).map_err(|e| named(path, e))?.len();
        total = total.saturating_add(size);
    }
    if total > MAX_CAPTURE_BYTES {
        return Err(too_large(paths, total));
    }
    let mut budget = MAX_CAPTURE_BYTES;
    let mut data = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = read_capped(path, budget).map_err(|e| match e {
            AppError::Io(e) => AppError::Io(named(path, e)),
            AppError::Decompress(e) if paths.len() > 1 => {
                AppError::Io(named(path, io::Error::new(io::ErrorKind::InvalidData, e)))
            }
            AppError::TooLarge { size } => too_large(paths, MAX_CAPTURE_BYTES - budget + size),
            other => other,
        })?;
        budget -= bytes.len() as u64;
        data.push(bytes);
    }
    Ok(data)
}

/// The size error for `size` bytes read from `paths`: per file for one,
/// a total for several.
fn too_large(paths: &[PathBuf], size: u64) -> AppError {
    match paths.len() {
        1 => AppError::TooLarge { size },
        _ => AppError::TooLargeTotal { size },
    }
}

/// Reads a file, refusing anything over `limit` bytes. A gzip or zstd file
/// is unpacked, and its unpacked size is held to `limit` too.
fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>, AppError> {
    let file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size > limit {
        return Err(AppError::TooLarge { size });
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    let read = data.len() as u64;
    if read > limit {
        return Err(AppError::TooLarge { size: read });
    }
    Ok(decompress_if_needed(data, limit)?)
}

/// Reads `recent.json`; a missing or unreadable file gives an empty list.
fn load_recent(path: &Path) -> Vec<PathBuf> {
    let mut recent: Vec<PathBuf> = fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    recent.truncate(MAX_RECENT);
    recent
}

/// Writes `recent.json` atomically through `settings::write_atomic`.
fn save_recent(path: &Path, recent: &[PathBuf]) -> Result<(), CallsError> {
    crate::settings::write_atomic(path, &serde_json::to_vec_pretty(recent)?)?;
    Ok(())
}

fn is_request(m: &Message) -> bool {
    match &m.payload {
        Payload::Sip(s) => s.is_request(),
        Payload::Diameter(d) => d.is_request(),
        Payload::Dns(d) => !d.response,
    }
}

/// Identifier shared by a request and its answers: the CSeq value with
/// single spaces and an upper-case method (`2 REGISTER`) for SIP, the
/// hop-by-hop identifier for Diameter. Empty when the message has none.
fn transaction_id(m: &Message) -> String {
    match &m.payload {
        Payload::Sip(s) => s
            .header("CSeq")
            .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default()
            .to_ascii_uppercase(),
        Payload::Diameter(d) => d.hop_by_hop.to_string(),
        Payload::Dns(d) => d.id.to_string(),
    }
}

fn arrow_style(m: &Message) -> ArrowStyle {
    match &m.payload {
        Payload::Sip(s) if s.is_request() => ArrowStyle::Request,
        Payload::Sip(_) => ArrowStyle::Response,
        Payload::Diameter(_) => ArrowStyle::Diameter,
        Payload::Dns(_) => ArrowStyle::Dns,
    }
}

/// Store positions of each key's messages, by key index, in time order.
fn key_positions(store: &Store) -> Vec<Vec<usize>> {
    let mut by_key: Vec<Vec<usize>> = vec![Vec::new(); store.keys().len()];
    for pos in 0..store.messages().len() {
        if let Some(list) = store.message_key(pos).and_then(|k| by_key.get_mut(k)) {
            list.push(pos);
        }
    }
    by_key
}

/// Sets the position of every row of a run with `set`.
fn mark_positions(rows: &mut [CallRow], set: impl Fn(&mut CallRow, CallPos)) {
    let len = rows.len();
    for (i, row) in rows.iter_mut().enumerate() {
        set(row, CallPos::of(i, len));
    }
}

/// The first final response or answer, among the messages at `positions`,
/// in the transaction of the first request there.
fn final_answer<'a>(messages: &'a [Message], positions: &[usize]) -> Option<&'a Message> {
    let mut keyed = positions.iter().filter_map(|&pos| messages.get(pos));
    let request = keyed.find(|m| is_request(m))?;
    let transaction = transaction_id(request);
    keyed.find(|m| !is_request(m) && is_final(m) && transaction_id(m) == transaction)
}

/// True for a SIP final response (2xx and above), any Diameter answer or
/// any DNS response.
fn is_final(m: &Message) -> bool {
    match &m.payload {
        Payload::Sip(s) => matches!(
            s.start,
            StartLine::Response { code, .. } if code >= SIP_FIRST_FINAL
        ),
        Payload::Diameter(d) => !d.is_request(),
        Payload::Dns(d) => d.response,
    }
}

/// What ties `key` of `call`, in `cluster`, to other keys; see [`Shares`].
/// `calls` are indexed by call id.
fn key_shares(store: &Store, calls: &[Call], cluster: &Cluster, call: &Call, key: &str) -> Shares {
    if call.linked {
        let shared = call
            .keys
            .iter()
            .filter(|other| *other != key)
            .find_map(|other| store.shared_id(key, other));
        return match shared {
            Some(id) => Shares::Linked(short_id(&id)),
            None => Shares::Manual,
        };
    }
    if cluster.calls.len() < 2 {
        return Shares::None;
    }
    let reason = match cluster.reasons.get(&call.id) {
        Some(id) => Some(id.clone()),
        None => first_shared_in_cluster(store, calls, cluster, call, key),
    };
    match reason {
        Some(id) => Shares::Suggested(short_id(&id)),
        None => Shares::None,
    }
}

/// The first id `key` shares with a key of another call of `cluster`, in
/// cluster order. The first call of a cluster has no reason of its own, so
/// this names an id it really carries.
fn first_shared_in_cluster(
    store: &Store,
    calls: &[Call],
    cluster: &Cluster,
    call: &Call,
    key: &str,
) -> Option<String> {
    cluster
        .calls
        .iter()
        .filter(|&&id| id != call.id)
        .filter_map(|&id| calls.get(id))
        .flat_map(|other| other.keys.iter())
        .find_map(|other| store.shared_id(key, other))
}

/// A correlation id for display: `icid:8365f781dead` shows as
/// `icid 8365f781`, a SIP Session-ID header id (`sid:` or `session:`) as
/// `Session-ID <value>`; the value keeps its first [`SHORT_ID_CHARS`]
/// characters. An id without a prefix is shown as is.
fn short_id(id: &str) -> String {
    let Some((prefix, value)) = id.split_once(':') else {
        return id.to_string();
    };
    let word = match prefix {
        "sid" | "session" => "Session-ID",
        other => other,
    };
    let value: String = value.chars().take(SHORT_ID_CHARS).collect();
    format!("{word} {value}")
}

/// From and To URIs for SIP; Origin-Host, Destination-Host and
/// Destination-Realm for Diameter. Absent values are left out; the rest are
/// joined by a space.
fn parties(m: &Message) -> String {
    let values: Vec<String> = match &m.payload {
        Payload::Sip(s) => ["From", "To"]
            .iter()
            .filter_map(|name| s.header(name))
            .map(header_uri)
            .collect(),
        Payload::Diameter(d) => [AVP_ORIGIN_HOST, AVP_DESTINATION_HOST, AVP_DESTINATION_REALM]
            .iter()
            .filter_map(|code| d.avps.iter().find(|a| a.code == *code))
            .map(|a| a.value.to_string())
            .collect(),
        Payload::Dns(_) => Vec::new(),
    };
    values
        .into_iter()
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The URI of a From or To value without display name or parameters.
/// RFC 3261 section 20.10: a URI with parameters is enclosed in `<>`, so
/// outside brackets everything after `;` is a header parameter.
fn header_uri(value: &str) -> String {
    let value = value.trim();
    if let Some((_, rest)) = value.split_once('<') {
        if let Some((uri, _)) = rest.split_once('>') {
            return uri.trim().to_string();
        }
    }
    value.split(';').next().unwrap_or(value).trim().to_string()
}

/// `HH:MM:SS.mmm` in local time for a capture timestamp in epoch seconds.
pub(crate) fn local_time(ts: f64) -> String {
    let secs = ts.floor();
    let nanos = ((ts - secs) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
    DateTime::from_timestamp(secs as i64, nanos)
        .map(|t| t.with_timezone(&Local).format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| format!("{ts:.3}"))
}

/// Notes, highlights and ranges on the Call Flow (see [`crate::annotations`]).
impl App {
    /// Loads the notes of a newly opened capture into its session, adding
    /// any failure to the status line. Tabs that share the session share
    /// the loaded notes, so this runs once per session.
    fn load_annotations(&mut self) {
        let Some(record) = self.tab().record.clone() else {
            return;
        };
        let mut record = record.borrow_mut();
        let loaded =
            annotations::load_or_recover(&annotations::notes_path(&self.data_dir, &record.hash));
        record.annotations = loaded.annotations;
        record.annotations_saving = loaded.saving;
        drop(record);
        if let Some(text) = loaded.status {
            self.add_error(text);
        }
    }

    /// Saves the annotations of the open capture unless saving is disabled.
    fn persist_annotations(&mut self) {
        let Some(record) = self.tab().record.clone() else {
            return;
        };
        let record = record.borrow();
        if !record.annotations_saving {
            return;
        }
        let path = annotations::notes_path(&self.data_dir, &record.hash);
        if let Err(e) = record.annotations.save(&path) {
            self.set_error(format!("cannot save notes to {}: {e}", path.display()));
        }
    }

    /// Runs `edit` on the notes of the open capture, which every tab on it
    /// shares; `None` without a capture.
    fn edit_annotations<R>(&mut self, edit: impl FnOnce(&mut Annotations) -> R) -> Option<R> {
        let record = self.tab().record.clone()?;
        let mut record = record.borrow_mut();
        Some(edit(&mut record.annotations))
    }

    /// Fingerprints of the open flow's rows, in row order.
    pub fn flow_fingerprints(&self) -> Vec<String> {
        self.tab()
            .flow
            .as_ref()
            .map(annotations::flow_fingerprints)
            .unwrap_or_default()
    }

    /// First and last row of the range being picked with `v`: from the row
    /// where it started to the cursor row, in either direction. `None` when
    /// no range is started or its first row is no longer in the flow.
    pub fn pending_range(&self) -> Option<(usize, usize)> {
        let start = self.tab().range_start.as_deref()?;
        let rows = &self.tab().flow.as_ref()?.rows;
        let at = rows.iter().position(|r| r.fingerprint == start)?;
        Some((
            at.min(self.tab().flow_cursor),
            at.max(self.tab().flow_cursor),
        ))
    }

    /// Fingerprint of the message under the Flow cursor.
    fn cursor_fingerprint(&self) -> Option<String> {
        self.tab()
            .flow
            .as_ref()?
            .rows
            .get(self.tab().flow_cursor)
            .map(|row| row.fingerprint.clone())
            .filter(|fp| !fp.is_empty())
    }

    /// Opens the note popup on the cursor message, holding its note.
    fn open_note(&mut self) {
        let Some(fp) = self.cursor_fingerprint() else {
            return;
        };
        let input = self
            .tab()
            .annotations()
            .and_then(|a| a.notes.get(&fp).cloned())
            .unwrap_or_default();
        self.annotation_form = Some(AnnotationForm {
            target: AnnotationTarget::Note(fp),
            input,
        });
        self.popup = Popup::Annotation;
    }

    /// Cycles the highlight of the cursor message, or of the range holding
    /// it.
    fn cycle_highlight(&mut self) {
        let fps = self.flow_fingerprints();
        if self.tab().flow_cursor >= fps.len() {
            return;
        }
        let cursor = self.tab().flow_cursor;
        self.edit_annotations(|a| a.cycle_at(&fps, cursor));
        self.persist_annotations();
    }

    /// The first `v` starts a range at the cursor; the second asks for its
    /// label.
    fn range_key(&mut self) {
        let Some(fp) = self.cursor_fingerprint() else {
            return;
        };
        let Some(from) = self.tab_mut().range_start.take() else {
            self.tab_mut().range_start = Some(fp);
            self.set_info(RANGE_STARTED_INFO.to_string());
            return;
        };
        self.annotation_form = Some(AnnotationForm {
            target: AnnotationTarget::Range { from, to: fp },
            input: String::new(),
        });
        self.popup = Popup::Annotation;
    }

    /// Removes the note and highlight at the cursor, else the range holding
    /// it, and says what went.
    fn remove_annotation(&mut self) {
        let fps = self.flow_fingerprints();
        let cursor = self.tab().flow_cursor;
        let removed = self.edit_annotations(|a| a.remove_at(&fps, cursor));
        let text = match removed.unwrap_or(Removed::Nothing) {
            Removed::Nothing => {
                self.set_info(NOTHING_TO_REMOVE.to_string());
                return;
            }
            Removed::Message => "removed note and highlight".to_string(),
            Removed::Range(label) if label.is_empty() => "removed range".to_string(),
            Removed::Range(label) => format!("removed range {label}"),
        };
        self.persist_annotations();
        self.set_info(text);
    }

    /// Closes the note or range label popup without saving.
    fn close_annotation(&mut self) {
        self.annotation_form = None;
        self.popup = Popup::None;
    }

    /// Routes a key to the note or range label popup. Every character is
    /// text; control combinations are commands.
    fn annotation_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let Some(form) = self.annotation_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match key.code {
            KeyCode::Char('u') if ctrl => form.input.clear(),
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) => form.input.push(c),
            KeyCode::Backspace => {
                form.input.pop();
            }
            KeyCode::Enter => self.save_annotation(),
            KeyCode::Esc => self.close_annotation(),
            _ => {}
        }
    }

    /// Saves the popup's note or range and closes it.
    fn save_annotation(&mut self) {
        let Some(form) = self.annotation_form.take() else {
            return;
        };
        self.popup = Popup::None;
        let text = form.input.trim();
        match &form.target {
            AnnotationTarget::Note(fp) => {
                self.edit_annotations(|a| a.set_note(fp, text));
            }
            AnnotationTarget::Range { from, to } => {
                let fps = self.flow_fingerprints();
                self.edit_annotations(|a| a.add_range(&fps, from, to, text));
            }
        }
        self.persist_annotations();
    }
}

/// The SVG export of the Call Flow (see [`crate::ui::export`]) and the
/// Export folder setting.
impl App {
    /// Opens the Export popup on the open flow.
    fn open_export(&mut self) {
        if let Some(form) = crate::ui::export::form(self) {
            self.export_form = Some(form);
            self.popup = Popup::Export;
        }
    }

    /// Routes a key to the Export popup: saving writes the file and closes
    /// it; a failed save keeps it open with the error.
    fn export_key(&mut self, key: KeyEvent) {
        let Some(form) = self.export_form.as_mut() else {
            self.popup = Popup::None;
            return;
        };
        match form.key(key) {
            ExportOutcome::Stay => {}
            ExportOutcome::Cancel => {
                self.export_form = None;
                self.popup = Popup::None;
            }
            ExportOutcome::Save { copy } => self.save_export(copy),
        }
    }

    /// Saves the open flow as SVG with the Export popup's defaults and
    /// copies the path written. When the file exists, the Export popup stays
    /// open asking to replace it, as a save from the popup does.
    fn copy_flow_svg(&mut self) {
        self.open_export();
        if self.export_form.is_none() {
            self.set_error("no flow as SVG to copy here".to_string());
            return;
        }
        self.save_export(true);
    }

    /// Writes the SVG of the Export popup; with `copy`, also copies the
    /// path written.
    fn save_export(&mut self, copy: bool) {
        let Some(form) = self.export_form.as_mut() else {
            return;
        };
        let existed = form.path().exists();
        if existed && !form.replace {
            form.replace = true;
            form.notice = Some(crate::ui::export::REPLACE_NOTICE.to_string());
            return;
        }
        let Some(form) = self.export_form.as_ref() else {
            return;
        };
        let path = match crate::ui::export::save(self, form) {
            Ok(path) => path,
            Err(why) => {
                if let Some(form) = self.export_form.as_mut() {
                    form.error = Some(why.clone());
                }
                self.set_error(why);
                return;
            }
        };
        self.export_form = None;
        self.popup = Popup::None;
        let shown = path.display().to_string();
        let verb = if existed { "replaced" } else { "saved" };
        if !copy {
            self.set_info(format!("{verb} {shown}"));
            return;
        }
        self.copy("path", shown.clone());
        if self
            .status
            .as_ref()
            .is_some_and(|s| s.kind == StatusKind::Info)
        {
            self.set_info(format!("{verb} {shown}{STATUS_JOIN}copied path"));
        }
    }

    /// Typing the Export folder in the Settings menu: enter saves it with a
    /// leading `~/` expanded (blank goes back to the capture's folder), esc
    /// drops it.
    fn export_dir_input_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let form = &mut self.settings_form;
        let Some(input) = form.input.as_mut() else {
            return;
        };
        match key.code {
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char(c) => input.push(c),
            KeyCode::Backspace => {
                input.pop();
            }
            KeyCode::Enter => {
                let text = std::mem::take(input).trim().to_string();
                form.input = None;
                form.draft.export_dir =
                    (!text.is_empty()).then(|| crate::ui::export::expand_home(&text));
                let draft = form.draft.clone();
                if let Err(e) = self.apply_settings(draft) {
                    self.settings_form.draft.export_dir = self.settings.export_dir.clone();
                    self.settings_form.error = Some(e.to_string());
                }
            }
            KeyCode::Esc => form.input = None,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::{dns_a_response, pcap_bytes, pcapng_bytes_multi, tcp_v4, udp_v4};
    use crate::filter::Mode;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::collections::BTreeSet;

    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    const LINKTYPE_ETHERNET: u32 = 1;
    const CMD_CREDIT_CONTROL: u32 = 272;

    fn sip(start: &str, call_id: &str, from: &str, to: &str, icid: &str) -> Vec<u8> {
        format!(
            "{start}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             P-Charging-Vector: icid-value=\"{icid}\"\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    fn avp(code: u32, data: &[u8]) -> Vec<u8> {
        let mut out = code.to_be_bytes().to_vec();
        out.push(0x40);
        out.extend_from_slice(&((8 + data.len()) as u32).to_be_bytes()[1..]);
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn credit_control(request: bool, session: &str, origin: &str, dest: &str) -> Vec<u8> {
        let mut body = [
            avp(263, session.as_bytes()),
            avp(264, origin.as_bytes()),
            avp(293, dest.as_bytes()),
            avp(416, &1u32.to_be_bytes()),
        ]
        .concat();
        if !request {
            body.extend(avp(268, &2001u32.to_be_bytes()));
        }
        let mut out = vec![1];
        out.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
        out.push(if request { 0x80 } else { 0 });
        out.extend_from_slice(&CMD_CREDIT_CONTROL.to_be_bytes()[1..]);
        out.extend_from_slice(&4u32.to_be_bytes());
        out.extend_from_slice(&0x11u32.to_be_bytes());
        out.extend_from_slice(&0x22u32.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Two SIP calls sharing an icid and two Diameter sessions:
    /// keys in time order `sip:a1@host`, `dia:s1`, `sip:abc@host`, `dia:s2`.
    fn sample_packets(sip_port: u16) -> Vec<(f64, Vec<u8>)> {
        let ue = format!("10.0.0.1:{sip_port}");
        let proxy = format!("10.0.0.2:{sip_port}");
        let peer = format!("10.0.0.3:{sip_port}");
        let invite = |uri: &str| format!("INVITE {uri} SIP/2.0");
        vec![
            (
                1.0,
                udp_v4(
                    &ue,
                    &proxy,
                    &sip(
                        &invite("sip:bob@b.example.com"),
                        "a1@host",
                        "\"Alice\" <sip:alice@a.example.com>;tag=1",
                        "<sip:bob@b.example.com>",
                        "ic1",
                    ),
                ),
            ),
            (
                1.5,
                tcp_v4(
                    "10.0.0.4:40000",
                    "10.0.0.5:3868",
                    1,
                    &credit_control(true, "s1", "ingress.ims", "billing.ims"),
                ),
            ),
            (
                2.0,
                udp_v4(
                    &proxy,
                    &peer,
                    &sip(
                        &invite("sip:bob@b.example.com"),
                        "abc@host",
                        "sip:alice@a.example.com;tag=2",
                        "sip:bob@b.example.com",
                        "ic1",
                    ),
                ),
            ),
            (
                2.5,
                udp_v4(
                    &proxy,
                    &ue,
                    &sip(
                        "SIP/2.0 200 OK",
                        "a1@host",
                        "\"Alice\" <sip:alice@a.example.com>;tag=1",
                        "<sip:bob@b.example.com>;tag=9",
                        "ic1",
                    ),
                ),
            ),
            (
                3.0,
                tcp_v4(
                    "10.0.0.5:3868",
                    "10.0.0.4:40000",
                    1,
                    &credit_control(false, "s1", "billing.ims", "ingress.ims"),
                ),
            ),
            (
                3.5,
                tcp_v4(
                    "10.0.0.6:40001",
                    "10.0.0.5:3868",
                    1,
                    &credit_control(true, "s2", "relay.ims", "billing.ims"),
                ),
            ),
        ]
    }

    struct Env {
        data: TempDir,
        caps: TempDir,
    }

    impl Env {
        fn new() -> Env {
            Env {
                data: tempfile::tempdir().unwrap(),
                caps: tempfile::tempdir().unwrap(),
            }
        }

        /// The app as it starts: the Open picker shown.
        fn starting_app(&self) -> App {
            App::new(
                self.data.path().to_path_buf(),
                self.caps.path().to_path_buf(),
            )
        }

        /// The app with the start-up Open picker closed, keys going to the
        /// empty Call List.
        fn app(&self) -> App {
            let mut app = self.starting_app();
            app.popup = Popup::None;
            app.open_picker = None;
            app
        }

        fn capture(&self, name: &str, sip_port: u16) -> PathBuf {
            let path = self.caps.path().join(name);
            let bytes = pcap_bytes(LINKTYPE_ETHERNET, &sample_packets(sip_port));
            std::fs::write(&path, bytes).unwrap();
            path
        }

        fn opened(&self, sip_port: u16) -> (App, PathBuf) {
            let path = self.capture("call.pcap", sip_port);
            let mut app = self.app();
            app.open_capture(&path).unwrap();
            (app, path)
        }

        fn links_file(&self, app: &App) -> Links {
            let hash = &app.tab().session().unwrap().hash;
            Links::load(&links_path(self.data.path(), hash)).unwrap()
        }
    }

    fn press(app: &mut App, code: KeyCode) -> Action {
        app.handle_key(KeyEvent::from(code))
    }

    fn type_str(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn keys_of(rows: &[CallRow]) -> Vec<&str> {
        rows.iter().map(|r| r.key.as_str()).collect()
    }

    fn select_rows(app: &mut App, rows: &[usize]) {
        for &row in rows {
            press(app, KeyCode::Home);
            for _ in 0..row {
                press(app, KeyCode::Down);
            }
            press(app, KeyCode::Char(' '));
        }
    }

    /// Links the two SIP calls, the first two rows as they share an icid.
    fn link_sip_calls(app: &mut App) {
        select_rows(app, &[0, 1]);
        press(app, KeyCode::Char('L'));
    }

    #[test]
    fn starts_with_the_open_picker() {
        let env = Env::new();
        std::fs::write(env.caps.path().join("a.pcap"), b"x").unwrap();
        let app = env.starting_app();
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.popup, Popup::Open);
        assert!(app.tab().session_ref().is_none());
        assert!(app.recent.is_empty());
        assert_eq!(app.open_dir, env.caps.path());
        let picker = app.open_picker.as_ref().unwrap();
        assert_eq!(picker.dir, env.caps.path());
        assert_eq!(picker.entries.len(), 2);
        assert!(!app.fzf_available);
        assert_eq!(app.settings, DecodeSettings::default());
    }

    #[test]
    fn enter_on_capture_opens_call_list() {
        let env = Env::new();
        let path = env.capture("call.pcap", 5060);
        let mut app = env.starting_app();
        assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
        assert_eq!(app.status, None);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.popup, Popup::None);
        assert!(app.open_picker.is_none());
        assert_eq!(app.recent.first(), Some(&path));
        let saved: Vec<PathBuf> =
            serde_json::from_slice(&std::fs::read(env.data.path().join("recent.json")).unwrap())
                .unwrap();
        assert_eq!(saved, vec![path.clone()]);
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![path.clone()]);
        assert_eq!(session.stats.messages, 6);
        assert_eq!(session.hash.len(), 64);
        assert_eq!(env.starting_app().recent, vec![path]);
    }

    /// The start-up picker with `a.pcap` and `b.pcap` both selected and
    /// enter pressed: the Merge popup is open.
    fn merge_popup_on_two_captures(env: &Env) -> App {
        env.capture("a.pcap", 5060);
        env.capture("b.pcap", 5070);
        let mut app = env.starting_app();
        ctrl(&mut app, ' ');
        ctrl(&mut app, ' ');
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn enter_with_several_selected_opens_the_merge_popup() {
        let env = Env::new();
        let app = merge_popup_on_two_captures(&env);
        assert_eq!(app.status, None);
        assert_eq!(app.popup, Popup::Merge);
        assert!(app.tab().session_ref().is_none());
        let form = app.merge_form.as_ref().unwrap();
        assert_eq!(form.paths.len(), 2);
        assert_eq!(form.hashes.len(), 2);
        assert_eq!(form.opts.captured_on, vec!["a", "b"]);
    }

    #[test]
    fn enter_in_the_merge_popup_opens_the_merged_session_with_its_options() {
        let env = Env::new();
        let mut app = merge_popup_on_two_captures(&env);
        press(&mut app, KeyCode::Char('e'));
        type_str(&mut app, "x");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.status, None);
        assert_eq!(app.popup, Popup::None);
        assert!(app.merge_form.is_none());
        assert!(app.open_picker.is_none());
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths.len(), 2);
        assert_eq!(session.merge_options.captured_on, vec!["ax", "b"]);
        assert!(session.merge_options.drop_duplicates);
        assert!(!session.merge_options.align_clocks);
        assert!(session.report.is_some());
    }

    #[test]
    fn esc_in_the_merge_popup_returns_to_the_picker_with_the_selection() {
        let env = Env::new();
        let mut app = merge_popup_on_two_captures(&env);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::Open);
        assert!(app.merge_form.is_none());
        assert!(app.tab().session_ref().is_none());
        assert_eq!(app.open_picker.as_ref().unwrap().picked.len(), 2);
    }

    #[test]
    fn a_file_changed_since_the_dry_run_keeps_the_merge_popup() {
        let env = Env::new();
        let mut app = merge_popup_on_two_captures(&env);
        env.capture("b.pcap", 5099);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Merge);
        let error = app.merge_form.as_ref().unwrap().error.clone().unwrap();
        assert!(error.contains("b.pcap"), "{error}");
        assert!(error.contains("changed on disk"), "{error}");
        assert!(app.tab().session_ref().is_none());
        press(&mut app, KeyCode::Down);
        assert_eq!(app.merge_form.as_ref().unwrap().error, None);
    }

    #[test]
    fn an_unreadable_capture_keeps_the_picker_without_a_merge_popup() {
        let env = Env::new();
        env.capture("a.pcap", 5060);
        std::fs::write(env.caps.path().join("b.pcap"), b"not a capture").unwrap();
        let mut app = env.starting_app();
        ctrl(&mut app, ' ');
        ctrl(&mut app, ' ');
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Open);
        assert!(app.merge_form.is_none());
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn typed_keys_go_to_the_picker_query() {
        let env = Env::new();
        let mut app = env.starting_app();
        type_str(&mut app, "?qso");
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.open_picker.as_ref().unwrap().query, "?qso");
    }

    #[test]
    fn opening_non_capture_sets_status_and_keeps_the_picker() {
        let env = Env::new();
        std::fs::write(env.caps.path().join("bad.pcap"), b"not a capture").unwrap();
        let mut app = env.starting_app();
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn gzip_capture_in_the_picker_opens() {
        let env = Env::new();
        let bytes = pcap_bytes(LINKTYPE_ETHERNET, &sample_packets(5060));
        write_capture(&env, "old.pcap.gz", &gzip(&bytes));
        let mut app = env.starting_app();
        press(&mut app, KeyCode::Enter);
        assert_ne!(app.popup, Popup::Open, "{:?}", app.status);
        assert_eq!(app.tab().capture_name(), "old.pcap.gz");
        assert!(app.tab().session_ref().is_some());
    }

    #[test]
    fn ctrl_f_asks_main_to_run_fzf_only_when_installed() {
        let env = Env::new();
        env.capture("a.pcap", 5060);
        let mut app = env.starting_app();
        let ctrl_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL);
        assert_eq!(app.handle_key(ctrl_f), Action::Continue);
        app.fzf_available = true;
        assert_eq!(
            app.handle_key(ctrl_f),
            Action::RunFzf(vec!["a.pcap".to_string()])
        );
        assert_eq!(app.popup, Popup::Open);
    }

    #[test]
    fn fzf_picks_become_the_selection() {
        let env = Env::new();
        let a = env.capture("a.pcap", 5060);
        let b = env.capture("b.pcap", 5070);
        env.capture("c.pcap", 5080);
        let mut app = env.starting_app();
        app.fzf_available = true;
        let candidates =
            match app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL)) {
                Action::RunFzf(c) => c,
                other => panic!("{other:?}"),
            };
        let mut fake = |offered: &[String]| {
            assert_eq!(offered.len(), 3);
            Ok(vec!["b.pcap".to_string(), "a.pcap".to_string()])
        };
        app.run_fzf(&candidates, &mut fake);
        assert_eq!(app.popup, Popup::Merge);
        assert_eq!(app.status, None);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().session().unwrap().paths, vec![b, a]);
    }

    /// An app on `caps` with run1/a.pcap and run2/b.pcap, fzf installed,
    /// after `ctrl-f` handed fzf the captures and fzf printed `printed`.
    fn after_fzf_in_run_folders(env: &Env, printed: &[&str]) -> App {
        for folder in ["run1", "run2"] {
            std::fs::create_dir(env.caps.path().join(folder)).unwrap();
        }
        env.capture("run1/a.pcap", 5060);
        env.capture("run2/b.pcap", 5070);
        let mut app = env.starting_app();
        app.fzf_available = true;
        let candidates =
            match app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL)) {
                Action::RunFzf(c) => c,
                other => panic!("{other:?}"),
            };
        let printed: Vec<String> = printed.iter().map(|p| p.to_string()).collect();
        let mut fake = |_: &[String]| Ok(printed.clone());
        app.run_fzf(&candidates, &mut fake);
        app
    }

    #[test]
    fn fzf_picks_open_at_once_even_when_folders_are_listed() {
        let env = Env::new();
        let mut app = after_fzf_in_run_folders(&env, &["run1/a.pcap", "run2/b.pcap"]);
        assert_eq!(app.popup, Popup::Merge);
        press(&mut app, KeyCode::Enter);
        let caps = env.caps.path();
        assert_eq!(
            app.tab().session().unwrap().paths,
            vec![caps.join("run1/a.pcap"), caps.join("run2/b.pcap")]
        );
    }

    #[test]
    fn one_fzf_pick_opens_it() {
        let env = Env::new();
        let app = after_fzf_in_run_folders(&env, &["run2/b.pcap"]);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(
            app.tab().session().unwrap().paths,
            vec![env.caps.path().join("run2/b.pcap")]
        );
    }

    #[test]
    fn fzf_with_no_pick_or_missing_keeps_the_picker_quietly() {
        let env = Env::new();
        env.capture("a.pcap", 5060);
        let mut app = env.starting_app();
        let candidates = vec!["a.pcap".to_string()];
        app.run_fzf(&candidates, &mut |_: &[String]| Ok(Vec::new()));
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.status, None);
        assert!(app.open_picker.as_ref().unwrap().picked.is_empty());
        app.run_fzf(&candidates, &mut |_: &[String]| {
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.status, None);
        app.run_fzf(&candidates, &mut |_: &[String]| {
            Err(io::Error::other("boom"))
        });
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn recent_is_newest_first_unique_and_capped() {
        let env = Env::new();
        let mut app = env.app();
        let paths: Vec<PathBuf> = (0..12)
            .map(|i| env.capture(&format!("c{i}.pcap"), 5060))
            .collect();
        for p in &paths {
            app.open_capture(p).unwrap();
        }
        app.open_capture(&paths[5]).unwrap();
        assert_eq!(app.recent.len(), 10);
        assert_eq!(app.recent[0], paths[5]);
        assert_eq!(app.recent[1], paths[11]);
        let unique: BTreeSet<&PathBuf> = app.recent.iter().collect();
        assert_eq!(unique.len(), 10);
    }

    #[test]
    fn save_recent_replaces_the_file_atomically() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recent.json");
        std::fs::write(&path, b"[]").unwrap();
        // A read-only file cannot be written in place, but a rename over it
        // succeeds, so only an atomic write passes.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        save_recent(&path, &[PathBuf::from("/a.pcap")]).unwrap();
        assert_eq!(load_recent(&path), vec![PathBuf::from("/a.pcap")]);
        assert!(!dir.path().join("recent.json.tmp").exists());
    }

    #[test]
    fn oversized_capture_is_rejected() {
        let env = Env::new();
        let path = env.caps.path().join("huge.pcap");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_CAPTURE_BYTES + 1).unwrap();
        let mut app = env.app();
        assert!(matches!(
            app.open_capture(&path),
            Err(AppError::TooLarge { .. })
        ));
    }

    /// Writes `bytes` as capture `name` and returns its path.
    fn write_capture(env: &Env, name: &str, bytes: &[u8]) -> PathBuf {
        let path = env.caps.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// `sample_packets` as `a.pcap` and one INVITE (`sip:b1@host`, 10.0.0.5
    /// to 10.0.0.6) as `b.pcapng`.
    fn two_captures(env: &Env) -> (PathBuf, PathBuf) {
        let a = env.capture("a.pcap", 5060);
        let invite = sip(
            "INVITE sip:x SIP/2.0",
            "b1@host",
            "<sip:x>",
            "<sip:y>",
            "ib",
        );
        let frame = udp_v4("10.0.0.5:5060", "10.0.0.6:5060", &invite);
        let b = write_capture(
            env,
            "b.pcapng",
            &pcapng_bytes_multi(&[LINKTYPE_ETHERNET], &[(0, 9.0, frame)]),
        );
        (a, b)
    }

    fn file_hash(path: &Path) -> String {
        capture_hash(&std::fs::read(path).unwrap())
    }

    #[test]
    fn several_captures_open_as_one_view() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let mut app = env.app();
        app.open_captures(&[a.clone(), b.clone()], MergeOptions::default())
            .unwrap();
        assert_eq!(app.tab().screen, Screen::CallList);
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![a.clone(), b.clone()]);
        assert_eq!(session.hashes, vec![file_hash(&a), file_hash(&b)]);
        assert_eq!(session.report.as_ref().unwrap().per_source, vec![6, 1]);
        assert_eq!(session.stats.messages, 7);
        let sources: BTreeSet<(String, u16)> = session
            .store
            .messages()
            .iter()
            .map(|m| (m.key().unwrap(), m.source))
            .collect();
        assert!(sources.contains(&("sip:b1@host".to_string(), 1)));
        assert!(sources.contains(&("sip:a1@host".to_string(), 0)));
        assert!(keys_of(app.call_rows()).contains(&"sip:b1@host"));
        assert_eq!(app.recent[0], a);
        assert!(app.recent.contains(&b));
    }

    #[test]
    fn one_capture_opens_unmerged_with_its_own_hash() {
        let env = Env::new();
        let (a, _) = two_captures(&env);
        let mut app = env.app();
        app.open_capture(&a).unwrap();
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![a.clone()]);
        assert_eq!(session.hash, file_hash(&a));
        assert_eq!(session.report, None);
    }

    #[test]
    fn several_captures_share_one_links_file_by_combined_hash() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let mut sorted = [file_hash(&a), file_hash(&b)];
        sorted.sort();
        let combined = capture_hash(sorted.join("\n").as_bytes());
        let mut app = env.app();
        app.open_captures(&[a.clone(), b.clone()], MergeOptions::default())
            .unwrap();
        assert_eq!(app.tab().session().unwrap().hash, combined);
        link_sip_calls(&mut app);
        assert_eq!(env.links_file(&app).groups.len(), 1);
        let mut again = env.app();
        again
            .open_captures(&[b, a], MergeOptions::default())
            .unwrap();
        assert_eq!(again.tab().session().unwrap().hash, combined);
        assert!(again.calls().iter().any(|c| c.linked));
    }

    /// `loopback_app_on` with both captures named: `ingress` and `relay`.
    fn loopback_app(env: &Env) -> App {
        loopback_app_on(env, &["ingress", "relay"])
    }

    /// `a.pcap` holds an INVITE from 127.0.0.1 to 10.0.0.2, `b.pcap` the
    /// 100 Trying from 10.0.0.2 to 127.0.0.1: the same address on two hosts,
    /// captured on the hosts in `captured_on`.
    fn loopback_app_on(env: &Env, captured_on: &[&str]) -> App {
        let (a, b) = loopback_captures(env);
        let opts = MergeOptions {
            captured_on: captured_on.iter().map(|h| h.to_string()).collect(),
            ..MergeOptions::default()
        };
        let mut app = env.app();
        app.open_captures(&[a, b], opts).unwrap();
        app
    }

    /// The two captures of `loopback_app_on`, `a.pcap` and `b.pcap`.
    fn loopback_captures(env: &Env) -> (PathBuf, PathBuf) {
        let invite = sip("INVITE sip:x SIP/2.0", "lo@h", "<sip:x>", "<sip:y>", "il");
        let trying = sip("SIP/2.0 100 Trying", "lo@h", "<sip:x>", "<sip:y>", "il");
        let a = write_capture(
            env,
            "a.pcap",
            &pcap_bytes(
                LINKTYPE_ETHERNET,
                &[(1.0, udp_v4("127.0.0.1:5060", "10.0.0.2:5060", &invite))],
            ),
        );
        let b = write_capture(
            env,
            "b.pcap",
            &pcap_bytes(
                LINKTYPE_ETHERNET,
                &[(2.0, udp_v4("10.0.0.2:5060", "127.0.0.1:5060", &trying))],
            ),
        );
        (a, b)
    }

    #[test]
    fn a_repeated_capture_drops_its_captured_on_host_too() {
        let env = Env::new();
        let (a, b) = loopback_captures(&env);
        let opts = MergeOptions {
            captured_on: ["ingress", "ingress", "relay"]
                .iter()
                .map(|h| h.to_string())
                .collect(),
            ..MergeOptions::default()
        };
        let mut app = env.app();
        app.open_captures(&[a.clone(), a, b], opts).unwrap();
        let session = app.tab().session().unwrap();
        assert_eq!(session.merge_options.captured_on, vec!["ingress", "relay"]);
        let flow = app.build_flow(0);
        assert_eq!(flow_lane_names(&flow), vec!["ingress", "10.0.0.2", "relay"]);
    }

    #[test]
    fn naming_a_loopback_lane_of_a_split_single_capture_explains_why_not() {
        let env = Env::new();
        let invite = sip("INVITE sip:x SIP/2.0", "lo@h", "<sip:x>", "<sip:y>", "il");
        let trying = sip("SIP/2.0 100 Trying", "lo@h", "<sip:x>", "<sip:y>", "il");
        let path = write_capture(
            &env,
            "two-if.pcapng",
            &pcapng_bytes_multi(
                &[LINKTYPE_ETHERNET, LINKTYPE_ETHERNET],
                &[
                    (0, 1.0, udp_v4("127.0.0.1:5060", "10.0.0.2:5060", &invite)),
                    (1, 2.0, udp_v4("10.0.0.2:5060", "127.0.0.1:5060", &trying)),
                ],
            ),
        );
        let opts = MergeOptions {
            captured_on: vec!["ingress".to_string()],
            ..MergeOptions::default()
        };
        let mut app = env.app();
        app.open_captures(&[path], opts).unwrap();
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .report
                .as_ref()
                .unwrap()
                .per_source,
            vec![1, 1]
        );
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('n'));
        type_str(&mut app, "lo");
        press(&mut app, KeyCode::Enter);
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, LOOPBACK_NAME_INFO);
        assert!(!app
            .settings
            .hosts
            .contains_key(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn the_name_popup_checks_the_selected_loopback_lane() {
        let env = Env::new();
        let mut app = loopback_app_on(&env, &["ingress"]);
        press(&mut app, KeyCode::Enter);
        app.tab_mut().flow_cursor = 1;
        press(&mut app, KeyCode::Char('n'));
        let lanes: Vec<String> = app
            .name_form
            .as_ref()
            .unwrap()
            .servers
            .iter()
            .map(|s| format!("{} {}", s.ip, s.lane))
            .collect();
        assert_eq!(
            lanes,
            vec![
                "127.0.0.1 ingress",
                "10.0.0.2 10.0.0.2",
                "127.0.0.1 127.0.0.1"
            ]
        );
        // The ingress lane is named after its capture, although the cursor
        // message comes from the unnamed capture.
        app.name_form.as_mut().unwrap().selected = 0;
        type_str(&mut app, "lo");
        press(&mut app, KeyCode::Enter);
        assert_eq!(info_text(&app), LOOPBACK_NAME_INFO);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!app.settings.hosts.contains_key(&loopback));
        press(&mut app, KeyCode::Char('n'));
        app.name_form.as_mut().unwrap().selected = 2;
        type_str(&mut app, "lo");
        press(&mut app, KeyCode::Enter);
        assert_eq!(
            app.settings.hosts.get(&loopback).map(String::as_str),
            Some("lo")
        );
    }

    fn flow_lane_names(flow: &Flow) -> Vec<String> {
        flow.lanes.iter().map(|l| l.name.clone()).collect()
    }

    #[test]
    fn unnamed_loopback_of_another_capture_gets_its_own_lane() {
        let env = Env::new();
        let app = loopback_app_on(&env, &["ingress"]);
        let flow = app.build_flow(0);
        assert_eq!(
            flow_lane_names(&flow),
            vec!["ingress", "10.0.0.2", "127.0.0.1"]
        );
        let arrows: Vec<(usize, usize)> = flow.rows.iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(arrows, vec![(0, 1), (1, 2)]);
        let env = Env::new();
        let app = loopback_app_on(&env, &[]);
        let flow = app.build_flow(0);
        assert_eq!(
            flow_lane_names(&flow),
            vec!["127.0.0.1", "10.0.0.2", "127.0.0.1"]
        );
    }

    #[test]
    fn call_list_names_loopback_endpoints_after_their_capture() {
        let env = Env::new();
        let app = loopback_app(&env);
        let row = row(&app, "sip:lo@h");
        assert_eq!(row.source, "ingress:5060");
        assert_eq!(row.destination, "10.0.0.2:5060");
        assert_eq!(row.route, "ingress \u{2192} 10.0.0.2");
    }

    #[test]
    fn naming_a_loopback_lane_of_a_merged_capture_explains_why_not() {
        let env = Env::new();
        let mut app = loopback_app(&env);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.popup, Popup::Name);
        type_str(&mut app, "lo");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(
            status.text,
            "loopback lanes are named after their capture (captured on)"
        );
        assert!(!app
            .settings
            .hosts
            .contains_key(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn opening_no_captures_is_an_error() {
        let env = Env::new();
        let mut app = env.app();
        let none: [PathBuf; 0] = [];
        let err = app
            .open_captures(&none, MergeOptions::default())
            .unwrap_err();
        assert!(matches!(err, AppError::NoCaptures));
        assert_eq!(err.to_string(), "no capture selected");
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn expected_hashes_must_match_the_paths() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let mut app = env.app();
        let err = app
            .open_captures_expecting(&[a.clone(), b], &[file_hash(&a)], MergeOptions::default())
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::HashCount {
                paths: 2,
                hashes: 1
            }
        ));
        assert_eq!(err.to_string(), "2 captures but 1 expected hashes");
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn a_capture_picked_twice_opens_once() {
        let env = Env::new();
        let (a, _) = two_captures(&env);
        let sub = env.caps.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let again = sub.join("..").join("a.pcap");
        let mut app = env.app();
        app.open_captures_expecting(
            &[a.clone(), again],
            &[file_hash(&a), file_hash(&a)],
            MergeOptions::default(),
        )
        .unwrap();
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![a.clone()]);
        assert_eq!(session.hash, file_hash(&a));
        assert_eq!(session.report, None);
        assert_eq!(session.stats.messages, 6);
    }

    #[test]
    fn loopback_lanes_are_named_after_the_capturing_host() {
        let env = Env::new();
        let mut app = loopback_app(&env);
        let names =
            |flow: &Flow| -> Vec<String> { flow.lanes.iter().map(|l| l.name.clone()).collect() };
        let flow = app.build_flow(0);
        assert_eq!(names(&flow), vec!["ingress", "10.0.0.2", "relay"]);
        let arrows: Vec<(usize, usize)> = flow.rows.iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(arrows, vec![(0, 1), (1, 2)]);
        app.tab_mut().lanes_per_port = true;
        let flow = app.build_flow(0);
        assert_eq!(
            names(&flow),
            vec!["ingress:5060", "10.0.0.2:5060", "relay:5060"]
        );
    }

    #[test]
    fn capture_changed_since_selection_opens_nothing() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let hashes = vec![file_hash(&a), file_hash(&b)];
        std::fs::write(&b, pcap_bytes(LINKTYPE_ETHERNET, &sample_packets(5070))).unwrap();
        let mut app = env.app();
        let err = app
            .open_captures_expecting(&[a, b.clone()], &hashes, MergeOptions::default())
            .unwrap_err();
        assert!(matches!(err, AppError::Changed { .. }));
        assert!(err.to_string().contains(&b.display().to_string()), "{err}");
        assert!(app.tab().session_ref().is_none());
        assert_eq!(app.popup, Popup::None);
        assert!(app.recent.is_empty());
    }

    #[test]
    fn redecode_reports_a_changed_capture_and_keeps_the_decode() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let mut app = env.app();
        app.open_captures(&[a, b.clone()], MergeOptions::default())
            .unwrap();
        std::fs::write(&b, pcap_bytes(LINKTYPE_ETHERNET, &sample_packets(5070))).unwrap();
        let mut settings = app.settings.clone();
        settings.sip_ports.insert(5070);
        app.apply_settings(settings).unwrap();
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(
            status.text.contains(&b.display().to_string()),
            "{}",
            status.text
        );
        assert!(status.text.contains("changed on disk"), "{}", status.text);
        assert_eq!(app.tab().session().unwrap().stats.messages, 7);
    }

    #[test]
    fn redecode_of_several_captures_merges_again() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let mut app = env.app();
        app.open_captures(&[a, b], MergeOptions::default()).unwrap();
        let mut settings = app.settings.clone();
        settings.sip_ports.insert(5070);
        app.apply_settings(settings).unwrap();
        assert_eq!(app.status, None);
        let session = app.tab().session().unwrap();
        assert_eq!(session.stats.messages, 7);
        assert_eq!(session.report.as_ref().unwrap().per_source, vec![6, 1]);
        let sources: BTreeSet<u16> = session.store.messages().iter().map(|m| m.source).collect();
        assert_eq!(sources, BTreeSet::from([0, 1]));
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    fn sample_pcap() -> Vec<u8> {
        pcap_bytes(LINKTYPE_ETHERNET, &sample_packets(5060))
    }

    #[test]
    fn gzip_and_zstd_captures_open_like_plain_ones() {
        let env = Env::new();
        let plain = write_capture(&env, "p.pcap", &sample_pcap());
        let gz = write_capture(&env, "g.pcap.gz", &gzip(&sample_pcap()));
        let zst = write_capture(&env, "z.pcap.zst", &zstd(&sample_pcap()));
        let mut want = env.app();
        want.open_capture(&plain).unwrap();
        let want = want.tab().session().unwrap().stats.messages;
        for path in [gz, zst] {
            let mut app = env.app();
            app.open_capture(&path).unwrap();
            assert_eq!(app.tab().session().unwrap().stats.messages, want);
        }
    }

    #[test]
    fn a_gz_named_file_that_is_not_compressed_opens_as_plain() {
        let env = Env::new();
        let path = write_capture(&env, "liar.pcap.gz", &sample_pcap());
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert!(app.tab().session().unwrap().stats.messages > 0);
    }

    #[test]
    fn a_compressed_file_without_a_compressed_name_is_unpacked() {
        let env = Env::new();
        let path = write_capture(&env, "call.pcap", &gzip(&sample_pcap()));
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert!(app.tab().session().unwrap().stats.messages > 0);
    }

    #[test]
    fn a_capture_and_its_compressed_copy_share_one_identity() {
        let env = Env::new();
        let plain = write_capture(&env, "p.pcap", &sample_pcap());
        let gz = write_capture(&env, "g.pcap.gz", &gzip(&sample_pcap()));
        let zst = write_capture(&env, "z.pcap.zst", &zstd(&sample_pcap()));
        let hash_of = |path: &Path| {
            let mut app = env.app();
            app.open_capture(path).unwrap();
            let hash = app.tab().session().unwrap().hash.clone();
            hash
        };
        let want = hash_of(&plain);
        assert_eq!(want, file_hash(&plain));
        assert_eq!(hash_of(&gz), want);
        assert_eq!(hash_of(&zst), want);
    }

    #[test]
    fn a_compressed_capture_can_be_merged_with_a_plain_one() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let a_gz = write_capture(&env, "a.pcap.gz", &gzip(&std::fs::read(&a).unwrap()));
        let b_zst = write_capture(&env, "b.pcapng.zst", &zstd(&std::fs::read(&b).unwrap()));
        let mut plain = env.app();
        plain
            .open_captures(&[a, b], MergeOptions::default())
            .unwrap();
        let mut packed = env.app();
        packed
            .open_captures(&[a_gz, b_zst], MergeOptions::default())
            .unwrap();
        let (plain, packed) = (
            plain.tab().session().unwrap(),
            packed.tab().session().unwrap(),
        );
        assert_eq!(packed.stats.messages, plain.stats.messages);
        assert_eq!(packed.hash, plain.hash);
    }

    #[test]
    fn a_corrupt_compressed_capture_names_its_file_once() {
        let env = Env::new();
        let mut packed = gzip(&sample_pcap());
        packed.truncate(packed.len() / 2);
        write_capture(&env, "cut.pcap.gz", &packed);
        let mut app = env.starting_app();
        press(&mut app, KeyCode::Enter);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert_eq!(
            status.text.matches("cut.pcap.gz").count(),
            1,
            "{}",
            status.text
        );
        assert!(status.text.contains("corrupt gzip data"), "{}", status.text);
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn a_corrupt_compressed_capture_in_a_merge_names_the_file() {
        let env = Env::new();
        let (a, _) = two_captures(&env);
        let bad = write_capture(&env, "bad.pcap.zst", &[0x28, 0xb5, 0x2f, 0xfd, 1]);
        let mut app = env.app();
        let err = app
            .open_captures(&[a, bad], MergeOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains("bad.pcap.zst"), "{err}");
    }

    #[test]
    fn unpacked_size_is_held_to_the_read_limit() {
        let env = Env::new();
        let raw = sample_pcap();
        let path = write_capture(&env, "tiny.pcap.gz", &gzip(&raw));
        let limit = raw.len() as u64 - 1;
        let err = read_capped(&path, limit).unwrap_err();
        assert!(
            matches!(err, AppError::Decompress(DecompressError::TooLarge { .. })),
            "{err}"
        );
        assert!(err.to_string().contains("limit"), "{err}");
        assert_eq!(read_capped(&path, raw.len() as u64).unwrap(), raw);
    }

    #[test]
    fn summed_size_over_the_cap_is_rejected() {
        let env = Env::new();
        let paths: Vec<PathBuf> = ["a.pcap", "b.pcap"]
            .iter()
            .map(|name| {
                let path = env.caps.path().join(name);
                let file = std::fs::File::create(&path).unwrap();
                file.set_len(MAX_CAPTURE_BYTES / 2 + 1).unwrap();
                path
            })
            .collect();
        let mut app = env.app();
        let err = app
            .open_captures(&paths, MergeOptions::default())
            .unwrap_err();
        assert!(matches!(err, AppError::TooLargeTotal { size } if size == MAX_CAPTURE_BYTES + 2));
        assert_eq!(
            err.to_string(),
            format!(
                "captures total {} bytes, the limit is 1 GiB",
                MAX_CAPTURE_BYTES + 2
            )
        );
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn esc_in_the_picker_closes_it_or_asks_to_quit() {
        let env = Env::new();
        let mut app = env.starting_app();
        type_str(&mut app, "ab");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen(), Screen::Quit);
        assert_eq!(app.popup, Popup::None);
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.screen(), Screen::CallList);
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.open_picker.as_ref().unwrap().query, "ab");

        let (mut app, _) = env.opened(5060);
        assert!(app.open_picker.is_none());
        press(&mut app, KeyCode::Char('o'));
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.tab().screen, Screen::CallList);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.popup, Popup::None);
        assert!(app.open_picker.is_none());
    }

    #[test]
    fn call_rows_one_per_key_grouped_by_cluster() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        let rows = app.call_rows();
        // The two SIP calls share an icid, so they form the first cluster.
        assert_eq!(
            keys_of(rows),
            vec!["sip:a1@host", "sip:abc@host", "dia:s1", "dia:s2"]
        );
        let a = &rows[0];
        assert_eq!(a.idx, 0);
        assert_eq!(a.call, 0);
        assert!(!a.linked);
        assert_eq!(a.kind, "INVITE");
        assert_eq!(a.from_tag, "1");
        assert_eq!(a.msgs, 2);
        assert_eq!(a.source, "10.0.0.1:5060");
        assert_eq!(a.destination, "10.0.0.2:5060");
        assert_eq!(rows[1].from_tag, "2");
        let d = &rows[2];
        assert_eq!(d.kind, "CCR-I");
        assert_eq!(d.state, "CCA-I 2001");
        assert_eq!(d.msgs, 2);
        assert_eq!(d.source, "10.0.0.4:40000");
        assert_eq!(d.destination, "10.0.0.5:3868");
        assert_eq!(rows[3].idx, 3);
    }

    #[test]
    fn call_rows_use_aliases() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.aliases
            .insert("10.0.0.1:5060".parse().unwrap(), "UE".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&env.capture("call.pcap", 5060)).unwrap();
        assert_eq!(app.call_rows()[0].source, "UE");
    }

    /// Calls `a1` and `b1` share an icid (one cluster), `s1` stands alone,
    /// `c1` and `s2` share nothing and `d1` and `e1` share an icid; the last
    /// two pairs are linked by [`cluster_app`]. `a1` is answered `200 OK`,
    /// `b1` is answered `486 Busy Here`.
    fn cluster_packets() -> Vec<(f64, Vec<u8>)> {
        let (ue, proxy, peer) = ("10.0.0.1:5060", "10.0.0.2:5060", "10.0.0.3:5060");
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let alice = "<sip:alice@a.example.com>;tag=abc";
        let other = "<sip:carol@c.example.com>;tag=xyz";
        let bob = "<sip:bob@b.example.com>";
        let shared = "8365f781deadbeef";
        let linked = "3f9a0c21aa";
        let ccr = |src: &str, session: &str, origin: &str| {
            tcp_v4(
                src,
                "10.0.0.5:3868",
                1,
                &credit_control(true, session, origin, "billing.ims"),
            )
        };
        let ok = "SIP/2.0 200 OK";
        let busy = "SIP/2.0 486 Busy Here";
        vec![
            (
                1.0,
                udp_v4(ue, proxy, &sip(invite, "a1@host", alice, bob, shared)),
            ),
            (1.5, ccr("10.0.0.4:40000", "s1", "ingress.ims")),
            (
                2.0,
                udp_v4(proxy, peer, &sip(invite, "b1@host", other, bob, shared)),
            ),
            (
                2.5,
                udp_v4(proxy, ue, &sip(ok, "a1@host", alice, bob, shared)),
            ),
            (
                3.0,
                udp_v4(peer, proxy, &sip(busy, "b1@host", other, bob, shared)),
            ),
            (
                3.5,
                udp_v4(ue, proxy, &sip(invite, "c1@host", other, bob, "ic2")),
            ),
            (4.0, ccr("10.0.0.6:40001", "s2", "relay.ims")),
            (
                4.5,
                udp_v4(ue, proxy, &sip(invite, "d1@host", other, bob, linked)),
            ),
            (
                5.0,
                udp_v4(proxy, peer, &sip(invite, "e1@host", other, bob, linked)),
            ),
        ]
    }

    /// An app on [`cluster_packets`] with `c1`+`s2` and `d1`+`e1` linked.
    fn cluster_app(env: &Env) -> App {
        let path = env.caps.path().join("clusters.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &cluster_packets())).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app.link(&["sip:c1@host".to_string(), "dia:s2".to_string()]);
        app.link(&["sip:d1@host".to_string(), "sip:e1@host".to_string()]);
        app
    }

    fn row<'a>(app: &'a App, key: &str) -> &'a CallRow {
        app.call_rows().iter().find(|r| r.key == key).unwrap()
    }

    #[test]
    fn call_rows_follow_cluster_then_call_then_key_order() {
        let env = Env::new();
        let app = cluster_app(&env);
        let rows = app.call_rows();
        assert_eq!(
            keys_of(rows),
            vec![
                "sip:a1@host",
                "sip:b1@host",
                "dia:s1",
                "sip:c1@host",
                "dia:s2",
                "sip:d1@host",
                "sip:e1@host"
            ]
        );
        let idxs: Vec<usize> = rows.iter().map(|r| r.idx).collect();
        assert_eq!(idxs, (0..7).collect::<Vec<_>>());
        let clusters: Vec<usize> = rows.iter().map(|r| r.cluster).collect();
        assert_eq!(clusters, vec![0, 0, 1, 2, 2, 3, 3]);
        assert_eq!(app.tab().views.clusters.len(), 4);
        assert_eq!(
            app.tab().views.clusters[0].calls,
            vec![rows[0].call, rows[1].call]
        );
        let legs: Vec<usize> = rows.iter().map(|r| r.leg).collect();
        assert_eq!(legs, vec![0, 0, 0, 0, 1, 0, 1]);
    }

    #[test]
    fn call_rows_carry_call_and_cluster_positions() {
        use CallPos::{First, Last, Only};
        let env = Env::new();
        let app = cluster_app(&env);
        let call_pos: Vec<CallPos> = app.call_rows().iter().map(|r| r.call_pos).collect();
        assert_eq!(call_pos, vec![Only, Only, Only, First, Last, First, Last]);
        let cluster_pos: Vec<CallPos> = app.call_rows().iter().map(|r| r.cluster_pos).collect();
        assert_eq!(
            cluster_pos,
            vec![First, Last, Only, First, Last, First, Last]
        );
    }

    #[test]
    fn call_pos_is_middle_between_first_and_last() {
        use CallPos::{First, Last, Middle};
        let env = Env::new();
        let mut app = cluster_app(&env);
        app.link(&["sip:c1@host".to_string(), "sip:d1@host".to_string()]);
        let positions: Vec<CallPos> = ["sip:c1@host", "dia:s2", "sip:d1@host", "sip:e1@host"]
            .iter()
            .map(|k| row(&app, k).call_pos)
            .collect();
        assert_eq!(positions, vec![First, Middle, Middle, Last]);
    }

    #[test]
    fn call_rows_show_time_kind_route_and_from_tag() {
        let env = Env::new();
        let app = cluster_app(&env);
        let a = row(&app, "sip:a1@host");
        assert_eq!(a.time, local_time(1.0));
        assert_eq!(a.kind, "INVITE");
        assert_eq!(a.route, "10.0.0.1 \u{2192} 10.0.0.2");
        assert_eq!(a.from_tag, "abc");
        let s = row(&app, "dia:s1");
        assert_eq!(s.kind, "CCR-I");
        assert_eq!(s.from_tag, "-");
        assert_eq!(s.route, "10.0.0.4 \u{2192} 10.0.0.5");
    }

    #[test]
    fn call_rows_show_the_final_answer_to_the_first_request() {
        let env = Env::new();
        let app = cluster_app(&env);
        let a = row(&app, "sip:a1@host");
        assert_eq!((a.state.as_str(), a.failed), ("200 OK", false));
        let b = row(&app, "sip:b1@host");
        assert_eq!((b.state.as_str(), b.failed), ("486 Busy Here", true));
        let c = row(&app, "sip:c1@host");
        assert_eq!((c.state.as_str(), c.failed), ("", false));
    }

    #[test]
    fn call_rows_say_what_each_key_shares() {
        let env = Env::new();
        let app = cluster_app(&env);
        let shares = |k: &str| row(&app, k).shares.clone();
        let tied = Shares::Suggested("icid 8365f781".into());
        assert_eq!(shares("sip:a1@host"), tied);
        assert_eq!(shares("sip:b1@host"), tied);
        assert_eq!(shares("dia:s1"), Shares::None);
        assert_eq!(shares("sip:c1@host"), Shares::Manual);
        assert_eq!(shares("dia:s2"), Shares::Manual);
        let linked = Shares::Linked("icid 3f9a0c21".into());
        assert_eq!(shares("sip:d1@host"), linked);
        assert_eq!(shares("sip:e1@host"), linked);
    }

    #[test]
    fn short_id_keeps_eight_characters_of_the_value() {
        assert_eq!(short_id("icid:8365f781deadbeef"), "icid 8365f781");
        assert_eq!(short_id("sid:abc"), "Session-ID abc");
        assert_eq!(short_id("session:0123456789"), "Session-ID 01234567");
        assert_eq!(short_id("plain"), "plain");
    }

    #[test]
    fn filter_finds_a_row_by_from_tag_and_state() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        app.set_filter("ABC");
        assert_eq!(keys_of(app.call_rows()), vec!["sip:a1@host"]);
        app.set_filter("486 busy");
        assert_eq!(keys_of(app.call_rows()), vec!["sip:b1@host"]);
    }

    #[test]
    fn cluster_of_cursor_follows_the_list_cursor() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        app.tab_mut().list_cursor = 1;
        assert_eq!(app.cluster_of_cursor().unwrap().calls.len(), 2);
        app.tab_mut().list_cursor = 2;
        assert_eq!(app.cluster_of_cursor().unwrap().calls.len(), 1);
    }

    #[test]
    fn filter_finds_a_row_by_its_parties() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.set_filter("alice@a");
        assert_eq!(
            keys_of(app.call_rows()),
            vec!["sip:a1@host", "sip:abc@host"]
        );
        app.set_filter("ingress.im");
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1"]);
    }

    #[test]
    fn parties_hold_sip_uris_and_diameter_hosts() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        assert_eq!(
            row(&app, "sip:a1@host").parties,
            "sip:alice@a.example.com sip:bob@b.example.com"
        );
        assert_eq!(row(&app, "dia:s1").parties, "ingress.ims billing.ims");
    }

    /// An INVITE with an icid and, when given, a Session-ID header.
    fn invite_with_ids(call_id: &str, icid: &str, session: Option<&str>) -> Vec<u8> {
        let session = session.map_or(String::new(), |s| format!("Session-ID: {s}\r\n"));
        format!(
            "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
             To: <sip:bob@b.example.com>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             P-Charging-Vector: icid-value=\"{icid}\"\r\n{session}Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn first_call_of_a_cluster_shows_an_id_it_carries() {
        // Calls 0 and 2 share icid X, calls 1 and 2 share Session-ID Y,
        // calls 0 and 1 share nothing.
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let packets = vec![
            (
                1.0,
                udp_v4(ue, proxy, &invite_with_ids("c0@host", "xxxxxxxx11", None)),
            ),
            (
                2.0,
                udp_v4(
                    ue,
                    proxy,
                    &invite_with_ids("c1@host", "zzzz", Some("yyyyyyyy22")),
                ),
            ),
            (
                3.0,
                udp_v4(
                    ue,
                    proxy,
                    &invite_with_ids("c2@host", "xxxxxxxx11", Some("yyyyyyyy22")),
                ),
            ),
        ];
        let env = Env::new();
        let path = env.caps.path().join("three.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert_eq!(app.tab().views.clusters.len(), 1);
        let shares = |k: &str| row(&app, k).shares.clone();
        assert_eq!(
            shares("sip:c0@host"),
            Shares::Suggested("icid xxxxxxxx".into())
        );
        assert_eq!(
            shares("sip:c1@host"),
            Shares::Suggested("Session-ID yyyyyyyy".into())
        );
    }

    #[test]
    fn list_cursor_follows_its_key_when_rows_reorder() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        app.tab_mut().list_cursor = row(&app, "dia:s1").idx;
        app.link(&["sip:a1@host".to_string(), "sip:c1@host".to_string()]);
        let after = row(&app, "dia:s1").idx;
        assert_eq!(app.tab().list_cursor, after);
        assert_eq!(app.call_rows()[app.tab().list_cursor].key, "dia:s1");
    }

    #[test]
    fn picks_follow_their_call_when_rows_reorder() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        let before = row(&app, "dia:s1").idx;
        app.tab_mut().picked_calls.insert("dia:s1".to_string());
        app.link(&["sip:a1@host".to_string(), "sip:c1@host".to_string()]);
        assert_ne!(before, row(&app, "dia:s1").idx);
        assert_eq!(picked_keys(&app), vec!["dia:s1"]);
    }

    /// The sample call plus a DNS answer naming the proxy 10.0.0.2.
    fn capture_with_dns(env: &Env) -> PathBuf {
        let mut packets = vec![(
            0.5,
            udp_v4(
                "10.0.0.53:53",
                "10.0.0.1:40000",
                &dns_a_response("ingress.ims.example.org", [10, 0, 0, 2]),
            ),
        )];
        packets.extend(sample_packets(5060));
        let path = env.caps.path().join("dns.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        path
    }

    #[test]
    fn dns_answers_in_the_capture_name_endpoints() {
        let env = Env::new();
        let mut app = env.app();
        app.open_capture(&capture_with_dns(&env)).unwrap();
        let hosts = &app.tab().session().unwrap().hosts;
        assert_eq!(
            hosts
                .get(&"10.0.0.2".parse::<IpAddr>().unwrap())
                .map(String::as_str),
            Some("ingress.ims.example.org")
        );
        assert_eq!(app.call_rows()[0].destination, "ingress:5060");
        assert_eq!(app.call_rows()[0].source, "10.0.0.1:5060");
        let flow = app.build_flow(0);
        assert!(flow.lanes.iter().any(|l| l.name == "ingress"));
    }

    /// A DNS query for `name` from `src` to `dst` at `ts`, as a packet.
    fn dns_query_packet(ts: f64, src: &str, dst: &str, name: &str) -> (f64, Vec<u8>) {
        let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.extend_from_slice(&[0, 0, 1, 0, 1]);
        (ts, udp_v4(src, dst, &msg))
    }

    /// A SIP call from 10.0.0.1 to 10.0.0.2 between times 10 and 12, with
    /// DNS traffic before it, inside it (on and off its lanes) and after it.
    fn capture_with_dns_around_a_call(env: &Env) -> PathBuf {
        let invite = sip(
            "INVITE sip:bob@b.example.com SIP/2.0",
            "c1@host",
            "<sip:alice@a.example.com>;tag=1",
            "<sip:bob@b.example.com>",
            "ic1",
        );
        let ok = sip(
            "SIP/2.0 200 OK",
            "c1@host",
            "<sip:alice@a.example.com>;tag=1",
            "<sip:bob@b.example.com>",
            "ic1",
        );
        let answer = dns_a_response("ingress.ims.example.org", [10, 0, 0, 2]);
        let packets = vec![
            dns_query_packet(9.0, "10.0.0.1:40000", "10.0.0.53:53", "early.example.org"),
            (10.0, udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &invite)),
            dns_query_packet(
                11.0,
                "10.0.0.1:40000",
                "10.0.0.53:53",
                "ingress.ims.example.org",
            ),
            (11.1, udp_v4("10.0.0.53:53", "10.0.0.1:40000", &answer)),
            dns_query_packet(11.2, "10.0.0.8:40000", "10.0.0.53:53", "other.example.org"),
            (12.0, udp_v4("10.0.0.2:5060", "10.0.0.1:5060", &ok)),
            dns_query_packet(13.0, "10.0.0.1:40000", "10.0.0.53:53", "late.example.org"),
        ];
        let path = env.caps.path().join("dns-around.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        path
    }

    #[test]
    fn dns_rows_need_show_dns() {
        let env = Env::new();
        let mut app = env.app();
        app.open_capture(&capture_with_dns_around_a_call(&env))
            .unwrap();
        assert_eq!(app.call_rows().len(), 1);
        let labels = |flow: &Flow| {
            flow.rows
                .iter()
                .map(|r| r.label.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(&app.build_flow(0)), vec!["INVITE", "200 OK"]);
        assert_eq!(app.build_flow(0).lanes.len(), 2);

        app.settings.messages.show_dns = true;
        let flow = app.build_flow(0);
        assert_eq!(
            labels(&flow),
            vec![
                "INVITE",
                "DNS A ingress.ims.example.org",
                "DNS answer (1)",
                "200 OK"
            ]
        );
        assert!(flow.rows[1..3].iter().all(|r| r.style == ArrowStyle::Dns));
        // The DNS server gets a lane; the unrelated client does not.
        assert_eq!(flow.lanes.len(), 3);
        assert!(flow
            .lanes
            .iter()
            .any(|l| l.addr.ip().to_string() == "10.0.0.53"));
        assert!(!flow
            .lanes
            .iter()
            .any(|l| l.addr.ip().to_string() == "10.0.0.8"));
        // Rows keep the leg of the call and the query pairs with its answer.
        assert!(flow.rows.iter().all(|r| r.key == "sip:c1@host"));
        assert_eq!(flow.rows[1].transaction, flow.rows[2].transaction);
        assert!(flow.rows[1].is_request && !flow.rows[2].is_request);
    }

    #[test]
    fn dns_messages_never_form_calls() {
        let env = Env::new();
        let mut app = env.app();
        app.open_capture(&capture_with_dns_around_a_call(&env))
            .unwrap();
        assert_eq!(app.call_rows().len(), 1);
        assert_eq!(app.call_rows()[0].msgs, 2);
    }

    #[test]
    fn alias_overrides_dns_name() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.aliases
            .insert("10.0.0.2:5060".parse().unwrap(), "Ingress".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_dns(&env)).unwrap();
        assert_eq!(app.call_rows()[0].destination, "Ingress");
    }

    /// A Diameter-like exchange where 10.0.0.5 talks to two peers from two
    /// ephemeral ports and to a third peer from its listening port.
    fn capture_with_ephemeral_ports(env: &Env) -> PathBuf {
        let call = |cseq: u32| {
            format!(
                "OPTIONS sip:x SIP/2.0\r\nCall-ID: eph@host\r\nCSeq: {cseq} OPTIONS\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let packets = vec![
            (
                1.0,
                udp_v4("10.0.0.5:36355", "10.0.0.6:5060", call(1).as_bytes()),
            ),
            (
                2.0,
                udp_v4("10.0.0.5:38863", "10.0.0.7:5060", call(2).as_bytes()),
            ),
            (
                3.0,
                udp_v4("10.0.0.5:6060", "10.0.0.8:5060", call(3).as_bytes()),
            ),
        ];
        let path = env.caps.path().join("eph.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        path
    }

    #[test]
    fn ephemeral_ports_share_their_host_lane() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.sip_ports.extend([6060]);
        s.hosts
            .insert("10.0.0.5".parse().unwrap(), "relay-0".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_ephemeral_ports(&env))
            .unwrap();
        press(&mut app, KeyCode::Enter);
        let lanes: Vec<String> = app
            .tab()
            .flow
            .as_ref()
            .unwrap()
            .lanes
            .iter()
            .map(|l| l.name.clone())
            .collect();
        assert_eq!(lanes, vec!["relay-0", "10.0.0.6", "10.0.0.7", "10.0.0.8"]);
        let froms: Vec<usize> = app
            .tab()
            .flow
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .map(|r| r.from)
            .collect();
        assert_eq!(froms, vec![0, 0, 0]);
    }

    #[test]
    fn p_toggles_per_port_lanes_and_keeps_the_cursor() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.sip_ports.extend([6060]);
        s.hosts
            .insert("10.0.0.5".parse().unwrap(), "relay-0".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_ephemeral_ports(&env))
            .unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('p'));
        assert!(app.tab().lanes_per_port);
        let lanes: Vec<String> = app
            .tab()
            .flow
            .as_ref()
            .unwrap()
            .lanes
            .iter()
            .map(|l| l.name.clone())
            .collect();
        assert_eq!(
            lanes,
            vec![
                "relay-0:36355",
                "10.0.0.6:5060",
                "relay-0:38863",
                "10.0.0.7:5060",
                "relay-0:6060",
                "10.0.0.8:5060"
            ]
        );
        assert_eq!(app.tab().flow_cursor, 1);
        press(&mut app, KeyCode::Char('p'));
        assert!(!app.tab().lanes_per_port);
        assert_eq!(app.tab().flow.as_ref().unwrap().lanes.len(), 4);
    }

    /// The ephemeral-port capture opened on its flow.
    fn ephemeral_flow(env: &Env) -> App {
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.sip_ports.extend([6060]);
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_ephemeral_ports(env))
            .unwrap();
        press(&mut app, KeyCode::Enter);
        app
    }

    fn ctrl(app: &mut App, c: char) {
        app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn lane_names(app: &App) -> Vec<String> {
        let lanes = &app.tab().flow.as_ref().unwrap().lanes;
        lanes.iter().map(|l| l.name.clone()).collect()
    }

    /// Names the sender (or, with `receiver`, the receiver) of the cursor
    /// message.
    fn name_server(app: &mut App, receiver: bool, name: &str) {
        press(app, KeyCode::Char('n'));
        if receiver {
            let dst = app.current_message().unwrap().dst.ip();
            while app.name_form.as_ref().unwrap().ip() != dst {
                press(app, KeyCode::Down);
            }
        }
        ctrl(app, 'u');
        type_str(app, name);
        press(app, KeyCode::Enter);
    }

    fn name_ips(app: &App) -> Vec<IpAddr> {
        let form = app.name_form.as_ref().unwrap();
        form.servers.iter().map(|s| s.ip).collect()
    }

    #[test]
    fn n_lists_every_server_in_lane_order_starting_on_sender() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.popup, Popup::Name);
        assert_eq!(
            name_ips(&app),
            ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"].map(|s| s.parse::<IpAddr>().unwrap())
        );
        let form = app.name_form.as_ref().unwrap();
        assert_eq!(form.selected, 0);
        assert_eq!(form.input, "");
    }

    #[test]
    fn down_moves_selection_and_prefills_own_name() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        let mut s = app.settings.clone();
        s.hosts.insert("10.0.0.6".parse().unwrap(), "router".into());
        app.apply_settings(s).unwrap();
        press(&mut app, KeyCode::Char('n'));
        type_str(&mut app, "junk");
        press(&mut app, KeyCode::Down);
        let form = app.name_form.as_ref().unwrap();
        assert_eq!(form.selected, 1);
        assert_eq!(form.input, "router");
        press(&mut app, KeyCode::Up);
        let form = app.name_form.as_ref().unwrap();
        assert_eq!(form.selected, 0);
        assert_eq!(form.input, "");
    }

    #[test]
    fn enter_on_third_server_saves_its_name() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        type_str(&mut app, "peer");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let ip = "10.0.0.7".parse::<IpAddr>().unwrap();
        assert_eq!(
            app.settings.hosts.get(&ip).map(String::as_str),
            Some("peer")
        );
        assert_eq!(app.settings.hosts.len(), 1);
    }

    #[test]
    fn name_popup_takes_question_mark_and_n_as_text() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Char('n'));
        type_str(&mut app, "n?");
        ctrl(&mut app, 'x');
        assert_eq!(app.popup, Popup::Name);
        assert_eq!(app.name_form.as_ref().unwrap().input, "n?");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.settings.hosts.is_empty());
    }

    #[test]
    fn naming_sender_renames_its_lane() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        name_server(&mut app, false, "UE");
        assert_eq!(app.popup, Popup::None);
        assert_eq!(lane_names(&app)[0], "UE");
        let ip = "10.0.0.5".parse::<IpAddr>().unwrap();
        assert_eq!(app.settings.hosts.get(&ip).map(String::as_str), Some("UE"));
    }

    #[test]
    fn empty_name_removes_existing_name() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        name_server(&mut app, false, "relay-0");
        assert_eq!(lane_names(&app)[0], "relay-0");
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(app.name_form.as_ref().unwrap().input, "relay-0");
        ctrl(&mut app, 'u');
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.settings.hosts.is_empty());
        assert_eq!(lane_names(&app)[0], "10.0.0.5");
    }

    #[test]
    fn same_name_merges_lanes() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        assert_eq!(app.tab().flow.as_ref().unwrap().lanes.len(), 4);
        name_server(&mut app, true, "relay-0");
        press(&mut app, KeyCode::Down);
        name_server(&mut app, true, "relay-0");
        assert_eq!(lane_names(&app), vec!["10.0.0.5", "relay-0", "10.0.0.8"]);
        let rows = &app.tab().flow.as_ref().unwrap().rows;
        assert_eq!(rows[0].to, rows[1].to);
        name_server(&mut app, true, "relay-1");
        assert_eq!(
            lane_names(&app),
            vec!["10.0.0.5", "relay-0", "relay-1", "10.0.0.8"]
        );
    }

    #[test]
    fn per_port_lanes_ignore_names_for_merging() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Char('p'));
        let before = app.tab().flow.as_ref().unwrap().lanes.len();
        name_server(&mut app, true, "same");
        press(&mut app, KeyCode::Down);
        name_server(&mut app, true, "same");
        let lanes = &app.tab().flow.as_ref().unwrap().lanes;
        assert_eq!(lanes.len(), before);
        let addrs: BTreeSet<_> = lanes.iter().map(|l| l.addr).collect();
        assert_eq!(addrs.len(), before);
    }

    #[test]
    fn cursor_stays_on_message_after_naming() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        let id = app.tab().flow.as_ref().unwrap().rows[app.tab().flow_cursor].message_id;
        name_server(&mut app, false, "UE");
        assert_eq!(app.tab().screen, Screen::Flow);
        let rows = &app.tab().flow.as_ref().unwrap().rows;
        assert_eq!(rows[app.tab().flow_cursor].message_id, id);
        assert_eq!(app.tab().flow_cursor, 2);
    }

    #[test]
    fn host_lane_uses_an_endpoint_alias_when_no_server_name() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.aliases
            .insert("10.0.0.2:5060".parse().unwrap(), "Ingress".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&env.capture("call.pcap", 5060)).unwrap();
        let lanes: Vec<String> = app
            .build_flow(0)
            .lanes
            .iter()
            .map(|l| l.name.clone())
            .collect();
        assert!(lanes.contains(&"Ingress".to_string()));
    }

    #[test]
    fn parse_alias_accepts_servers_and_endpoints() {
        let host = |ip: &str| AliasTarget::Host(ip.parse().unwrap());
        let endpoint = |a: &str| AliasTarget::Endpoint(a.parse().unwrap());
        assert_eq!(
            parse_alias("192.0.2.173 = GATE"),
            Ok((host("192.0.2.173"), "GATE".into()))
        );
        assert_eq!(
            parse_alias("fddf::1=UE"),
            Ok((host("fddf::1"), "UE".into()))
        );
        assert_eq!(
            parse_alias("[fddf::1]:5060=UE"),
            Ok((endpoint("[fddf::1]:5060"), "UE".into()))
        );
        assert_eq!(
            parse_alias("10.0.0.1:5060=Ingress"),
            Ok((endpoint("10.0.0.1:5060"), "Ingress".into()))
        );
        assert!(parse_alias("ingress=P").is_err());
        assert!(parse_alias("10.0.0.1=").is_err());
        assert!(parse_alias("10.0.0.1").is_err());
    }

    #[test]
    fn server_name_covers_every_port_and_beats_dns() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.hosts
            .insert("10.0.0.2".parse().unwrap(), "Ingress".into());
        s.hosts.insert("10.0.0.1".parse().unwrap(), "UE".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_dns(&env)).unwrap();
        let row = &app.call_rows()[0];
        assert_eq!(row.source, "UE:5060");
        assert_eq!(row.destination, "Ingress:5060");
        let lanes = app.build_flow(0).lanes;
        assert!(lanes.iter().all(|l| !l.name.starts_with("10.0.0.")));
    }

    #[test]
    fn endpoint_alias_beats_server_name() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.hosts
            .insert("10.0.0.2".parse().unwrap(), "Ingress".into());
        s.aliases
            .insert("10.0.0.2:5060".parse().unwrap(), "Ingress 2".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&capture_with_dns(&env)).unwrap();
        assert_eq!(app.call_rows()[0].destination, "Ingress 2");
    }

    #[test]
    fn filter_narrows_rows() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('/'));
        assert!(app.tab().filter_editing);
        type_str(&mut app, "abc");
        press(&mut app, KeyCode::Enter);
        assert!(!app.tab().filter_editing);
        assert_eq!(app.tab().filter, "abc");
        assert_eq!(keys_of(app.call_rows()), vec!["sip:abc@host"]);

        press(&mut app, KeyCode::Char('/'));
        type_str(&mut app, "x");
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.tab().filter, "abc");
        press(&mut app, KeyCode::Esc);
        assert!(app.tab().filter.is_empty());
        assert_eq!(app.call_rows().len(), 4);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.popup, Popup::None);
    }

    #[test]
    fn filter_is_case_insensitive_over_columns() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.set_filter("BILLING.IMS");
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
        app.set_filter("10.0.0.6");
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s2"]);
    }

    #[test]
    fn space_then_upper_l_links_rows_into_one_call() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        let rows = app.call_rows();
        assert_eq!(rows[0].call, rows[1].call);
        assert!(rows[0].linked && rows[1].linked);
        assert!(!rows[2].linked);
        assert!(app.tab().picked_calls.is_empty());
        assert_eq!(
            env.links_file(&app).groups,
            vec![vec!["sip:a1@host".to_string(), "sip:abc@host".to_string()]]
        );
    }

    #[test]
    fn space_toggles_pick_and_moves_down() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(
            app.tab().picked_calls,
            BTreeSet::from(["sip:a1@host".to_string()])
        );
        assert_eq!(app.tab().list_cursor, 1);
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Char(' '));
        assert!(app.tab().picked_calls.is_empty());
    }

    #[test]
    fn upper_l_with_one_pick_sets_status() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('L'));
        assert!(app.status.is_some());
        assert!(app.call_rows().iter().all(|r| !r.linked));
    }

    #[test]
    fn u_unlinks_current_row() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Char('u'));
        assert!(app.call_rows().iter().all(|r| !r.linked));
        assert!(env.links_file(&app).groups.is_empty());
    }

    #[test]
    fn brackets_jump_between_leg_runs() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Enter);
        // Rows are on legs A, B, A.
        press(&mut app, KeyCode::Char(']'));
        assert_eq!(app.tab().flow_cursor, 1);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, "leg B \u{b7} sip:abc@host");
        press(&mut app, KeyCode::Char(']'));
        assert_eq!(app.tab().flow_cursor, 2);
        press(&mut app, KeyCode::Char(']'));
        assert_eq!(app.tab().flow_cursor, 2);
        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.tab().flow_cursor, 1);
        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.tab().flow_cursor, 0);
        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.tab().flow_cursor, 0);
    }

    #[test]
    fn enter_opens_flow_of_linked_call() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        let flow = app.tab().flow.as_ref().unwrap();
        let ids: Vec<usize> = flow.rows.iter().map(|r| r.message_id).collect();
        assert_eq!(ids, vec![0, 2, 3]);
        let key_idx: Vec<usize> = flow.rows.iter().map(|r| r.key_index).collect();
        assert_eq!(key_idx, vec![0, 1, 0]);
        assert_eq!(flow.rows[1].key, "sip:abc@host");
        let lanes: Vec<String> = flow.lanes.iter().map(|l| l.name.clone()).collect();
        assert_eq!(lanes, vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        let hops: Vec<(usize, usize)> = flow.rows.iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(hops, vec![(0, 1), (1, 2), (1, 0)]);
        assert_eq!(flow.rows[0].label, "INVITE");
        assert_eq!(flow.rows[2].label, "200 OK");
        assert_eq!(app.tab().flow_cursor, 0);

        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert!(app.tab().show_raw, "message pane is shown by default");
        press(&mut app, KeyCode::Char('t'));
        assert!(!app.tab().show_raw);
        press(&mut app, KeyCode::Char('t'));
        assert!(app.tab().show_raw);
        press(&mut app, KeyCode::Right);
        assert!(app.tab().flow_scroll > 0);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn flow_rows_styles() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        let rows = app.call_rows();
        let sip = app.build_flow(rows[0].call);
        let styles: Vec<ArrowStyle> = sip.rows.iter().map(|r| r.style).collect();
        assert_eq!(styles, vec![ArrowStyle::Request, ArrowStyle::Response]);
        let dia = app.build_flow(rows[2].call);
        let styles: Vec<ArrowStyle> = dia.rows.iter().map(|r| r.style).collect();
        assert_eq!(styles, vec![ArrowStyle::Diameter, ArrowStyle::Diameter]);
        assert_eq!(dia.rows[0].label, "CCR-I");
    }

    #[test]
    fn flow_time_is_local_hh_mm_ss_millis() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        let flow = app.build_flow(0);
        let time = &flow.rows[1].time;
        assert_eq!(time.len(), 12, "{time}");
        assert!(time.ends_with(".500"), "{time}");
        assert_eq!(&time[2..3], ":");
        assert_eq!(&time[5..6], ":");
    }

    #[test]
    fn flow_lanes_use_aliases() {
        let env = Env::new();
        let mut app = env.app();
        let mut s = DecodeSettings::default();
        s.aliases
            .insert("10.0.0.2:5060".parse().unwrap(), "Ingress".into());
        app.apply_settings(s).unwrap();
        app.open_capture(&env.capture("call.pcap", 5060)).unwrap();
        let flow = app.build_flow(0);
        assert_eq!(flow.lanes[1].name, "Ingress");
        assert_eq!(flow.lanes[1].addr, "10.0.0.2:5060".parse().unwrap());
    }

    #[test]
    fn space_twice_opens_diff() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.mark_a.map(|m| m.message), Some(0));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.mark_a, None);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Diff);
        assert_eq!(app.mark_a, None);
        assert_eq!(app.tab().diff_pair, Some((0, 3)));
        let session = app.tab().session().unwrap();
        let messages = session.store.messages();
        assert_eq!(
            app.tab().diff_rows,
            crate::diff::diff(&messages[0], &messages[3]).unwrap()
        );
        assert!(!app.tab().diff_rows.is_empty());
    }

    #[test]
    fn diff_of_sip_and_diameter_sets_status() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.link(&["sip:a1@host".to_string(), "dia:s1".to_string()]);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Flow);
        assert!(app.status.is_some());
        assert_eq!(app.mark_a, None);
    }

    /// A diff of a Call-ID and a Subject row, one per-run and one not.
    fn app_with_per_run_diff(env: &Env) -> App {
        let (mut app, _) = env.opened(5060);
        let row = |field: &str, per_run: bool, status: Status| DiffRow {
            section: "Headers".into(),
            field: field.into(),
            a: Some("a".into()),
            b: Some("b".into()),
            status,
            depth: 0,
            code: None,
            group: false,
            per_run,
        };
        app.tab_mut().diff_rows = vec![
            row("Call-ID", true, Status::Changed),
            row("Max-Forwards", true, Status::Same),
            row("Subject", false, Status::Changed),
            row("Route", false, Status::Same),
        ];
        app.tab_mut().screen = Screen::Diff;
        app
    }

    fn visible_fields(app: &App) -> Vec<String> {
        app.visible_diff_rows()
            .iter()
            .map(|r| r.field.clone())
            .collect()
    }

    #[test]
    fn z_hides_equal_per_run_rows_and_keeps_the_changed_ones() {
        let env = Env::new();
        let mut app = app_with_per_run_diff(&env);
        assert_eq!(
            visible_fields(&app),
            ["Call-ID", "Max-Forwards", "Subject", "Route"]
        );
        press(&mut app, KeyCode::Char('d'));
        assert_eq!(visible_fields(&app), ["Call-ID", "Subject"]);
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(visible_fields(&app), ["Call-ID", "Subject"]);
        press(&mut app, KeyCode::Char('d'));
        assert_eq!(visible_fields(&app), ["Call-ID", "Subject", "Route"]);
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(
            visible_fields(&app),
            ["Call-ID", "Max-Forwards", "Subject", "Route"]
        );
    }

    #[test]
    fn diff_toggles_z_and_d() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert!(!app.tab().diff_hide_per_run && !app.tab().diff_only_changes);
        press(&mut app, KeyCode::Char('z'));
        assert!(app.tab().diff_hide_per_run);
        press(&mut app, KeyCode::Char('d'));
        assert!(app.tab().diff_only_changes);
        press(&mut app, KeyCode::Char('z'));
        press(&mut app, KeyCode::Char('d'));
        assert!(!app.tab().diff_hide_per_run && !app.tab().diff_only_changes);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn links_survive_redecode_that_hides_keys() {
        let env = Env::new();
        let mut app = env.app();
        let with_6060 = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(with_6060.clone()).unwrap();
        app.open_capture(&env.capture("call.pcap", 6060)).unwrap();
        let group = vec!["sip:a1@host".to_string(), "sip:abc@host".to_string()];
        app.link(&group);
        assert_eq!(env.links_file(&app).groups, vec![group.clone()]);

        app.apply_settings(DecodeSettings::default()).unwrap();
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
        assert_eq!(env.links_file(&app).groups, vec![group.clone()]);

        app.apply_settings(with_6060).unwrap();
        let rows = app.call_rows();
        assert_eq!(rows[0].key, "sip:a1@host");
        assert_eq!(rows[0].call, rows[1].call);
        assert!(rows[0].linked);
        assert_eq!(env.links_file(&app).groups, vec![group]);
    }

    fn open_settings_page(app: &mut App, row: usize) {
        press(app, KeyCode::Char('s'));
        for _ in 0..row {
            press(app, KeyCode::Down);
        }
        press(app, KeyCode::Enter);
    }

    fn add_entry(app: &mut App, text: &str) {
        press(app, KeyCode::Char('a'));
        type_str(app, text);
        press(app, KeyCode::Enter);
    }

    #[test]
    fn s_opens_settings_menu_over_flow() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn s_opens_settings_from_call_list_and_message() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.tab().screen, Screen::CallList);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.tab().screen, Screen::Message);
    }

    #[test]
    fn menu_moves_between_rows_and_opens_pages() {
        let env = Env::new();
        let mut app = env.app();
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Up);
        assert_eq!(app.settings_form.menu, 0);
        for _ in 0..9 {
            press(&mut app, KeyCode::Down);
        }
        assert_eq!(app.settings_form.menu, SETTINGS_MENU_ROWS - 1);
        for _ in MENU_MESSAGES_ROW..SETTINGS_MENU_ROWS - 1 {
            press(&mut app, KeyCode::Up);
        }
        assert_eq!(app.settings_form.menu, MENU_MESSAGES_ROW);
        for (row, page) in [
            (0, SettingsPage::SipPorts),
            (1, SettingsPage::DiameterPorts),
            (2, SettingsPage::Names),
        ] {
            app.popup = Popup::Settings(SettingsPage::Menu);
            app.settings_form.menu = row;
            press(&mut app, KeyCode::Enter);
            assert_eq!(app.popup, Popup::Settings(page));
        }
    }

    #[test]
    fn adding_sip_port_applies_on_enter() {
        let env = Env::new();
        let (mut app, _) = env.opened(6060);
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
        select_rows(&mut app, &[0, 1]);
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::ConfirmLink);
        press(&mut app, KeyCode::Char('y'));
        assert!(app.call_rows()[0].linked);

        open_settings_page(&mut app, 0);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::SipPorts));
        add_entry(&mut app, "6060");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.settings_form.error, None);
        assert_eq!(app.settings.sip_ports, BTreeSet::from([5060, 6060]));
        let rows = app.call_rows();
        assert_eq!(rows.len(), 4);
        let dia: Vec<&CallRow> = rows.iter().filter(|r| r.key.starts_with("dia:")).collect();
        assert_eq!(dia[0].call, dia[1].call);
        assert!(dia[0].linked);
        let json = std::fs::read_to_string(env.data.path().join("settings.json")).unwrap();
        assert!(json.contains("6060"), "{json}");
        assert_eq!(env.app().settings, app.settings);
    }

    #[test]
    fn detect_toggle_keeps_the_menu_open_with_a_capture() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_settings_page(&mut app, 3);
        assert!(app.settings.detect);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn saving_a_port_from_the_flow_keeps_the_flow() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        let call = app.tab().flow.as_ref().unwrap().call;
        let message = app.tab().flow.as_ref().unwrap().rows[app.tab().flow_cursor].message_id;
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "6060");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.settings.sip_ports, BTreeSet::from([5060, 6060]));
        assert_eq!(app.tab().screen, Screen::Flow);
        let flow = app.tab().flow.as_ref().unwrap();
        assert_eq!(flow.call, call);
        assert_eq!(flow.rows[app.tab().flow_cursor].message_id, message);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
    }

    #[test]
    fn flow_whose_call_vanishes_falls_back_to_the_call_list() {
        let env = Env::new();
        let (mut app, _) = env.opened(6060);
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "6060");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        let sip = app
            .call_rows()
            .iter()
            .position(|r| r.key.starts_with("sip:"))
            .unwrap();
        app.tab_mut().list_cursor = sip;
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        open_settings_page(&mut app, 0);
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn x_clears_a_stale_error() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "70000");
        assert!(app.settings_form.error.is_some());
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.settings_form.error, None);
    }

    #[test]
    fn esc_in_page_discards_edits() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "7070");
        assert!(app.settings_form.draft.sip_ports.contains(&7070));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.settings, DecodeSettings::default());
        assert_eq!(app.settings_form.draft, DecodeSettings::default());
        assert_eq!(env.app().settings, DecodeSettings::default());
    }

    #[test]
    fn esc_while_typing_cancels_only_the_input() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 0);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "70");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.settings_form.input, None);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::SipPorts));
    }

    #[test]
    fn detect_toggles_and_applies_from_menu() {
        let env = Env::new();
        let mut app = env.app();
        assert!(!app.settings.detect);
        open_settings_page(&mut app, 3);
        assert!(app.settings.detect);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(env.app().settings, app.settings);
        press(&mut app, KeyCode::Enter);
        assert!(!app.settings.detect);
        assert_eq!(env.app().settings, app.settings);
    }

    #[test]
    fn invalid_port_shows_error_in_popup() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "70000");
        let error = app.settings_form.error.clone().unwrap();
        assert!(error.contains("70000"), "{error}");
        assert_eq!(app.settings_form.input, None);
        assert_eq!(app.settings_form.draft.sip_ports, BTreeSet::from([5060]));
        assert_eq!(app.popup, Popup::Settings(SettingsPage::SipPorts));
    }

    #[test]
    fn port_input_accepts_digits_only() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 0);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "6x0y60");
        assert_eq!(app.settings_form.input.as_deref(), Some("6060"));
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.settings_form.input.as_deref(), Some("606"));
    }

    #[test]
    fn conflicting_port_stays_on_page_with_error() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_settings_page(&mut app, 0);
        add_entry(&mut app, "3868");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::SipPorts));
        assert!(app.settings_form.error.is_some());
        assert_eq!(app.settings, DecodeSettings::default());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.settings, DecodeSettings::default());
        assert_eq!(app.settings_form.error, None);
    }

    #[test]
    fn removing_a_diameter_port_applies_on_enter() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 1);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::DiameterPorts));
        press(&mut app, KeyCode::Char('x'));
        assert!(app.settings_form.draft.diameter_ports.is_empty());
        press(&mut app, KeyCode::Enter);
        assert!(app.settings.diameter_ports.is_empty());
        assert_eq!(env.app().settings, app.settings);
    }

    #[test]
    fn names_page_adds_and_removes_servers_and_endpoints() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 2);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Names));
        add_entry(&mut app, "nonsense");
        assert!(app.settings_form.error.is_some());
        for entry in ["10.0.0.9:5060=EP", "10.0.0.9=SRV"] {
            add_entry(&mut app, entry);
        }
        assert_eq!(app.settings_form.error, None);
        assert_eq!(
            app.settings_form.alias_entries(),
            vec![
                ("10.0.0.9".to_string(), "SRV".to_string()),
                ("10.0.0.9:5060".to_string(), "EP".to_string()),
            ]
        );
        app.settings_form.entry = 0;
        press(&mut app, KeyCode::Char('x'));
        assert!(app.settings_form.draft.hosts.is_empty());
        assert_eq!(app.settings_form.draft.aliases.len(), 1);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert!(app.settings.hosts.is_empty());
        let addr = "10.0.0.9:5060".parse().unwrap();
        assert_eq!(
            app.settings.aliases.get(&addr).map(String::as_str),
            Some("EP")
        );
        assert_eq!(env.app().settings, app.settings);
    }

    #[test]
    fn question_mark_is_text_while_typing_in_settings() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 2);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "?");
        assert_eq!(app.settings_form.input.as_deref(), Some("?"));
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Names));
    }

    #[test]
    fn control_chars_are_not_typed_into_settings() {
        let env = Env::new();
        let mut app = env.app();
        open_settings_page(&mut app, 2);
        press(&mut app, KeyCode::Char('a'));
        type_str(&mut app, "10.0.0.9=DB");
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        assert_eq!(app.settings_form.input.as_deref(), Some("10.0.0.9=DB"));
    }

    #[test]
    fn esc_on_call_list_asks_then_quits() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
        assert_eq!(app.screen(), Screen::Quit);
        assert_eq!(press(&mut app, KeyCode::Char('y')), Action::Quit);
    }

    #[test]
    fn q_on_call_list_also_asks() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('q'));
        assert_eq!(app.screen(), Screen::Quit);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen(), Screen::CallList);
        assert_eq!(app.popup, Popup::None);
    }

    #[test]
    fn message_screen_scrolls() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.tab().pane_line, 1);
        press(&mut app, KeyCode::Home);
        assert_eq!(app.tab().pane_line, 0);
    }

    #[test]
    fn keys_without_capture_are_harmless() {
        let env = Env::new();
        let mut app = env.app();
        app.link(&["a".to_string(), "b".to_string()]);
        app.unlink("a");
        assert!(app.call_rows().is_empty());
        for code in [
            KeyCode::Enter,
            KeyCode::Char(' '),
            KeyCode::Char('u'),
            KeyCode::Char('U'),
            KeyCode::Char('L'),
        ] {
            press(&mut app, code);
        }
        assert_eq!(app.tab().screen, Screen::CallList);
        let _: &Path = app.open_dir.as_path();
    }

    fn strings(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    /// Opens the sample capture with SIP on 6060 while 6060 is configured.
    fn opened_on_6060(env: &Env) -> (App, DecodeSettings) {
        let mut app = env.app();
        let with_6060 = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(with_6060.clone()).unwrap();
        app.open_capture(&env.capture("call.pcap", 6060)).unwrap();
        (app, with_6060)
    }

    #[test]
    fn partly_hidden_link_survives_redecode() {
        let env = Env::new();
        let (mut app, with_6060) = opened_on_6060(&env);
        let group = strings(&["sip:a1@host", "dia:s1"]);
        app.link(&group);
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .record
                .borrow()
                .known_links
                .groups,
            vec![group.clone()]
        );
        assert_eq!(env.links_file(&app).groups, vec![group.clone()]);

        app.apply_settings(DecodeSettings::default()).unwrap();
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .record
                .borrow()
                .known_links
                .groups,
            vec![group.clone()]
        );
        assert_eq!(env.links_file(&app).groups, vec![group.clone()]);

        app.apply_settings(with_6060).unwrap();
        let rows = app.call_rows();
        assert_eq!(keys_of(rows)[..2], ["sip:a1@host", "dia:s1"]);
        assert_eq!(rows[0].call, rows[1].call);
        assert!(rows[0].linked);
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .record
                .borrow()
                .known_links
                .groups,
            vec![group.clone()]
        );
        assert_eq!(env.links_file(&app).groups, vec![group]);
    }

    #[test]
    fn link_and_unlink_with_hidden_partners() {
        let env = Env::new();
        let (mut app, with_6060) = opened_on_6060(&env);
        app.link(&strings(&["sip:a1@host", "dia:s1"]));
        app.apply_settings(DecodeSettings::default()).unwrap();

        app.link(&strings(&["dia:s1", "dia:s2"]));
        let merged = strings(&["sip:a1@host", "dia:s1", "dia:s2"]);
        assert_eq!(env.links_file(&app).groups, vec![merged]);
        app.apply_settings(with_6060.clone()).unwrap();
        let rows = app.call_rows();
        let calls: BTreeSet<usize> = rows
            .iter()
            .filter(|r| r.key != "sip:abc@host")
            .map(|r| r.call)
            .collect();
        assert_eq!(calls.len(), 1);

        app.apply_settings(DecodeSettings::default()).unwrap();
        app.unlink("dia:s1");
        app.unlink("dia:s2");
        assert!(app
            .tab()
            .session()
            .unwrap()
            .record
            .borrow()
            .known_links
            .groups
            .is_empty());
        assert!(env.links_file(&app).groups.is_empty());
        app.apply_settings(with_6060).unwrap();
        assert!(app.call_rows().iter().all(|r| !r.linked));
    }

    #[test]
    fn corrupt_links_file_is_moved_aside_and_open_succeeds() {
        let env = Env::new();
        let path = env.capture("call.pcap", 5060);
        let hash = capture_hash(&std::fs::read(&path).unwrap());
        let links = links_path(env.data.path(), &hash);
        std::fs::create_dir_all(links.parent().unwrap()).unwrap();
        std::fs::write(&links, b"{broken").unwrap();

        let mut app = env.app();
        app.open_capture(&path).unwrap();
        let status = app.status.clone().unwrap().text;
        assert!(status.contains(&links.display().to_string()), "{status}");
        let corrupt = links.with_extension("json.corrupt");
        assert_eq!(std::fs::read(&corrupt).unwrap(), b"{broken");
        assert!(app.call_rows().iter().all(|r| !r.linked));

        app.link(&strings(&["sip:a1@host", "sip:abc@host"]));
        assert_eq!(env.links_file(&app).groups.len(), 1);
        assert_eq!(std::fs::read(&corrupt).unwrap(), b"{broken");
    }

    #[test]
    fn corrupt_links_file_that_cannot_move_disables_saving() {
        let env = Env::new();
        let path = env.capture("call.pcap", 5060);
        let hash = capture_hash(&std::fs::read(&path).unwrap());
        let links = links_path(env.data.path(), &hash);
        let blocker = links.with_extension("json.corrupt");
        std::fs::create_dir_all(blocker.join("full")).unwrap();
        std::fs::write(&links, b"{broken").unwrap();

        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert!(app.status.clone().unwrap().text.contains("not be saved"));
        app.link(&strings(&["sip:a1@host", "sip:abc@host"]));
        assert!(app.call_rows()[0].linked);
        assert_eq!(std::fs::read(&links).unwrap(), b"{broken");
    }

    #[test]
    fn keys_on_flow_and_diff_do_not_rebuild_views() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        let built = (app.tab().views.rebuilds, app.tab().views.refilters);
        for code in [
            KeyCode::Down,
            KeyCode::Up,
            KeyCode::Char('t'),
            KeyCode::Right,
            KeyCode::Left,
            KeyCode::Char(' '),
            KeyCode::Down,
            KeyCode::Char(' '),
        ] {
            press(&mut app, code);
        }
        assert_eq!(app.tab().screen, Screen::Diff);
        for code in [
            KeyCode::Down,
            KeyCode::Char('z'),
            KeyCode::Char('d'),
            KeyCode::PageDown,
        ] {
            press(&mut app, code);
        }
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!((app.tab().views.rebuilds, app.tab().views.refilters), built);
    }

    #[test]
    fn link_unlink_and_filter_rebuild_views() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let rebuilds = app.tab().views.rebuilds;
        let refilters = app.tab().views.refilters;
        press(&mut app, KeyCode::Down);
        assert_eq!(
            app.tab().views.rebuilds,
            rebuilds,
            "moving does not rebuild"
        );
        link_sip_calls(&mut app);
        assert_eq!(app.tab().views.rebuilds, rebuilds + 1);
        assert!(app.call_rows()[0].linked);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Char('u'));
        assert_eq!(app.tab().views.rebuilds, rebuilds + 2);
        assert!(app.call_rows().iter().all(|r| !r.linked));
        let refilters_now = app.tab().views.refilters;
        assert!(refilters_now > refilters);
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('a'));
        assert_eq!(app.tab().views.refilters, refilters_now + 1);
        assert_eq!(app.tab().views.rebuilds, rebuilds + 2);
    }

    #[test]
    fn redecode_after_capture_changed_keeps_state_and_reports() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        link_sip_calls(&mut app);
        let rows_before = app.call_rows().to_vec();
        let hash = app.tab().session().unwrap().hash.clone();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0; 16]);
        std::fs::write(&path, bytes).unwrap();

        let with_6060 = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(with_6060.clone()).unwrap();
        let status = app.status.clone().unwrap().text;
        assert!(status.contains("changed on disk"), "{status}");
        assert_eq!(app.settings, with_6060);
        let session = app.tab().session().unwrap();
        assert_eq!(session.hash, hash);
        assert_eq!(session.stats.messages, 6);
        assert_eq!(app.call_rows(), rows_before.as_slice());
        assert_eq!(env.links_file(&app).groups.len(), 1);
        drop(session);

        std::fs::remove_file(&path).unwrap();
        let with_7070 = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 7070]),
            ..DecodeSettings::default()
        };
        app.apply_settings(with_7070).unwrap();
        assert!(app.status.clone().unwrap().text.contains("cannot read"));
        assert_eq!(app.call_rows(), rows_before.as_slice());
    }

    #[test]
    fn redecode_reads_the_unchanged_file_again() {
        let env = Env::new();
        let (mut app, _) = opened_on_6060(&env);
        assert_eq!(app.call_rows().len(), 4);
        app.apply_settings(DecodeSettings::default()).unwrap();
        assert_eq!(app.status, None);
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
    }

    #[test]
    fn reopening_a_capture_restores_its_links_without_leaking_state() {
        let env = Env::new();
        let first = env.capture("first.pcap", 5060);
        let second = env.capture("second.pcap", 6060);
        let mut app = env.app();
        app.open_capture(&first).unwrap();
        link_sip_calls(&mut app);
        let group = strings(&["sip:a1@host", "sip:abc@host"]);
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .record
                .borrow()
                .known_links
                .groups,
            vec![group.clone()]
        );

        app.open_capture(&second).unwrap();
        assert!(app
            .tab()
            .session()
            .unwrap()
            .record
            .borrow()
            .known_links
            .groups
            .is_empty());
        assert_eq!(keys_of(app.call_rows()), vec!["dia:s1", "dia:s2"]);
        assert!(app.call_rows().iter().all(|r| !r.linked));
        // Leave picks, filter, flow, diff and mark on the second capture.
        press(&mut app, KeyCode::Char(' '));
        app.set_filter("dia");
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Diff);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Flow);
        assert!(app.mark_a.is_some());
        assert!(app.tab().flow.is_some() && app.tab().diff_pair.is_some());
        assert!(!app.tab().picked_calls.is_empty() && !app.filter().is_empty());

        app.open_capture(&first).unwrap();
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(
            app.tab()
                .session()
                .unwrap()
                .record
                .borrow()
                .known_links
                .groups,
            vec![group.clone()]
        );
        let rows = app.call_rows();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].call, rows[1].call);
        assert!(rows[0].linked && rows[1].linked);
        assert!(app.filter().is_empty());
        assert!(app.tab().picked_calls.is_empty());
        assert_eq!(app.tab().list_cursor, 0);
        assert_eq!(app.mark_a, None);
        assert_eq!(app.tab().flow, None);
        assert!(app.tab().diff_rows.is_empty());
        assert_eq!(app.tab().diff_pair, None);
        assert_eq!(app.popup, Popup::None);
        assert!(app.link_plan.is_none());
        assert_eq!(env.links_file(&app).groups, vec![group]);
    }

    #[test]
    fn cursors_are_clamped_after_every_key() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.tab_mut().list_cursor = 99;
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(app.tab().list_cursor, 3);
        app.set_filter("abc");
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(app.tab().list_cursor, 0);
        app.set_filter("");
        press(&mut app, KeyCode::Enter);
        app.tab_mut().flow_cursor = 50;
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(app.tab().flow_cursor, 1);
        app.settings_form.entry = 7;
        app.popup = Popup::Settings(SettingsPage::SipPorts);
        press(&mut app, KeyCode::Char('z'));
        assert_eq!(app.settings_form.entry, 0);
    }
    #[test]
    fn question_mark_opens_and_closes_keys() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.popup, Popup::Keys);
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.popup, Popup::None);
        press(&mut app, KeyCode::Char('?'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn question_mark_is_a_filter_character_while_typing() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.filter(), "?");
    }

    #[test]
    fn keys_popup_opens_scrolled_to_the_top() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.keys_scroll = 5;
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.keys_scroll, 0);
    }

    #[test]
    fn naming_from_the_flow_keeps_the_mark_cursor_and_scroll() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        press(&mut app, KeyCode::Char(' '));
        let marked = app.mark_a;
        assert!(marked.is_some());
        press(&mut app, KeyCode::Down);
        app.tab_mut().flow_scroll = 3;
        name_server(&mut app, false, "UE");
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.mark_a, marked);
        assert_eq!(app.tab().flow_cursor, 1);
        assert_eq!(app.tab().flow_scroll, 3);
        assert!(lane_names(&app).contains(&"UE".to_string()));
    }

    #[test]
    fn naming_from_settings_keeps_the_call_list_cursor_and_picks() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let first = app.call_rows()[0].key.clone();
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().list_cursor, 1);
        open_settings_page(&mut app, 2);
        add_entry(&mut app, "10.0.0.1=UE");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().list_cursor, 1);
        assert!(app.is_picked(row(&app, &first)));
        assert!(app.call_rows().iter().any(|r| r.source.contains("UE")));
    }

    #[test]
    fn naming_does_not_read_the_capture_again() {
        let env = Env::new();
        let mut app = ephemeral_flow(&env);
        let path = app.tab().session().unwrap().paths[0].clone();
        std::fs::remove_file(&path).unwrap();
        name_server(&mut app, false, "UE");
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.status, None);
        assert_eq!(lane_names(&app)[0], "UE");
    }

    #[test]
    fn port_change_still_reads_the_capture_again() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        std::fs::remove_file(&path).unwrap();
        let mut s = app.settings.clone();
        s.sip_ports.insert(6060);
        app.apply_settings(s).unwrap();
        let status = app.status.clone().unwrap();
        assert!(status.text.contains("cannot read"), "{status:?}");
        assert_eq!(status.kind, StatusKind::Error);
    }

    #[test]
    fn names_only_change_after_failed_redecode_still_redecodes() {
        let env = Env::new();
        let mut app = env.app();
        let mut both = app.settings.clone();
        both.sip_ports.insert(6060);
        app.apply_settings(both.clone()).unwrap();
        let path = env.capture("call.pcap", 6060);
        app.open_capture(&path).unwrap();
        let before = app.call_rows().len();
        std::fs::remove_file(&path).unwrap();
        let mut only_5060 = both;
        only_5060.sip_ports.remove(&6060);
        app.apply_settings(only_5060.clone()).unwrap();
        assert_eq!(app.call_rows().len(), before);
        env.capture("call.pcap", 6060);
        let mut named = only_5060.clone();
        named.hosts.insert("10.0.0.1".parse().unwrap(), "UE".into());
        app.apply_settings(named).unwrap();
        let mut fresh = env.app();
        fresh.apply_settings(only_5060).unwrap();
        fresh.open_capture(&path).unwrap();
        assert_ne!(fresh.call_rows().len(), before);
        assert_eq!(keys_of(app.call_rows()), keys_of(fresh.call_rows()));
    }

    #[test]
    fn instructions_are_info_and_failures_are_errors() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Info);
        let not_capture = env.caps.path().join("notes.pcap");
        std::fs::write(&not_capture, b"x").unwrap();
        let mut other = env.starting_app();
        type_str(&mut other, "notes");
        press(&mut other, KeyCode::Enter);
        assert_eq!(other.status.as_ref().unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn added_error_keeps_the_settings_status() {
        let env = Env::new();
        std::fs::write(env.data.path().join(SETTINGS_FILE), b"{not json").unwrap();
        let mut app = env.app();
        let loaded = app.status.clone().unwrap();
        assert!(loaded.text.starts_with("settings not loaded"), "{loaded:?}");
        assert_eq!(loaded.kind, StatusKind::Error);
        app.add_error("could not copy sipflow settings: denied".to_string());
        let status = app.status.clone().unwrap();
        assert_eq!(
            status.text,
            format!(
                "{} \u{b7} could not copy sipflow settings: denied",
                loaded.text
            )
        );
        assert_eq!(status.kind, StatusKind::Error);
        let mut fresh = Env::new().app();
        fresh.add_error("only".to_string());
        assert_eq!(fresh.status.unwrap().text, "only");
    }

    /// The opened capture with its first two keys linked, in the Flow.
    fn linked_flow(env: &Env) -> App {
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        app
    }

    fn color_cursor(app: &App) -> usize {
        app.leg_color_form.as_ref().unwrap().cursor
    }

    #[test]
    fn c_opens_leg_color_popup_on_the_flow_cursor_key() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        let key = app.tab().flow.as_ref().unwrap().rows[0].key.clone();
        press(&mut app, KeyCode::Char('C'));
        assert_eq!(app.popup, Popup::LegColor);
        let form = app.leg_color_form.as_ref().unwrap();
        assert_eq!(form.key, key);
        assert_eq!(form.leg, 0);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.leg_color_form.is_none());
    }

    #[test]
    fn leg_color_arrows_move_in_a_6x2_grid_and_stop_at_edges() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        press(&mut app, KeyCode::Char('C'));
        let start = color_cursor(&app);
        assert_eq!(start, 0);
        press(&mut app, KeyCode::Left);
        press(&mut app, KeyCode::Up);
        assert_eq!(color_cursor(&app), 0);
        for _ in 0..9 {
            press(&mut app, KeyCode::Right);
        }
        assert_eq!(color_cursor(&app), 5);
        press(&mut app, KeyCode::Down);
        assert_eq!(color_cursor(&app), 11);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Right);
        assert_eq!(color_cursor(&app), 11);
        press(&mut app, KeyCode::Left);
        assert_eq!(color_cursor(&app), 10);
        press(&mut app, KeyCode::Up);
        assert_eq!(color_cursor(&app), 4);
    }

    #[test]
    fn leg_color_enter_saves_the_color_and_the_links_file() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        let key = app.tab().flow.as_ref().unwrap().rows[0].key.clone();
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let store = &app.tab().session().unwrap().store;
        assert_eq!(store.color(&key), Some(110));
        assert_eq!(env.links_file(&app).colors.get(&key), Some(&110));
    }

    #[test]
    fn leg_color_r_resets_to_the_palette() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        let key = app.tab().flow.as_ref().unwrap().rows[0].key.clone();
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().session().unwrap().store.color(&key), Some(175));
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().session().unwrap().store.color(&key), None);
        assert!(env.links_file(&app).colors.is_empty());
    }

    #[test]
    fn leg_color_starts_on_the_stored_color() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        press(&mut app, KeyCode::Char('C'));
        for _ in 0..3 {
            press(&mut app, KeyCode::Right);
        }
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('C'));
        assert_eq!(color_cursor(&app), 3);
        assert_eq!(app.leg_color_form.as_ref().unwrap().current, 150);
    }

    #[test]
    fn leg_color_on_the_call_list_saves_for_the_cursor_key() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Down);
        let key = app.call_rows()[1].key.clone();
        press(&mut app, KeyCode::Char('C'));
        assert_eq!(app.popup, Popup::LegColor);
        assert_eq!(app.leg_color_form.as_ref().unwrap().leg, 1);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().session().unwrap().store.color(&key), Some(109));
    }

    #[test]
    fn leg_color_refreshes_the_views_and_the_open_flow() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        let key = app.call_rows()[0].key.clone();
        let before = app.tab().views.rebuilds;
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);
        assert!(app.tab().views.rebuilds > before);
        assert_eq!(app.call_rows()[0].key, key);
        press(&mut app, KeyCode::Enter);
        let session = app.tab().session().unwrap();
        let flow = app.tab().flow.as_ref().unwrap();
        let row = flow.rows.iter().find(|r| r.key == key).unwrap();
        assert_eq!(
            crate::ui::flow::row_leg_color_for_test(row, &session.store),
            ratatui::style::Color::Indexed(175)
        );
        drop(session);
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Char('r'));
        let store = &app.tab().session().unwrap().store;
        assert_eq!(store.color(&key), None);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn leg_color_applies_in_memory_when_links_cannot_be_saved() {
        let env = Env::new();
        let path = env.capture("call.pcap", 5060);
        let hash = capture_hash(&std::fs::read(&path).unwrap());
        let links = links_path(env.data.path(), &hash);
        let blocker = links.with_extension("json.corrupt");
        std::fs::create_dir_all(blocker.join("full")).unwrap();
        std::fs::write(&links, b"{broken").unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        let key = app.call_rows()[0].key.clone();
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().session().unwrap().store.color(&key), Some(175));
        assert_eq!(std::fs::read(&links).unwrap(), b"{broken");
    }

    #[test]
    fn leg_color_survives_redecode_and_reload() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        let key = app.tab().flow.as_ref().unwrap().rows[0].key.clone();
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        app.apply_settings(DecodeSettings::default()).unwrap();
        assert_eq!(app.tab().session().unwrap().store.color(&key), Some(174));
        let (reloaded, _) = env.opened(5060);
        assert_eq!(
            reloaded.tab().session().unwrap().store.color(&key),
            Some(174)
        );
    }

    /// Moves the Call List cursor onto the row of `key`.
    fn cursor_on(app: &mut App, key: &str) {
        app.tab_mut().list_cursor = app.call_rows().iter().position(|r| r.key == key).unwrap();
    }

    /// Picks the call of each key's row with space.
    fn pick(app: &mut App, keys: &[&str]) {
        for key in keys {
            cursor_on(app, key);
            press(app, KeyCode::Char(' '));
        }
    }

    fn picked_keys(app: &App) -> Vec<&str> {
        app.call_rows()
            .iter()
            .filter(|r| app.is_picked(r))
            .map(|r| r.key.as_str())
            .collect()
    }

    fn same_call(app: &App, a: &str, b: &str) -> bool {
        row(app, a).call == row(app, b).call
    }

    #[test]
    fn space_picks_every_key_of_a_linked_call() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        cursor_on(&mut app, "dia:s2");
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(
            app.tab().picked_calls,
            BTreeSet::from(["sip:c1@host".to_string()])
        );
        assert_eq!(picked_keys(&app), vec!["sip:c1@host", "dia:s2"]);
        assert_eq!(app.call_rows()[app.tab().list_cursor].key, "sip:d1@host");
        cursor_on(&mut app, "sip:c1@host");
        press(&mut app, KeyCode::Char(' '));
        assert!(app.tab().picked_calls.is_empty());
    }

    #[test]
    fn upper_l_with_picks_links_the_picked_calls() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:a1@host", "sip:b1@host"]);
        cursor_on(&mut app, "dia:s1");
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::None);
        assert!(same_call(&app, "sip:a1@host", "sip:b1@host"));
        assert!(!same_call(&app, "sip:a1@host", "dia:s1"));
        assert!(app.tab().picked_calls.is_empty());
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Info);
        assert!(env
            .links_file(&app)
            .groups
            .contains(&strings(&["sip:a1@host", "sip:b1@host"])));
    }

    #[test]
    fn upper_l_without_picks_links_the_cursor_cluster() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        cursor_on(&mut app, "sip:b1@host");
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::None);
        assert!(same_call(&app, "sip:a1@host", "sip:b1@host"));
        assert_eq!(app.call_rows()[app.tab().list_cursor].key, "sip:b1@host");
    }

    #[test]
    fn upper_l_on_a_lone_call_without_picks_explains() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        cursor_on(&mut app, "dia:s1");
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Info);
        assert!(!row(&app, "dia:s1").linked);
    }

    #[test]
    fn upper_l_with_one_pick_explains() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:a1@host"]);
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Info);
        assert!(!row(&app, "sip:a1@host").linked);
        assert_eq!(app.tab().picked_calls.len(), 1);
    }

    #[test]
    fn calls_sharing_no_id_ask_first_and_esc_cancels() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["dia:s1", "sip:d1@host"]);
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::ConfirmLink);
        assert!(!same_call(&app, "dia:s1", "sip:d1@host"));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.link_plan.is_none());
        assert!(!same_call(&app, "dia:s1", "sip:d1@host"));
        assert_eq!(app.tab().picked_calls.len(), 2);
    }

    #[test]
    fn calls_sharing_no_id_link_on_y() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["dia:s1", "sip:d1@host"]);
        press(&mut app, KeyCode::Char('L'));
        let plan = app.link_plan.clone().unwrap();
        assert_eq!(
            plan.keys,
            strings(&["dia:s1", "sip:d1@host", "sip:e1@host"])
        );
        assert_eq!(
            plan.calls,
            vec![
                strings(&["dia:s1"]),
                strings(&["sip:d1@host", "sip:e1@host"])
            ]
        );
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.popup, Popup::None);
        assert!(same_call(&app, "dia:s1", "sip:d1@host"));
        assert!(same_call(&app, "dia:s1", "sip:e1@host"));
        assert!(app.tab().picked_calls.is_empty());
        assert_eq!(row(&app, "dia:s1").shares, Shares::Manual);
    }

    #[test]
    fn only_calls_tied_by_shared_ids_skip_the_confirmation() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        // a1 and b1 share an icid; the c1 call shares none with either.
        pick(&mut app, &["sip:a1@host", "sip:b1@host", "sip:c1@host"]);
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::ConfirmLink);
        press(&mut app, KeyCode::Esc);
        cursor_on(&mut app, "sip:c1@host");
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::None);
        assert!(same_call(&app, "sip:a1@host", "sip:b1@host"));
    }

    #[test]
    fn u_on_a_two_key_call_removes_the_group() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        cursor_on(&mut app, "dia:s2");
        press(&mut app, KeyCode::Char('u'));
        assert!(!row(&app, "dia:s2").linked && !row(&app, "sip:c1@host").linked);
        assert_eq!(
            env.links_file(&app).groups,
            vec![strings(&["sip:d1@host", "sip:e1@host"])]
        );
    }

    #[test]
    fn upper_u_splits_a_three_key_call() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        app.link(&strings(&["sip:d1@host", "dia:s1"]));
        assert!(same_call(&app, "dia:s1", "sip:e1@host"));
        cursor_on(&mut app, "sip:e1@host");
        let rebuilds = app.tab().views.rebuilds;
        press(&mut app, KeyCode::Char('U'));
        assert_eq!(app.tab().views.rebuilds, rebuilds + 1);
        for key in ["dia:s1", "sip:d1@host", "sip:e1@host"] {
            assert!(!row(&app, key).linked, "{key}");
        }
        assert_eq!(
            env.links_file(&app).groups,
            vec![strings(&["sip:c1@host", "dia:s2"])]
        );
        assert_eq!(app.call_rows()[app.tab().list_cursor].key, "sip:e1@host");
    }

    #[test]
    fn picks_survive_a_rebuild() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["dia:s1", "dia:s2"]);
        app.link(&strings(&["sip:a1@host", "sip:b1@host"]));
        assert_eq!(picked_keys(&app), vec!["dia:s1", "sip:c1@host", "dia:s2"]);
        // Linking an earlier key in front of a picked call keeps the pick.
        app.link(&strings(&["sip:b1@host", "sip:c1@host"]));
        assert_eq!(
            picked_keys(&app),
            vec![
                "sip:a1@host",
                "sip:b1@host",
                "sip:c1@host",
                "dia:s2",
                "dia:s1"
            ]
        );
        app.set_filter("s2");
        assert_eq!(picked_keys(&app), vec!["dia:s2"]);
    }

    #[test]
    fn lower_l_no_longer_links() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:a1@host", "sip:b1@host"]);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.popup, Popup::None);
        assert!(!same_call(&app, "sip:a1@host", "sip:b1@host"));
        assert_eq!(app.tab().picked_calls.len(), 2);
    }

    #[test]
    fn a_failed_save_keeps_its_error_after_linking() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        let path = links_path(env.data.path(), &app.tab().session().unwrap().hash);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("blocked")).unwrap();
        pick(&mut app, &["sip:a1@host", "sip:b1@host"]);
        press(&mut app, KeyCode::Char('L'));
        assert!(same_call(&app, "sip:a1@host", "sip:b1@host"));
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("cannot save links"), "{status:?}");
    }

    #[test]
    fn u_on_the_first_key_of_a_picked_call_keeps_the_rest_picked() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:c1@host"]);
        cursor_on(&mut app, "sip:c1@host");
        press(&mut app, KeyCode::Char('u'));
        assert_eq!(picked_keys(&app), vec!["dia:s2"]);

        let mut app = cluster_app(&Env::new());
        pick(&mut app, &["sip:c1@host"]);
        cursor_on(&mut app, "dia:s2");
        press(&mut app, KeyCode::Char('u'));
        assert_eq!(picked_keys(&app), vec!["sip:c1@host"]);
    }

    #[test]
    fn upper_u_unpicks_the_split_call() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:d1@host", "sip:c1@host"]);
        cursor_on(&mut app, "sip:e1@host");
        press(&mut app, KeyCode::Char('U'));
        assert_eq!(picked_keys(&app), vec!["sip:c1@host", "dia:s2"]);
    }

    #[test]
    fn upper_u_on_a_single_key_call_does_nothing() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        let path = links_path(env.data.path(), &app.tab().session().unwrap().hash);
        std::fs::remove_file(&path).unwrap();
        cursor_on(&mut app, "dia:s1");
        let rebuilds = app.tab().views.rebuilds;
        press(&mut app, KeyCode::Char('U'));
        assert_eq!(app.tab().views.rebuilds, rebuilds);
        assert!(!path.exists());
    }

    #[test]
    fn an_id_shared_by_many_keys_still_ties_calls_together() {
        let env = Env::new();
        let count = u8::try_from(crate::calls::MAX_SUGGESTION_GROUP + 2).unwrap();
        let packets: Vec<_> = (1..=count)
            .map(|n| {
                let text = sip(
                    "INVITE sip:b@x SIP/2.0",
                    &format!("w{n}"),
                    "sip:a@x",
                    "sip:b@x",
                    "icWide",
                );
                let from = format!("10.0.0.{n}:5060");
                (f64::from(n), udp_v4(&from, "10.0.0.99:5060", &text))
            })
            .collect();
        let path = env.caps.path().join("wide.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        pick(&mut app, &["sip:w1", "sip:w2"]);
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.popup, Popup::None);
        assert!(same_call(&app, "sip:w1", "sip:w2"));
    }

    /// A SIP message with its own CSeq method, sent from `from` to `to`.
    fn sip_with_cseq(start: &str, call_id: &str, method: &str) -> Vec<u8> {
        format!(
            "{start}\r\nFrom: <sip:alice@a.example.com>;tag=1\r\nTo: <sip:bob@b.example.com>\r\n\
             Call-ID: {call_id}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// A REGISTER call (REGISTER, 100, 200), an OPTIONS-only call and an
    /// INVITE call; message ids 0 to 6 in time order.
    fn filter_capture(env: &Env) -> PathBuf {
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let req = |ts: f64, start: &str, id: &str, method: &str| {
            (ts, udp_v4(ue, proxy, &sip_with_cseq(start, id, method)))
        };
        let resp = |ts: f64, start: &str, id: &str, method: &str| {
            (ts, udp_v4(proxy, ue, &sip_with_cseq(start, id, method)))
        };
        let packets = vec![
            req(
                1.0,
                "REGISTER sip:a.example.com SIP/2.0",
                "r1@h",
                "REGISTER",
            ),
            resp(1.1, "SIP/2.0 100 Trying", "r1@h", "REGISTER"),
            resp(1.2, "SIP/2.0 200 OK", "r1@h", "REGISTER"),
            req(2.0, "OPTIONS sip:a.example.com SIP/2.0", "o1@h", "OPTIONS"),
            resp(2.1, "SIP/2.0 200 OK", "o1@h", "OPTIONS"),
            req(
                3.0,
                "INVITE sip:bob@b.example.com SIP/2.0",
                "i1@h",
                "INVITE",
            ),
            resp(3.1, "SIP/2.0 200 OK", "i1@h", "INVITE"),
        ];
        let path = env.caps.path().join("filter.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        path
    }

    fn filter_app(env: &Env) -> App {
        let mut app = env.app();
        app.open_capture(&filter_capture(env)).unwrap();
        app
    }

    fn hiding(configure: impl FnOnce(&mut crate::filter::MessageFilter)) -> DecodeSettings {
        let mut s = DecodeSettings::default();
        configure(&mut s.messages);
        s
    }

    fn hide_method(method: &str) -> DecodeSettings {
        hiding(|f| {
            f.hidden_methods.insert(method.to_string());
        })
    }

    fn hide_trying() -> DecodeSettings {
        hiding(|f| {
            f.hidden_responses.insert(("REGISTER".to_string(), 100));
        })
    }

    fn flow_ids(app: &App) -> Vec<usize> {
        app.tab()
            .flow
            .as_ref()
            .unwrap()
            .rows
            .iter()
            .map(|r| r.message_id)
            .collect()
    }

    #[test]
    fn a_call_of_hidden_messages_leaves_the_call_list() {
        let env = Env::new();
        let mut app = filter_app(&env);
        assert_eq!(
            keys_of(app.call_rows()),
            vec!["sip:r1@h", "sip:o1@h", "sip:i1@h"]
        );
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        assert_eq!(keys_of(app.call_rows()), vec!["sip:r1@h", "sip:i1@h"]);
        let idxs: Vec<usize> = app.call_rows().iter().map(|r| r.idx).collect();
        assert_eq!(idxs, vec![0, 1]);
    }

    #[test]
    fn rows_count_only_shown_messages() {
        let env = Env::new();
        let mut app = filter_app(&env);
        assert_eq!(row(&app, "sip:r1@h").msgs, 3);
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(row(&app, "sip:r1@h").msgs, 2);
        assert_eq!(row(&app, "sip:r1@h").state, "200 OK");
    }

    #[test]
    fn flow_skips_hidden_messages() {
        let env = Env::new();
        let mut app = filter_app(&env);
        app.apply_settings(hide_trying()).unwrap();
        press(&mut app, KeyCode::Enter);
        assert_eq!(flow_ids(&app), vec![0, 2]);
    }

    #[test]
    fn filter_change_in_the_flow_moves_the_cursor_to_the_nearest_earlier_row() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.tab().flow_cursor, 1);
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(flow_ids(&app), vec![0, 2]);
        assert_eq!(app.tab().flow_cursor, 0);
    }

    #[test]
    fn filter_change_keeps_the_cursor_on_a_message_that_is_still_shown() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::End);
        assert_eq!(app.tab().flow_cursor, 2);
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(app.tab().flow_cursor, 1);
        assert_eq!(app.tab().flow.as_ref().unwrap().rows[1].message_id, 2);
    }

    #[test]
    fn settled_cursor_prefers_same_then_earlier_then_first() {
        assert_eq!(settled_cursor(&[4, 5, 6], 1, &[4, 5, 6]), 1);
        assert_eq!(settled_cursor(&[4, 5, 6], 2, &[4, 6]), 1);
        assert_eq!(settled_cursor(&[4, 5, 6], 1, &[4, 6]), 0);
        assert_eq!(settled_cursor(&[4, 5, 6], 0, &[6]), 0);
        assert_eq!(settled_cursor(&[4, 5, 6], 2, &[]), 0);
    }

    #[test]
    fn filter_change_keeps_the_mark() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.mark_a.map(|m| m.message), Some(0));
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(app.mark_a.map(|m| m.message), Some(0));
    }

    #[test]
    fn open_flow_of_a_vanished_call_returns_to_the_call_list() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        app.apply_settings(hide_method("REGISTER")).unwrap();
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().flow, None);
        let status = app.status.clone().unwrap();
        assert_eq!(status.text, "all messages of this call are hidden");
        assert_eq!(status.kind, StatusKind::Info);
    }

    #[test]
    fn filter_change_does_not_read_the_capture_again() {
        let env = Env::new();
        let mut app = filter_app(&env);
        std::fs::remove_file(env.caps.path().join("filter.pcap")).unwrap();
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        assert_eq!(app.status, None);
        assert_eq!(keys_of(app.call_rows()), vec!["sip:r1@h", "sip:i1@h"]);
        app.apply_settings(DecodeSettings::default()).unwrap();
        assert_eq!(app.call_rows().len(), 3);
    }

    const B2B_RULES: &str = r#"{"rules":[{"name":"b2b","match":"^B2B\\.[01]-(?P<id>[A-Z2-7]{16})-[a-z2-7]+$","derive":{"parts":["call_id","from_tag"],"separator":"\u0000","hash":"sha256","bytes":10,"encoding":"base32"}}]}"#;

    /// An INVITE with the given Call-ID and From tag.
    fn invite_with_tag(call_id: &str, tag: &str) -> Vec<u8> {
        format!(
            "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag={tag}\r\n\
             To: <sip:bob@b.example.com>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// An app with the `b2b` rules and a capture of two INVITEs, one whose
    /// Call-ID carries the id the other derives.
    fn b2b_app(env: &Env) -> App {
        std::fs::write(env.data.path().join(RULES_FILE), B2B_RULES).unwrap();
        let (ue, proxy) = ("10.0.0.1:5060", "10.0.0.2:5060");
        let packets = vec![
            (1.0, udp_v4(ue, proxy, &invite_with_tag("abc@ue", "x1"))),
            (
                2.0,
                udp_v4(
                    ue,
                    proxy,
                    &invite_with_tag("B2B.0-3HT3JQ35S5HFOG4D-leguidaa", "leguidaa"),
                ),
            ),
        ];
        let path = env.caps.path().join("b2b.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app
    }

    /// Asserts the one cluster of two calls tied by the `b2b` rule.
    fn assert_b2b_cluster(app: &App) {
        assert_eq!(app.clusters().len(), 1);
        assert_eq!(app.clusters()[0].calls.len(), 2);
        assert!(
            app.clusters()[0]
                .reasons
                .values()
                .any(|r| r == "b2b:3HT3JQ35S5HFOG4D"),
            "{:?}",
            app.clusters()[0].reasons
        );
    }

    #[test]
    fn rules_link_b2bua_legs_in_one_cluster() {
        let env = Env::new();
        let app = b2b_app(&env);
        assert_b2b_cluster(&app);
        assert_eq!(app.status, None);
    }

    #[test]
    fn rule_tied_calls_link_with_l_without_confirm() {
        let env = Env::new();
        let mut app = b2b_app(&env);
        link_sip_calls(&mut app);
        assert_ne!(app.popup, Popup::ConfirmLink);
        let rows = app.call_rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].call, rows[1].call);
        assert!(rows[0].linked && rows[1].linked);
    }

    #[test]
    fn redecode_keeps_rule_clusters() {
        let env = Env::new();
        let mut app = b2b_app(&env);
        let mut settings = app.settings.clone();
        settings.sip_ports.insert(6060);
        app.apply_settings(settings).unwrap();
        let session = app.tab().session_ref().unwrap();
        assert_eq!(session.borrow().redecodes, 1);
        assert_b2b_cluster(&app);
    }

    #[test]
    fn bad_rules_file_is_reported_and_settings_still_load() {
        let env = Env::new();
        std::fs::write(
            env.data.path().join(SETTINGS_FILE),
            br#"{"sip_ports":[5070]}"#,
        )
        .unwrap();
        let bad = B2B_RULES.replace(r"^B2B\\.[01]-(?P<id>[A-Z2-7]{16})-[a-z2-7]+$", "(");
        std::fs::write(env.data.path().join(RULES_FILE), bad).unwrap();
        let app = env.starting_app();
        assert!(app.settings.sip_ports.contains(&5070));
        let status = app.status.unwrap();
        assert!(
            status
                .text
                .starts_with("call-id rules not loaded: rule b2b: match is not a valid regex: "),
            "{status:?}"
        );
        assert_eq!(status.kind, StatusKind::Error);
    }

    #[test]
    fn settings_and_rules_errors_both_show() {
        let env = Env::new();
        std::fs::write(env.data.path().join(SETTINGS_FILE), b"{not json").unwrap();
        std::fs::write(env.data.path().join(RULES_FILE), b"{not json").unwrap();
        let status = env.starting_app().status.unwrap();
        assert!(
            status
                .text
                .starts_with("settings not loaded, using defaults: "),
            "{status:?}"
        );
        assert!(
            status
                .text
                .contains("; call-id rules not loaded: invalid JSON: "),
            "{status:?}"
        );
        assert_eq!(status.kind, StatusKind::Error);
    }

    #[test]
    fn rules_file_is_left_untouched() {
        let env = Env::new();
        let rules = env.data.path().join(RULES_FILE);
        std::fs::write(&rules, B2B_RULES).unwrap();
        let mut app = env.app();
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        assert!(env.data.path().join(SETTINGS_FILE).exists());
        assert_eq!(std::fs::read_to_string(&rules).unwrap(), B2B_RULES);
    }

    #[test]
    fn filter_change_is_saved() {
        let env = Env::new();
        let mut app = filter_app(&env);
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        let saved = DecodeSettings::load(&env.data.path().join(SETTINGS_FILE)).unwrap();
        assert!(saved.messages.hidden_methods.contains("OPTIONS"));
    }

    #[test]
    fn hidden_messages_are_counted_of_all_decoded() {
        let env = Env::new();
        let mut app = filter_app(&env);
        assert_eq!(app.hidden_messages(), (0, 7));
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        assert_eq!(app.hidden_messages(), (2, 7));
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(app.hidden_messages(), (1, 7));
    }

    /// One call crossing four hosts: 10.0.0.1 to .2 to .3 to .4 and back.
    fn chain_app(env: &Env) -> App {
        let hop = |ts: f64, from: &str, to: &str| {
            let text = sip_with_cseq("OPTIONS sip:a.example.com SIP/2.0", "c1@h", "OPTIONS");
            (ts, udp_v4(from, to, &text))
        };
        let packets = vec![
            hop(1.0, "10.0.0.1:5060", "10.0.0.2:5060"),
            hop(2.0, "10.0.0.2:5060", "10.0.0.3:5060"),
            hop(3.0, "10.0.0.3:5060", "10.0.0.4:5060"),
            hop(4.0, "10.0.0.4:5060", "10.0.0.3:5060"),
        ];
        let path = env.caps.path().join("chain.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app
    }

    fn components(names: &[&str], mode: Mode, others: Others) -> ComponentFilter {
        ComponentFilter {
            checked: names.iter().map(|n| n.to_string()).collect(),
            mode,
            others,
        }
    }

    #[test]
    fn touching_keeps_messages_of_a_checked_lane() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.3"], Mode::Touching, Others::Keep));
        let ids: Vec<_> = app
            .build_flow(0)
            .rows
            .iter()
            .map(|r| r.message_id)
            .collect();
        assert_eq!(ids, vec![1, 2, 3]);
    }

    #[test]
    fn between_keeps_messages_among_checked_lanes() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(
            &["10.0.0.2", "10.0.0.3"],
            Mode::Between,
            Others::Keep,
        ));
        let flow = app.build_flow(0);
        assert_eq!(
            flow.rows.iter().map(|r| r.message_id).collect::<Vec<_>>(),
            vec![1]
        );
    }

    #[test]
    fn fold_collapses_unchecked_lanes_into_other_placed_last() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Fold));
        let flow = app.build_flow(0);
        let names: Vec<_> = flow.lanes.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["10.0.0.2", "other"]);
        assert!(flow.rows.iter().all(|r| r.from < 2 && r.to < 2));
        assert_eq!(flow.rows[0].from, 1);
        assert_eq!(flow.rows[0].to, 0);
    }

    #[test]
    fn keep_leaves_unchecked_lanes_as_they_are() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Keep));
        let flow = app.build_flow(0);
        let names: Vec<_> = flow.lanes.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    }

    #[test]
    fn an_empty_component_set_shows_everything() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(ComponentFilter::default());
        let flow = app.build_flow(0);
        assert_eq!(flow.rows.len(), 4);
        assert_eq!(flow.lanes.len(), 4);
    }

    #[test]
    fn set_components_rebuilds_the_open_flow() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(&["10.0.0.4"], Mode::Touching, Others::Keep));
        assert_eq!(flow_ids(&app), vec![2, 3]);
    }

    #[test]
    fn opening_another_capture_resets_the_components() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.4"], Mode::Between, Others::Keep));
        app.open_capture(&filter_capture(&env)).unwrap();
        assert_eq!(app.tab().components, ComponentFilter::default());
    }

    #[test]
    fn a_host_aliased_other_stays_apart_from_the_folded_lane() {
        let env = Env::new();
        let mut app = chain_app(&env);
        let mut s = DecodeSettings::default();
        s.aliases
            .insert("10.0.0.3:5060".parse().unwrap(), "other".into());
        app.apply_settings(s).unwrap();
        let counts = |app: &App| {
            let flow = app.build_flow(0);
            assert!(flow.lanes.last().unwrap().folded);
            let folded = flow.lanes.iter().filter(|l| l.folded).count();
            let named = flow.lanes.iter().filter(|l| l.name == "other").count();
            (folded, named)
        };
        app.set_components(components(&["other"], Mode::Touching, Others::Fold));
        assert_eq!(counts(&app), (1, 2));
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Fold));
        assert_eq!(counts(&app), (1, 1));
    }

    #[test]
    fn toggling_lanes_per_port_clears_the_components_filter() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Keep));
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(app.tab().components, ComponentFilter::default());
        assert_eq!(app.tab().flow.as_ref().unwrap().rows.len(), 4);
        let status = app.status.clone().unwrap();
        assert_eq!(status.text, "components filter cleared (lanes changed)");
        assert_eq!(status.kind, StatusKind::Info);
    }

    fn set_lane_order(app: &mut App, order: &[&str]) {
        let mut s = app.settings.clone();
        s.lane_order = order.iter().map(|n| n.to_string()).collect();
        app.apply_settings(s).unwrap();
    }

    fn shift(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::SHIFT));
    }

    fn popup_lanes(app: &App) -> Vec<&str> {
        let form = app.lanes_form.as_ref().unwrap();
        form.rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn listed_lanes_come_first_in_the_saved_order() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["10.0.0.3", "10.0.0.1"]);
        let flow = app.build_flow(0);
        let names: Vec<_> = flow.lanes.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["10.0.0.3", "10.0.0.1", "10.0.0.2", "10.0.0.4"]);
    }

    #[test]
    fn row_indexes_follow_the_reordered_lanes() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["10.0.0.3", "10.0.0.1"]);
        let flow = app.build_flow(0);
        let ends = |row: &FlowRow| {
            (
                flow.lanes[row.from].name.clone(),
                flow.lanes[row.to].name.clone(),
            )
        };
        assert_eq!(ends(&flow.rows[0]), ("10.0.0.1".into(), "10.0.0.2".into()));
        assert_eq!(ends(&flow.rows[2]), ("10.0.0.3".into(), "10.0.0.4".into()));
        assert_eq!((flow.rows[0].from, flow.rows[0].to), (1, 2));
    }

    #[test]
    fn the_folded_lane_stays_last_even_when_listed() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Fold));
        set_lane_order(&mut app, &["other", "10.0.0.2"]);
        let flow = app.build_flow(0);
        let names: Vec<_> = flow.lanes.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["10.0.0.2", "other"]);
        assert!(flow.lanes.last().unwrap().folded);
        assert!(flow.rows.iter().all(|r| r.from < 2 && r.to < 2));
    }

    #[test]
    fn names_not_in_the_flow_are_ignored() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["nowhere", "10.0.0.4"]);
        let names = flow_lane_names(&app.build_flow(0));
        assert_eq!(names, vec!["10.0.0.4", "10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    }

    #[test]
    fn lanes_per_port_order_by_endpoint_name() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('p'));
        set_lane_order(&mut app, &["10.0.0.4:5060"]);
        let names = lane_names(&app);
        assert_eq!(
            names,
            vec![
                "10.0.0.4:5060",
                "10.0.0.1:5060",
                "10.0.0.2:5060",
                "10.0.0.3:5060"
            ]
        );
    }

    #[test]
    fn applying_a_lane_order_does_not_redecode() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["10.0.0.4"]);
        let session = app.tab().session().unwrap();
        assert!(session.decode_settings.lane_order.is_empty());
        assert_eq!(app.settings.lane_order, vec!["10.0.0.4".to_string()]);
    }

    #[test]
    fn l_in_the_flow_opens_the_lane_order_popup() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Char('O'));
        assert_eq!(app.popup, Popup::None);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('O'));
        assert_eq!(app.popup, Popup::Lanes);
        assert_eq!(
            popup_lanes(&app),
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        );
        let addresses = &app.lanes_form.as_ref().unwrap().rows[1].addresses;
        assert_eq!(addresses, &vec!["10.0.0.2".to_string()]);
    }

    #[test]
    fn the_popup_leaves_out_the_folded_lane() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(&["10.0.0.2"], Mode::Touching, Others::Fold));
        press(&mut app, KeyCode::Char('O'));
        assert_eq!(popup_lanes(&app), vec!["10.0.0.2"]);
    }

    #[test]
    fn enter_applies_the_popup_order_and_saves_it() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('K'));
        press(&mut app, KeyCode::Char('K'));
        assert_eq!(popup_lanes(&app)[0], "10.0.0.3");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.lanes_form.is_none());
        assert_eq!(
            lane_names(&app),
            vec!["10.0.0.3", "10.0.0.1", "10.0.0.2", "10.0.0.4"]
        );
        let saved = DecodeSettings::load(&env.data.path().join(SETTINGS_FILE)).unwrap();
        assert_eq!(saved.lane_order, app.settings.lane_order);
        assert_eq!(saved.lane_order[0], "10.0.0.3");
        assert!(app
            .tab()
            .session()
            .unwrap()
            .decode_settings
            .lane_order
            .is_empty());
    }

    #[test]
    fn applying_keeps_the_cursor_on_the_same_message() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        let id = app.current_message().unwrap().id;
        press(&mut app, KeyCode::Char('O'));
        shift(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.current_message().unwrap().id, id);
        assert_eq!(app.tab().flow_cursor, 2);
    }

    #[test]
    fn shift_arrows_and_j_move_the_selected_lane() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('O'));
        shift(&mut app, KeyCode::Down);
        assert_eq!(popup_lanes(&app)[..2], ["10.0.0.2", "10.0.0.1"]);
        press(&mut app, KeyCode::Char('J'));
        assert_eq!(popup_lanes(&app)[..3], ["10.0.0.2", "10.0.0.3", "10.0.0.1"]);
        shift(&mut app, KeyCode::Up);
        assert_eq!(popup_lanes(&app)[..3], ["10.0.0.2", "10.0.0.1", "10.0.0.3"]);
        assert_eq!(app.lanes_form.as_ref().unwrap().cursor, 1);
    }

    #[test]
    fn esc_cancels_without_changing_anything() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        let before = app.tab().flow.clone();
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Char('J'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.lanes_form.is_none());
        assert!(app.settings.lane_order.is_empty());
        assert_eq!(app.tab().flow, before);
        assert!(!env.data.path().join(SETTINGS_FILE).exists());
    }

    #[test]
    fn r_resets_the_popup_to_first_appearance() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        set_lane_order(&mut app, &["10.0.0.4", "10.0.0.3"]);
        press(&mut app, KeyCode::Char('O'));
        assert_eq!(popup_lanes(&app)[0], "10.0.0.4");
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(
            popup_lanes(&app),
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        );
    }

    #[test]
    fn applying_merges_into_the_saved_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        set_lane_order(&mut app, &["zzz", "10.0.0.2", "yyy"]);
        press(&mut app, KeyCode::Char('O'));
        // Popup order is 10.0.0.2, 10.0.0.1, 10.0.0.3, 10.0.0.4; move .4 first.
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Char('K'));
        press(&mut app, KeyCode::Char('K'));
        press(&mut app, KeyCode::Char('K'));
        press(&mut app, KeyCode::Enter);
        let order = &app.settings.lane_order;
        let outside: Vec<_> = order
            .iter()
            .filter(|n| ["zzz", "yyy"].contains(&n.as_str()))
            .collect();
        assert_eq!(outside, ["zzz", "yyy"]);
        assert_eq!(order.len(), 6);
        let order: Vec<_> = order.iter().map(String::as_str).collect();
        assert_eq!(
            order,
            ["zzz", "10.0.0.4", "yyy", "10.0.0.2", "10.0.0.1", "10.0.0.3"]
        );
    }

    #[test]
    fn enter_without_a_move_saves_nothing() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.settings.lane_order.is_empty());
        assert!(!env.data.path().join(SETTINGS_FILE).exists());
        assert!(app.status.is_none());
    }

    #[test]
    fn enter_with_the_saved_order_unchanged_does_not_save() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        set_lane_order(&mut app, &["zzz", "10.0.0.3", "10.0.0.1"]);
        std::fs::remove_file(env.data.path().join(SETTINGS_FILE)).unwrap();
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Enter);
        assert!(!env.data.path().join(SETTINGS_FILE).exists());
        assert_eq!(app.settings.lane_order.len(), 3);
    }

    #[test]
    fn applying_never_moves_saved_names_outside_the_flow() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        set_lane_order(&mut app, &["zzz", "10.0.0.1", "yyy", "10.0.0.2", "xxx"]);
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Char('J'));
        press(&mut app, KeyCode::Enter);
        let saved: Vec<_> = app.settings.lane_order.iter().map(String::as_str).collect();
        assert_eq!(
            saved,
            ["zzz", "10.0.0.2", "yyy", "10.0.0.1", "xxx", "10.0.0.3", "10.0.0.4"]
        );
    }

    #[test]
    fn r_then_enter_removes_the_flow_names_from_the_saved_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        set_lane_order(&mut app, &["zzz", "10.0.0.4", "10.0.0.3"]);
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Char('r'));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.settings.lane_order, vec!["zzz".to_string()]);
        assert_eq!(
            lane_names(&app),
            vec!["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
        );
    }

    #[test]
    fn the_components_preview_follows_the_saved_order() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["10.0.0.4", "10.0.0.2"]);
        press(&mut app, KeyCode::Char('c'));
        let lanes = components_form(&app).preview().lanes;
        assert_eq!(lanes, vec!["10.0.0.4", "10.0.0.2", "10.0.0.1", "10.0.0.3"]);
    }

    #[test]
    fn a_failed_save_keeps_the_popup_and_shows_an_error() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        std::fs::create_dir(env.data.path().join("settings.json.tmp")).unwrap();
        press(&mut app, KeyCode::Char('O'));
        press(&mut app, KeyCode::Char('J'));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Lanes);
        assert!(app.settings.lane_order.is_empty());
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
        assert_eq!(lane_names(&app)[0], "10.0.0.1");
    }

    #[test]
    fn the_components_popup_lists_lanes_in_the_saved_order() {
        let env = Env::new();
        let mut app = chain_app(&env);
        set_lane_order(&mut app, &["10.0.0.4", "10.0.0.2"]);
        press(&mut app, KeyCode::Char('c'));
        let names: Vec<_> = components_form(&app)
            .rows
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, vec!["10.0.0.4", "10.0.0.2", "10.0.0.1", "10.0.0.3"]);
    }

    fn components_form(app: &App) -> &ComponentsForm {
        app.components_form.as_ref().unwrap()
    }

    #[test]
    fn c_opens_the_components_popup_in_the_flow_and_the_call_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(app.popup, Popup::Components);
        assert!(!components_form(&app).in_call);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(app.popup, Popup::Components);
        assert!(components_form(&app).in_call);
    }

    #[test]
    fn component_rows_list_every_lane_with_addresses_and_counts() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Char('c'));
        let rows: Vec<_> = components_form(&app)
            .rows
            .iter()
            .map(|r| (r.name.as_str(), r.addresses.clone(), r.count))
            .collect();
        let row = |name, ip: &str, n| (name, vec![ip.to_string()], n);
        assert_eq!(
            rows,
            vec![
                row("10.0.0.1", "10.0.0.1", 1),
                row("10.0.0.2", "10.0.0.2", 2),
                row("10.0.0.3", "10.0.0.3", 3),
                row("10.0.0.4", "10.0.0.4", 2),
            ]
        );
    }

    #[test]
    fn component_rows_follow_lanes_per_port() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Char('c'));
        let names: Vec<_> = components_form(&app)
            .rows
            .iter()
            .map(|r| r.name.clone())
            .collect();
        assert_eq!(names[0], "10.0.0.1:5060");
        assert_eq!(
            components_form(&app).rows[0].addresses,
            vec!["10.0.0.1:5060"]
        );
    }

    #[test]
    fn the_components_popup_starts_on_the_current_filter() {
        let env = Env::new();
        let mut app = chain_app(&env);
        let filter = components(&["10.0.0.2"], Mode::Between, Others::Keep);
        app.set_components(filter.clone());
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(components_form(&app).draft, filter);
    }

    #[test]
    fn components_popup_enter_applies_to_the_open_flow() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('c'));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.components_form.is_none());
        assert_eq!(
            app.tab().components,
            components(&["10.0.0.3"], Mode::Touching, Others::Fold)
        );
        assert_eq!(flow_ids(&app), vec![1, 2, 3]);
    }

    #[test]
    fn components_popup_esc_discards_its_edits() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('c'));
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.components_form.is_none());
        assert_eq!(app.tab().components, ComponentFilter::default());
    }

    #[test]
    fn components_popup_preview_updates_live() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(components_form(&app).preview().kept, 4);
        press(&mut app, KeyCode::Char(' '));
        let p = components_form(&app).preview();
        assert_eq!((p.kept, p.total), (1, 4));
    }

    #[test]
    fn components_popup_counts_only_messages_the_message_filter_shows() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(components_form(&app).preview().total, 0);
    }

    #[test]
    fn cursor_follows_the_same_message_after_set_components() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.tab_mut().flow_cursor = 2;
        app.set_components(components(&["10.0.0.3"], Mode::Touching, Others::Keep));
        assert_eq!(flow_ids(&app), vec![1, 2, 3]);
        assert_eq!(app.tab().flow_cursor, 1);
    }

    #[test]
    fn cursor_falls_back_to_the_nearest_earlier_message() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.tab_mut().flow_cursor = 1;
        app.set_components(components(
            &["10.0.0.1", "10.0.0.4"],
            Mode::Touching,
            Others::Keep,
        ));
        assert_eq!(flow_ids(&app), vec![0, 2, 3]);
        assert_eq!(app.tab().flow_cursor, 0);
    }

    #[test]
    fn cursor_goes_to_the_first_row_when_nothing_earlier_remains() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.tab_mut().flow_cursor = 0;
        app.set_components(components(&["10.0.0.4"], Mode::Touching, Others::Keep));
        assert_eq!(flow_ids(&app), vec![2, 3]);
        assert_eq!(app.tab().flow_cursor, 0);
    }

    #[test]
    fn a_components_filter_that_empties_the_flow_returns_to_the_call_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(
            &["10.0.0.1", "10.0.0.4"],
            Mode::Between,
            Others::Keep,
        ));
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().flow, None);
        let status = app.status.clone().unwrap();
        assert_eq!(status.text, "all messages of this call are hidden");
        assert_eq!(status.kind, StatusKind::Info);
    }

    #[test]
    fn renaming_a_lane_clears_an_active_components_filter() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(
            &["10.0.0.2", "10.0.0.3"],
            Mode::Touching,
            Others::Keep,
        ));
        let mut s = DecodeSettings::default();
        s.hosts
            .insert("10.0.0.2".parse().unwrap(), "Ingress".into());
        app.apply_settings(s).unwrap();
        assert_eq!(app.tab().components, ComponentFilter::default());
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(flow_ids(&app), vec![0, 1, 2, 3]);
        let status = app.status.clone().unwrap();
        assert_eq!(status.text, "components filter cleared (lanes changed)");
        assert_eq!(status.kind, StatusKind::Info);
    }

    #[test]
    fn a_message_filter_change_keeps_the_components_filter() {
        let env = Env::new();
        let mut app = chain_app(&env);
        let filter = components(&["10.0.0.2"], Mode::Touching, Others::Keep);
        app.set_components(filter.clone());
        app.apply_settings(hide_trying()).unwrap();
        assert_eq!(app.tab().components, filter);
        assert_eq!(app.status, None);
    }

    #[test]
    fn dns_is_left_out_of_the_hidden_count_while_show_dns_is_off() {
        let env = Env::new();
        let mut app = env.app();
        app.open_capture(&capture_with_dns_around_a_call(&env))
            .unwrap();
        assert_eq!(app.hidden_messages(), (0, 2));
        let mut s = DecodeSettings::default();
        s.messages.show_dns = true;
        app.apply_settings(s.clone()).unwrap();
        assert_eq!(app.hidden_messages(), (0, 7));
        s.messages.hidden_methods.insert("INVITE".into());
        app.apply_settings(s).unwrap();
        assert_eq!(app.hidden_messages(), (2, 7));
    }

    #[test]
    fn opening_a_call_the_components_filter_empties_stays_on_the_call_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        app.set_components(components(&["10.0.0.9"], Mode::Touching, Others::Keep));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().flow, None);
        let status = app.status.clone().unwrap();
        assert_eq!(
            status.text,
            "the components filter hides every message of this call"
        );
        assert_eq!(status.kind, StatusKind::Info);
    }

    #[test]
    fn a_redecode_the_components_filter_empties_returns_to_the_call_list() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.tab_mut().components = components(&["10.0.0.9"], Mode::Touching, Others::Keep);
        let mut s = app.settings.clone();
        s.detect = !s.detect;
        app.apply_settings(s).unwrap();
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.tab().flow, None);
        let status = app.status.clone().unwrap();
        assert_eq!(
            status.text,
            "the components filter hides every message of this call"
        );
    }

    #[test]
    fn filters_applied_from_the_call_list_leave_the_status_alone() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        app.set_components(components(
            &["10.0.0.1", "10.0.0.4"],
            Mode::Between,
            Others::Keep,
        ));
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.status, None);
        app.set_components(ComponentFilter::default());
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.status, None);
    }

    #[test]
    fn toggling_lanes_per_port_keeps_the_cursor_on_its_message() {
        let env = Env::new();
        let mut app = chain_app(&env);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(&["10.0.0.4"], Mode::Touching, Others::Keep));
        assert_eq!(flow_ids(&app), vec![2, 3]);
        app.tab_mut().flow_cursor = 1;
        press(&mut app, KeyCode::Char('p'));
        assert_eq!(flow_ids(&app), vec![0, 1, 2, 3]);
        assert_eq!(app.tab().flow_cursor, 3);
    }

    /// Index of `method` among the rows of a freshly opened filter popup.
    fn filter_row(method: &str) -> usize {
        crate::filter::SIP_METHODS
            .iter()
            .position(|m| *m == method)
            .unwrap()
    }

    fn filter_form(app: &App) -> &crate::ui::filter::FilterForm {
        app.filter_form.as_ref().unwrap()
    }

    #[test]
    fn f_opens_the_filter_popup_on_the_current_filter() {
        let env = Env::new();
        let mut app = filter_app(&env);
        app.apply_settings(hide_method("OPTIONS")).unwrap();
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.popup, Popup::Filter);
        let form = filter_form(&app);
        assert_eq!(form.draft, app.settings.messages);
        assert!(!form.from_settings);
        assert_eq!(form.counts.total, 7);
        assert_eq!(form.counts.requests.get("REGISTER"), Some(&1));
        assert_eq!(
            form.counts.responses.get(&("REGISTER".to_string(), 100)),
            Some(&("Trying".to_string(), 1))
        );
    }

    #[test]
    fn f_opens_the_filter_popup_in_the_flow() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.popup, Popup::Filter);
    }

    #[test]
    fn filter_popup_esc_discards_its_edits() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Char('f'));
        for _ in 0..filter_row("OPTIONS") {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.filter_form.is_none());
        assert_eq!(
            app.settings.messages,
            crate::filter::MessageFilter::default()
        );
        assert_eq!(app.call_rows().len(), 3);
    }

    #[test]
    fn filter_popup_enter_applies_its_edits() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Char('f'));
        for _ in 0..filter_row("OPTIONS") {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.settings.messages.hidden_methods.contains("OPTIONS"));
        assert_eq!(keys_of(app.call_rows()), vec!["sip:r1@h", "sip:i1@h"]);
        let saved = DecodeSettings::load(&env.data.path().join(SETTINGS_FILE)).unwrap();
        assert!(saved.messages.hidden_methods.contains("OPTIONS"));
    }

    #[test]
    fn filter_popup_in_the_flow_keeps_the_flow_open() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('f'));
        for _ in 0..filter_row("OPTIONS") {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(flow_ids(&app), vec![0, 1, 2]);
    }

    #[test]
    fn settings_menu_opens_the_filter_and_returns_to_the_menu() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Char('s'));
        for _ in 0..MENU_MESSAGES_ROW {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Filter);
        assert!(filter_form(&app).from_settings);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.settings_form.menu, MENU_MESSAGES_ROW);
        press(&mut app, KeyCode::Enter);
        for _ in 0..filter_row("OPTIONS") {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        assert_eq!(app.settings_form.menu, MENU_MESSAGES_ROW);
        assert!(app.settings.messages.hidden_methods.contains("OPTIONS"));
        assert!(app
            .settings_form
            .draft
            .messages
            .hidden_methods
            .contains("OPTIONS"));
    }

    #[test]
    fn filter_popup_takes_question_mark_as_search_text() {
        let env = Env::new();
        let mut app = filter_app(&env);
        press(&mut app, KeyCode::Char('f'));
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.popup, Popup::Filter);
        assert_eq!(filter_form(&app).search, "?");
    }

    #[test]
    fn row_search_ignores_the_hidden_index_and_call_numbers() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        let mut row = app.call_rows()[0].clone();
        row.idx = 41;
        row.call = 52;
        row.msgs = 7;
        row.source = String::new();
        row.destination = String::new();
        row.key = String::new();
        row.kind = String::new();
        row.route = String::new();
        row.from_tag = String::new();
        row.state = String::new();
        row.parties = String::new();
        assert!(!row.matches("42"));
        assert!(!row.matches("53"));
        assert!(row.matches("7"));
    }

    #[test]
    fn u_on_a_picked_single_key_call_keeps_the_pick() {
        let env = Env::new();
        let mut app = cluster_app(&env);
        pick(&mut app, &["sip:a1@host"]);
        cursor_on(&mut app, "sip:a1@host");
        press(&mut app, KeyCode::Char('u'));
        assert_eq!(picked_keys(&app), vec!["sip:a1@host"]);
    }

    /// The text the last copy queued for the clipboard.
    fn copied(app: &mut App) -> String {
        app.take_clipboard().expect("something was copied")
    }

    /// Opens the copy menu and types `item`.
    fn copy_item(app: &mut App, item: char) -> String {
        press(app, KeyCode::Char('y'));
        assert_eq!(app.popup, Popup::Copy);
        press(app, KeyCode::Char(item));
        assert_eq!(app.popup, Popup::None);
        copied(app)
    }

    fn info(app: &App) -> &str {
        let status = app.status.as_ref().expect("a status line");
        assert_eq!(status.kind, StatusKind::Info, "{}", status.text);
        &status.text
    }

    #[test]
    fn y_copies_the_key_its_call_and_the_row_from_the_call_list() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        assert_eq!(app.call_rows()[0].key, "sip:a1@host");
        assert_eq!(copy_item(&mut app, 'c'), "a1@host");
        assert_eq!(info(&app), "copied key (7 characters)");
        assert_eq!(copy_item(&mut app, 'a'), "a1@host");
        let row = crate::export::copy::call_row_text(&app.call_rows()[0]);
        assert!(row.contains("  a1@host  1  INVITE  "), "{row}");
        assert_eq!(copy_item(&mut app, 'r'), row);
    }

    #[test]
    fn y_while_typing_the_call_list_filter_is_text() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('/'));
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.filter(), "y");
    }

    #[test]
    fn y_in_the_quit_popup_still_quits() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('q'));
        assert_eq!(app.screen(), Screen::Quit);
        assert!(matches!(press(&mut app, KeyCode::Char('y')), Action::Quit));
        assert!(app.copy_form.is_none());
    }

    #[test]
    fn y_without_a_capture_opens_no_menu() {
        let env = Env::new();
        let mut app = env.app();
        press(&mut app, KeyCode::Char('y'));
        assert_eq!(app.popup, Popup::None);
        assert!(app.copy_form.is_none());
    }

    #[test]
    fn tab_moves_the_keys_into_the_message_pane_and_back() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Tab);
        assert!(app.tab().pane_focus);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        assert_eq!((app.tab().flow_cursor, app.tab().pane_line), (0, 2));
        press(&mut app, KeyCode::End);
        assert_eq!(
            app.tab().pane_line,
            7,
            "INVITE, 6 headers and the blank line"
        );
        press(&mut app, KeyCode::Esc);
        assert!(!app.tab().pane_focus);
        assert_eq!(app.tab().screen, Screen::Flow, "esc leaves the pane first");
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab);
        assert!(!app.tab().pane_focus);
        press(&mut app, KeyCode::Down);
        assert_eq!((app.tab().flow_cursor, app.tab().pane_line), (1, 0));
        press(&mut app, KeyCode::Char('t'));
        press(&mut app, KeyCode::Tab);
        assert!(!app.tab().pane_focus, "no pane to focus while it is hidden");
    }

    #[test]
    fn y_copies_the_pane_line_as_header_value_or_name() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        assert_eq!(
            copy_item(&mut app, 'e'),
            "INVITE sip:bob@b.example.com SIP/2.0"
        );
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('n'));
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert_eq!(status.text, "no name to copy here");
        assert!(app.take_clipboard().is_none());
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Down);
        assert_eq!(
            copy_item(&mut app, 'e'),
            "From: \"Alice\" <sip:alice@a.example.com>;tag=1"
        );
        assert_eq!(
            copy_item(&mut app, 'v'),
            "\"Alice\" <sip:alice@a.example.com>;tag=1"
        );
        assert_eq!(copy_item(&mut app, 'n'), "From");
        assert!(app.tab().pane_focus, "copying keeps the pane focused");
    }

    #[test]
    fn y_copies_the_message_its_packet_and_its_id_in_the_flow() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        let m = app.current_message().unwrap().clone();
        assert_eq!(copy_item(&mut app, 'c'), "a1@host");
        assert_eq!(info(&app), "copied Call-ID (7 characters)");
        assert_eq!(
            copy_item(&mut app, 'm'),
            crate::export::copy::message_text(&m)
        );
        assert_eq!(
            copy_item(&mut app, 'p'),
            crate::export::copy::packet_text(&m)
        );
        let hex = copy_item(&mut app, 'x');
        assert!(
            hex.starts_with(
                "0000  49 4e 56 49 54 45 20 73 69 70 3a 62 6f 62 40 62  INVITE sip:bob@b\n"
            ),
            "{hex}"
        );
    }

    #[test]
    fn y_copies_the_call_as_flow_keys_and_wireshark_filter() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Enter);
        let flow = app.tab().flow.clone().unwrap();
        assert_eq!(copy_item(&mut app, 'f'), crate::ui::flow::flow_text(&flow));
        assert_eq!(copy_item(&mut app, 'a'), "a1@host\nabc@host");
        assert_eq!(
            copy_item(&mut app, 'w'),
            "sip.Call-ID in {\"a1@host\", \"abc@host\"}"
        );
        assert_eq!(info(&app), "copied Wireshark filter (38 characters)");
    }

    #[test]
    fn wireshark_filter_names_checked_components_and_the_decode_as_hint() {
        let env = Env::new();
        let mut app = env.app();
        let mut settings = DecodeSettings::default();
        settings.sip_ports.insert(6060);
        app.apply_settings(settings).unwrap();
        app.open_capture(&env.capture("call.pcap", 6060)).unwrap();
        press(&mut app, KeyCode::Enter);
        let mut components = ComponentFilter::default();
        components.checked.insert("10.0.0.2".to_string());
        app.set_components(components);
        let filter = copy_item(&mut app, 'w');
        assert_eq!(
            filter,
            "sip.Call-ID in {\"a1@host\"} && ip.addr in {10.0.0.2}"
        );
        assert!(
            info(&app).ends_with("\u{b7} Decode As: udp.port 6060, tcp.port 6060 \u{2192} SIP"),
            "{}",
            info(&app)
        );
    }

    #[test]
    fn wireshark_filter_follows_the_between_mode() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        app.set_components(components(
            &["10.0.0.1", "10.0.0.2"],
            Mode::Between,
            Others::Keep,
        ));
        assert_eq!(
            copy_item(&mut app, 'w'),
            "sip.Call-ID in {\"a1@host\"} && \
             (ip.src in {10.0.0.1, 10.0.0.2} && ip.dst in {10.0.0.1, 10.0.0.2})"
        );
    }

    /// The Message screen of the first Flow row of a call whose message has
    /// a two line body, so the last line is not blank.
    fn message_screen_with_body(env: &Env) -> App {
        let text =
            "INVITE sip:bob@b.example.com SIP/2.0\r\nFrom: <sip:alice@a.example.com>;tag=1\r\n\
                    To: <sip:bob@b.example.com>\r\nCall-ID: body@host\r\nCSeq: 1 INVITE\r\n\
                    Content-Length: 8\r\n\r\nv=0\r\ns=-";
        let packets = vec![(
            1.0,
            udp_v4("10.0.0.1:5060", "10.0.0.2:5060", text.as_bytes()),
        )];
        let path = env.caps.path().join("body.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        app
    }

    #[test]
    fn the_message_screen_cursor_moves_by_line_and_y_copies_that_line() {
        let env = Env::new();
        let mut app = message_screen_with_body(&env);
        type_str(&mut app, "jj");
        assert_eq!(app.tab().pane_line, 2);
        assert_eq!(copy_item(&mut app, 'e'), "To: <sip:bob@b.example.com>");
        assert_eq!(copy_item(&mut app, 'v'), "<sip:bob@b.example.com>");
        assert_eq!(copy_item(&mut app, 'n'), "To");
        assert_eq!(app.tab().screen, Screen::Message);
    }

    #[test]
    fn h_and_l_scroll_the_message_screen_sideways_up_to_the_longest_line() {
        let env = Env::new();
        let mut app = message_screen_with_body(&env);
        assert_eq!(app.tab().message_hscroll, 0);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.tab().message_hscroll, MESSAGE_SCROLL_STEP);
        type_str(&mut app, "hh");
        assert_eq!(app.tab().message_hscroll, 0);
        for _ in 0..50 {
            press(&mut app, KeyCode::Right);
        }
        let longest = "From: <sip:alice@a.example.com>;tag=1".chars().count();
        assert_eq!(usize::from(app.tab().message_hscroll), longest - 1);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        assert_eq!(app.tab().message_hscroll, 0);
    }

    #[test]
    fn the_scrolled_message_screen_keeps_the_cursor_glyph_in_view() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let env = Env::new();
        let mut app = message_screen_with_body(&env);
        type_str(&mut app, "ll");
        let mut t = Terminal::new(TestBackend::new(30, 12)).unwrap();
        t.draw(|f| crate::ui::message::draw(f, f.area(), &app))
            .unwrap();
        let buf = t.backend().buffer().clone();
        let row: String = (0..30).map(|x| buf[(x, 1)].symbol()).collect();
        assert!(row.contains("\u{203a} ip:bob@b.example.com SIP/2"), "{row}");
        assert!(!row.contains("INVITE"), "{row}");
        let next: String = (0..30).map(|x| buf[(x, 2)].symbol()).collect();
        assert!(next.contains("ip:alice@a.example.com>"), "{next}");
    }

    #[test]
    fn capital_g_on_the_message_screen_copies_the_last_line() {
        let env = Env::new();
        let mut app = message_screen_with_body(&env);
        type_str(&mut app, "G");
        assert_eq!(copy_item(&mut app, 'e'), "s=-");
        type_str(&mut app, "gg");
        assert_eq!(app.tab().pane_line, 0);
        assert_eq!(
            copy_item(&mut app, 'e'),
            "INVITE sip:bob@b.example.com SIP/2.0"
        );
    }

    #[test]
    fn the_flow_pane_line_carries_into_the_message_screen_and_back() {
        let env = Env::new();
        let mut app = message_screen_with_body(&env);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Tab);
        type_str(&mut app, "jjj");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        assert_eq!(app.tab().pane_line, 3);
        assert_eq!(copy_item(&mut app, 'e'), "Call-ID: body@host");
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().pane_line, 4, "the pane cursor keeps the line");
        assert!(app.tab().pane_focus);
    }

    #[test]
    fn entering_the_message_screen_without_pane_focus_starts_on_line_zero() {
        let env = Env::new();
        let app = message_screen_with_body(&env);
        assert_eq!(app.tab().pane_line, 0);
    }

    #[test]
    fn y_on_the_diff_copies_the_row_its_changes_and_the_whole_diff() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Diff);
        let rows = app.visible_diff_rows();
        let at = rows.iter().position(|r| r.field == "To").unwrap();
        let row = crate::export::copy::diff_row_text(rows[at]);
        // The tags differ per leg and show as they are.
        assert_eq!(
            row,
            "To: <sip:bob@b.example.com> | <sip:bob@b.example.com>;tag=9"
        );
        app.tab_mut().diff_cursor = at;
        assert_eq!(copy_item(&mut app, 'r'), row);
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('a'));
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
        assert_eq!(copy_item(&mut app, 'b'), ";tag=9");

        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('w'));
        assert_eq!(app.popup, Popup::Copy, "w opens the format choice");
        press(&mut app, KeyCode::Char('u'));
        let expected = crate::export::diff_text::render(
            &app.tab().diff_rows,
            &crate::ui::diff::title_line(&app),
            crate::export::diff_text::Format::Unified,
            true,
            false,
        );
        assert_eq!(copied(&mut app), expected);
        assert!(info(&app).starts_with("copied diff (unified) ("));
        for (key, format) in [
            ('s', crate::export::diff_text::Format::SideBySide),
            ('m', crate::export::diff_text::Format::Markdown),
        ] {
            press(&mut app, KeyCode::Char('y'));
            press(&mut app, KeyCode::Char('w'));
            press(&mut app, KeyCode::Char(key));
            let expected = crate::export::diff_text::render(
                &app.tab().diff_rows,
                &crate::ui::diff::title_line(&app),
                format,
                true,
                false,
            );
            assert_eq!(copied(&mut app), expected);
        }
    }

    /// The Flow of the sample capture with the pane focused on line
    /// `line` of the cursor message.
    fn pane_on_line(app: &mut App, line: usize) {
        press(app, KeyCode::Tab);
        for _ in 0..line {
            press(app, KeyCode::Down);
        }
        assert_eq!(app.tab().pane_line, line);
    }

    #[test]
    fn leaving_the_pane_puts_its_cursor_back_on_the_first_line() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        for leave in [KeyCode::Tab, KeyCode::Esc, KeyCode::Char('t')] {
            app.tab_mut().show_raw = true;
            pane_on_line(&mut app, 2);
            press(&mut app, leave);
            assert!(!app.tab().pane_focus, "{leave:?}");
            assert_eq!(app.tab().pane_line, 0, "{leave:?}");
        }
        app.tab_mut().show_raw = true;
        assert_eq!(
            copy_item(&mut app, 'e'),
            "INVITE sip:bob@b.example.com SIP/2.0"
        );
    }

    #[test]
    fn a_filter_that_moves_the_cursor_message_resets_the_pane_line() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        link_sip_calls(&mut app);
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::End);
        assert_eq!(app.current_message().unwrap().id, 3);
        pane_on_line(&mut app, 3);
        let mut settings = app.settings.clone();
        settings
            .messages
            .hidden_responses
            .insert(("INVITE".to_string(), 200));
        app.apply_settings(settings).unwrap();
        assert_ne!(app.current_message().unwrap().id, 3);
        assert_eq!(app.tab().pane_line, 0);
    }

    #[test]
    fn a_redecode_resets_the_pane_line() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        pane_on_line(&mut app, 2);
        let mut settings = app.settings.clone();
        settings.diameter_ports.insert(3999);
        app.apply_settings(settings).unwrap();
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().pane_line, 0);
    }

    #[test]
    fn wireshark_filter_says_when_no_checked_component_is_in_the_call() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        // Set without rebuilding the flow, as a filter checked before the
        // call was opened would leave it.
        app.tab_mut()
            .components
            .checked
            .insert("10.0.0.9".to_string());
        assert_eq!(copy_item(&mut app, 'w'), "sip.Call-ID in {\"a1@host\"}");
        assert_eq!(
            info(&app),
            "copied Wireshark filter (26 characters) \u{b7} components filter has no lane \
             in this call; filter copied without addresses"
        );
    }

    #[test]
    fn copying_more_than_the_limit_is_refused_in_red() {
        let env = Env::new();
        let body = "a".repeat(30_000);
        let invite = format!(
            "INVITE sip:bob@b.example.com SIP/2.0\r\nCall-ID: big@host\r\nCSeq: 1 INVITE\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let packets = vec![(
            1.0,
            udp_v4("10.0.0.1:5060", "10.0.0.2:5060", invite.as_bytes()),
        )];
        let path = env.caps.path().join("big.pcap");
        std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(app.popup, Popup::None);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(
            status.text.starts_with("cannot copy hex dump: "),
            "{}",
            status.text
        );
        assert!(app.take_clipboard().is_none());
    }

    #[test]
    fn esc_closes_the_copy_menu_without_copying() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert!(app.copy_form.is_none());
        assert!(app.take_clipboard().is_none());
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn leg_color_save_and_reset_report_in_the_status_line() {
        let env = Env::new();
        let mut app = linked_flow(&env);
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Right);
        press(&mut app, KeyCode::Enter);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, "leg A color 175 saved");
        press(&mut app, KeyCode::Char('C'));
        press(&mut app, KeyCode::Char('r'));
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, "leg A color reset");
    }

    /// A two-interface pcapng in which interface 1 saw the INVITE again.
    fn two_interface_capture(env: &Env) -> PathBuf {
        let path = env.caps.path().join("edge.pcapng");
        let frame = udp_v4(
            "10.0.0.1:5060",
            "10.0.0.2:5060",
            &sip(
                "INVITE sip:bob@b.example.com SIP/2.0",
                "a1@host",
                "<sip:alice@a.example.com>;tag=1",
                "<sip:bob@b.example.com>",
                "ic1",
            ),
        );
        let bytes = pcapng_bytes_multi(&[1, 1], &[(0, 1.0, frame.clone()), (1, 1.01, frame)]);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// A pcap with an INVITE sent again 600 ms later.
    fn retransmitting_capture(env: &Env) -> PathBuf {
        let path = env.caps.path().join("retx.pcap");
        let frame = udp_v4(
            "10.0.0.1:5060",
            "10.0.0.2:5060",
            &sip(
                "INVITE sip:bob@b.example.com SIP/2.0",
                "a1@host",
                "<sip:alice@a.example.com>;tag=1",
                "<sip:bob@b.example.com>",
                "ic1",
            ),
        );
        let bytes = pcap_bytes(LINKTYPE_ETHERNET, &[(1.0, frame.clone()), (1.6, frame)]);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn flow_labels(app: &App) -> Vec<String> {
        app.build_flow(0)
            .rows
            .into_iter()
            .map(|r| r.label)
            .collect()
    }

    #[test]
    fn opening_a_capture_with_duplicates_hints_at_clean_up() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(
            status.text,
            "edge.pcapng has 1 duplicate packets and 2 capture sources \u{b7} D clean up"
        );
    }

    #[test]
    fn a_plain_capture_opens_without_the_clean_up_hint() {
        let env = Env::new();
        let (app, _) = env.opened(5060);
        assert_eq!(app.status, None);
    }

    #[test]
    fn d_opens_the_cleanup_popup_and_enter_re_merges_the_capture() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert_eq!(app.tab().session().unwrap().store.messages().len(), 2);
        press(&mut app, KeyCode::Char('D'));
        assert_eq!(app.popup, Popup::Cleanup);
        assert!(app.cleanup_form.is_some());
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert!(app.cleanup_form.is_none());
        let session = app.tab().session().unwrap();
        assert_eq!(session.report.as_ref().unwrap().duplicates, 1);
        assert_eq!(session.store.messages().len(), 1);
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn esc_in_the_cleanup_popup_keeps_the_capture_as_it_is() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Char('D'));
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tab().session().unwrap().store.messages().len(), 2);
    }

    #[test]
    fn d_without_a_single_capture_does_not_open_the_popup() {
        let env = Env::new();
        let mut app = env.app();
        press(&mut app, KeyCode::Char('D'));
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Info);
    }

    #[test]
    fn retransmissions_are_marked_and_can_be_hidden() {
        let env = Env::new();
        let path = retransmitting_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        assert_eq!(flow_labels(&app), vec!["INVITE", "INVITE"]);
        press(&mut app, KeyCode::Char('D'));
        press(&mut app, KeyCode::Enter);
        let rows = app.build_flow(0).rows;
        assert_eq!(flow_labels(&app), vec!["INVITE", "INVITE"]);
        assert_eq!(
            rows.iter().map(|r| r.retransmission).collect::<Vec<_>>(),
            vec![false, true]
        );
        press(&mut app, KeyCode::Char('D'));
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Enter);
        let options = &app.tab().session().unwrap().merge_options;
        assert!(!options.keep_retransmissions_visible);
        assert_eq!(flow_labels(&app), vec!["INVITE"]);
    }

    /// Replaces the host of Clean up row `at` with `host`.
    fn set_cleanup_host(app: &mut App, at: usize, host: &str) {
        press(app, KeyCode::Home);
        for _ in 0..at {
            press(app, KeyCode::Down);
        }
        press(app, KeyCode::Char('e'));
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        type_str(app, host);
        press(app, KeyCode::Enter);
    }

    #[test]
    fn cleaned_up_interfaces_keep_their_own_loopback_lanes() {
        let env = Env::new();
        let invite = sip("INVITE sip:x SIP/2.0", "lo@h", "<sip:x>", "<sip:y>", "il");
        let frame = udp_v4("127.0.0.1:5060", "10.0.0.2:5060", &invite);
        let path = write_capture(
            &env,
            "two-lo.pcapng",
            &pcapng_bytes_multi(
                &[LINKTYPE_ETHERNET, LINKTYPE_ETHERNET],
                &[(0, 1.0, frame.clone()), (1, 2.0, frame)],
            ),
        );
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Char('D'));
        set_cleanup_host(&mut app, 0, "ingress");
        set_cleanup_host(&mut app, 1, "relay");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        let flow = app.build_flow(0);
        assert_eq!(flow_lane_names(&flow), vec!["ingress", "10.0.0.2", "relay"]);
        let arrows: Vec<(usize, usize)> = flow.rows.iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(arrows, vec![(0, 1), (2, 1)]);
        assert!(flow.rows.iter().all(|r| !r.retransmission));
    }

    #[test]
    fn settings_capture_cleanup_row_opens_the_popup() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::End);
        assert_eq!(app.settings_form.menu, MENU_CLEANUP_ROW);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Cleanup);
    }

    #[test]
    fn a_single_source_capture_opens_without_any_merge_work() {
        let env = Env::new();
        let path = retransmitting_capture(&env);
        let mut app = env.app();
        let before = crate::merge::runs();
        app.open_capture(&path).unwrap();
        assert_eq!(crate::merge::runs(), before);
        assert_eq!(app.status, None);
    }

    #[test]
    fn the_hint_on_a_two_source_capture_runs_one_report_without_cloning_the_session() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        let before = crate::merge::runs();
        app.open_capture(&path).unwrap();
        assert_eq!(crate::merge::runs(), before + 1);
        assert!(app.status.is_some());
    }

    #[test]
    fn clean_up_of_an_unmerged_session_does_not_read_the_file_again() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        press(&mut app, KeyCode::Char('D'));
        assert_eq!(app.popup, Popup::Cleanup);
    }

    #[test]
    fn clean_up_of_an_already_merged_session_decodes_the_file_again() {
        let env = Env::new();
        let path = two_interface_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Char('D'));
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('D'));
        let form = app.cleanup_form.as_ref().unwrap();
        assert_eq!(form.report.per_source, vec![1, 1]);
    }

    /// Opens the capture at `path` in a new tab, which becomes active.
    fn open_in_new_tab(app: &mut App, path: &Path) {
        app.open_tab(Tab::default());
        app.open_capture(path).unwrap();
    }

    #[test]
    fn the_app_starts_with_one_empty_tab() {
        let env = Env::new();
        let app = env.starting_app();
        assert_eq!(app.tabs().len(), 1);
        assert_eq!(app.active(), 0);
        assert!(app.tab().session_ref().is_none());
    }

    #[test]
    fn open_tab_makes_the_new_tab_active_and_keeps_the_old_one() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.open_tab(Tab::default());
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        assert!(app.tab().session_ref().is_none());
        assert!(app.tabs()[0].session_ref().is_some());
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn two_tabs_on_one_capture_share_the_session() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        open_in_new_tab(&mut app, &path);
        let first = app.tabs()[0].session_ref().unwrap();
        let second = app.tabs()[1].session_ref().unwrap();
        assert!(Rc::ptr_eq(first, second));
    }

    #[test]
    fn tabs_on_different_captures_do_not_share_a_session() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let other = env.capture("other.pcap", 6060);
        open_in_new_tab(&mut app, &other);
        let first = app.tabs()[0].session_ref().unwrap();
        let second = app.tabs()[1].session_ref().unwrap();
        assert!(!Rc::ptr_eq(first, second));
    }

    #[test]
    fn a_settings_change_redecodes_once_and_refreshes_every_tab_of_the_capture() {
        let env = Env::new();
        let (mut app, path) = env.opened(6060);
        open_in_new_tab(&mut app, &path);
        for tab in app.tabs() {
            assert_eq!(keys_of(tab.call_rows()), vec!["dia:s1", "dia:s2"]);
        }
        let with_6060 = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(with_6060.clone()).unwrap();
        for tab in app.tabs() {
            assert!(keys_of(tab.call_rows()).contains(&"sip:a1@host"));
            assert_eq!(tab.session().unwrap().decode_settings, with_6060);
        }
        let first = app.tabs()[0].session_ref().unwrap();
        assert!(Rc::ptr_eq(first, app.tabs()[1].session_ref().unwrap()));
        assert_eq!(first.borrow().redecodes, 1);
    }

    #[test]
    fn a_settings_change_keeps_the_open_flow_of_an_inactive_tab() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        open_in_new_tab(&mut app, &path);
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(s).unwrap();
        let first = &app.tabs()[0];
        assert_eq!(first.screen, Screen::Flow);
        assert!(first.flow.as_ref().is_some_and(|f| !f.rows.is_empty()));
        assert_eq!(app.tab().screen, Screen::CallList);
    }

    #[test]
    fn filter_text_belongs_to_its_tab() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        app.set_filter("s1");
        open_in_new_tab(&mut app, &path);
        assert_eq!(app.filter(), "");
        assert_eq!(app.call_rows().len(), 4);
        app.set_filter("abc");
        assert_eq!(app.tabs()[0].filter(), "s1");
        assert_eq!(keys_of(app.tabs()[0].call_rows()), vec!["dia:s1"]);
        assert_eq!(keys_of(app.call_rows()), vec!["sip:abc@host"]);
    }

    #[test]
    fn a_link_in_one_tab_shows_in_every_tab_of_the_capture() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        open_in_new_tab(&mut app, &path);
        app.link(&["sip:a1@host".to_string(), "sip:abc@host".to_string()]);
        let rows = app.tabs()[0].call_rows();
        let a1 = rows.iter().find(|r| r.key == "sip:a1@host").unwrap();
        assert!(a1.linked);
    }

    /// One call of three messages, an INVITE and two responses, so its
    /// flow has three rows to put notes on.
    fn three_row_capture(env: &Env) -> PathBuf {
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let packets: Vec<(f64, Vec<u8>)> = [
            (1.0, invite, "10.0.0.1:5060", "10.0.0.2:5060"),
            (1.1, "SIP/2.0 100 Trying", "10.0.0.2:5060", "10.0.0.1:5060"),
            (1.2, "SIP/2.0 200 OK", "10.0.0.2:5060", "10.0.0.1:5060"),
        ]
        .iter()
        .map(|&(ts, start, src, dst)| {
            let text = sip(
                start,
                "n1@host",
                "<sip:a@a.example.com>;tag=1",
                "<sip:bob@b.example.com>",
                "ic9",
            );
            (ts, udp_v4(src, dst, &text))
        })
        .collect();
        write_capture(env, "notes.pcap", &pcap_bytes(LINKTYPE_ETHERNET, &packets))
    }

    /// Adds note `text` on flow row `row` of the active tab.
    fn note_row(app: &mut App, row: usize, text: &str) {
        app.tab_mut().flow_cursor = row;
        press(app, KeyCode::Char('a'));
        type_str(app, text);
        press(app, KeyCode::Enter);
    }

    /// The notes `app`'s active tab shows on its flow rows.
    fn shown_notes(app: &App) -> Vec<Option<String>> {
        let notes = app.tab().annotations().unwrap();
        let fps = app.flow_fingerprints();
        notes.decorate(&fps).into_iter().map(|d| d.note).collect()
    }

    #[test]
    fn notes_are_shared_and_saved_by_every_tab_of_a_capture() {
        let env = Env::new();
        let path = three_row_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        open_in_new_tab(&mut app, &path);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().flow.as_ref().unwrap().rows.len(), 3);

        note_row(&mut app, 0, "one");
        app.active = 0;
        let want = vec![Some("one".to_string()), None, None];
        assert_eq!(shown_notes(&app), want);

        note_row(&mut app, 1, "two");
        app.active = 1;
        note_row(&mut app, 2, "three");
        let want: Vec<Option<String>> = ["one", "two", "three"]
            .iter()
            .map(|t| Some(t.to_string()))
            .collect();
        assert_eq!(shown_notes(&app), want);
        app.active = 0;
        assert_eq!(shown_notes(&app), want);

        let hash = app.tab().session().unwrap().hash.clone();
        let file = annotations::notes_path(env.data.path(), &hash);
        let saved = Annotations::load(&file).unwrap();
        assert_eq!(saved.notes.len(), 3);
    }

    /// The three-row call `n1@host` and a one-message call `n2@host`, so
    /// there are two calls to link and three rows to note.
    fn two_call_capture(env: &Env) -> PathBuf {
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let packets: Vec<(f64, Vec<u8>)> = [
            (1.0, invite, "n1@host", "10.0.0.1:5060", "10.0.0.2:5060"),
            (
                1.1,
                "SIP/2.0 100 Trying",
                "n1@host",
                "10.0.0.2:5060",
                "10.0.0.1:5060",
            ),
            (
                1.2,
                "SIP/2.0 200 OK",
                "n1@host",
                "10.0.0.2:5060",
                "10.0.0.1:5060",
            ),
            (2.0, invite, "n2@host", "10.0.0.1:5060", "10.0.0.3:5060"),
        ]
        .iter()
        .map(|&(ts, start, call_id, src, dst)| {
            let text = sip(
                start,
                call_id,
                "<sip:a@a.example.com>;tag=1",
                "<sip:bob@b.example.com>",
                call_id,
            );
            (ts, udp_v4(src, dst, &text))
        })
        .collect();
        write_capture(env, "two.pcap", &pcap_bytes(LINKTYPE_ETHERNET, &packets))
    }

    /// Merge options that differ from the default ones.
    fn other_merge_options() -> MergeOptions {
        MergeOptions {
            keep_retransmissions_visible: false,
            ..MergeOptions::default()
        }
    }

    #[test]
    fn the_same_file_with_other_merge_options_gets_its_own_session() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        app.open_tab(Tab::default());
        app.open_captures(&[path], other_merge_options()).unwrap();
        let first = app.tabs()[0].session_ref().unwrap();
        assert!(!Rc::ptr_eq(first, app.tabs()[1].session_ref().unwrap()));
    }

    #[test]
    fn sessions_on_one_capture_share_its_links_and_notes() {
        let env = Env::new();
        let path = two_call_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        app.open_tab(Tab::default());
        app.open_captures(std::slice::from_ref(&path), other_merge_options())
            .unwrap();
        let group = vec!["sip:n1@host".to_string(), "sip:n2@host".to_string()];
        let hash = app.tab().session().unwrap().hash.clone();
        let notes_file = annotations::notes_path(env.data.path(), &hash);

        app.link(&group);
        app.active = 0;
        assert!(app.call_rows().iter().all(|r| r.linked));
        press(&mut app, KeyCode::Enter);
        note_row(&mut app, 0, "zero");
        app.active = 1;
        press(&mut app, KeyCode::Enter);
        note_row(&mut app, 1, "one");
        app.active = 0;
        press(&mut app, KeyCode::Char('m'));

        assert_eq!(env.links_file(&app).groups, vec![group.clone()]);
        let saved = Annotations::load(&notes_file).unwrap();
        assert_eq!(saved.notes.len(), 2);
        for tab in app.tabs() {
            let session = tab.session().unwrap();
            assert_eq!(
                session.record.borrow().known_links.groups,
                vec![group.clone()]
            );
            assert_eq!(tab.annotations().unwrap().notes.len(), 2);
        }
    }

    #[test]
    fn every_unavailable_capture_is_reported_after_a_redecode() {
        let env = Env::new();
        let (mut app, first) = env.opened(5060);
        let second = env.capture("other.pcap", 6060);
        open_in_new_tab(&mut app, &second);
        std::fs::remove_file(&first).unwrap();
        std::fs::remove_file(&second).unwrap();
        let s = DecodeSettings {
            sip_ports: BTreeSet::from([5060, 6060]),
            ..DecodeSettings::default()
        };
        app.apply_settings(s).unwrap();
        let status = app.status.clone().unwrap().text;
        assert!(status.contains("call.pcap"), "{status}");
        assert!(status.contains("other.pcap"), "{status}");
    }

    #[test]
    fn reopening_a_shared_capture_keeps_one_record_and_its_unsaved_notes() {
        let env = Env::new();
        let path = three_row_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        open_in_new_tab(&mut app, &path);
        app.tab()
            .record_ref()
            .unwrap()
            .borrow_mut()
            .annotations_saving = false;
        press(&mut app, KeyCode::Enter);
        note_row(&mut app, 0, "unsaved");

        app.open_capture(&path).unwrap();
        let first = app.tabs()[0].record_ref().unwrap();
        let second = app.tabs()[1].record_ref().unwrap();
        assert!(Rc::ptr_eq(first, second));
        assert_eq!(app.tab().annotations().unwrap().notes.len(), 1);
    }

    /// `app` with `n` tabs on its capture, the last one active.
    fn tabs_on_one_capture(env: &Env, n: usize) -> App {
        let (mut app, path) = env.opened(5060);
        for _ in 1..n {
            open_in_new_tab(&mut app, &path);
        }
        app
    }

    #[test]
    fn capital_t_on_the_call_list_opens_the_cursor_call_in_a_new_tab() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Down);
        let call = app.call_rows()[1].call;
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().flow.as_ref().unwrap().call, call);
        assert_eq!(app.tabs()[0].screen, Screen::CallList);
        assert_eq!(app.tabs()[0].list_cursor, 1);
        let first = app.tabs()[0].session_ref().unwrap();
        assert!(Rc::ptr_eq(first, app.tab().session_ref().unwrap()));
    }

    #[test]
    fn capital_t_on_a_flow_row_opens_that_message_in_a_new_tab() {
        let env = Env::new();
        let path = three_row_capture(&env);
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        let flow = app.tab().flow.clone().unwrap();
        let message = flow.rows[2].message_id;
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().flow.as_ref().unwrap().call, flow.call);
        assert_eq!(app.tab().flow_cursor, 2);
        assert_eq!(app.current_message().unwrap().id, message);
        assert_eq!(app.tabs()[0].screen, Screen::Flow);
    }

    #[test]
    fn ctrl_t_in_the_picker_opens_the_chosen_capture_in_a_new_tab() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        env.capture("other.pcap", 6060);
        press(&mut app, KeyCode::Char('o'));
        type_str(&mut app, "other");
        ctrl(&mut app, 't');
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        let names = |tab: &Tab| tab.session().unwrap().paths[0].clone();
        assert!(names(&app.tabs()[0]).ends_with("call.pcap"));
        assert!(names(app.tab()).ends_with("other.pcap"));
    }

    #[test]
    fn ctrl_t_in_the_picker_on_the_empty_start_tab_uses_that_tab() {
        let env = Env::new();
        env.capture("call.pcap", 5060);
        let mut app = env.starting_app();
        ctrl(&mut app, 't');
        assert_eq!(app.tabs().len(), 1);
        assert!(app.tab().session_ref().is_some());
    }

    #[test]
    fn the_picker_reopens_in_the_folder_it_was_last_in() {
        let env = Env::new();
        env.capture("a.pcap", 5060);
        std::fs::create_dir(env.caps.path().join("sub")).unwrap();
        env.capture("sub/b.pcap", 5060);
        let mut app = env.starting_app();
        let sub = env.caps.path().join("sub");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.open_picker.as_ref().unwrap().dir, sub);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        press(&mut app, KeyCode::Char('o'));
        assert_eq!(app.popup, Popup::Open);
        assert_eq!(app.open_picker.as_ref().unwrap().dir, sub);
    }

    #[test]
    fn a_picked_file_deleted_before_enter_keeps_the_picker_and_its_picks() {
        let env = Env::new();
        let a = env.capture("a.pcap", 5060);
        let b = env.capture("b.pcap", 5070);
        let mut app = env.starting_app();
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.open_picker.as_ref().unwrap().picked, [a, b.clone()]);
        std::fs::remove_file(&b).unwrap();
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Open);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("b.pcap"), "{}", status.text);
        assert_eq!(app.open_picker.as_ref().unwrap().picked.len(), 2);
    }

    #[test]
    fn ctrl_t_in_the_picker_merges_the_selection_into_a_new_tab() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        env.capture("a.pcap", 5060);
        env.capture("b.pcap", 5070);
        press(&mut app, KeyCode::Char('o'));
        type_str(&mut app, ".pcap");
        let picker = app.open_picker.as_mut().unwrap();
        picker.picked = picker
            .entries
            .iter()
            .filter(|e| e.label.ends_with(".pcap") && e.label != "call.pcap")
            .map(|e| e.path.clone())
            .collect();
        ctrl(&mut app, 't');
        assert_eq!(app.popup, Popup::Merge);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.tabs()[0].session().unwrap().paths.len(), 1);
        assert_eq!(app.tab().session().unwrap().paths.len(), 2);
    }

    #[test]
    fn braces_switch_tabs_and_wrap_around() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 3);
        assert_eq!(app.active(), 2);
        press(&mut app, KeyCode::Char('}'));
        assert_eq!(app.active(), 0);
        press(&mut app, KeyCode::Char('{'));
        assert_eq!(app.active(), 2);
        press(&mut app, KeyCode::Char('{'));
        assert_eq!(app.active(), 1);
    }

    #[test]
    fn switching_tabs_says_which_tab_shows() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 3);
        press(&mut app, KeyCode::Char('}'));
        let status = app.status.clone().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert_eq!(status.text, "tab 1 of 3 \u{b7} Call List \u{b7} call.pcap");
    }

    #[test]
    fn g_then_a_digit_jumps_to_that_tab() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 3);
        app.active = 0;
        type_str(&mut app, "g3");
        assert_eq!(app.active(), 2);
        type_str(&mut app, "g9");
        assert_eq!(app.active(), 2, "a tab that is not open is ignored");
        type_str(&mut app, "g1");
        assert_eq!(app.active(), 0);
    }

    #[test]
    fn g_then_another_key_drops_the_g_and_handles_the_key() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        type_str(&mut app, "g/");
        assert!(app.tab().filter_editing);
        assert_eq!(app.active(), 1);
        press(&mut app, KeyCode::Esc);
        type_str(&mut app, "g}");
        assert_eq!(app.active(), 0);
    }

    #[test]
    fn the_first_g_keeps_the_status_line_until_a_key_acts() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        copy_item(&mut app, 'c');
        let copied = info_text(&app);
        assert!(copied.starts_with("copied"), "{copied}");
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(info_text(&app), copied, "the first g does not act");
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.status, None, "gg acts and clears the status");
    }

    #[test]
    fn the_typed_call_list_filter_keeps_the_tab_characters() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        press(&mut app, KeyCode::Char('/'));
        type_str(&mut app, "T{}g1");
        ctrl(&mut app, 'w');
        assert_eq!(app.filter(), "T{}g1");
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
    }

    #[test]
    fn ctrl_w_closes_the_tab_and_activates_its_neighbour() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 3);
        app.active = 1;
        app.tab_mut().list_cursor = 3;
        app.tabs[2].list_cursor = 2;
        ctrl(&mut app, 'w');
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        assert_eq!(app.tab().list_cursor, 2, "the right neighbour is active");
        ctrl(&mut app, 'w');
        assert_eq!(app.tabs().len(), 1);
        assert_eq!(app.active(), 0, "the last tab falls back to the left");
        assert!(app.status.as_ref().unwrap().text.starts_with("tab 1 of 1"));
    }

    #[test]
    fn closing_the_last_tab_leaves_an_empty_tab_and_opens_the_picker() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Enter);
        ctrl(&mut app, 'w');
        assert_eq!(app.tabs().len(), 1);
        assert_eq!(app.active(), 0);
        assert!(app.tab().session_ref().is_none());
        assert_eq!(app.tab().screen, Screen::CallList);
        assert_eq!(app.popup, Popup::Open);
        assert!(app.open_picker.is_some());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.screen(), Screen::Quit);
    }

    #[test]
    fn tab_labels_name_the_view_in_at_most_24_characters() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        assert_eq!(app.tab().label(), "Call List");
        let row = app
            .call_rows()
            .iter()
            .position(|r| r.key == "sip:abc@host")
            .unwrap();
        app.tab_mut().list_cursor = row;
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().label(), "INVITE abc");
        assert_eq!(Tab::default().label(), "empty");
        let long = format!("{} {}", "X".repeat(30), "y");
        let cut = tab_label(&long);
        assert_eq!(cut.chars().count(), MAX_TAB_LABEL);
        assert!(cut.ends_with('\u{2026}'));
    }

    /// A fresh app on the same data and capture folders, as after a
    /// restart, with the saved tabs restored.
    fn restarted(env: &Env) -> App {
        let mut app = env.starting_app();
        app.restore_tabs();
        app
    }

    /// Opens the Flow of the first call with at least two messages.
    fn open_a_long_flow(app: &mut App) {
        let row = app
            .call_rows()
            .iter()
            .position(|r| app.build_flow(r.call).rows.len() >= 2)
            .expect("a call with two messages");
        app.tab_mut().list_cursor = row;
        press(app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn two_tabs_round_trip_through_tabs_json() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        app.tab_mut().list_cursor = 2;
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.tab().screen, Screen::Flow);
        app.switch_to(0);
        let saved = app.tabs()[1].flow_cursor;
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 2);
        assert_eq!(restored.active(), 0);
        assert_eq!(restored.tabs()[0].screen, Screen::CallList);
        assert_eq!(restored.tabs()[0].list_cursor, 2);
        assert_eq!(restored.tabs()[1].screen, Screen::Flow);
        assert_eq!(restored.tabs()[1].flow_cursor, saved);
        assert_eq!(restored.popup, Popup::None);
        let session = restored.tabs()[0].session().unwrap();
        assert_eq!(session.paths, vec![std::path::absolute(path).unwrap()]);
    }

    /// The app as `main` starts it: tabs restored, then the greeting.
    fn started(env: &Env) -> App {
        let mut app = restarted(env);
        app.show_greeting();
        app
    }

    #[test]
    fn start_shows_the_greeting_and_enter_goes_to_the_restored_tab() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        app.save_tabs();
        let mut app = started(&env);
        assert_eq!(app.screen(), Screen::Greeting);
        assert_eq!(app.popup, Popup::None);
        assert!(app.greeting_elapsed().is_some());
        assert_eq!(app.open_tab_count(), 1);
        assert_eq!(app.tab().screen, Screen::Message, "restored behind");
        assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
        assert_eq!(app.screen(), Screen::Message);
        assert_eq!(app.popup, Popup::None);
        assert!(app.greeting_elapsed().is_none());
    }

    #[test]
    fn a_capture_given_at_start_opens_on_its_call_list() {
        let env = Env::new();
        let path = env.capture("call.pcap", 5060);
        let mut app = restarted(&env);
        app.open_at_start(&path);
        assert_eq!(app.open_tab_count(), 1);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.screen(), Screen::CallList);
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![std::path::absolute(&path).unwrap()]);
    }

    #[test]
    fn a_capture_given_at_start_comes_after_the_restored_tabs() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.save_tabs();
        let second = env.capture("second.pcap", 6060);
        let mut app = restarted(&env);
        app.open_at_start(&second);
        assert_eq!(app.open_tab_count(), 2);
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![std::path::absolute(&second).unwrap()]);
    }

    #[test]
    fn a_capture_already_open_in_a_restored_tab_is_shown_not_reopened() {
        let env = Env::new();
        let (mut app, first) = env.opened(5060);
        app.save_tabs();
        let mut app = restarted(&env);
        let second = env.capture("second.pcap", 6060);
        app.open_at_start(&second);
        assert_eq!(app.open_tab_count(), 2);
        app.open_at_start(&first);
        assert_eq!(app.open_tab_count(), 2, "no duplicate tab");
        let session = app.tab().session().unwrap();
        assert_eq!(session.paths, vec![std::path::absolute(&first).unwrap()]);
    }

    /// With nothing open, a failed start lands in the Open picker with the
    /// error on the status line, so the user can pick another file.
    #[test]
    fn a_file_that_is_not_a_capture_given_at_start_shows_an_error() {
        let env = Env::new();
        let path = env.caps.path().join("notes.txt");
        std::fs::write(&path, b"not a capture").unwrap();
        let mut app = restarted(&env);
        app.open_at_start(&path);
        assert_eq!(app.open_tab_count(), 0);
        assert_eq!(app.popup, Popup::Open);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("notes.txt"), "{}", status.text);
    }

    #[test]
    fn with_no_tabs_enter_on_the_greeting_opens_the_picker() {
        let env = Env::new();
        let mut app = started(&env);
        assert_eq!(app.screen(), Screen::Greeting);
        assert_eq!(app.popup, Popup::None, "the picker waits behind");
        assert_eq!(app.open_tab_count(), 0);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.popup, Popup::Open);
        assert!(app.open_picker.is_some());
        assert_eq!(app.screen(), Screen::CallList);
    }

    #[test]
    fn greeting_o_opens_the_picker_question_mark_the_keys_and_q_quits() {
        let env = Env::new();
        two_saved_tabs(&env);
        let mut app = started(&env);
        press(&mut app, KeyCode::Char('?'));
        assert_eq!(app.popup, Popup::Keys);
        assert_eq!(app.screen(), Screen::Greeting);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.screen(), Screen::Greeting);
        press(&mut app, KeyCode::Char('o'));
        assert_eq!(app.popup, Popup::Open);
        assert_ne!(app.screen(), Screen::Greeting);
        let mut app = started(&env);
        assert_eq!(press(&mut app, KeyCode::Char('q')), Action::Quit);
    }

    #[test]
    fn other_keys_on_the_greeting_do_nothing() {
        let env = Env::new();
        two_saved_tabs(&env);
        let mut app = started(&env);
        let active = app.active();
        for code in [
            KeyCode::Char('T'),
            KeyCode::Char('}'),
            KeyCode::Char('j'),
            KeyCode::Char('s'),
            KeyCode::Char('g'),
            KeyCode::Char('2'),
            KeyCode::Esc,
            KeyCode::Down,
        ] {
            assert_eq!(press(&mut app, code), Action::Continue);
        }
        ctrl(&mut app, 't');
        ctrl(&mut app, 'w');
        assert_eq!(app.screen(), Screen::Greeting);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), active);
    }

    #[test]
    fn q_shows_the_quit_screen_and_n_or_esc_go_back_exactly() {
        let env = Env::new();
        two_saved_tabs(&env);
        for back in [KeyCode::Char('n'), KeyCode::Esc] {
            let mut app = restarted(&env);
            app.switch_to(1);
            app.tab_mut().list_cursor = 1;
            press(&mut app, KeyCode::Char('q'));
            assert_eq!(app.screen(), Screen::Quit);
            assert_eq!(app.popup, Popup::None, "no popup box");
            assert!(app.animation_elapsed().is_some(), "the skull turns");
            press(&mut app, back);
            assert_eq!(app.screen(), Screen::CallList);
            assert_eq!(app.active(), 1);
            assert_eq!(app.tab().list_cursor, 1);
            assert!(app.animation_elapsed().is_none(), "the animation stops");
        }
    }

    #[test]
    fn the_quit_screen_ignores_every_other_key_and_y_quits() {
        let env = Env::new();
        two_saved_tabs(&env);
        let mut app = restarted(&env);
        press(&mut app, KeyCode::Char('q'));
        let tabs = app.tabs().len();
        for code in [
            KeyCode::Char('T'),
            KeyCode::Char('j'),
            KeyCode::Char('?'),
            KeyCode::Char('o'),
            KeyCode::Char('q'),
            KeyCode::Enter,
            KeyCode::Down,
        ] {
            assert_eq!(press(&mut app, code), Action::Continue);
        }
        ctrl(&mut app, 't');
        ctrl(&mut app, 'w');
        assert_eq!(app.screen(), Screen::Quit);
        assert_eq!(app.popup, Popup::None);
        assert_eq!(app.tabs().len(), tabs);
        assert_eq!(press(&mut app, KeyCode::Char('y')), Action::Quit);
    }

    #[test]
    fn tabs_json_never_stores_the_greeting() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        app.save_tabs();
        let before = std::fs::read_to_string(tabs_json(&env)).unwrap();
        let mut app = started(&env);
        app.save_tabs();
        let saved = std::fs::read_to_string(tabs_json(&env)).unwrap();
        assert!(!saved.to_lowercase().contains("greeting"), "{saved}");
        assert!(saved.contains("\"flow\""), "{saved}");
        assert_eq!(saved, before);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn restored_tabs_on_one_capture_share_one_session() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('T'));
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 2);
        let first = restored.tabs()[0].session_ref().unwrap();
        let second = restored.tabs()[1].session_ref().unwrap();
        assert!(Rc::ptr_eq(first, second));
    }

    #[test]
    fn a_missing_capture_skips_its_tab_and_the_others_restore() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let other = env.capture("other.pcap", 6060);
        open_in_new_tab(&mut app, &other);
        app.switch_to(0);
        std::fs::remove_file(&other).unwrap();
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 1);
        assert_eq!(restored.tab().capture_name(), "call.pcap");
        let status = restored.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("other.pcap"), "{}", status.text);
    }

    #[test]
    fn one_status_lists_every_skipped_capture() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let second = env.capture("second.pcap", 6060);
        let third = env.capture("third.pcap", 7070);
        open_in_new_tab(&mut app, &second);
        open_in_new_tab(&mut app, &third);
        app.switch_to(0);
        std::fs::remove_file(&second).unwrap();
        std::fs::write(&third, b"changed bytes").unwrap();
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 1);
        let text = &restored.status.as_ref().unwrap().text;
        assert!(text.contains("second.pcap"), "{text}");
        assert!(text.contains("third.pcap"), "{text}");
    }

    #[test]
    fn a_changed_capture_is_skipped() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let other = env.capture("other.pcap", 6060);
        open_in_new_tab(&mut app, &other);
        app.switch_to(1);
        env.capture("other.pcap", 6061);
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 1);
        assert!(restored
            .status
            .as_ref()
            .unwrap()
            .text
            .contains("other.pcap"));
    }

    #[test]
    fn nothing_restores_starts_with_the_open_picker() {
        let env = Env::new();
        let (mut app, path) = env.opened(5060);
        app.switch_to(0);
        std::fs::remove_file(path).unwrap();
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 1);
        assert!(restored.tab().session_ref().is_none());
        assert_eq!(restored.popup, Popup::Open);
        assert!(restored.open_picker.is_some());
        assert_eq!(restored.status.as_ref().unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn no_saved_tabs_starts_as_today() {
        let env = Env::new();
        let restored = restarted(&env);
        assert_eq!(restored.popup, Popup::Open);
        assert!(restored.status.is_none());
    }

    #[test]
    fn the_flow_cursor_is_re_seated_by_fingerprint() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        press(&mut app, KeyCode::Down);
        let at = app.tab().flow_cursor;
        assert!(at > 0);
        let fingerprint = app.tab().flow.as_ref().unwrap().rows[at]
            .fingerprint
            .clone();
        press(&mut app, KeyCode::Char('T'));
        app.switch_to(0);
        let restored = restarted(&env);
        for tab in restored.tabs() {
            assert_eq!(tab.screen, Screen::Flow);
            let row = &tab.flow.as_ref().unwrap().rows[tab.flow_cursor];
            assert_eq!(row.fingerprint, fingerprint);
        }
    }

    #[test]
    fn the_message_screen_restores_like_the_flow() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        let at = app.tab().flow_cursor;
        app.switch_to(0);
        let other = restarted(&env);
        assert_eq!(other.tab().screen, Screen::Message);
        assert_eq!(other.tab().flow_cursor, at);
    }

    #[test]
    fn a_diff_restores_as_the_flow_of_its_a_side() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        press(&mut app, KeyCode::Char(' '));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Diff);
        let a = app.tab().diff_pair.unwrap().0;
        let fingerprint = app
            .tab()
            .session()
            .unwrap()
            .store
            .fingerprint(a)
            .to_string();
        app.switch_to(0);
        let restored = restarted(&env);
        assert_eq!(restored.tab().screen, Screen::Flow);
        let tab = restored.tab();
        assert_eq!(
            tab.flow.as_ref().unwrap().rows[tab.flow_cursor].fingerprint,
            fingerprint
        );
        assert!(tab.diff_rows.is_empty());
    }

    #[test]
    fn filter_and_view_options_restore() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        app.set_filter("abc");
        app.tab_mut().show_raw = false;
        app.switch_to(0);
        let restored = restarted(&env);
        assert_eq!(restored.tab().filter(), "abc");
        assert!(!restored.tab().show_raw);
    }

    #[test]
    fn a_merged_tab_restores_with_its_merge_options() {
        let env = Env::new();
        let (a, b) = two_captures(&env);
        let opts = MergeOptions {
            captured_on: vec!["alpha".to_string(), "beta".to_string()],
            ..MergeOptions::default()
        };
        let mut app = env.app();
        app.open_captures(&[a, b], opts.clone()).unwrap();
        app.switch_to(0);
        let restored = restarted(&env);
        let session = restored.tab().session().unwrap();
        assert_eq!(session.paths.len(), 2);
        assert_eq!(session.merge_options, opts);
    }

    #[test]
    fn quitting_saves_the_tabs() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('q'));
        assert_eq!(press(&mut app, KeyCode::Char('y')), Action::Quit);
        assert_eq!(restarted(&env).tabs().len(), 1);
        assert!(restarted(&env).tab().session_ref().is_some());
    }

    #[test]
    fn a_failed_save_is_an_error_status_and_never_blocks_quitting() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        let tabs = env.data.path().join(crate::tabs_file::TABS_FILE);
        std::fs::remove_file(&tabs).unwrap();
        std::fs::create_dir(&tabs).unwrap();
        press(&mut app, KeyCode::Char('q'));
        assert_eq!(press(&mut app, KeyCode::Char('y')), Action::Quit);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("tabs"), "{}", status.text);
    }

    #[test]
    fn closing_a_tab_saves_the_remaining_tabs() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(restarted(&env).tabs().len(), 2);
        app.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
        assert_eq!(restarted(&env).tabs().len(), 1);
    }

    #[test]
    fn switching_tabs_saves_the_active_one() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('T'));
        press(&mut app, KeyCode::Char('{'));
        assert_eq!(restarted(&env).active(), 0);
        press(&mut app, KeyCode::Char('}'));
        assert_eq!(restarted(&env).active(), 1);
    }

    /// Path of the tabs file in the test data folder.
    fn tabs_json(env: &Env) -> PathBuf {
        env.data.path().join(crate::tabs_file::TABS_FILE)
    }

    /// Saves two tabs (`call.pcap` and `other.pcap`) and returns the path
    /// of the second.
    fn two_saved_tabs(env: &Env) -> (PathBuf, PathBuf) {
        let (mut app, first) = env.opened(5060);
        let other = env.capture("other.pcap", 6060);
        open_in_new_tab(&mut app, &other);
        app.switch_to(0);
        (first, other)
    }

    #[test]
    fn an_unmounted_drive_does_not_lose_the_saved_tabs() {
        let env = Env::new();
        let (first, other) = two_saved_tabs(&env);
        let (a, b) = (
            std::fs::read(&first).unwrap(),
            std::fs::read(&other).unwrap(),
        );
        std::fs::remove_file(&first).unwrap();
        std::fs::remove_file(&other).unwrap();
        let mut app = restarted(&env);
        assert!(app.tab().session_ref().is_none());
        press(&mut app, KeyCode::Esc);
        assert_eq!(press(&mut app, KeyCode::Char('y')), Action::Quit);
        std::fs::write(&first, a).unwrap();
        std::fs::write(&other, b).unwrap();
        assert_eq!(restarted(&env).tabs().len(), 2);
    }

    #[test]
    fn skipped_tabs_are_kept_until_the_user_opens_a_capture() {
        let env = Env::new();
        let (first, other) = two_saved_tabs(&env);
        let held = std::fs::read(&other).unwrap();
        std::fs::remove_file(&other).unwrap();
        let mut app = restarted(&env);
        app.switch_to(0);
        std::fs::write(&other, &held).unwrap();
        assert_eq!(restarted(&env).tabs().len(), 2);
        std::fs::remove_file(&other).unwrap();
        let mut app = restarted(&env);
        open_in_new_tab(&mut app, &first);
        std::fs::write(&other, &held).unwrap();
        assert_eq!(restarted(&env).tabs().len(), 2);
    }

    #[test]
    fn a_corrupt_tabs_file_is_moved_aside_not_overwritten() {
        let env = Env::new();
        std::fs::write(tabs_json(&env), b"{ not json").unwrap();
        let app = restarted(&env);
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
        let aside = tabs_json(&env).with_extension("json.corrupt");
        assert_eq!(std::fs::read(aside).unwrap(), b"{ not json");
    }

    #[test]
    fn restoring_leaves_the_recent_list_and_its_file_alone() {
        let env = Env::new();
        let (first, other) = two_saved_tabs(&env);
        let list = vec![PathBuf::from("/x/z.pcap"), other, first];
        let file = env.data.path().join(RECENT_FILE);
        save_recent(&file, &list).unwrap();
        let before = std::fs::read(&file).unwrap();
        let restored = restarted(&env);
        assert_eq!(restored.tabs().len(), 2);
        assert_eq!(restored.recent, list);
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }

    #[test]
    fn tabs_json_holds_no_names_or_folders() {
        let env = Env::new();
        let mut app = env.app();
        app.settings
            .hosts
            .insert("10.0.0.1".parse().unwrap(), "secretname".into());
        app.settings.export_dir = Some(PathBuf::from("/private/exports"));
        app.open_capture(&env.capture("call.pcap", 5060)).unwrap();
        app.switch_to(0);
        let text = std::fs::read_to_string(tabs_json(&env)).unwrap();
        assert!(!text.contains("secretname"), "{text}");
        assert!(!text.contains("exports"), "{text}");
    }

    #[test]
    fn changed_decode_settings_are_an_info_note_apart_from_errors() {
        let env = Env::new();
        let _ = two_saved_tabs(&env);
        let mut app = env.starting_app();
        app.settings.sip_ports.insert(9999);
        app.restore_tabs();
        assert_eq!(app.tabs().len(), 2);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert!(status.text.contains("settings"), "{}", status.text);
    }

    #[test]
    fn changed_decode_settings_survive_a_skipped_tab() {
        let env = Env::new();
        let (_, other) = two_saved_tabs(&env);
        std::fs::remove_file(&other).unwrap();
        let mut app = env.starting_app();
        app.settings.sip_ports.insert(9999);
        app.restore_tabs();
        assert_eq!(app.tabs().len(), 1);
        let status = app.status.as_ref().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(
            status.text.contains(SETTINGS_CHANGED_INFO),
            "{}",
            status.text
        );
        assert!(status.text.contains("tabs skipped"), "{}", status.text);
    }

    #[test]
    fn restoring_keeps_the_links_status_of_every_tab() {
        let env = Env::new();
        let (first, _) = two_saved_tabs(&env);
        let hash = capture_hash(&std::fs::read(&first).unwrap());
        let links = links_path(env.data.path(), &hash);
        std::fs::create_dir_all(links.parent().unwrap()).unwrap();
        std::fs::write(&links, b"not json").unwrap();
        // A non-empty folder where the file would be moved aside.
        let aside = links.with_extension("json.corrupt");
        std::fs::create_dir(&aside).unwrap();
        std::fs::write(aside.join("keep"), b"x").unwrap();
        let app = restarted(&env);
        assert_eq!(app.tabs().len(), 2);
        let status = app.status.as_ref().expect("the links status of tab 1");
        assert_eq!(status.kind, StatusKind::Error);
        assert!(
            status.text.contains("cannot move it aside"),
            "{}",
            status.text
        );
    }

    #[test]
    fn a_failed_save_on_switch_keeps_the_announcement_and_is_not_retried() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        press(&mut app, KeyCode::Char('T'));
        std::fs::remove_file(tabs_json(&env)).unwrap();
        std::fs::create_dir(tabs_json(&env)).unwrap();
        press(&mut app, KeyCode::Char('{'));
        let text = app.status.as_ref().unwrap().text.clone();
        assert!(text.contains("tab 1 of 2"), "{text}");
        assert!(text.contains("cannot save tabs"), "{text}");
        press(&mut app, KeyCode::Char('}'));
        let text = app.status.as_ref().unwrap().text.clone();
        assert!(text.contains("tab 2 of 2"), "{text}");
        assert!(!text.contains("cannot save tabs"), "{text}");
    }

    #[test]
    fn a_tab_with_an_unknown_screen_skips_only_that_tab() {
        let env = Env::new();
        let _ = two_saved_tabs(&env);
        let path = tabs_json(&env);
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json["tabs"][1]["screen"] = serde_json::json!("bogus");
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let app = restarted(&env);
        assert_eq!(app.tabs().len(), 1);
        assert_eq!(app.status.as_ref().unwrap().kind, StatusKind::Error);
    }

    #[test]
    fn the_flow_screen_also_seats_the_call_list_cursor() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_a_long_flow(&mut app);
        let key = app.call_rows()[app.tab().list_cursor].key.clone();
        app.switch_to(0);
        let mut restored = restarted(&env);
        assert_eq!(restored.call_rows()[restored.tab().list_cursor].key, key);
        press(&mut restored, KeyCode::Esc);
        assert_eq!(restored.call_rows()[restored.tab().list_cursor].key, key);
    }

    #[test]
    fn the_second_of_two_identical_messages_re_seats_to_its_own_row() {
        let env = Env::new();
        let invite = sip(
            "INVITE sip:x SIP/2.0",
            "d1@host",
            "<sip:x>",
            "<sip:y>",
            "id",
        );
        let frame = udp_v4("10.0.0.5:5060", "10.0.0.6:5060", &invite);
        let packets = [(1.0, frame.clone()), (1.4, frame)];
        let path = write_capture(&env, "dup.pcap", &pcap_bytes(LINKTYPE_ETHERNET, &packets));
        let mut app = env.app();
        app.open_capture(&path).unwrap();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        let rows = &app.tab().flow.as_ref().unwrap().rows;
        assert_eq!(rows.len(), 2);
        assert!(rows[1].fingerprint.ends_with("#2"));
        app.switch_to(0);
        let restored = restarted(&env);
        assert_eq!(restored.tab().flow_cursor, 1);
    }

    #[test]
    fn opening_a_capture_saves_the_tabs() {
        let env = Env::new();
        let (_app, _) = env.opened(5060);
        assert_eq!(restarted(&env).tabs().len(), 1);
    }

    /// The UE of the cross-trace tests.
    const UE_IP: &str = "10.1.0.1";
    /// The relay of the cross-trace tests.
    const RELAY_IP: &str = "10.1.0.2";
    /// The service node of the cross-trace tests.
    const SVC_IP: &str = "10.1.0.9";
    /// The gate of the cross-trace tests, reached only by the new run.
    const GATE_IP: &str = "10.1.0.7";

    /// One SIP message of a run: `start` from `src` to `dst` (bare IPs on
    /// port 5060) in the call `call_id`, with the run's icid.
    fn run_sip(
        start: &str,
        src: &str,
        dst: &str,
        call_id: &str,
        cseq: &str,
        icid: &str,
    ) -> Vec<u8> {
        let (from, to) = (format!("{src}:5060"), format!("{dst}:5060"));
        let text = format!(
            "{start}\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bK{icid}{src}\r\nFrom: <sip:alice@a.example.com>;tag={icid}\r\n\
             To: <sip:bob@b.example.com>\r\nCall-ID: {call_id}\r\nCSeq: {cseq}\r\n\
             P-Charging-Vector: icid-value=\"{icid}\";orig-ioi=home\r\nContent-Length: 0\r\n\r\n"
        );
        udp_v4(&from, &to, text.as_bytes())
    }

    /// A call through a service node: UE to relay, relay to svc, svc back
    /// to the relay, then a 200 OK. `new` adds a 100 Trying first and an
    /// INVITE to the gate with its own icid at the end, so rows sit at
    /// other places.
    fn svc_run(new: bool) -> Vec<(f64, Vec<u8>)> {
        let (call, icid) = match new {
            true => ("new@host", "icid-new"),
            false => ("old@host", "icid-old"),
        };
        let invite = "INVITE sip:bob@b.example.com SIP/2.0";
        let mut packets = vec![(
            1.0,
            run_sip(invite, UE_IP, RELAY_IP, call, "1 INVITE", icid),
        )];
        if new {
            let trying = run_sip(
                "SIP/2.0 100 Trying",
                RELAY_IP,
                UE_IP,
                call,
                "1 INVITE",
                icid,
            );
            packets.push((1.1, trying));
        }
        packets.push((
            1.2,
            run_sip(invite, RELAY_IP, SVC_IP, call, "1 INVITE", icid),
        ));
        packets.push((
            1.3,
            run_sip(invite, SVC_IP, RELAY_IP, call, "1 INVITE", icid),
        ));
        if new {
            let gate_icid = format!("{icid}-gate");
            packets.push((
                1.4,
                run_sip(invite, RELAY_IP, GATE_IP, call, "1 INVITE", &gate_icid),
            ));
        }
        packets.push((
            1.5,
            run_sip("SIP/2.0 200 OK", RELAY_IP, UE_IP, call, "1 INVITE", icid),
        ));
        packets
    }

    /// Two tabs: `old.pcap` (tab 1) and `new.pcap` (tab 2), each on the
    /// Flow of its call, servers named; tab 2 is active.
    fn old_and_new_tabs(env: &Env) -> App {
        let mut app = env.app();
        let mut settings = DecodeSettings::default();
        for (ip, name) in [
            (UE_IP, "ue"),
            (RELAY_IP, "relay"),
            (SVC_IP, "svc"),
            (GATE_IP, "gate"),
        ] {
            settings.hosts.insert(ip.parse().unwrap(), name.to_string());
        }
        app.apply_settings(settings).unwrap();
        for (name, new) in [("old.pcap", false), ("new.pcap", true)] {
            let bytes = pcap_bytes(LINKTYPE_ETHERNET, &svc_run(new));
            let path = env.caps.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            if new {
                open_in_new_tab(&mut app, &path);
            } else {
                app.open_capture(&path).unwrap();
            }
            press(&mut app, KeyCode::Enter);
            assert_eq!(app.tab().screen, Screen::Flow);
        }
        app
    }

    /// Index of the Flow row from lane `from` to lane `to` labelled `label`.
    fn flow_row(app: &App, label: &str, from: &str, to: &str) -> usize {
        let flow = app.tab().flow.as_ref().unwrap();
        flow.rows
            .iter()
            .position(|r| {
                r.label == label && flow.lanes[r.from].name == from && flow.lanes[r.to].name == to
            })
            .unwrap_or_else(|| panic!("no {label} {from} to {to}"))
    }

    /// Puts the Flow cursor on `row` and presses space.
    fn mark_row(app: &mut App, row: usize) {
        app.tab_mut().flow_cursor = row;
        press(app, KeyCode::Char(' '));
    }

    /// The status text, asserting that it is an info status.
    fn info_text(app: &App) -> String {
        let status = app.status.as_ref().expect("a status");
        assert_eq!(status.kind, StatusKind::Info, "{}", status.text);
        status.text.clone()
    }

    #[test]
    fn space_in_another_tab_diffs_across_captures_in_a_new_tab() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        let a_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, a_row);
        let a_id = app.tab().flow.as_ref().unwrap().rows[a_row].message_id;
        assert_eq!(
            app.mark_a,
            Some(MarkRef {
                tab: 0,
                message: a_id
            })
        );
        app.switch_to(1);
        let b_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, b_row);
        assert_eq!(app.tabs().len(), 3);
        assert_eq!(app.active(), 2);
        assert_eq!(app.mark_a, None);
        let tab = app.tab();
        assert_eq!(tab.screen, Screen::Diff);
        assert_eq!(tab.label(), "diff INVITE old\u{2194}new");
        assert!(tab.label().chars().count() <= MAX_TAB_LABEL);
        let sides = tab.diff_sides.as_ref().unwrap();
        assert_eq!((sides[0].tab, sides[1].tab), (Some(0), Some(1)));
        // Per-run values are compared across captures and carry the mark.
        let rows = &tab.diff_rows;
        let field = |name: &str| rows.iter().find(|r| r.field == name).unwrap();
        for name in ["Call-ID", "P-Charging-Vector", "From"] {
            assert_eq!(field(name).status, Status::Changed, "{name}");
            assert!(field(name).per_run, "{name}");
        }
        // The A and B tabs keep their flows.
        assert_eq!(app.tabs()[0].screen, Screen::Flow);
        assert_eq!(app.tabs()[1].screen, Screen::Flow);
    }

    #[test]
    fn a_diff_inside_one_capture_keeps_per_run_fields() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(1);
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.active(), 2, "a second tab on new.pcap");
        let a_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, a_row);
        app.switch_to(1);
        let b_row = flow_row(&app, "INVITE", "relay", "gate");
        mark_row(&mut app, b_row);
        assert_eq!(app.tab().screen, Screen::Diff);
        assert_eq!(app.tab().label(), "diff INVITE new\u{2194}new");
        let rows = &app.tab().diff_rows;
        let request = rows.iter().find(|r| r.field == "Request").unwrap();
        assert_eq!(request.status, Status::Same);
        let pcv = rows
            .iter()
            .find(|r| r.field == "P-Charging-Vector")
            .unwrap();
        assert_eq!(
            pcv.status,
            Status::Changed,
            "the icid compares inside one capture"
        );
    }

    #[test]
    fn equals_jumps_to_the_matching_invite_leaving_svc() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        let a_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, a_row);
        app.switch_to(1);
        assert_eq!(app.tab().flow_cursor, 0);
        press(&mut app, KeyCode::Char('='));
        let target = flow_row(&app, "INVITE", "svc", "relay");
        assert_ne!(target, a_row, "the rows sit at other places");
        assert_eq!(app.tab().flow_cursor, target);
        assert_eq!(app.mark_a.map(|m| m.tab), Some(0), "the mark stays");
    }

    #[test]
    fn equals_reports_when_this_flow_has_no_match() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        press(&mut app, KeyCode::Char('='));
        assert!(
            info_text(&app).contains("no message is marked"),
            "{:?}",
            app.status
        );
        let a_row = flow_row(&app, "INVITE", "relay", "gate");
        mark_row(&mut app, a_row);
        app.switch_to(0);
        app.tab_mut().flow_cursor = 1;
        press(&mut app, KeyCode::Char('='));
        assert_eq!(app.tab().flow_cursor, 1, "the cursor stays");
        assert!(info_text(&app).contains("no match"), "{:?}", app.status);
    }

    #[test]
    fn closing_tabs_moves_the_mark_and_closing_its_tab_clears_it() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.tabs().len(), 3);
        app.switch_to(1);
        mark_row(&mut app, 0);
        let message = app.mark_a.unwrap().message;
        app.switch_to(2);
        ctrl(&mut app, 'w');
        assert_eq!(
            app.mark_a,
            Some(MarkRef { tab: 1, message }),
            "a later tab closed"
        );
        app.switch_to(0);
        ctrl(&mut app, 'w');
        assert_eq!(
            app.mark_a,
            Some(MarkRef { tab: 0, message }),
            "an earlier tab closed"
        );
        assert_eq!(
            app.tab().flow.as_ref().map(|f| f.rows[0].message_id),
            Some(message)
        );
        ctrl(&mut app, 'w');
        assert_eq!(app.mark_a, None);
        assert!(
            info_text(&app).contains("mark A cleared"),
            "{:?}",
            app.status
        );
    }

    #[test]
    fn the_flow_of_another_tab_says_where_a_is() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        mark_row(&mut app, 0);
        app.switch_to(1);
        app.status = None;
        assert_eq!(
            crate::ui::flow::mark_status(&app).as_deref(),
            Some("\u{25c6} A is in tab 1 (old.pcap)")
        );
        let mut t = Terminal::new(TestBackend::new(120, 30)).unwrap();
        t.draw(|f| crate::ui::draw(f, &app)).unwrap();
        let buf = t.backend().buffer().clone();
        let status: String = (0..120).map(|x| buf[(x, 28)].symbol()).collect();
        assert!(
            status.starts_with("\u{25c6} A is in tab 1 (old.pcap)"),
            "{status}"
        );
        app.switch_to(0);
        assert_eq!(
            crate::ui::flow::mark_status(&app),
            None,
            "A's own tab shows the glyph"
        );
    }

    #[test]
    fn the_diff_header_names_each_sides_tab_and_file() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        let a_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, a_row);
        app.switch_to(1);
        let b_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, b_row);
        let mut t = Terminal::new(TestBackend::new(160, 20)).unwrap();
        t.draw(|f| crate::ui::diff::draw(f, f.area(), &app))
            .unwrap();
        let buf = t.backend().buffer().clone();
        let title: String = (0..160).map(|x| buf[(x, 0)].symbol()).collect();
        let title = title.trim_end();
        assert!(title.starts_with("A "), "{title}");
        assert!(
            title.contains(" INVITE (tab 1, old.pcap)  vs  B "),
            "{title}"
        );
        assert!(title.ends_with(" INVITE (tab 2, new.pcap)"), "{title}");
        // Closing A's source tab leaves its file in the header.
        app.switch_to(0);
        ctrl(&mut app, 'w');
        app.switch_to(1);
        let title = crate::ui::diff::title_line(&app);
        assert!(title.contains(" INVITE (old.pcap)  vs  B "), "{title}");
        assert!(title.ends_with(" INVITE (tab 1, new.pcap)"), "{title}");
    }

    #[test]
    fn a_diff_inside_one_tab_opens_in_place_and_esc_returns_to_the_flow() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        let a_row = flow_row(&app, "INVITE", "svc", "relay");
        mark_row(&mut app, a_row);
        let b_row = flow_row(&app, "INVITE", "relay", "gate");
        mark_row(&mut app, b_row);
        assert_eq!(app.tabs().len(), 2);
        assert_eq!(app.active(), 1);
        assert_eq!(app.tab().screen, Screen::Diff);
        assert_eq!(app.tab().diff_sides, None);
        assert_eq!(app.tab().label(), "diff INVITE INVITE");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert_eq!(app.tab().flow_cursor, b_row);
    }

    #[test]
    fn a_diff_in_place_drops_the_sides_of_an_earlier_cross_tab_diff() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        mark_row(&mut app, 0);
        app.switch_to(1);
        mark_row(&mut app, 0);
        assert!(app.tab().diff_sides.is_some());
        press(&mut app, KeyCode::Esc);
        mark_row(&mut app, 0);
        mark_row(&mut app, 1);
        assert_eq!(app.tabs().len(), 3);
        assert_eq!(app.tab().screen, Screen::Diff);
        assert_eq!(app.tab().diff_sides, None);
    }

    /// A Credit-Control request of `kind` (1 initial, 2 update, 3
    /// termination) in session `session`, hop-by-hop `hop`.
    fn ccr(session: &str, kind: u32, hop: u32) -> Vec<u8> {
        let body = [
            avp(263, session.as_bytes()),
            avp(264, b"ingress.ims"),
            avp(293, b"billing.ims"),
            avp(416, &kind.to_be_bytes()),
        ]
        .concat();
        let mut out = vec![1];
        out.extend_from_slice(&((20 + body.len()) as u32).to_be_bytes()[1..]);
        out.push(0x80);
        out.extend_from_slice(&CMD_CREDIT_CONTROL.to_be_bytes()[1..]);
        out.extend_from_slice(&4u32.to_be_bytes());
        out.extend_from_slice(&hop.to_be_bytes());
        out.extend_from_slice(&hop.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn equals_matches_a_ccr_u_to_a_ccr_u_not_to_a_ccr_i() {
        let env = Env::new();
        let mut app = env.app();
        // Old: CCR-I, CCR-U, CCR-T. New: two CCR-I, then CCR-U, CCR-T.
        for (name, kinds) in [
            ("old.pcap", &[1, 2, 3][..]),
            ("new.pcap", &[1, 1, 2, 3][..]),
        ] {
            let mut seq = 1u32;
            let mut packets: Vec<(f64, Vec<u8>)> = Vec::new();
            for (&kind, hop) in kinds.iter().zip(1u32..) {
                let bytes = ccr(name, kind, hop);
                let segment = tcp_v4("10.2.0.1:40000", "10.2.0.2:3868", seq, &bytes);
                seq += bytes.len() as u32;
                packets.push((f64::from(hop), segment));
            }
            let path = env.caps.path().join(name);
            std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, &packets)).unwrap();
            if name == "old.pcap" {
                app.open_capture(&path).unwrap();
            } else {
                open_in_new_tab(&mut app, &path);
            }
            press(&mut app, KeyCode::Enter);
            let labels: Vec<&str> = app
                .tab()
                .flow
                .as_ref()
                .unwrap()
                .rows
                .iter()
                .map(|r| r.label.as_str())
                .collect();
            assert_eq!(labels.len(), kinds.len(), "{labels:?}");
        }
        app.switch_to(0);
        assert_eq!(app.tab().flow.as_ref().unwrap().rows[1].label, "CCR-U");
        mark_row(&mut app, 1);
        app.switch_to(1);
        press(&mut app, KeyCode::Char('='));
        let tab = app.tab();
        let flow = tab.flow.as_ref().unwrap();
        assert_eq!(tab.flow_cursor, 2);
        assert_eq!(flow.rows[tab.flow_cursor].label, "CCR-U");
    }

    /// Opens the Flow of the call whose Call List row has `key`.
    fn open_flow_of(app: &mut App, key: &str) {
        cursor_on(app, key);
        press(app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    /// The first key of the call the Flow of tab `index` shows.
    fn flow_call_key(app: &App, index: usize) -> String {
        let tab = &app.tabs()[index];
        let call = tab.flow.as_ref().expect("an open flow").call;
        tab.views.calls[call].keys[0].clone()
    }

    /// The decode settings with one more SIP port, so every capture is
    /// decoded again.
    fn redecode_all(app: &mut App) {
        let mut settings = app.settings.clone();
        settings.sip_ports.insert(9999);
        app.apply_settings(settings).unwrap();
    }

    #[test]
    fn a_re_decode_drops_a_diff_back_to_its_flow() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        open_flow_of(&mut app, "sip:a1@host");
        mark_row(&mut app, 0);
        mark_row(&mut app, 1);
        assert_eq!(app.tab().screen, Screen::Diff);
        app.switch_to(0);
        redecode_all(&mut app);
        assert_eq!(app.active(), 0);
        let tab = &app.tabs()[1];
        assert_eq!(tab.screen, Screen::Flow);
        assert!(!tab.flow.as_ref().unwrap().rows.is_empty());
        assert_eq!(flow_call_key(&app, 1), "sip:a1@host");
        assert!(tab.diff_pair.is_none());
        let note = info_text(&app);
        assert!(note.contains("tab 2"), "{note}");
        app.switch_to(1);
        press(&mut app, KeyCode::Esc);
        let flow = app.tab().flow.as_ref();
        assert!(
            app.tab().screen != Screen::Flow || flow.is_some_and(|f| !f.rows.is_empty()),
            "Esc lands on an empty Flow"
        );
    }

    #[test]
    fn a_link_in_another_tab_keeps_a_cross_tab_diff_on_its_call() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        app.switch_to(0);
        open_flow_of(&mut app, "dia:s2");
        mark_row(&mut app, 0);
        app.switch_to(1);
        open_flow_of(&mut app, "dia:s1");
        mark_row(&mut app, 0);
        assert_eq!(app.tabs().len(), 3);
        assert_eq!(app.tab().screen, Screen::Diff);
        let label = app.tab().label();
        let before = app.tabs()[2].views.calls.len();
        app.switch_to(0);
        press(&mut app, KeyCode::Esc);
        app.link(&["sip:a1@host".to_string(), "dia:s1".to_string()]);
        assert_eq!(app.tabs()[2].views.calls.len(), before - 1);
        assert_eq!(flow_call_key(&app, 2), "dia:s2");
        let tab = &app.tabs()[2];
        assert_eq!(tab.screen, Screen::Diff);
        assert_eq!(tab.label(), label);
        assert_eq!(tab.snapshot().unwrap().call_key.as_deref(), Some("dia:s2"));
        app.switch_to(2);
        let filter = crate::ui::copy::produce(&app, &CopySource::Wireshark)
            .text
            .unwrap();
        assert!(filter.contains("\"s2\""), "{filter}");
        assert!(!filter.contains("a1@host"), "{filter}");
    }

    #[test]
    fn a_re_decode_that_clears_mark_a_says_so() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        open_flow_of(&mut app, "sip:a1@host");
        mark_row(&mut app, 0);
        assert!(app.mark_a.is_some());
        app.switch_to(0);
        redecode_all(&mut app);
        assert_eq!(app.mark_a, None);
        let note = info_text(&app);
        assert!(note.contains("mark A cleared"), "{note}");
    }

    #[test]
    fn a_diff_with_a_side_gone_says_so() {
        let env = Env::new();
        let mut app = tabs_on_one_capture(&env, 2);
        open_flow_of(&mut app, "sip:a1@host");
        app.mark_a = Some(MarkRef {
            tab: 0,
            message: 9999,
        });
        mark_row(&mut app, 0);
        assert_eq!(app.tabs().len(), 2, "no diff opens");
        assert_eq!(info_text(&app), DIFF_SIDE_GONE_INFO);
    }

    #[test]
    fn mark_a_survives_opening_the_view_in_a_new_tab() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        mark_row(&mut app, 1);
        let mark = app.mark_a;
        assert!(mark.is_some());
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.tabs().len(), 3);
        assert_eq!(app.mark_a, mark);
    }

    /// The loopback captures opened in a new tab in the other order, with
    /// the captured-on hosts to match, so the merge options differ.
    fn loopback_reversed_tab(env: &Env, app: &mut App) {
        let (a, b) = loopback_captures(env);
        let opts = MergeOptions {
            captured_on: vec!["relay".to_string(), "ingress".to_string()],
            ..MergeOptions::default()
        };
        app.open_tab(Tab::default());
        app.open_captures(&[b, a], opts).unwrap();
        press(app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn the_same_files_merged_otherwise_compare_as_one_capture() {
        let env = Env::new();
        let mut app = loopback_app(&env);
        press(&mut app, KeyCode::Enter);
        loopback_reversed_tab(&env, &mut app);
        let (first, second) = (app.tabs()[0].session_ref(), app.tab().session_ref());
        assert!(!Rc::ptr_eq(first.unwrap(), second.unwrap()));
        app.switch_to(0);
        mark_row(&mut app, 0);
        app.switch_to(1);
        app.tab_mut().flow_cursor = flow_row(&app, "INVITE", "ingress", "10.0.0.2");
        let (a, b) = (app.mark_a.unwrap(), app.current_message().unwrap().id);
        let session_a = app.tabs()[0].session().unwrap();
        let session_b = app.tab().session().unwrap();
        assert_eq!(session_a.hash, session_b.hash);
        let (ma, mb) = (
            &session_a.store.messages()[a.message],
            &session_b.store.messages()[b],
        );
        let same = diff_in(ma, mb, Scope::SameCapture).unwrap();
        drop((session_a, session_b));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(app.tab().screen, Screen::Diff);
        assert_eq!(app.tab().diff_rows, same);
    }

    #[test]
    fn equals_matches_rows_on_loopback_lanes() {
        let env = Env::new();
        let mut app = loopback_app(&env);
        press(&mut app, KeyCode::Enter);
        loopback_reversed_tab(&env, &mut app);
        app.switch_to(0);
        let a_row = flow_row(&app, "100 Trying", "10.0.0.2", "relay");
        mark_row(&mut app, a_row);
        app.switch_to(1);
        app.tab_mut().flow_cursor = 0;
        press(&mut app, KeyCode::Char('='));
        let target = flow_row(&app, "100 Trying", "10.0.0.2", "relay");
        assert_eq!(app.tab().flow_cursor, target);
    }

    /// A DNS response like `dns_a_response` with a second A record.
    fn dns_two_answers(name: &str) -> Vec<u8> {
        let mut msg = dns_a_response(name, [10, 0, 0, 98]);
        msg[7] = 2;
        msg.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 99]);
        msg
    }

    /// A call from 10.0.0.1 to 10.0.0.2 with a DNS query for `name` and
    /// its answer inside it, written as `file`.
    fn call_with_dns(env: &Env, file: &str, name: &str, answer: Vec<u8>) -> PathBuf {
        let msg = |start: &str| sip(start, "c1@host", "<sip:a@a>;tag=1", "<sip:b@b>", "ic1");
        let packets = vec![
            (
                10.0,
                udp_v4(
                    "10.0.0.1:5060",
                    "10.0.0.2:5060",
                    &msg("INVITE sip:b@b SIP/2.0"),
                ),
            ),
            dns_query_packet(11.0, "10.0.0.1:40000", "10.0.0.53:53", name),
            (11.1, udp_v4("10.0.0.53:53", "10.0.0.1:40000", &answer)),
            (
                12.0,
                udp_v4("10.0.0.2:5060", "10.0.0.1:5060", &msg("SIP/2.0 200 OK")),
            ),
        ];
        write_capture(env, file, &pcap_bytes(LINKTYPE_ETHERNET, &packets))
    }

    #[test]
    fn equals_matches_dns_rows_by_query_or_answer_and_type() {
        let env = Env::new();
        let mut app = env.app();
        let mut settings = app.settings.clone();
        settings.messages.show_dns = true;
        app.apply_settings(settings).unwrap();
        let one = dns_a_response("ingress.a.example.org", [10, 0, 0, 98]);
        let a = call_with_dns(&env, "dns-a.pcap", "ingress.a.example.org", one);
        let two = dns_two_answers("relay.b.example.org");
        let b = call_with_dns(&env, "dns-b.pcap", "relay.b.example.org", two);
        app.open_capture(&a).unwrap();
        press(&mut app, KeyCode::Enter);
        open_in_new_tab(&mut app, &b);
        press(&mut app, KeyCode::Enter);
        let label_at = |app: &App| {
            let tab = app.tab();
            tab.flow.as_ref().unwrap().rows[tab.flow_cursor]
                .label
                .clone()
        };
        for (a_label, b_label) in [
            ("DNS A ingress.a.example.org", "DNS A relay.b.example.org"),
            ("DNS answer (1)", "DNS answer (2)"),
        ] {
            app.mark_a = None;
            app.switch_to(0);
            let row = app
                .tab()
                .flow
                .as_ref()
                .unwrap()
                .rows
                .iter()
                .position(|r| r.label == a_label)
                .unwrap();
            mark_row(&mut app, row);
            app.switch_to(1);
            app.tab_mut().flow_cursor = 0;
            press(&mut app, KeyCode::Char('='));
            assert_eq!(label_at(&app), b_label);
        }
    }

    #[test]
    fn equals_says_when_a_is_hidden_by_a_filter() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        let a_row = flow_row(&app, "200 OK", "relay", "ue");
        mark_row(&mut app, a_row);
        let mut settings = app.settings.clone();
        settings
            .messages
            .hidden_responses
            .insert(("INVITE".to_string(), 200));
        app.apply_settings(settings).unwrap();
        assert!(app.mark_a.is_some());
        app.switch_to(1);
        press(&mut app, KeyCode::Char('='));
        assert_eq!(info_text(&app), "A is hidden by a filter in tab 1");
    }

    #[test]
    fn equals_hints_at_naming_servers_when_lane_names_differ() {
        let env = Env::new();
        let (mut app, _) = env.opened(5060);
        open_flow_of(&mut app, "sip:a1@host");
        let invite = sip(
            "INVITE sip:bob@b.example.com SIP/2.0",
            "a1@host",
            "\"Alice\" <sip:alice@a.example.com>;tag=1",
            "<sip:bob@b.example.com>",
            "ic1",
        );
        let packets = [(1.0, udp_v4("10.9.0.1:5060", "10.9.0.2:5060", &invite))];
        let other = write_capture(&env, "other.pcap", &pcap_bytes(LINKTYPE_ETHERNET, &packets));
        open_in_new_tab(&mut app, &other);
        press(&mut app, KeyCode::Enter);
        app.switch_to(0);
        mark_row(&mut app, 0);
        app.switch_to(1);
        press(&mut app, KeyCode::Char('='));
        let text = info_text(&app);
        assert!(text.starts_with(NO_MATCH_INFO), "{text}");
        assert!(text.contains(LANE_NAMES_HINT), "{text}");
    }

    #[test]
    fn switching_tabs_shows_where_mark_a_is_right_away() {
        let env = Env::new();
        let mut app = old_and_new_tabs(&env);
        app.switch_to(0);
        mark_row(&mut app, 0);
        press(&mut app, KeyCode::Char('}'));
        let text = info_text(&app);
        let mark = crate::ui::flow::mark_status(&app).unwrap();
        assert!(text.starts_with("tab 2 of 2"), "{text}");
        assert!(text.ends_with(&format!("{STATUS_JOIN}{mark}")), "{text}");
    }
}
