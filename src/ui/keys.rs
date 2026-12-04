//! The full key list per screen, shown in the Keys popup.

use super::bars::{hint, Hint, MOVE, NEW_TAB, SWITCH_TAB, TEXT_MOVE};
use crate::app::Screen;

/// Moves the cursor one page.
const PAGE: Hint = hint("PgUp/PgDn", "page");
/// Moves the cursor half a page.
const HALF_PAGE: Hint = hint("ctrl-d/u", "half page");
/// Jumps to either end of the list.
const ENDS: Hint = hint("gg/G Home/End", "first/last");
/// Scrolls sideways.
const SIDEWAYS: Hint = hint("h/l \u{2190}\u{2192}", "scroll");
/// Jumps to tab 1 to 9.
const GO_TO_TAB: Hint = hint("g1-9", "go to tab");
/// Closes the tab; closing the last one opens the Open picker.
const CLOSE_TAB: Hint = hint("ctrl-w", "close tab");

/// The Open picker popup when fzf is installed, shown as its key lines.
/// Typed characters, `?`, `q` and `T` included, go to the filter, so a new
/// tab is `ctrl-t`. Space picks, so a filter has no spaces.
pub const OPEN_PICKER_KEYS: &[Hint] = &[
    hint("type", "to filter"),
    TEXT_MOVE,
    hint("enter/\u{2192}", "open / go in"),
    hint("\u{2190}", "up"),
    hint("space", "pick"),
    hint("tab", "complete"),
    hint("ctrl-t", "new tab"),
    hint("ctrl-r", "recent"),
    hint("ctrl-f", "fzf"),
    hint("esc", "close"),
];

/// The Open picker popup without fzf: no `ctrl-f`.
pub const OPEN_PICKER_KEYS_NO_FZF: &[Hint] = &[
    hint("type", "to filter"),
    TEXT_MOVE,
    hint("enter/\u{2192}", "open / go in"),
    hint("\u{2190}", "up"),
    hint("space", "pick"),
    hint("tab", "complete"),
    hint("ctrl-t", "new tab"),
    hint("ctrl-r", "recent"),
    hint("esc", "close"),
];

/// The Merge popup shown when several captures are picked.
pub const MERGE_KEYS: &[Hint] = &[
    MOVE,
    hint("e", "edit host"),
    hint("space", "toggle"),
    hint("enter", "merge"),
    hint("esc", "back to picker"),
];

/// The Export popup. Title and File are typed after enter, so `y` always
/// saves and copies the path.
pub const EXPORT_KEYS: &[Hint] = &[
    hint("enter", "save"),
    hint("y", "save + copy path"),
    hint("esc", "cancel"),
    hint("space", "toggle"),
    hint("h/l \u{2190}\u{2192}", "change"),
    MOVE,
    hint("enter", "edit title or file"),
    hint("enter", "pick folder"),
];

/// The Export popup while Title or File is typed.
pub const EXPORT_EDIT_KEYS: &[Hint] = &[
    hint("type", "edit"),
    hint("enter", "done"),
    hint("esc", "done"),
];

/// The folder list of the Export popup.
pub const EXPORT_FOLDER_KEYS: &[Hint] = &[
    hint("type", "to filter"),
    TEXT_MOVE,
    hint("enter", "use or open"),
    hint("esc", "back"),
];

/// The Clean up popup for a single capture.
pub const CLEANUP_KEYS: &[Hint] = &[
    MOVE,
    hint("e", "edit host"),
    hint("space", "toggle"),
    hint("enter", "apply"),
    hint("esc", "keep as is"),
    hint("also under s", "\u{203a} Capture cleanup"),
];

/// The Call List, including the keys of the filter being typed.
const CALL_LIST_KEYS: &[Hint] = &[
    hint("enter", "flow"),
    hint("space", "pick"),
    hint("L", "link"),
    hint("u", "unlink"),
    hint("U", "split"),
    hint("D", "clean up"),
    hint("C", "color"),
    hint("f", "filter"),
    hint("c", "components"),
    hint("/", "search"),
    hint("y", "copy"),
    hint("o", "open"),
    hint("s", "settings"),
    MOVE,
    PAGE,
    HALF_PAGE,
    ENDS,
    hint("esc", "quit"),
    hint("q", "quit"),
    // While typing after `/`: enter keeps the filter, esc empties it.
    hint("enter", "accept filter"),
    hint("esc", "clear filter"),
    NEW_TAB,
    SWITCH_TAB,
    GO_TO_TAB,
    CLOSE_TAB,
    hint("?", "keys"),
];

/// The Call Flow.
const FLOW_KEYS: &[Hint] = &[
    hint("esc", "back"),
    hint("enter", "message"),
    hint("space", "mark"),
    // Jumps to the message matching mark A, which may be in another tab.
    hint("=", "match A"),
    hint("f", "filter"),
    hint("c", "components"),
    hint("O", "lanes"),
    hint("n", "name"),
    hint("C", "color"),
    hint("y", "copy"),
    hint("s", "settings"),
    hint("t", "pane"),
    // While the pane has the keys, the arrows pick the line `y` copies.
    hint("tab", "pick a line"),
    hint("p", "ports"),
    hint("[ ]", "legs"),
    hint("a", "note"),
    hint("m", "highlight"),
    // First `v` starts a range, the second asks for its label.
    hint("v", "range"),
    hint("x", "remove note, highlight or range"),
    hint("e", "export"),
    MOVE,
    SIDEWAYS,
    PAGE,
    HALF_PAGE,
    ENDS,
    NEW_TAB,
    SWITCH_TAB,
    GO_TO_TAB,
    CLOSE_TAB,
    hint("?", "keys"),
];

/// The full Message screen.
const MESSAGE_KEYS: &[Hint] = &[
    hint("esc", "back"),
    MOVE,
    SIDEWAYS,
    PAGE,
    HALF_PAGE,
    ENDS,
    hint("y", "copy"),
    hint("s", "settings"),
    NEW_TAB,
    SWITCH_TAB,
    GO_TO_TAB,
    CLOSE_TAB,
    hint("?", "keys"),
];

/// The Diff screen.
const DIFF_KEYS: &[Hint] = &[
    hint("esc", "back"),
    MOVE,
    hint("z", "hide per-run"),
    hint("d", "only changes"),
    hint("y", "copy"),
    PAGE,
    HALF_PAGE,
    ENDS,
    NEW_TAB,
    SWITCH_TAB,
    GO_TO_TAB,
    CLOSE_TAB,
    hint("?", "keys"),
];

/// The greeting: the same four keys as its hint bar, since every other key
/// does nothing there.
const GREETING_KEYS: &[Hint] = &super::bars::GREETING_HINTS;

/// Every key `screen` answers to, in display order.
///
/// A superset of [`super::bars::hints_for`].
pub fn keys_for(screen: Screen) -> &'static [Hint] {
    match screen {
        Screen::CallList => CALL_LIST_KEYS,
        Screen::Flow => FLOW_KEYS,
        Screen::Message => MESSAGE_KEYS,
        Screen::Diff => DIFF_KEYS,
        Screen::Greeting => GREETING_KEYS,
        Screen::Quit => &super::bars::QUIT_HINTS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::bars::hints_for;

    /// The screens a tab can show; the greeting has its own test.
    const SCREENS: [Screen; 4] = [
        Screen::CallList,
        Screen::Flow,
        Screen::Message,
        Screen::Diff,
    ];

    #[test]
    fn greeting_keys_are_continue_open_keys_and_quit() {
        let keys: Vec<_> = keys_for(Screen::Greeting)
            .iter()
            .map(|h| (h.key, h.action))
            .collect();
        assert_eq!(
            keys,
            [
                ("enter", "continue"),
                ("o", "open"),
                ("?", "keys"),
                ("q", "quit")
            ]
        );
    }

    #[test]
    fn keys_popup_lists_every_hint() {
        for screen in SCREENS {
            let keys = keys_for(screen);
            for h in hints_for(screen) {
                assert!(keys.contains(h), "{screen:?} misses {h:?}");
            }
        }
    }

    #[test]
    fn call_list_lists_pick_link_split_and_no_lower_l() {
        let keys = keys_for(Screen::CallList);
        for (key, action) in [
            ("space", "pick"),
            ("L", "link"),
            ("U", "split"),
            ("C", "color"),
            ("f", "filter"),
        ] {
            assert!(
                keys.iter().any(|h| h.key == key && h.action == action),
                "{key}"
            );
        }
        assert!(!keys.iter().any(|h| h.key == "l"));
    }

    #[test]
    fn call_list_lists_quit() {
        assert!(keys_for(Screen::CallList)
            .iter()
            .any(|h| h.key == "q" && h.action == "quit"));
    }

    #[test]
    fn call_list_lists_esc_quit_and_the_filter_keys() {
        let keys = keys_for(Screen::CallList);
        for (key, action) in [
            ("esc", "quit"),
            ("enter", "accept filter"),
            ("esc", "clear filter"),
        ] {
            assert!(
                keys.iter().any(|h| h.key == key && h.action == action),
                "{key} {action}"
            );
        }
    }

    #[test]
    fn open_picker_lists_its_keys_and_ctrl_f_only_with_fzf() {
        for keys in [OPEN_PICKER_KEYS, OPEN_PICKER_KEYS_NO_FZF] {
            for (key, action) in [
                ("enter/\u{2192}", "open / go in"),
                ("\u{2190}", "up"),
                ("space", "pick"),
                ("tab", "complete"),
                ("ctrl-t", "new tab"),
                ("ctrl-r", "recent"),
                ("esc", "close"),
            ] {
                assert!(
                    keys.iter().any(|h| h.key == key && h.action == action),
                    "{key}"
                );
            }
            assert!(!keys.iter().any(|h| h.key == "ctrl-o"));
        }
        assert!(OPEN_PICKER_KEYS.iter().any(|h| h.key == "ctrl-f"));
        assert!(!OPEN_PICKER_KEYS_NO_FZF.iter().any(|h| h.key == "ctrl-f"));
    }

    #[test]
    fn merge_popup_lists_its_keys() {
        for (key, action) in [
            ("e", "edit host"),
            ("space", "toggle"),
            ("enter", "merge"),
            ("esc", "back to picker"),
        ] {
            assert!(
                MERGE_KEYS
                    .iter()
                    .any(|h| h.key == key && h.action == action),
                "{key}"
            );
        }
    }

    #[test]
    fn export_popup_lists_its_keys() {
        for (key, action) in [
            ("enter", "save"),
            ("y", "save + copy path"),
            ("space", "toggle"),
            ("esc", "cancel"),
        ] {
            assert!(
                EXPORT_KEYS
                    .iter()
                    .any(|h| h.key == key && h.action == action),
                "{key}"
            );
        }
        assert!(EXPORT_FOLDER_KEYS.iter().any(|h| h.key == "esc"));
        assert!(EXPORT_EDIT_KEYS
            .iter()
            .any(|h| h.key == "enter" && h.action == "done"));
        assert!(!EXPORT_KEYS.iter().any(|h| h.key == "ctrl-y"));
    }

    #[test]
    fn call_list_lists_o_open() {
        assert!(keys_for(Screen::CallList)
            .iter()
            .any(|h| h.key == "o" && h.action == "open"));
    }

    #[test]
    fn flow_lists_the_message_filter() {
        assert!(keys_for(Screen::Flow)
            .iter()
            .any(|h| h.key == "f" && h.action == "filter"));
    }

    #[test]
    fn flow_lists_the_lane_order() {
        assert!(keys_for(Screen::Flow)
            .iter()
            .any(|h| h.key == "O" && h.action == "lanes"));
    }

    fn lists(keys: &[Hint], key: &str, action: &str) -> bool {
        keys.iter().any(|h| h.key == key && h.action == action)
    }

    #[test]
    fn every_screen_lists_the_vim_and_arrow_forms_of_the_moves() {
        for screen in SCREENS {
            let keys = keys_for(screen);
            for (key, action) in [
                ("PgUp/PgDn", "page"),
                ("ctrl-d/u", "half page"),
                ("gg/G Home/End", "first/last"),
            ] {
                assert!(lists(keys, key, action), "{screen:?} {key}");
            }
        }
        for screen in [
            Screen::CallList,
            Screen::Flow,
            Screen::Message,
            Screen::Diff,
        ] {
            assert!(lists(keys_for(screen), "j/k \u{2191}\u{2193}", "move"));
        }
        let flow = keys_for(Screen::Flow);
        assert!(lists(flow, "h/l \u{2190}\u{2192}", "scroll"));
    }

    #[test]
    fn the_moved_ladder_and_diff_keys_are_listed_under_their_new_letters() {
        let flow = keys_for(Screen::Flow);
        assert!(lists(flow, "m", "highlight"));
        assert!(lists(flow, "O", "lanes"));
        assert!(!flow.iter().any(|h| h.key == "h" || h.key == "l"));
        let diff = keys_for(Screen::Diff);
        assert!(lists(diff, "z", "hide per-run"));
        assert!(!diff.iter().any(|h| h.key == "h"));
    }

    #[test]
    fn text_popups_move_with_the_arrows_or_ctrl_n_and_ctrl_p() {
        for keys in [
            OPEN_PICKER_KEYS,
            OPEN_PICKER_KEYS_NO_FZF,
            EXPORT_FOLDER_KEYS,
        ] {
            assert!(lists(keys, "\u{2191}\u{2193} ctrl-n/p", "move"));
        }
        for keys in [MERGE_KEYS, CLEANUP_KEYS, EXPORT_KEYS] {
            assert!(lists(keys, "j/k \u{2191}\u{2193}", "move"));
        }
        assert!(lists(EXPORT_KEYS, "h/l \u{2190}\u{2192}", "change"));
    }

    #[test]
    fn copy_is_listed_where_y_opens_the_menu() {
        for screen in [
            Screen::CallList,
            Screen::Flow,
            Screen::Message,
            Screen::Diff,
        ] {
            assert!(
                keys_for(screen)
                    .iter()
                    .any(|h| h.key == "y" && h.action == "copy"),
                "{screen:?}"
            );
        }
        assert!(keys_for(Screen::Flow).iter().any(|h| h.key == "tab"));
    }

    #[test]
    fn call_list_slash_is_search() {
        let keys = keys_for(Screen::CallList);
        assert!(keys.iter().any(|h| h.key == "/" && h.action == "search"));
        assert!(!keys.iter().any(|h| h.key == "/" && h.action == "filter"));
    }

    #[test]
    fn every_screen_lists_the_tab_keys() {
        for screen in SCREENS {
            let keys = keys_for(screen);
            for (key, action) in [
                ("T", "new tab"),
                ("{ }", "tabs"),
                ("g1-9", "go to tab"),
                ("ctrl-w", "close tab"),
            ] {
                assert!(
                    keys.iter().any(|h| h.key == key && h.action == action),
                    "{screen:?} {key}"
                );
            }
        }
        for keys in [OPEN_PICKER_KEYS, OPEN_PICKER_KEYS_NO_FZF] {
            assert!(keys
                .iter()
                .any(|h| h.key == "ctrl-t" && h.action == "new tab"));
        }
    }
}
