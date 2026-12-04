//! Navigation keys: the arrows, the page keys and their vim forms.
//!
//! The app reads every key through [`Nav::read`] once, before any popup or
//! screen sees it, and hands on the arrow or page key it stands for. So
//! `j` is the down arrow everywhere letters are not text, and the lists and
//! screens only ever match the arrows. The half page keys have no arrow of
//! their own; [`Nav::of`] reads them where a cursor moves.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// What a key does to a cursor or a scroll position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    /// One row up: up arrow, `k`, or `ctrl-p` in a text field.
    Up,
    /// One row down: down arrow, `j`, or `ctrl-n` in a text field.
    Down,
    /// Sideways or a smaller value: left arrow or `h`.
    Left,
    /// Sideways or a larger value: right arrow or `l`.
    Right,
    /// One page up: PgUp.
    PageUp,
    /// One page down: PgDn.
    PageDown,
    /// Half a page up: `ctrl-u`.
    HalfPageUp,
    /// Half a page down: `ctrl-d`.
    HalfPageDown,
    /// The first row: Home, or `gg` (read by the app, which holds the
    /// first `g`).
    Top,
    /// The last row: End or `G`.
    Bottom,
}

/// What a letter means where the key lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Letters {
    /// A text field has the keys: letters are typed, and `ctrl-n` and
    /// `ctrl-p` move instead of `j` and `k`.
    Text,
    /// A list or screen has the keys: `h` `j` `k` `l` and `G` move.
    Move,
}

impl Nav {
    /// The move of an arrow, page, Home or End key, or of `ctrl-d` and
    /// `ctrl-u`; `None` for any other key, letters included.
    pub fn of(key: KeyEvent) -> Option<Nav> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let nav = match key.code {
            KeyCode::Up => Nav::Up,
            KeyCode::Down => Nav::Down,
            KeyCode::Left => Nav::Left,
            KeyCode::Right => Nav::Right,
            KeyCode::PageUp => Nav::PageUp,
            KeyCode::PageDown => Nav::PageDown,
            KeyCode::Home => Nav::Top,
            KeyCode::End => Nav::Bottom,
            KeyCode::Char('u') if ctrl => Nav::HalfPageUp,
            KeyCode::Char('d') if ctrl => Nav::HalfPageDown,
            _ => return None,
        };
        Some(nav)
    }

    /// The move of `key` where `letters` says what letters mean: the vim
    /// forms in a list or screen, `ctrl-n` and `ctrl-p` in a text field,
    /// and the forms of [`Nav::of`]. In a text field `ctrl-d` and `ctrl-u`
    /// are left to the field, where `ctrl-u` mostly clears the text.
    pub fn read(key: KeyEvent, letters: Letters) -> Option<Nav> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let nav = match (letters, key.code) {
            (Letters::Text, KeyCode::Char('n')) if ctrl => Nav::Down,
            (Letters::Text, KeyCode::Char('p')) if ctrl => Nav::Up,
            (Letters::Text, KeyCode::Char(_)) => return None,
            (Letters::Move, KeyCode::Char(_)) if ctrl => return Nav::of(key),
            (Letters::Move, KeyCode::Char('j')) => Nav::Down,
            (Letters::Move, KeyCode::Char('k')) => Nav::Up,
            (Letters::Move, KeyCode::Char('h')) => Nav::Left,
            (Letters::Move, KeyCode::Char('l')) => Nav::Right,
            (Letters::Move, KeyCode::Char('G')) => Nav::Bottom,
            _ => return Nav::of(key),
        };
        Some(nav)
    }

    /// The key the lists and screens match for this move: an arrow, a
    /// page key, Home or End, or `ctrl-d` and `ctrl-u` for the half pages.
    pub fn key(self) -> KeyEvent {
        let code = match self {
            Nav::Up => KeyCode::Up,
            Nav::Down => KeyCode::Down,
            Nav::Left => KeyCode::Left,
            Nav::Right => KeyCode::Right,
            Nav::PageUp => KeyCode::PageUp,
            Nav::PageDown => KeyCode::PageDown,
            Nav::Top => KeyCode::Home,
            Nav::Bottom => KeyCode::End,
            Nav::HalfPageUp => return KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            Nav::HalfPageDown => return KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
        };
        KeyEvent::from(code)
    }

    /// The cursor after this move in a list of `len` rows that shows
    /// `page` rows at a time; `None` for the sideways moves, which a list
    /// leaves to its owner.
    pub fn step(self, cursor: usize, len: usize, page: usize) -> Option<usize> {
        let last = len.saturating_sub(1);
        let half = (page / 2).max(1);
        let moved = match self {
            Nav::Up => cursor.saturating_sub(1),
            Nav::Down => cursor.saturating_add(1).min(last),
            Nav::PageUp => cursor.saturating_sub(page),
            Nav::PageDown => cursor.saturating_add(page).min(last),
            Nav::HalfPageUp => cursor.saturating_sub(half),
            Nav::HalfPageDown => cursor.saturating_add(half).min(last),
            Nav::Top => 0,
            Nav::Bottom => last,
            Nav::Left | Nav::Right => return None,
        };
        Some(moved)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tempfile::TempDir;

    use super::{Letters, Nav};
    use crate::annotations::Highlight;
    use crate::app::{App, Popup, Screen, SettingsPage, Tab};
    use crate::capture_fixtures::{pcap_bytes, udp_v4};

    const LINKTYPE_ETHERNET: u32 = 1;
    /// Rows in the long lists the tests move through.
    const ROWS: usize = 14;

    fn sip(start: &str, call_id: &str, cseq: usize) -> Vec<u8> {
        format!(
            "{start}\r\nFrom: <sip:a@a.example.com>;tag=1\r\nTo: <sip:b@b.example.com>\r\n\
             Call-ID: {call_id}\r\nCSeq: {cseq} INFO\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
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

        fn write(&self, name: &str, packets: &[(f64, Vec<u8>)]) -> PathBuf {
            let path = self.caps.path().join(name);
            std::fs::write(&path, pcap_bytes(LINKTYPE_ETHERNET, packets)).unwrap();
            path
        }

        /// The app on the Call List of `packets`, the Open picker closed.
        fn app(&self, packets: &[(f64, Vec<u8>)]) -> App {
            let path = self.write("call.pcap", packets);
            let mut app = App::new(
                self.data.path().to_path_buf(),
                self.caps.path().to_path_buf(),
            );
            app.popup = Popup::None;
            app.open_picker = None;
            app.open_capture(&path).unwrap();
            app
        }
    }

    /// `ROWS` calls of one INVITE each.
    fn many_calls(env: &Env) -> App {
        let packets: Vec<(f64, Vec<u8>)> = (0..ROWS)
            .map(|i| {
                let text = sip(
                    "INVITE sip:b@b.example.com SIP/2.0",
                    &format!("c{i}@host"),
                    1,
                );
                let frame = udp_v4("10.0.0.1:5060", "10.0.0.2:5060", &text);
                (1.0 + i as f64, frame)
            })
            .collect();
        let app = env.app(&packets);
        assert!(app.call_rows().len() >= ROWS);
        app
    }

    /// The Call Flow of one call with `ROWS` messages between two hosts.
    fn long_flow(env: &Env) -> App {
        let packets: Vec<(f64, Vec<u8>)> = (0..ROWS)
            .map(|i| {
                let start = format!("INFO sip:x{i}@b.example.com SIP/2.0");
                let text = sip(&start, "long@host", i + 1);
                let (src, dst) = match i % 2 {
                    0 => ("10.0.0.1:5060", "10.0.0.2:5060"),
                    _ => ("10.0.0.2:5060", "10.0.0.1:5060"),
                };
                (1.0 + i as f64 / 10.0, udp_v4(src, dst, &text))
            })
            .collect();
        let mut app = env.app(&packets);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Flow);
        assert!(app.tab().flow.as_ref().unwrap().rows.len() >= ROWS);
        app
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    fn ctrl(app: &mut App, c: char) {
        app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn type_str(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    /// Presses the vim keys in turn and checks `cursor` after each.
    fn check_moves(app: &mut App, cursor: impl Fn(&App) -> usize, last: usize) {
        type_str(app, "j");
        assert_eq!(cursor(app), 1, "j");
        type_str(app, "k");
        assert_eq!(cursor(app), 0, "k");
        type_str(app, "G");
        assert_eq!(cursor(app), last, "G");
        type_str(app, "gg");
        assert_eq!(cursor(app), 0, "gg");
        ctrl(app, 'd');
        assert_eq!(cursor(app), 5, "ctrl-d");
        ctrl(app, 'd');
        assert_eq!(cursor(app), 10, "second ctrl-d");
        ctrl(app, 'u');
        assert_eq!(cursor(app), 5, "ctrl-u");
        press(app, KeyCode::PageDown);
        assert_eq!(cursor(app), last.min(15), "PgDn");
    }

    #[test]
    fn vim_keys_move_the_call_list_cursor() {
        let env = Env::new();
        let mut app = many_calls(&env);
        let last = app.call_rows().len() - 1;
        check_moves(&mut app, |a| a.tab().list_cursor, last);
        assert_eq!(app.popup, Popup::None);
    }

    #[test]
    fn vim_keys_move_the_flow_cursor() {
        let env = Env::new();
        let mut app = long_flow(&env);
        let last = app.tab().flow.as_ref().unwrap().rows.len() - 1;
        check_moves(&mut app, |a| a.tab().flow_cursor, last);
        assert_eq!(app.tab().screen, Screen::Flow);
    }

    #[test]
    fn h_and_l_scroll_the_flow_sideways() {
        let env = Env::new();
        let mut app = long_flow(&env);
        press(&mut app, KeyCode::Right);
        let step = app.tab().flow_scroll;
        assert!(step > 0);
        press(&mut app, KeyCode::Left);
        type_str(&mut app, "ll");
        assert_eq!(app.tab().flow_scroll, step * 2);
        type_str(&mut app, "h");
        assert_eq!(app.tab().flow_scroll, step);
        assert_eq!(app.popup, Popup::None);
    }

    #[test]
    fn j_and_k_scroll_the_message_pane_and_the_message_screen() {
        let env = Env::new();
        let mut app = long_flow(&env);
        app.tab_mut().show_raw = true;
        press(&mut app, KeyCode::Tab);
        assert!(app.tab().pane_focus);
        type_str(&mut app, "jj");
        assert_eq!(app.tab().pane_line, 2);
        type_str(&mut app, "k");
        assert_eq!(app.tab().pane_line, 1);
        assert_eq!(app.tab().flow_cursor, 0);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.tab().screen, Screen::Message);
        assert_eq!(app.tab().pane_line, 0);
        type_str(&mut app, "j");
        assert_eq!(app.tab().pane_line, 1);
        type_str(&mut app, "k");
        assert_eq!(app.tab().pane_line, 0);
        type_str(&mut app, "G");
        assert!(app.tab().pane_line > 1);
        type_str(&mut app, "gg");
        assert_eq!(app.tab().pane_line, 0);
    }

    fn highlights(app: &App) -> Vec<Option<Highlight>> {
        app.tab()
            .annotations()
            .unwrap()
            .decorate(&app.flow_fingerprints())
            .into_iter()
            .map(|d| d.highlight)
            .collect()
    }

    #[test]
    fn m_highlights_and_h_no_longer_does() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, "h");
        assert_eq!(highlights(&app)[0], None);
        type_str(&mut app, "m");
        assert_eq!(highlights(&app)[0], Some(Highlight::Red));
        type_str(&mut app, "x");
        assert_eq!(highlights(&app)[0], None);
    }

    #[test]
    fn capital_o_opens_the_lane_order_and_l_no_longer_does() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, "l");
        assert_eq!(app.popup, Popup::None);
        type_str(&mut app, "O");
        assert_eq!(app.popup, Popup::Lanes);
        type_str(&mut app, "j");
        assert_eq!(app.lanes_form.as_ref().unwrap().cursor, 1);
        type_str(&mut app, "k");
        assert_eq!(app.lanes_form.as_ref().unwrap().cursor, 0);
    }

    #[test]
    fn z_toggles_the_hidden_fields_in_the_diff() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, " j ");
        assert_eq!(app.tab().screen, Screen::Diff);
        assert!(!app.tab().diff_hide_per_run);
        type_str(&mut app, "h");
        assert!(!app.tab().diff_hide_per_run);
        type_str(&mut app, "z");
        assert!(app.tab().diff_hide_per_run);
        type_str(&mut app, "z");
        assert!(!app.tab().diff_hide_per_run);
    }

    #[test]
    fn j_and_k_move_in_the_components_popup() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, "c");
        assert_eq!(app.popup, Popup::Components);
        type_str(&mut app, "j");
        assert_eq!(app.components_form.as_ref().unwrap().cursor, 1);
        type_str(&mut app, "k");
        assert_eq!(app.components_form.as_ref().unwrap().cursor, 0);
    }

    #[test]
    fn vim_keys_move_and_fold_in_the_filter_popup() {
        let env = Env::new();
        let entries = |app: &App| app.filter_form.as_ref().unwrap().entries().len();
        let mut arrows = long_flow(&env);
        type_str(&mut arrows, "f");
        press(&mut arrows, KeyCode::Right);
        let expanded = entries(&arrows);
        let mut app = long_flow(&env);
        type_str(&mut app, "f");
        assert_eq!(app.popup, Popup::Filter);
        let folded = entries(&app);
        type_str(&mut app, "l");
        assert_eq!(entries(&app), expanded);
        type_str(&mut app, "h");
        assert_eq!(entries(&app), folded);
        type_str(&mut app, "j");
        assert_eq!(app.filter_form.as_ref().unwrap().cursor, 1);
        type_str(&mut app, "k");
        assert_eq!(app.filter_form.as_ref().unwrap().cursor, 0);
    }

    #[test]
    fn j_and_k_move_in_the_settings_menu() {
        let env = Env::new();
        let mut app = many_calls(&env);
        type_str(&mut app, "s");
        assert_eq!(app.popup, Popup::Settings(SettingsPage::Menu));
        type_str(&mut app, "jj");
        assert_eq!(app.settings_form.menu, 2);
        type_str(&mut app, "k");
        assert_eq!(app.settings_form.menu, 1);
        type_str(&mut app, "G");
        assert_eq!(app.settings_form.menu, crate::app::SETTINGS_MENU_ROWS - 1);
    }

    #[test]
    fn j_and_k_move_in_the_copy_menu() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, "y");
        assert_eq!(app.popup, Popup::Copy);
        type_str(&mut app, "j");
        assert_eq!(app.copy_form.as_ref().unwrap().cursor, 1);
        type_str(&mut app, "k");
        assert_eq!(app.copy_form.as_ref().unwrap().cursor, 0);
        assert_eq!(app.popup, Popup::Copy);
    }

    #[test]
    fn letters_typed_into_the_name_popup_stay_text() {
        let env = Env::new();
        let mut app = long_flow(&env);
        type_str(&mut app, "n");
        assert_eq!(app.popup, Popup::Name);
        ctrl(&mut app, 'u');
        type_str(&mut app, "jhklgG");
        assert_eq!(app.name_form.as_ref().unwrap().input, "jhklgG");
    }

    #[test]
    fn letters_typed_into_the_picker_stay_text() {
        let env = Env::new();
        let mut app = many_calls(&env);
        type_str(&mut app, "o");
        assert_eq!(app.popup, Popup::Open);
        type_str(&mut app, "jhklgG");
        assert_eq!(app.open_picker.as_ref().unwrap().query, "jhklgG");
    }

    #[test]
    fn ctrl_n_and_ctrl_p_move_in_the_picker() {
        let env = Env::new();
        env.write("other.pcap", &[]);
        let mut app = many_calls(&env);
        type_str(&mut app, "o");
        ctrl(&mut app, 'n');
        assert_eq!(app.open_picker.as_ref().unwrap().cursor, 1);
        ctrl(&mut app, 'p');
        assert_eq!(app.open_picker.as_ref().unwrap().cursor, 0);
    }

    #[test]
    fn letters_typed_into_the_call_list_filter_stay_text() {
        let env = Env::new();
        let mut app = many_calls(&env);
        type_str(&mut app, "/jhklgG");
        assert_eq!(app.filter(), "jhklgG");
        assert_eq!(app.tab().list_cursor, 0);
    }

    #[test]
    fn g_then_a_digit_jumps_to_that_tab() {
        let env = Env::new();
        let mut app = many_calls(&env);
        app.open_tab(Tab::default());
        app.open_tab(Tab::default());
        app.switch_to(0);
        type_str(&mut app, "g3");
        assert_eq!(app.active(), 2);
        type_str(&mut app, "g1");
        assert_eq!(app.active(), 0);
    }

    #[test]
    fn g_then_another_key_drops_the_g() {
        let env = Env::new();
        let mut app = many_calls(&env);
        type_str(&mut app, "gj");
        assert_eq!(app.tab().list_cursor, 1);
        type_str(&mut app, "gjg");
        assert_eq!(app.tab().list_cursor, 2);
        type_str(&mut app, "g");
        assert_eq!(app.tab().list_cursor, 0);
    }

    fn char_key(c: char) -> KeyEvent {
        KeyEvent::from(KeyCode::Char(c))
    }

    fn ctrl_key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn vim_letters_move_only_outside_text_fields() {
        for (c, nav) in [
            ('j', Nav::Down),
            ('k', Nav::Up),
            ('h', Nav::Left),
            ('l', Nav::Right),
            ('G', Nav::Bottom),
        ] {
            assert_eq!(Nav::read(char_key(c), Letters::Move), Some(nav), "{c}");
            assert_eq!(Nav::read(char_key(c), Letters::Text), None, "{c}");
        }
        assert_eq!(Nav::read(char_key('x'), Letters::Move), None);
        assert_eq!(Nav::read(char_key('g'), Letters::Move), None);
    }

    #[test]
    fn ctrl_n_and_ctrl_p_move_only_in_text_fields() {
        assert_eq!(Nav::read(ctrl_key('n'), Letters::Text), Some(Nav::Down));
        assert_eq!(Nav::read(ctrl_key('p'), Letters::Text), Some(Nav::Up));
        assert_eq!(Nav::read(ctrl_key('n'), Letters::Move), None);
        assert_eq!(Nav::read(ctrl_key('p'), Letters::Move), None);
    }

    #[test]
    fn half_pages_stay_out_of_text_fields() {
        assert_eq!(
            Nav::read(ctrl_key('d'), Letters::Move),
            Some(Nav::HalfPageDown)
        );
        assert_eq!(
            Nav::read(ctrl_key('u'), Letters::Move),
            Some(Nav::HalfPageUp)
        );
        assert_eq!(Nav::read(ctrl_key('u'), Letters::Text), None);
        assert_eq!(Nav::read(char_key('d'), Letters::Move), None);
    }

    #[test]
    fn arrows_and_page_keys_move_everywhere() {
        for letters in [Letters::Move, Letters::Text] {
            for (code, nav) in [
                (KeyCode::Up, Nav::Up),
                (KeyCode::Down, Nav::Down),
                (KeyCode::Left, Nav::Left),
                (KeyCode::Right, Nav::Right),
                (KeyCode::PageUp, Nav::PageUp),
                (KeyCode::PageDown, Nav::PageDown),
                (KeyCode::Home, Nav::Top),
                (KeyCode::End, Nav::Bottom),
            ] {
                assert_eq!(Nav::read(KeyEvent::from(code), letters), Some(nav));
            }
        }
    }

    #[test]
    fn every_move_reads_back_from_its_key() {
        for nav in [
            Nav::Up,
            Nav::Down,
            Nav::Left,
            Nav::Right,
            Nav::PageUp,
            Nav::PageDown,
            Nav::HalfPageUp,
            Nav::HalfPageDown,
            Nav::Top,
            Nav::Bottom,
        ] {
            assert_eq!(Nav::of(nav.key()), Some(nav));
        }
    }

    #[test]
    fn steps_stay_inside_the_list() {
        assert_eq!(Nav::Down.step(9, 10, 10), Some(9));
        assert_eq!(Nav::Up.step(0, 10, 10), Some(0));
        assert_eq!(Nav::HalfPageDown.step(0, 10, 10), Some(5));
        assert_eq!(Nav::HalfPageDown.step(8, 10, 10), Some(9));
        assert_eq!(Nav::HalfPageUp.step(3, 10, 10), Some(0));
        assert_eq!(Nav::Bottom.step(0, 0, 10), Some(0));
        assert_eq!(Nav::HalfPageDown.step(0, 10, 1), Some(1));
        assert_eq!(Nav::Left.step(3, 10, 10), None);
    }
}
