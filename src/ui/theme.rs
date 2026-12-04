//! Colors shared by every screen.
//!
//! Every color is taken from the fixed part of the 256-color palette
//! (indexes 16 to 255). Terminal themes remap the 16 named ANSI colors, so a
//! named `Blue` or `LightBlue` can end up unreadable; the fixed indexes look
//! the same everywhere. The text colors are mid-brightness so they read on
//! both dark and light backgrounds.

use ratatui::style::Color;

use crate::annotations::Highlight;

/// Gold, #af8700.
const GOLD: Color = Color::Indexed(136);
/// Red, #d70000.
const RED: Color = Color::Indexed(160);
/// Grey, #808080.
const GREY: Color = Color::Indexed(244);

/// Letter of leg `leg`: `A` for the first key of a call, `B`, ... cycling
/// after `Z`.
pub fn leg_letter(leg: usize) -> char {
    const LETTERS: usize = 26;
    char::from(b'A' + (leg % LETTERS) as u8)
}

// Ink: the Call Flow and every list are grey by default; only the cursor
// (amber) and failures (red) carry color. Text that must stay readable uses
// the terminal's own foreground (`None`), so it follows any theme, light or
// dark; the greys and accents are mid-brightness for the same reason.

/// Amber, #d78700: the cursor row in every list and in the ladder.
pub const CURSOR: Color = Color::Indexed(172);
/// Muted amber, #af875f: the request or response paired with the cursor
/// row, quieter than the cursor so the cursor stays easy to find.
pub const PARTNER: Color = Color::Indexed(137);
/// Failures in the ladder (SIP 4xx and up, Diameter 3xxx and up).
pub const FAILURE: Color = RED;
/// Steel blue, #5f87af: names, as opposed to values (SIP header names,
/// SDP keys, Diameter AVP names) and column titles.
pub const HEADING: Color = Color::Indexed(67);
/// Times, leg tags and arrows: secondary information.
pub const MUTED: Color = GREY;
/// Lane lines: structure, kept faint.
pub const FAINT: Color = Color::Indexed(240);

/// Style of the cursor row: amber and bold, no background.
pub fn cursor_style() -> ratatui::style::Style {
    ratatui::style::Style::new()
        .fg(CURSOR)
        .add_modifier(ratatui::style::Modifier::BOLD)
}

/// Background tint of the marked row on a truecolor terminal, #382c18, an
/// RGB value because no fixed index is this dark amber. The truecolor
/// highlight and pending range tints are the only other `Color::Rgb` values,
/// and every one falls back to a fixed index without truecolor.
const MARK_TINT_RGB: Color = Color::Rgb(0x38, 0x2c, 0x18);
/// Background tint of the marked row elsewhere, #303030.
const MARK_TINT_INDEXED: Color = Color::Indexed(236);

/// Whether the terminal shows 24-bit color, from the `COLORTERM` variable.
pub fn truecolor() -> bool {
    truecolor_for(std::env::var("COLORTERM").ok().as_deref())
}

/// Whether a `COLORTERM` value promises 24-bit color: `truecolor` or
/// `24bit`.
pub fn truecolor_for(colorterm: Option<&str>) -> bool {
    matches!(colorterm, Some("truecolor" | "24bit"))
}

/// Background of the marked row, chosen from the `COLORTERM` variable.
pub fn mark_background() -> Color {
    mark_background_for(std::env::var("COLORTERM").ok().as_deref())
}

/// The mark tint for a `COLORTERM` value: the truecolor tint when the
/// terminal says `truecolor` or `24bit`, the fixed index 236 otherwise.
pub fn mark_background_for(colorterm: Option<&str>) -> Color {
    if truecolor_for(colorterm) {
        MARK_TINT_RGB
    } else {
        MARK_TINT_INDEXED
    }
}

/// Note lines under a ladder row, #d7af87.
pub const NOTE: Color = Color::Indexed(180);
/// Range brackets beside the ladder, #5fafaf.
pub const RANGE: Color = Color::Indexed(73);

/// Background the truecolor highlight tints are mixed over, #1c1c1c: a
/// typical dark terminal background.
const TINT_BASE_RGB: (u8, u8, u8) = (0x1c, 0x1c, 0x1c);
/// Share of the highlight color in its tint, in percent.
const HIGHLIGHT_PERCENT: u16 = 12;
/// Full highlight colors: red #d70000, green #5faf00, blue #0087ff.
const HIGHLIGHT_RGB: [(u8, u8, u8); 3] =
    [(0xd7, 0x00, 0x00), (0x5f, 0xaf, 0x00), (0x00, 0x87, 0xff)];
/// Highlight tints without truecolor: #5f0000, #005f00, #00005f.
const HIGHLIGHT_INDEXED: [Color; 3] = [Color::Indexed(52), Color::Indexed(22), Color::Indexed(17)];

/// Mixes `percent` of channel `top` over channel `base`.
fn mix(top: u8, base: u8, percent: u16) -> u8 {
    let mixed = (u16::from(top) * percent + u16::from(base) * (100 - percent)) / 100;
    u8::try_from(mixed).unwrap_or(u8::MAX)
}

/// Background of a highlighted row, chosen from the `COLORTERM` variable.
pub fn highlight_background(h: Highlight) -> Color {
    highlight_background_for(h, std::env::var("COLORTERM").ok().as_deref())
}

/// The tint of highlight `h` for a `COLORTERM` value: the color at 12% over
/// a dark background when the terminal says `truecolor` or `24bit`, a fixed
/// dark index otherwise.
pub fn highlight_background_for(h: Highlight, colorterm: Option<&str>) -> Color {
    let i = match h {
        Highlight::Red => 0,
        Highlight::Green => 1,
        Highlight::Blue => 2,
    };
    if !truecolor_for(colorterm) {
        return HIGHLIGHT_INDEXED[i];
    }
    let (r, g, b) = HIGHLIGHT_RGB[i];
    let (br, bg, bb) = TINT_BASE_RGB;
    Color::Rgb(
        mix(r, br, HIGHLIGHT_PERCENT),
        mix(g, bg, HIGHLIGHT_PERCENT),
        mix(b, bb, HIGHLIGHT_PERCENT),
    )
}

/// The range color #5fafaf as RGB, for the pending range tint.
const RANGE_RGB: (u8, u8, u8) = (0x5f, 0xaf, 0xaf);
/// Share of the range color in the pending range tint, in percent.
const PENDING_RANGE_PERCENT: u16 = 8;
/// Pending range tint without truecolor, #303030.
const PENDING_RANGE_INDEXED: Color = Color::Indexed(236);

/// Background of the rows of a range being picked with `v`, chosen from the
/// `COLORTERM` variable.
pub fn pending_range_background() -> Color {
    pending_range_background_for(std::env::var("COLORTERM").ok().as_deref())
}

/// The pending range tint for a `COLORTERM` value: the range color at 8%
/// over a dark background when the terminal says `truecolor` or `24bit`,
/// the fixed index 236 otherwise.
pub fn pending_range_background_for(colorterm: Option<&str>) -> Color {
    if !matches!(colorterm, Some("truecolor" | "24bit")) {
        return PENDING_RANGE_INDEXED;
    }
    let (r, g, b) = RANGE_RGB;
    let (br, bg, bb) = TINT_BASE_RGB;
    Color::Rgb(
        mix(r, br, PENDING_RANGE_PERCENT),
        mix(g, bg, PENDING_RANGE_PERCENT),
        mix(b, bb, PENDING_RANGE_PERCENT),
    )
}

/// Colors of the legs of a call, as fixed indexes, cycled by leg number.
pub const LEG_PALETTE: [Color; 12] = [
    Color::Indexed(73),
    Color::Indexed(175),
    Color::Indexed(110),
    Color::Indexed(150),
    Color::Indexed(180),
    Color::Indexed(139),
    Color::Indexed(174),
    Color::Indexed(109),
    Color::Indexed(186),
    Color::Indexed(116),
    Color::Indexed(146),
    Color::Indexed(181),
];

/// Color of leg number `leg`: the stored color index when one is set, else
/// the palette entry for the leg, cycling after 12 legs.
pub fn leg_color(stored: Option<u8>, leg: usize) -> Color {
    match stored {
        Some(index) => Color::Indexed(index),
        None => LEG_PALETTE[leg % LEG_PALETTE.len()],
    }
}

/// Diff status: line changed.
pub const CHANGED: Color = GOLD;
/// Diff status: line only on side A.
pub const DROPPED: Color = RED;
/// Diff status: line only on side B (green).
pub const ADDED: Color = Color::Indexed(70);
/// Diff status: line hidden by the diff rules.
pub const HIDDEN: Color = GREY;

/// Error text (status line, settings validation).
pub const ERROR: Color = RED;
/// Frame borders.
pub const BORDER: Color = GREY;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_background_falls_back_without_truecolor() {
        assert_eq!(mark_background_for(None), Color::Indexed(236));
        assert_eq!(mark_background_for(Some("256color")), Color::Indexed(236));
        let tint = Color::Rgb(0x38, 0x2c, 0x18);
        assert_eq!(mark_background_for(Some("truecolor")), tint);
        assert_eq!(mark_background_for(Some("24bit")), tint);
    }

    #[test]
    fn leg_palette_has_the_fixed_indexes_and_cycles() {
        let indexes = [73, 175, 110, 150, 180, 139, 174, 109, 186, 116, 146, 181];
        for (i, index) in indexes.iter().enumerate() {
            assert_eq!(LEG_PALETTE[i], Color::Indexed(*index));
            assert_eq!(leg_color(None, i), Color::Indexed(*index));
            assert_eq!(leg_color(None, i + 12), Color::Indexed(*index));
        }
        assert_eq!(leg_color(Some(200), 0), Color::Indexed(200));
    }

    #[test]
    fn added_is_green_from_the_fixed_palette() {
        assert_eq!(ADDED, Color::Indexed(70));
    }

    #[test]
    fn all_colors_avoid_the_themeable_ansi_range() {
        let fixed = |c: Color| matches!(c, Color::Indexed(i) if i >= 16);
        for c in LEG_PALETTE.iter() {
            assert!(fixed(*c), "{c:?}");
        }
        for c in [
            CHANGED,
            DROPPED,
            ADDED,
            HIDDEN,
            ERROR,
            BORDER,
            CURSOR,
            FAILURE,
            MUTED,
            FAINT,
            HEADING,
            MARK_TINT_INDEXED,
            mark_background_for(None),
            NOTE,
            RANGE,
            PENDING_RANGE_INDEXED,
            pending_range_background_for(None),
        ] {
            assert!(fixed(c), "{c:?}");
        }
        for h in [Highlight::Red, Highlight::Green, Highlight::Blue] {
            assert!(fixed(highlight_background_for(h, None)), "{h:?}");
            // Truecolor tints are the only Rgb values.
            let tint = highlight_background_for(h, Some("truecolor"));
            assert!(matches!(tint, Color::Rgb(..)), "{h:?}");
        }
        assert!(matches!(mark_background_for(Some("24bit")), Color::Rgb(..)));
    }

    #[test]
    fn highlight_tints_are_twelve_percent_or_fixed_dark_indexes() {
        let fallback: Vec<Color> = [Highlight::Red, Highlight::Green, Highlight::Blue]
            .into_iter()
            .map(|h| highlight_background_for(h, Some("256color")))
            .collect();
        assert_eq!(
            fallback,
            [Color::Indexed(52), Color::Indexed(22), Color::Indexed(17)]
        );
        assert_eq!(
            highlight_background_for(Highlight::Red, Some("truecolor")),
            Color::Rgb(0x32, 0x18, 0x18)
        );
        assert_eq!(
            highlight_background_for(Highlight::Blue, Some("24bit")),
            Color::Rgb(0x18, 0x28, 0x37)
        );
    }

    #[test]
    fn pending_range_tint_is_eight_percent_teal_or_index_236() {
        assert_eq!(pending_range_background_for(None), Color::Indexed(236));
        assert_eq!(
            pending_range_background_for(Some("256color")),
            Color::Indexed(236)
        );
        assert_eq!(
            pending_range_background_for(Some("truecolor")),
            Color::Rgb(0x21, 0x27, 0x27)
        );
    }

    #[test]
    fn note_and_range_colors_are_fixed() {
        assert_eq!(NOTE, Color::Indexed(180));
        assert_eq!(RANGE, Color::Indexed(73));
    }

    #[test]
    fn leg_letter_counts_from_a_and_cycles_after_z() {
        assert_eq!(leg_letter(0), 'A');
        assert_eq!(leg_letter(5), 'F');
        assert_eq!(leg_letter(25), 'Z');
        assert_eq!(leg_letter(26), 'A');
    }
}
