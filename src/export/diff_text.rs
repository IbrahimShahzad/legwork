//! The whole diff as plain text, in three formats for pasting elsewhere.

use crate::diff::{DiffRow, Status};
use crate::ui::diff::{status_label, summary_text, wrap_chars};

/// Width of the Field column of the side-by-side format, in characters.
const FIELD_COLUMN: usize = 22;
/// Width of each of the A and B columns of the side-by-side format.
const VALUE_COLUMN: usize = 46;
/// Values wrap after this many characters, leaving a gap before the next
/// column.
const WRAP_WIDTH: usize = 44;
/// Field names wrap after this many characters.
const FIELD_WRAP_WIDTH: usize = 20;
/// Shown for a side that has no value.
const NO_VALUE: &str = "-";
/// Indent per tree level in plain text.
const TEXT_INDENT: &str = "  ";
/// Indent per tree level in Markdown, where plain spaces collapse.
const MARKDOWN_INDENT: &str = "\u{a0}\u{a0}";

/// Output format of [`render`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Field, A and B columns like the screen, statuses as words.
    SideBySide,
    /// `-` and `+` lines per field.
    Unified,
    /// A Markdown table.
    Markdown,
}

/// Renders the diff as text: the header line, the summary line, then the
/// rows the screen would show with the same toggles. The summary counts all
/// rows, whatever the toggles hide. `hide_per_run` leaves out the per-run rows
/// that are equal on both sides (see [`DiffRow::hidden_as_per_run`]).
pub fn render(
    rows: &[DiffRow],
    header: &str,
    format: Format,
    only_changes: bool,
    hide_per_run: bool,
) -> String {
    let visible: Vec<&DiffRow> = rows
        .iter()
        .filter(|r| !r.hidden_as_per_run(hide_per_run))
        .filter(|r| !only_changes || r.status != Status::Same)
        .collect();
    let mut out = format!("{header}\n{}\n", summary_text(rows));
    match format {
        Format::SideBySide => out.push_str(&side_by_side(&visible)),
        Format::Unified => out.push_str(&unified(&visible)),
        Format::Markdown => out.push_str(&markdown(&visible)),
    }
    out
}

/// The field name indented by its tree depth, followed by the run tag of a
/// per-run row.
fn indented_field(row: &DiffRow, indent: &str) -> String {
    let tag = if row.per_run {
        crate::ui::diff::RUN_TAG
    } else {
        ""
    };
    format!(
        "{}{}{tag}",
        indent.repeat(usize::from(row.depth)),
        row.field
    )
}

/// A side's value as text: empty for a group, `-` when missing.
fn value_text<'a>(row: &DiffRow, value: &'a Option<String>) -> &'a str {
    if row.group {
        return "";
    }
    value.as_deref().unwrap_or(NO_VALUE)
}

/// The text broken into lines of at most `width` characters.
fn wrapped(text: &str, width: usize) -> Vec<String> {
    let chars: Vec<(char, bool)> = text.chars().map(|c| (c, false)).collect();
    wrap_chars(&chars, width)
        .into_iter()
        .map(|line| line.iter().map(|(c, _)| c).collect())
        .collect()
}

/// The side-by-side format: a heading, then the Field, A, B and Status
/// columns, long values wrapped onto continuation lines.
fn side_by_side(rows: &[&DiffRow]) -> String {
    let mut out = format!(
        "{}\n",
        padded_line("Field", "A", "B", "Status", FIELD_COLUMN, VALUE_COLUMN)
    );
    let mut section: Option<&str> = None;
    for row in rows {
        if section != Some(row.section.as_str()) {
            section = Some(row.section.as_str());
            out.push_str(&format!("-- {} --\n", row.section));
        }
        out.push_str(&row_lines(row));
    }
    out
}

/// One row as lines: the three columns wrap independently, the status shows
/// on the first line.
fn row_lines(row: &DiffRow) -> String {
    let field = wrapped(&indented_field(row, TEXT_INDENT), FIELD_WRAP_WIDTH);
    let a = wrapped(value_text(row, &row.a), WRAP_WIDTH);
    let b = wrapped(value_text(row, &row.b), WRAP_WIDTH);
    let height = field.len().max(a.len()).max(b.len());
    let at = |lines: &[String], i: usize| lines.get(i).cloned().unwrap_or_default();
    let mut out = String::new();
    for i in 0..height {
        let status = if i == 0 { status_label(row.status) } else { "" };
        out.push_str(&padded_line(
            &at(&field, i),
            &at(&a, i),
            &at(&b, i),
            status,
            FIELD_COLUMN,
            VALUE_COLUMN,
        ));
        out.push('\n');
    }
    out
}

/// Four cells with the first three padded to their columns, no trailing
/// spaces.
fn padded_line(
    field: &str,
    a: &str,
    b: &str,
    status: &str,
    field_column: usize,
    value_column: usize,
) -> String {
    let line = format!("{field:<field_column$}{a:<value_column$}{b:<value_column$}{status}");
    line.trim_end().to_string()
}

/// A group row in unified form: `+` or `-` when one side lacks it.
fn unified_group(row: &DiffRow) -> String {
    let mark = match row.status {
        Status::Added => "+",
        Status::Dropped => "-",
        _ => " ",
    };
    format!("{mark} {}:\n", indented_field(row, TEXT_INDENT))
}

/// The unified format: one line per field, `-` for A and `+` for B where
/// they differ, a space where they agree.
fn unified(rows: &[&DiffRow]) -> String {
    let mut out = String::new();
    for row in rows {
        if row.group {
            out.push_str(&unified_group(row));
            continue;
        }
        let field = indented_field(row, TEXT_INDENT);
        let line = |mark: &str, value: &str| format!("{mark} {field}: {value}\n");
        match (&row.a, &row.b) {
            (Some(a), Some(b)) if a == b => out.push_str(&line(" ", a)),
            (a, b) => {
                if let Some(a) = a {
                    out.push_str(&line("-", a));
                }
                if let Some(b) = b {
                    out.push_str(&line("+", b));
                }
            }
        }
    }
    out
}

/// Escapes a value for a Markdown table cell.
fn escape_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// The Markdown format: a table with Field, A, B and Status columns.
fn markdown(rows: &[&DiffRow]) -> String {
    let mut out = String::from("\n| Field | A | B | Status |\n| --- | --- | --- | --- |\n");
    for row in rows {
        let value = |v: &Option<String>| escape_cell(value_text(row, v));
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            escape_cell(&indented_field(row, MARKDOWN_INDENT)),
            value(&row.a),
            value(&row.b),
            status_label(row.status)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::row;

    fn s(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    fn register_rows() -> Vec<DiffRow> {
        vec![
            row("Request", "Method", s("REGISTER"), s("REGISTER"), false),
            row("Headers", "Expires", s("600000"), s("3600"), false),
            row("Headers", "Privacy", s("id"), None, false),
            row("Headers", "Path", None, s("<sip:p@x;lr>"), false),
            row("Headers", "Call-ID", s("one"), s("two"), true),
            row("Headers", "Note", s("a|b"), s("c"), false),
        ]
    }

    fn render_all(format: Format, only: bool, hide_per_run: bool) -> String {
        render(&register_rows(), "A #1 vs B #2", format, only, hide_per_run)
    }

    #[test]
    fn summary_counts_all_rows_with_toggles_off() {
        let out = render_all(Format::Unified, true, false);
        let mut lines = out.lines();
        assert_eq!(lines.next(), Some("A #1 vs B #2"));
        assert_eq!(
            lines.next(),
            Some("3 changed (1 per-run)  1 dropped  1 added")
        );
    }

    #[test]
    fn unified_marks_each_status() {
        let out = render_all(Format::Unified, false, false);
        assert!(out.contains("  Method: REGISTER\n"));
        assert!(out.contains("- Expires: 600000\n+ Expires: 3600\n"));
        assert!(out.contains("- Privacy: id\n"));
        assert!(!out.contains("+ Privacy"));
        assert!(out.contains("+ Path: <sip:p@x;lr>\n"));
        assert!(!out.contains("- Path"));
        assert!(out.contains("- Call-ID run: one\n+ Call-ID run: two\n"));
    }

    #[test]
    fn unified_only_changes_omits_same_rows() {
        let out = render_all(Format::Unified, true, false);
        assert!(!out.contains("Method"));
        assert!(out.contains("- Expires"));
    }

    #[test]
    fn unified_hide_per_run_keeps_a_changed_per_run_row() {
        let out = render_all(Format::Unified, false, true);
        assert!(out.contains("Call-ID"));
        assert!(out.contains("- Expires: 600000\n"));
    }

    #[test]
    fn markdown_table_escapes_pipes() {
        let out = render_all(Format::Markdown, false, false);
        assert!(out.contains("| Field | A | B | Status |\n| --- | --- | --- | --- |\n"));
        assert!(out.contains("| Expires | 600000 | 3600 | changed |\n"));
        assert!(out.contains("| Note | a\\|b | c | changed |\n"));
        assert!(out.contains("| Privacy | id | - | dropped |\n"));
        assert!(out.contains("| Call-ID run | one | two | changed |\n"));
    }

    #[test]
    fn markdown_toggles_apply() {
        let out = render_all(Format::Markdown, true, true);
        assert!(!out.contains("| Method"));
        assert!(out.contains("Call-ID"), "a changed per-run row stays");
        assert!(out.contains("| Expires |"));
    }

    #[test]
    fn side_by_side_has_columns_sections_and_status_words() {
        let out = render_all(Format::SideBySide, false, false);
        let header = format!("{:<22}{:<46}{:<46}Status", "Field", "A", "B");
        assert!(out.contains(&format!("{header}\n")));
        assert!(out.contains("-- Request --\n"));
        let expires = format!("{:<22}{:<46}{:<46}changed\n", "Expires", "600000", "3600");
        assert!(out.contains(&expires));
        assert!(out.contains("dropped\n"));
        assert!(out.contains("added\n"));
        let call_id = format!("{:<22}{:<46}{:<46}changed\n", "Call-ID run", "one", "two");
        assert!(out.contains(&call_id), "{out}");
    }

    #[test]
    fn side_by_side_wraps_long_values_at_44() {
        let long = "x".repeat(100);
        let rows = vec![row("Headers", "Via", Some(long), s("short"), false)];
        let out = render(&rows, "h", Format::SideBySide, false, false);
        let body: Vec<&str> = out.lines().skip(4).collect();
        assert_eq!(body.len(), 3, "{out}");
        assert!(body.iter().all(|l| l.len() <= 22 + 46 + 46 + 7));
        assert!(body[0].contains(&"x".repeat(44)));
        assert!(!body[0].contains(&"x".repeat(45)));
        assert!(body[1].starts_with(&" ".repeat(22)));
    }

    #[test]
    fn body_sections_and_xml_paths_are_exported() {
        let rows = vec![
            row(
                "Body: message/sip \u{203a} Headers",
                "Expires",
                s("600"),
                s("3600"),
                false,
            ),
            row(
                "Body: application/reginfo+xml",
                "reginfo/registration/contact@state",
                s("active"),
                s("terminated"),
                false,
            ),
        ];
        for format in [Format::SideBySide, Format::Unified, Format::Markdown] {
            let out = render(&rows, "h", format, false, false);
            if matches!(format, Format::SideBySide) {
                assert!(
                    out.contains("-- Body: message/sip \u{203a} Headers --"),
                    "{out}"
                );
            }
            // Long field names wrap, so the path is checked in two pieces.
            assert!(out.contains("reginfo/registration"), "{out}");
            assert!(out.contains("contact@state"), "{out}");
            assert!(out.contains("terminated"), "{out}");
        }
    }

    #[test]
    fn empty_rows_still_have_header_and_summary() {
        let out = render(&[], "h", Format::Unified, false, false);
        assert_eq!(out, "h\n0 changed (0 per-run)  0 dropped  0 added\n");
    }

    fn tree_rows() -> Vec<DiffRow> {
        let mut mscc = row("AVPs", "Service-Information", None, None, false);
        mscc.status = Status::Changed;
        mscc.group = true;
        mscc.code = Some(456);
        let mut time = row("AVPs", "CC-Time", s("60"), s("120"), false);
        time.depth = 1;
        time.code = Some(420);
        vec![mscc, time]
    }

    #[test]
    fn tree_rows_are_indented_and_groups_have_no_values() {
        let out = render(&tree_rows(), "h", Format::SideBySide, false, false);
        let group = format!("{:<22}{:<46}{:<46}changed\n", "Service-Information", "", "");
        assert!(out.contains(&group), "{out}");
        let child = format!("{:<22}{:<46}{:<46}changed\n", "  CC-Time", "60", "120");
        assert!(out.contains(&child), "{out}");

        let out = render(&tree_rows(), "h", Format::Unified, false, false);
        assert!(out.contains("  Service-Information:\n"), "{out}");
        assert!(out.contains("-   CC-Time: 60\n+   CC-Time: 120\n"), "{out}");

        let out = render(&tree_rows(), "h", Format::Markdown, false, false);
        assert!(out.contains("| Service-Information |  |  | changed |\n"));
        assert!(out.contains("| \u{a0}\u{a0}CC-Time | 60 | 120 | changed |\n"));
    }

    fn per_run_rows() -> Vec<DiffRow> {
        let mut call_id = row("Headers", "Call-ID", s("one"), s("two"), false);
        call_id.per_run = true;
        let mut via = row("Headers", "Via", s("v"), s("v"), false);
        via.per_run = true;
        vec![
            row("Headers", "Expires", s("600000"), s("3600"), false),
            call_id,
            via,
        ]
    }

    #[test]
    fn hiding_per_run_rows_keeps_the_ones_that_differ() {
        for format in [Format::SideBySide, Format::Unified, Format::Markdown] {
            let out = render(&per_run_rows(), "h", format, false, true);
            assert!(out.contains("Call-ID"), "{out}");
            assert!(!out.contains("Via"), "{out}");
        }
    }

    #[test]
    fn export_includes_per_run_rows_unless_equal_and_hidden() {
        for format in [Format::SideBySide, Format::Unified, Format::Markdown] {
            let shown = render(&per_run_rows(), "h", format, false, false);
            assert!(shown.contains("Call-ID"), "{shown}");
            assert!(shown.contains("Via"), "{shown}");
            let hidden = render(&per_run_rows(), "h", format, false, true);
            assert!(hidden.contains("Call-ID"), "{hidden}");
            assert!(!hidden.contains("Via"), "{hidden}");
            assert!(hidden.contains("Expires"), "{hidden}");
        }
    }

    #[test]
    fn export_marks_per_run_rows_and_keeps_the_real_status() {
        let out = render(&per_run_rows(), "h", Format::Unified, false, false);
        assert!(
            out.contains("- Call-ID run: one\n+ Call-ID run: two\n"),
            "{out}"
        );
        let out = render(&per_run_rows(), "h", Format::Markdown, false, false);
        assert!(
            out.contains("| Call-ID run | one | two | changed |\n"),
            "{out}"
        );
        assert!(out.contains("| Via run | v | v | same |\n"), "{out}");
        let out = render(&per_run_rows(), "h", Format::Unified, true, false);
        assert!(out.contains("Call-ID run"), "{out}");
        assert!(!out.contains("Via"), "{out}");
    }

    #[test]
    fn summary_counts_changed_and_how_many_are_per_run() {
        let out = render(&per_run_rows(), "h", Format::Unified, false, true);
        assert_eq!(
            out.lines().nth(1),
            Some("2 changed (1 per-run)  0 dropped  0 added")
        );
    }
}
