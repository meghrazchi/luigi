//! Extraction of the `Layer | Control | Type | Priority` table of a plan.

use thiserror::Error;

/// Column names of the controls table, in order.
const COLUMN_NAMES: [&str; 4] = ["Layer", "Control", "Type", "Priority"];

/// One unvalidated row of the defensive controls table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawControlRow {
    /// Layer cell, for example `Architecture`.
    pub layer: String,
    /// Control description with escaped pipes restored.
    pub control: String,
    /// Type cell, for example `Prevent` or `Prevent/Detect`.
    pub control_type: String,
    /// Priority cell, for example `P1`.
    pub priority: String,
}

/// Failures while reading the controls table.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControlsTableError {
    /// The section has no line that starts with a pipe.
    #[error("the controls section has no table")]
    MissingTable,
    /// The first table row is not `Layer | Control | Type | Priority`.
    #[error("unexpected table header cells: {found:?}")]
    UnexpectedHeader {
        /// Trimmed header cells that were found.
        found: Vec<String>,
    },
    /// The line after the header is not a delimiter row.
    #[error("line {line}: the header row is not followed by a delimiter row")]
    MissingDelimiterRow {
        /// One-based line number inside the section body.
        line: usize,
    },
    /// A data row has fewer than four cells.
    #[error("line {line}: expected at least 4 cells, found {found}")]
    TooFewCells {
        /// One-based line number inside the section body.
        line: usize,
        /// Number of cells found.
        found: usize,
    },
    /// A data row has an empty required cell.
    #[error("line {line}: the {column} cell is empty")]
    EmptyCell {
        /// One-based line number inside the section body.
        line: usize,
        /// Name of the empty column.
        column: &'static str,
    },
    /// The table has a header and delimiter but no data rows.
    #[error("the controls table has no rows")]
    NoRows,
}

/// Splits a table line into raw cells on pipes that are not preceded by a backslash.
///
/// The empty cells created by the outer pipes are dropped.
fn split_cells(line: &str) -> Vec<&str> {
    let line = line.trim();
    let mut cells = Vec::new();
    let mut cell_start = 0_usize;
    let mut previous_is_backslash = false;
    for (offset, character) in line.char_indices() {
        if character == '|' && !previous_is_backslash {
            cells.push(line.get(cell_start..offset).unwrap_or_default());
            cell_start = offset.saturating_add(1);
        }
        previous_is_backslash = character == '\\';
    }
    cells.push(line.get(cell_start..).unwrap_or_default());
    cells.remove(0);
    if cells.last().is_some_and(|cell| cell.trim().is_empty()) {
        cells.pop();
    }
    cells
}

/// Tells whether every cell of a row is made of dashes and colons.
fn is_delimiter_row(line: &str) -> bool {
    line.trim_start().starts_with('|')
        && split_cells(line).iter().all(|cell| {
            let cell = cell.trim();
            !cell.is_empty()
                && cell
                    .chars()
                    .all(|character| character == '-' || character == ':')
        })
}

/// Builds one data row from the cells of a line.
fn build_row(line_number: usize, cells: &[&str]) -> Result<RawControlRow, ControlsTableError> {
    let [
        layer,
        first_control,
        more_control @ ..,
        control_type,
        priority,
    ] = cells
    else {
        return Err(ControlsTableError::TooFewCells {
            line: line_number,
            found: cells.len(),
        });
    };
    let control_cells: Vec<&str> = std::iter::once(*first_control)
        .chain(more_control.iter().copied())
        .collect();
    let clean = |text: &str| text.trim().replace("\\|", "|");
    let row = RawControlRow {
        layer: clean(layer),
        control: clean(&control_cells.join("|")),
        control_type: clean(control_type),
        priority: clean(priority),
    };
    let named_cells = [
        (COLUMN_NAMES[0], &row.layer),
        (COLUMN_NAMES[1], &row.control),
        (COLUMN_NAMES[2], &row.control_type),
        (COLUMN_NAMES[3], &row.priority),
    ];
    for (column, value) in named_cells {
        if value.is_empty() {
            return Err(ControlsTableError::EmptyCell {
                line: line_number,
                column,
            });
        }
    }
    Ok(row)
}

/// Parses the controls table found in the body of the "Defensive controls" section.
///
/// The table is read line by line instead of with a GFM table parser, because
/// unescaped pipes inside code spans must stay part of the control text. When a
/// row has more than four cells, the first is the layer, the last two are the
/// type and priority, and the middle cells are joined back with `|`.
///
/// # Errors
///
/// Returns [`ControlsTableError`] when the table, its header, its delimiter row
/// or its rows are missing or malformed.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::controls_table::parse_controls_table;
///
/// let body = "| Layer | Control | Type | Priority |\n|---|---|---|---|\n| Code | Validate input | Prevent | P1 |\n";
/// let rows = parse_controls_table(body)?;
/// assert_eq!(rows.len(), 1);
/// assert_eq!(rows[0].control, "Validate input");
/// # Ok::<(), luigi_catalog::plans::controls_table::ControlsTableError>(())
/// ```
pub fn parse_controls_table(section_body: &str) -> Result<Vec<RawControlRow>, ControlsTableError> {
    let mut lines = section_body
        .lines()
        .enumerate()
        .map(|(index, line)| (index.saturating_add(1), line))
        .skip_while(|(_, line)| !line.trim_start().starts_with('|'));
    let (header_line, header) = lines.next().ok_or(ControlsTableError::MissingTable)?;
    let header_cells: Vec<&str> = split_cells(header).into_iter().map(str::trim).collect();
    if header_cells != COLUMN_NAMES {
        return Err(ControlsTableError::UnexpectedHeader {
            found: header_cells.into_iter().map(str::to_owned).collect(),
        });
    }
    if !lines.next().is_some_and(|(_, line)| is_delimiter_row(line)) {
        return Err(ControlsTableError::MissingDelimiterRow {
            line: header_line.saturating_add(1),
        });
    }
    let rows = lines
        .take_while(|(_, line)| line.trim_start().starts_with('|'))
        .map(|(line_number, line)| build_row(line_number, &split_cells(line)))
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Err(ControlsTableError::NoRows);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ControlsTableError, parse_controls_table};

    const HEADER: &str = "| Layer | Control | Type | Priority |\n|-------|:-------:|------|---:|\n";

    #[test]
    fn parse_controls_table_with_valid_table_returns_rows() {
        // Arrange
        let body = format!(
            "Intro text.\n\n{HEADER}| Code | Validate | Prevent | P1 |\n| Ops | Alert | Prevent / Detect | P2 |\n\nAfter."
        );

        // Act
        let rows = parse_controls_table(&body).expect("valid table");

        // Assert
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].layer, "Ops");
        assert_eq!(rows[1].control_type, "Prevent / Detect");
        assert_eq!(rows[1].priority, "P2");
    }

    #[test]
    fn parse_controls_table_without_closing_pipe_keeps_last_cell() {
        // Arrange
        let body = format!("{HEADER}| Code | Validate | Prevent | P1");

        // Act
        let rows = parse_controls_table(&body).expect("valid table");

        // Assert
        assert_eq!(rows[0].priority, "P1");
    }

    #[test]
    fn parse_controls_table_with_escaped_pipe_restores_pipe() {
        // Arrange
        let body = format!("{HEADER}| Code | Use `O_CREAT\\|O_EXCL` | Prevent | P1 |\n");

        // Act
        let rows = parse_controls_table(&body).expect("valid table");

        // Assert
        assert_eq!(rows[0].control, "Use `O_CREAT|O_EXCL`");
    }

    #[test]
    fn parse_controls_table_with_unescaped_pipes_in_code_joins_cells() {
        // Arrange
        let body =
            format!("{HEADER}| Code | Replace `H(key || data)` with HMAC | Prevent | P1 |\n");

        // Act
        let rows = parse_controls_table(&body).expect("valid table");

        // Assert
        assert_eq!(rows[0].control, "Replace `H(key || data)` with HMAC");
        assert_eq!(rows[0].control_type, "Prevent");
    }

    #[test]
    fn parse_controls_table_without_table_returns_missing_table() {
        // Arrange
        let body = "No table here.\n";

        // Act
        let error = parse_controls_table(body).expect_err("no table");

        // Assert
        assert_eq!(error, ControlsTableError::MissingTable);
    }

    #[test]
    fn parse_controls_table_with_wrong_header_returns_unexpected_header() {
        // Arrange
        let body = "| Name | Value |\n|---|---|\n| a | b |\n";

        // Act
        let error = parse_controls_table(body).expect_err("wrong header");

        // Assert
        assert_eq!(
            error,
            ControlsTableError::UnexpectedHeader {
                found: vec!["Name".to_owned(), "Value".to_owned()]
            }
        );
    }

    #[test]
    fn parse_controls_table_with_text_after_header_returns_missing_delimiter_row() {
        // Arrange
        let body = "\n| Layer | Control | Type | Priority |\n| Code | a | Prevent | P1 |\n";

        // Act
        let error = parse_controls_table(body).expect_err("no delimiter");

        // Assert
        assert_eq!(error, ControlsTableError::MissingDelimiterRow { line: 3 });
    }

    #[test]
    fn parse_controls_table_with_header_only_returns_missing_delimiter_row() {
        // Arrange
        let body = "| Layer | Control | Type | Priority |";

        // Act
        let error = parse_controls_table(body).expect_err("no delimiter");

        // Assert
        assert_eq!(error, ControlsTableError::MissingDelimiterRow { line: 2 });
    }

    #[test]
    fn parse_controls_table_with_empty_delimiter_cell_returns_missing_delimiter_row() {
        // Arrange
        let body = "| Layer | Control | Type | Priority |\n|---||---|---|\n";

        // Act
        let error = parse_controls_table(body).expect_err("bad delimiter");

        // Assert
        assert_eq!(error, ControlsTableError::MissingDelimiterRow { line: 2 });
    }

    #[test]
    fn parse_controls_table_with_short_row_returns_too_few_cells() {
        // Arrange
        let body = format!("{HEADER}| Code | Validate | P1 |\n");

        // Act
        let error = parse_controls_table(&body).expect_err("short row");

        // Assert
        assert_eq!(error, ControlsTableError::TooFewCells { line: 3, found: 3 });
    }

    #[test]
    fn parse_controls_table_with_empty_cell_returns_empty_cell() {
        // Arrange
        let body = format!("{HEADER}| Code |   | Prevent | P1 |\n");

        // Act
        let error = parse_controls_table(&body).expect_err("empty cell");

        // Assert
        assert_eq!(
            error,
            ControlsTableError::EmptyCell {
                line: 3,
                column: "Control"
            }
        );
    }

    #[test]
    fn parse_controls_table_without_rows_returns_no_rows() {
        // Arrange
        let body = HEADER;

        // Act
        let error = parse_controls_table(body).expect_err("no rows");

        // Assert
        assert_eq!(error, ControlsTableError::NoRows);
    }

    #[test]
    fn controls_table_error_display_mentions_context() {
        // Arrange
        let error = ControlsTableError::TooFewCells { line: 7, found: 2 };

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("line 7") && message.contains('2'));
    }

    proptest! {
        #[test]
        fn parse_controls_table_with_arbitrary_text_never_panics(body in "(?s).*") {
            // Arrange
            let text = body;

            // Act
            let result = parse_controls_table(&text);

            // Assert
            prop_assert!(result.is_ok() || result.is_err());
        }

        #[test]
        fn parse_controls_table_with_table_like_text_never_panics(
            body in "(\\| ?[A-Za-z:\\\\|` -]{0,12} ?){0,8}\\|?(\n(\\| ?[A-Za-z:\\\\|` -]{0,12} ?){0,8}\\|?){0,6}"
        ) {
            // Arrange
            let text = format!("{HEADER}{body}");

            // Act
            let result = parse_controls_table(&text);

            // Assert
            prop_assert!(result.is_ok() || result.is_err());
        }
    }
}
