//! Every matrix row a Decided decision rests on exists (docs/spec-validation.md,
//! decision 4). The check reads the **Rests on** column of the decision log in
//! `docs/authorization-server.md` and the row ids of `docs/spec-matrix/*.toml`,
//! and fails on a Decided row that names a row id no matrix file holds, unless
//! that id carries a reason. It checks that the links resolve, not that they
//! are right; a blank cell has not been mapped yet and is not checked.
//!
//! The check fails on anything in the decision log it cannot read, rather
//! than skipping it, so a mistyped row cannot hide a missing link. In the
//! section under `## Decisions for review`, a line that opens with `|` is the
//! table's header (first cell `#`), its separator, or a decision row, and a
//! decision row:
//!
//! - has 4 or 5 cells, split on unescaped pipes (`\|` is a pipe inside a
//!   cell, as GFM writes it), and its first cell is a decision id such as
//!   `D19` or `D19a`;
//! - has a Recommendation cell that opens with `**Decided` or `Proposed`;
//! - has, as its fifth cell if any, a **Rests on** cell: a comma-separated
//!   list of row ids in backticks, each optionally followed by one note in
//!   parentheses, then optionally `;` and a comma-separated list of decision
//!   ids, with nothing left over. A row of four cells has no **Rests on** cell
//!   and is unmapped.
//!
//! A line that does not open with `|` is prose, unless the text before its
//! first `|` is a decision id, which makes it a row missing its opening pipe.
//!
//! The spec pages do not say what a reason for a missing row looks like, so
//! this check takes the narrowest reading: a note directly after the id that
//! opens with `no row:` and says something after it, as in
//! `` `RFC9999-1-x` (no row: RFC 9999 is not extracted yet) ``. A note ends
//! at its first `)`, so it may hold a `;` or backticks. Any other note, such
//! as `(not met: a SHOULD)`, is not a reason.
//!
//! The matrix files are read line by line, not as TOML: a row id is the
//! quoted value of a line opening with `id = "` while the most recent table
//! header is `[[row]]`. Any other header, `[source]` included, ends the row,
//! and an `id` under it is not a row id.

use std::collections::BTreeSet;
use std::path::Path;

const LOG_HEADING: &str = "## Decisions for review";
const REASON: &str = "no row:";

/// A row id named in a **Rests on** cell, and whether a reason stands beside
/// it.
#[derive(Debug, PartialEq, Eq)]
struct Link {
    row: String,
    reason: bool,
}

/// One decision row of the log.
struct Row {
    decision: String,
    decided: bool,
    links: Vec<Link>,
}

/// What the check reads from the decision log: the Decided rows that name
/// row ids, and every line it could not read.
#[derive(Default)]
struct Log {
    decided: Vec<(String, Vec<Link>)>,
    errors: Vec<String>,
}

fn read_log(log: &str) -> Log {
    let mut out = Log::default();
    let mut in_log = false;
    for (i, line) in log.lines().enumerate() {
        if line.starts_with("## ") {
            in_log = line.trim_end() == LOG_HEADING;
            continue;
        }
        if !in_log {
            continue;
        }
        match read_line(line) {
            Ok(Some(row)) if row.decided && !row.links.is_empty() => {
                out.decided.push((row.decision, row.links));
            }
            Ok(_) => {}
            Err(what) => out
                .errors
                .push(format!("line {}: {what}: {}", i + 1, line.trim())),
        }
    }
    out
}

/// Reads one line of the decision log's section: `None` for prose, the
/// header and the separator.
fn read_line(line: &str) -> Result<Option<Row>, String> {
    let line = line.trim();
    if !line.starts_with('|') {
        return match line.split_once('|') {
            Some((first, _)) if is_decision_id(first.trim()) => {
                Err("a decision row without its opening `|`".to_owned())
            }
            _ => Ok(None),
        };
    }
    if line.contains('-') && line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')) {
        return Ok(None);
    }
    let cells = table_cells(line).ok_or_else(|| "no closing `|`".to_owned())?;
    if cells.first() == Some(&"#") {
        return Ok(None);
    }
    let (decision, recommendation, rests_on) = match cells.as_slice() {
        [d, _question, r, _where] => (*d, *r, ""),
        [d, _question, r, _where, rests_on] => (*d, *r, *rests_on),
        _ => return Err(format!("{} cells, not 4 or 5", cells.len())),
    };
    if !is_decision_id(decision) {
        return Err(format!("{decision:?} is not a decision id"));
    }
    let decided = if recommendation.starts_with("**Decided") {
        true
    } else if recommendation.starts_with("Proposed") {
        false
    } else {
        return Err("the recommendation opens with neither `**Decided` nor `Proposed`".to_owned());
    };
    let links = row_links(rests_on).map_err(|what| format!("{decision}: {what}"))?;
    Ok(Some(Row {
        decision: decision.to_owned(),
        decided,
        links,
    }))
}

/// Every (decision, row id) pair where a Decided decision names a row id
/// that is not in `matrix` and gives no reason for it.
fn dangling(log: &str, matrix: &BTreeSet<String>) -> Vec<(String, String)> {
    read_log(log)
        .decided
        .into_iter()
        .flat_map(|(decision, links)| {
            links
                .into_iter()
                .filter(|link| !link.reason && !matrix.contains(&link.row))
                .map(move |link| (decision.clone(), link.row))
        })
        .collect()
}

/// The row ids of one matrix file: the `id` of each `[[row]]` table, and of
/// no other table.
fn matrix_ids(toml: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut in_row = false;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            in_row = line
                .strip_prefix("[[row]]")
                .is_some_and(|rest| rest.trim().is_empty() || rest.trim_start().starts_with('#'));
            continue;
        }
        if !in_row {
            continue;
        }
        let Some(rest) = line.strip_prefix("id = \"") else {
            continue;
        };
        if let Some(end) = rest.find('"') {
            ids.push(rest[..end].to_owned());
        }
    }
    ids
}

/// The cells of a table line, split on every `|` that is not escaped as
/// `\|`, the GFM escape for a pipe inside a cell.
fn table_cells(line: &str) -> Option<Vec<&str>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    if inner.ends_with('\\') {
        return None;
    }
    let mut cells = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in inner.char_indices() {
        if c == '|' && !escaped {
            cells.push(inner[start..i].trim());
            start = i + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    cells.push(inner[start..].trim());
    Some(cells)
}

fn is_decision_id(cell: &str) -> bool {
    let Some(rest) = cell.strip_prefix('D') else {
        return false;
    };
    let digits = rest.trim_end_matches(|c: char| c.is_ascii_lowercase());
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

/// The row ids of a **Rests on** cell, or what stops it being read.
fn row_links(rests_on: &str) -> Result<Vec<Link>, String> {
    let mut links = Vec::new();
    let mut rest = rests_on.trim();
    while !rest.is_empty() {
        let (row, tail) = rest
            .strip_prefix('`')
            .and_then(|r| r.split_once('`'))
            .ok_or_else(|| format!("expected a row id in backticks at {rest:?}"))?;
        rest = tail.trim_start();
        let mut reason = false;
        if let Some(note) = rest.strip_prefix('(') {
            let (note, tail) = note
                .split_once(')')
                .ok_or_else(|| format!("unclosed note at {rest:?}"))?;
            reason = note
                .strip_prefix(REASON)
                .is_some_and(|why| !why.trim().is_empty());
            rest = tail.trim_start();
        }
        links.push(Link {
            row: row.to_owned(),
            reason,
        });
        if let Some(decisions) = rest.strip_prefix(';') {
            return match decisions
                .split(',')
                .map(str::trim)
                .find(|d| !is_decision_id(d))
            {
                Some(other) => Err(format!("expected a decision id after `;`, got {other:?}")),
                None => Ok(links),
            };
        }
        if rest.is_empty() {
            break;
        }
        rest = rest
            .strip_prefix(',')
            .map(str::trim_start)
            .filter(|next| !next.is_empty())
            .ok_or_else(|| format!("expected `,` or `;` at {rest:?}"))?;
    }
    Ok(links)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

#[test]
fn every_row_a_decided_decision_names_is_in_the_matrix() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
    let log = read(&docs.join("authorization-server.md"));

    let matrix_dir = docs.join("spec-matrix");
    let mut matrix = BTreeSet::new();
    let entries = std::fs::read_dir(&matrix_dir)
        .unwrap_or_else(|e| panic!("listing {}: {e}", matrix_dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            matrix.extend(matrix_ids(&read(&path)));
        }
    }

    assert!(
        !matrix.is_empty(),
        "no row ids found under {}",
        matrix_dir.display()
    );
    let read = read_log(&log);
    assert!(
        read.errors.is_empty(),
        "lines under {LOG_HEADING:?} that the check cannot read:\n{}",
        read.errors.join("\n")
    );
    assert!(
        !read.decided.is_empty(),
        "no Decided row with a Rests on cell found under {LOG_HEADING:?}"
    );

    let missing = dangling(&log, &matrix);
    assert!(
        missing.is_empty(),
        "Decided rows name matrix rows that do not exist, with no reason:\n{}",
        missing
            .iter()
            .map(|(decision, row)| format!("  {decision}: `{row}`"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

const HEAD: &str = "## Decisions for review\n\n\
    | # | Question | Recommendation | Where | Rests on |\n\
    |---|---|---|---|---|\n";

fn matrix(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn pairs(found: &[(&str, &str)]) -> Vec<(String, String)> {
    found
        .iter()
        .map(|(d, r)| ((*d).to_owned(), (*r).to_owned()))
        .collect()
}

fn errors(log: &str) -> usize {
    read_log(log).errors.len()
}

fn decided_rows(log: &str) -> Vec<String> {
    read_log(log)
        .decided
        .into_iter()
        .flat_map(|(_, links)| links.into_iter().map(|link| link.row))
        .collect()
}

#[test]
fn a_dangling_row_id_is_reported() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`, `A-1-gone` |\n");
    assert_eq!(
        dangling(&log, &matrix(&["A-1-x"])),
        pairs(&[("D1", "A-1-gone")])
    );
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_row_id_in_the_matrix_is_not_reported() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`; D2 |\n");
    assert_eq!(dangling(&log, &matrix(&["A-1-x"])), pairs(&[]));
    assert_eq!(errors(&log), 0);
}

#[test]
fn decisions_after_the_semicolon_are_not_row_ids() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`; D2, D3a |\n");
    assert_eq!(decided_rows(&log), vec!["A-1-x"]);
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_dangling_row_id_with_a_reason_is_not_reported() {
    let log = format!(
        "{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-gone` (no row: source A is not extracted yet) |\n"
    );
    assert_eq!(dangling(&log, &matrix(&[])), pairs(&[]));
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_reason_holding_a_semicolon_and_backticks_is_one_reason_and_no_link() {
    let log = format!(
        "{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-gone` (no row: `A` is pending; see the card); D2 |\n"
    );
    assert_eq!(dangling(&log, &matrix(&[])), pairs(&[]));
    assert_eq!(decided_rows(&log), vec!["A-1-gone"]);
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_note_that_is_not_a_reason_does_not_excuse_a_dangling_row_id() {
    let log = format!(
        "{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-gone` (not met: a SHOULD), `A-1-bare` (no row:) |\n"
    );
    assert_eq!(
        dangling(&log, &matrix(&[])),
        pairs(&[("D1", "A-1-gone"), ("D1", "A-1-bare")])
    );
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_row_that_is_not_decided_is_not_checked() {
    let log = format!("{HEAD}| D1 | Q | Proposed (increment 2): yes | Flows | `A-1-gone` |\n");
    assert_eq!(dangling(&log, &matrix(&[])), pairs(&[]));
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_row_of_four_cells_is_unmapped_not_an_error() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 |\n");
    assert_eq!(decided_rows(&log), Vec::<String>::new());
    assert_eq!(errors(&log), 0);
}

#[test]
fn prose_that_opens_with_a_decision_id_is_not_a_row() {
    let log =
        format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 |\n\nD1 and D2 have no ADR yet.\n");
    assert_eq!(errors(&log), 0);
}

#[test]
fn only_the_decisions_for_review_section_is_read() {
    let log = format!(
        "## Earlier\n\n| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-gone` |\n\n{HEAD}\
         | D2 | Q | **Decided:** yes | ADR-0002 | `A-2-gone` |\n\n\
         ## Later\n\n| D3 | Q | **Decided:** yes | ADR-0003 | `A-3-gone` |\n"
    );
    assert_eq!(dangling(&log, &matrix(&[])), pairs(&[("D2", "A-2-gone")]));
}

#[test]
fn an_escaped_pipe_in_an_earlier_cell_does_not_hide_a_dangling_row_id() {
    let log = format!(
        "{HEAD}| D1 | Is it a \\| b? | **Decided:** yes | ADR-0001 | `A-1-x`, `A-1-gone` |\n"
    );
    assert_eq!(
        dangling(&log, &matrix(&["A-1-x"])),
        pairs(&[("D1", "A-1-gone")])
    );
    assert_eq!(errors(&log), 0);
}

#[test]
fn a_semicolon_between_two_row_ids_is_an_error() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`; `A-1-gone` |\n");
    assert_eq!(errors(&log), 1);
}

#[test]
fn a_row_id_without_backticks_is_an_error() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`, A-1-gone |\n");
    assert_eq!(errors(&log), 1);
}

#[test]
fn an_unclosed_backtick_is_an_error() {
    let log = format!("{HEAD}| D1 | Q | **Decided:** yes | ADR-0001 | `A-1-x`, `A-1-gone |\n");
    assert_eq!(errors(&log), 1);
}

#[test]
fn a_bold_decision_id_is_an_error() {
    let log = format!("{HEAD}| **D1** | Q | **Decided:** yes | ADR-0001 | `A-1-gone` |\n");
    assert_eq!(errors(&log), 1);
}

#[test]
fn a_recommendation_neither_decided_nor_proposed_is_an_error() {
    let log = format!("{HEAD}| D1 | Q | Decided: yes | ADR-0001 | `A-1-gone` |\n");
    assert_eq!(errors(&log), 1);
}

#[test]
fn a_row_missing_a_pipe_or_cells_is_an_error() {
    let log = format!(
        "{HEAD}D1 | Q | **Decided:** yes | ADR-0001 | `A-1-gone` |\n\
         | D2 | Q | **Decided:** yes | ADR-0002 | `A-2-gone`\n\
         | D3 | Q | **Decided:** yes |\n"
    );
    assert_eq!(errors(&log), 3);
}

#[test]
fn matrix_ids_are_read_from_row_lines_only() {
    let toml = "# id = \"in-a-comment\"\n\
        [source]\n\
        id = \"under-source\"\n\
        title = \"T\"\n\n\
        [[row]]\n\
        id = \"A-1-x\"   # a trailing comment\n\
        decisions = [\"D1\"]\n\n\
        [notes]\n\
        id = \"under-notes\"\n\n\
        [[row]]\n\
        id = \"A-1-y\"\n";
    assert_eq!(matrix_ids(toml), vec!["A-1-x", "A-1-y"]);
}
