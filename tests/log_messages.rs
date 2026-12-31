//! `docs/log-messages.md` has every warning and error janiform logs, and
//! none that it doesn't. The check reads the source as text, so it sees the
//! code of every feature, whichever are on.
//!
//! **What it reads in `src/`.** Every call of `warn!`, `error!` and `debug!`,
//! with or without `tracing::`, over any number of lines, outside comments
//! and strings. A call's message is its argument that is one string literal,
//! or `message = "..."`. A macro that logs at a level it is given,
//! `tracing::$level!`, counts as a `WARN` and as an `ERROR`. A log macro in a
//! unit test counts too: the page would need a row for it.
//!
//! **What must match:**
//!
//! - each (level, message) of a `warn!` or `error!` is one row of a table
//!   whose first column is `Message`, and each such row is in the source. One
//!   message logged at several places is one row;
//! - a call with no message must have the target `janiform::audit`. Its level
//!   and `point` are a row of the table whose first column is `Audit line`,
//!   and each such row is in the source. A `point` that is not a literal is
//!   looked up in [`POINTS`]. Any other call with no message fails the check;
//! - a literal `operation = "..."` is in the message's row, as
//!   `` `operation="..."` ``;
//! - each row of a table whose first column is `Debug line` is a `debug!` in
//!   the source. The page does not list every one;
//! - each `` `field="value"` `` in those tables, and each first cell of a
//!   table whose first column is `Value`, is a string literal in the source,
//!   or the start of one that goes on with a placeholder.
//!
//! **What it can't see:** whether a meaning is right; a value the source adds
//! that no literal `operation` names; a macro renamed on import. It fails on
//! `event!` and on `#[instrument]`, which can log a warning in a form it does
//! not read.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

const PAGE: &str = "docs/log-messages.md";
const AUDIT_TARGET: &str = "janiform::audit";

/// The points of the audit calls whose `point` is a variable, by file.
const POINTS: &[(&str, &[&str])] = &[
    ("src/export.rs", &["export", "import"]),
    ("src/oidc.rs", &["login", "callback", "logout"]),
    ("src/token.rs", &["token", "revoke"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Error,
    Warn,
    Debug,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Debug => "DEBUG",
        })
    }
}

/// One log macro call, at one level.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    at: String,
    level: Level,
    message: Option<String>,
    target: Option<String>,
    point: Option<String>,
    operation: Option<String>,
}

/// What the check reads of the source files.
#[derive(Default)]
struct Source {
    calls: Vec<Call>,
    strings: BTreeSet<String>,
    unread: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Str(String),
    Mark(char),
}

/// The tokens of Rust source, each with its line, without comments and
/// character literals.
fn tokens(text: &str) -> Vec<(usize, Token)> {
    let c: Vec<char> = text.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let is_word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = Vec::new();
    let (mut i, mut line) = (0, 1);
    while i < c.len() {
        let (start, first) = (i, line);
        match c[i] {
            '/' if at(i + 1) == '/' => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == '*' => {
                let mut depth = 0;
                while i < c.len() {
                    match (c[i], at(i + 1)) {
                        ('/', '*') => (depth, i) = (depth + 1, i + 2),
                        ('*', '/') => (depth, i) = (depth - 1, i + 2),
                        _ => i += 1,
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
            '"' => {
                let (text, end) = string(&c, i + 1);
                out.push((first, Token::Str(text)));
                i = end;
            }
            '\'' if at(i + 1) == '\\' => {
                i += 3;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            }
            '\'' if at(i + 2) == '\'' => i += 3,
            ch if is_word(ch) => {
                while is_word(at(i)) {
                    i += 1;
                }
                let word: String = c[start..i].iter().collect();
                let hashes = c[i..].iter().take_while(|h| **h == '#').count();
                if matches!(word.as_str(), "r" | "br" | "cr") && at(i + hashes) == '"' {
                    let (text, end) = raw_string(&c, i + hashes + 1, hashes);
                    out.push((first, Token::Str(text)));
                    i = end;
                } else {
                    out.push((first, Token::Word(word)));
                }
            }
            ch => {
                if !ch.is_whitespace() {
                    out.push((first, Token::Mark(ch)));
                }
                i += 1;
            }
        }
        line += c[start..i.min(c.len())]
            .iter()
            .filter(|ch| **ch == '\n')
            .count();
    }
    out
}

/// The value of the string literal whose text starts at `i`, and the index
/// after its closing quote.
fn string(c: &[char], mut i: usize) -> (String, usize) {
    let mut out = String::new();
    while i < c.len() && c[i] != '"' {
        if c[i] != '\\' {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let escaped = c.get(i + 1).copied().unwrap_or('\0');
        i += 2;
        match escaped {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '0' => out.push('\0'),
            '\n' => {
                while c.get(i).is_some_and(|ch| ch.is_whitespace()) {
                    i += 1;
                }
            }
            'x' | 'u' => {
                let from = i;
                while i < c.len() && (c[i].is_ascii_hexdigit() || matches!(c[i], '{' | '}' | '_')) {
                    i += 1;
                    if c[i - 1] == '}' || (escaped == 'x' && i == from + 2) {
                        break;
                    }
                }
                let hex: String = c[from..i]
                    .iter()
                    .filter(|h| h.is_ascii_hexdigit())
                    .collect();
                out.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
            }
            other => out.push(other),
        }
    }
    (out, i + 1)
}

/// As [`string`], for a raw string literal closed by `hashes` hashes.
fn raw_string(c: &[char], start: usize, hashes: usize) -> (String, usize) {
    let closes = |i: usize| {
        c[i] == '"' && c[i + 1..].len() >= hashes && c[i + 1..][..hashes].iter().all(|h| *h == '#')
    };
    let end = (start..c.len()).find(|i| closes(*i)).unwrap_or(c.len());
    (c[start..end].iter().collect(), end + 1 + hashes)
}

fn is_mark(token: Option<&(usize, Token)>, mark: char) -> bool {
    matches!(token, Some((_, Token::Mark(m))) if *m == mark)
}

fn is_open(token: Option<&(usize, Token)>) -> bool {
    ['(', '[', '{'].iter().any(|open| is_mark(token, *open))
}

/// Reads one source file, named `file` in what the check reports.
fn read_source(file: &str, text: &str, source: &mut Source) {
    let tokens = tokens(text);
    for (i, (line, token)) in tokens.iter().enumerate() {
        let at = format!("{file}:{line}");
        let word = match token {
            Token::Word(word) => word.as_str(),
            Token::Str(text) => {
                source.strings.insert(text.clone());
                continue;
            }
            Token::Mark(_) => continue,
        };
        let called = is_mark(tokens.get(i + 1), '!') && is_open(tokens.get(i + 2));
        if word == "instrument"
            && (is_mark(tokens.get(i + 1), '(') || is_mark(tokens.get(i + 1), ']'))
        {
            source
                .unread
                .push(format!("{at}: `#[instrument]` can log an error by itself"));
        }
        if !called {
            continue;
        }
        let is_variable = i >= 2 && is_mark(tokens.get(i - 1), '$');
        let levels: &[Level] = match word {
            _ if is_variable && is_mark(tokens.get(i - 2), ':') => &[Level::Warn, Level::Error],
            "warn" => &[Level::Warn],
            "error" => &[Level::Error],
            "debug" => &[Level::Debug],
            "event" => {
                source.unread.push(format!("{at}: `event!`"));
                continue;
            }
            _ => continue,
        };
        let call = read_call(at, &tokens[i + 3..]);
        source.calls.extend(levels.iter().map(|level| Call {
            level: *level,
            ..call.clone()
        }));
    }
}

/// Reads a call's arguments from `tokens`, which start after its opening
/// delimiter.
fn read_call(at: String, tokens: &[(usize, Token)]) -> Call {
    let mut call = Call {
        at,
        level: Level::Warn,
        message: None,
        target: None,
        point: None,
        operation: None,
    };
    let mut depth = 0;
    let mut argument: Vec<&Token> = Vec::new();
    for (_, token) in tokens {
        match token {
            Token::Mark('(' | '[' | '{') => depth += 1,
            Token::Mark(')' | ']' | '}') => depth -= 1,
            _ => {}
        }
        let ends = depth < 0;
        if !ends && (depth > 0 || *token != Token::Mark(',')) {
            argument.push(token);
            continue;
        }
        match argument.as_slice() {
            [Token::Str(text)] if call.message.is_none() => call.message = Some(text.clone()),
            [Token::Word(name), Token::Mark('=' | ':'), Token::Str(text)] => {
                match name.as_str() {
                    "message" => call.message = Some(text.clone()),
                    "target" => call.target = Some(text.clone()),
                    "point" => call.point = Some(text.clone()),
                    "operation" => call.operation = Some(text.clone()),
                    _ => {}
                };
            }
            _ => {}
        }
        argument.clear();
        if ends {
            break;
        }
    }
    call
}

/// One row of the page: the text it is found by, and the line and text of
/// the row.
#[derive(Debug, Clone)]
struct Row {
    line: usize,
    text: String,
}

/// What the check reads of the page.
#[derive(Default)]
struct Page {
    messages: BTreeMap<(Level, String), Row>,
    audit: BTreeMap<(Level, String), Row>,
    debug: BTreeMap<(Level, String), Row>,
    /// Every value the page names, with its line.
    values: Vec<(usize, String)>,
    unread: Vec<String>,
}

fn read_page(text: &str) -> Page {
    let mut page = Page::default();
    let mut table: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        let number = i + 1;
        if !line.starts_with('|') {
            if line.trim_start().starts_with('|') {
                page.unread
                    .push(format!("{PAGE}:{number}: an indented table row"));
            }
            table = None;
            continue;
        }
        let first = line[1..].split('|').next().unwrap_or_default().trim();
        let Some(kind) = &table else {
            table = Some(first.to_owned());
            continue;
        };
        if first.chars().all(|c| matches!(c, '-' | ':')) && !first.is_empty() {
            continue;
        }
        if kind == "Value" {
            match code_spans(first).as_slice() {
                [value] => page.values.push((number, (*value).to_owned())),
                _ => page
                    .unread
                    .push(format!("{PAGE}:{number}: not one value in backticks")),
            }
            continue;
        }
        let rows = match kind.as_str() {
            "Message" => &mut page.messages,
            "Audit line" => &mut page.audit,
            "Debug line" => &mut page.debug,
            _ => continue,
        };
        let Some((levels, text)) = levels_and_text(first) else {
            page.unread.push(format!(
                "{PAGE}:{number}: the first cell is not a level and one text in backticks"
            ));
            continue;
        };
        for level in levels {
            let row = Row {
                line: number,
                text: line.to_owned(),
            };
            if let Some(other) = rows.insert((level, text.clone()), row) {
                page.unread.push(format!(
                    "{PAGE}:{number}: {level} `{text}` has a row already, at line {}",
                    other.line
                ));
            }
        }
        page.values.extend(
            code_spans(line)
                .into_iter()
                .filter_map(field_value)
                .map(|value| (number, value.to_owned())),
        );
    }
    page
}

/// The levels and the text of a cell such as `` WARN, ERROR `text` ``.
fn levels_and_text(cell: &str) -> Option<(Vec<Level>, String)> {
    let (levels, rest) = cell.split_once('`')?;
    let text = rest.strip_suffix('`').filter(|t| !t.contains('`'))?;
    let levels = levels
        .split(',')
        .map(|level| match level.trim() {
            "ERROR" => Some(Level::Error),
            "WARN" => Some(Level::Warn),
            "DEBUG" => Some(Level::Debug),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some((levels, text.to_owned()))
}

fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The value of `field="value"`.
fn field_value(span: &str) -> Option<&str> {
    let (field, value) = span.split_once("=\"")?;
    let is_name = !field.is_empty() && field.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    value.strip_suffix('"').filter(|_| is_name)
}

/// Everything that is on one side and not on the other, one line each.
fn problems(source: &Source, page: &Page, points: &[(&str, &[&str])]) -> Vec<String> {
    let mut out: Vec<String> = source
        .unread
        .iter()
        .map(|what| format!("{what}: this check can't read it"))
        .chain(page.unread.iter().cloned())
        .collect();
    let mut logged = BTreeSet::new();
    let mut audited = BTreeSet::new();
    let mut looked_up = BTreeSet::new();

    for call in &source.calls {
        let Call { at, level, .. } = call;
        if let Some(message) = &call.message {
            let key = (*level, message.clone());
            if *level != Level::Debug {
                match page.messages.get(&key) {
                    None => out.push(format!("{at}: {level} `{message}` has no row on {PAGE}")),
                    Some(row) => {
                        let missing = call
                            .operation
                            .as_ref()
                            .map(|operation| format!("operation=\"{operation}\""))
                            .filter(|field| !code_spans(&row.text).contains(&field.as_str()));
                        if let Some(field) = missing {
                            out.push(format!(
                                "{at}: `{field}` is not in the row of {level} `{message}`, {PAGE}:{}",
                                row.line
                            ));
                        }
                    }
                }
            }
            logged.insert(key);
            continue;
        }
        if *level == Level::Debug {
            continue;
        }
        if call.target.as_deref() != Some(AUDIT_TARGET) {
            out.push(format!(
                "{at}: {level} with no literal message, and not an audit line: give it a message"
            ));
            continue;
        }
        let file = at.split(':').next().unwrap_or_default();
        let names: Vec<&str> = match &call.point {
            Some(point) => vec![point],
            None => {
                looked_up.insert(file);
                points
                    .iter()
                    .filter(|(name, _)| *name == file)
                    .flat_map(|(_, names)| names.iter().copied())
                    .collect()
            }
        };
        if names.is_empty() {
            out.push(format!(
                "{at}: an audit line whose `point` is not a literal: name its points in POINTS"
            ));
        }
        for name in names {
            let key = (*level, format!("point=\"{name}\""));
            if !page.audit.contains_key(&key) {
                out.push(format!("{at}: {level} `{}` has no row on {PAGE}", key.1));
            }
            audited.insert(key);
        }
    }

    for (rows, found) in [
        (&page.messages, &logged),
        (&page.debug, &logged),
        (&page.audit, &audited),
    ] {
        for (key, row) in rows {
            if !found.contains(key) {
                out.push(format!(
                    "{PAGE}:{}: {} `{}` is not logged anywhere in src",
                    row.line, key.0, key.1
                ));
            }
        }
    }
    for (line, value) in &page.values {
        let is_literal = source.strings.contains(value)
            || source.strings.iter().any(|text| {
                text.strip_prefix(value.as_str())
                    .is_some_and(|rest| rest.starts_with(" {"))
            });
        if !is_literal {
            out.push(format!(
                "{PAGE}:{line}: the value `{value}` is no string in src"
            ));
        }
    }
    for (file, _) in points {
        if !looked_up.contains(file) {
            out.push(format!(
                "POINTS names {file}, which has no audit line with a variable `point`"
            ));
        }
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("listing {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

#[test]
fn the_page_has_every_warning_and_error_and_no_other() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    let mut source = Source::default();
    for path in &files {
        let name = path.strip_prefix(root).expect("a file under the root");
        read_source(&name.display().to_string(), &read(path), &mut source);
    }
    assert!(!source.calls.is_empty(), "no log macro found in src");

    let page = read_page(&read(&root.join(PAGE)));
    let problems = problems(&source, &page, POINTS);
    assert!(
        problems.is_empty(),
        "{PAGE} and the log macros in src differ:\n  {}",
        problems.join("\n  ")
    );
}

/// What differs between the source `code`, as `src/a.rs`, and a page of the
/// message rows `rows`.
fn differ(code: &str, rows: &str) -> Vec<String> {
    let mut source = Source::default();
    read_source("src/a.rs", code, &mut source);
    let page = format!("| Message | Meaning |\n|---|---|\n{rows}");
    problems(&source, &read_page(&page), &[])
}

const NONE: [&str; 0] = [];

#[test]
fn a_message_over_several_lines_is_read() {
    let code = "fn f() {\n    tracing::warn!(\n        client = %id(a, \"b\"),\n        \
                n = [1, 2].len(),\n        \"it \\\n         broke\"\n    );\n}\n";
    assert_eq!(differ(code, "| WARN `it broke` | x |\n"), NONE);
    assert_eq!(
        differ(code, ""),
        ["src/a.rs:2: WARN `it broke` has no row on docs/log-messages.md"]
    );
}

#[test]
fn a_message_logged_twice_is_one_row() {
    let code = "warn!(\"a\"); tracing::warn! { message = \"a\" }";
    assert_eq!(differ(code, "| WARN `a` | x |\n"), NONE);
    assert_eq!(differ(code, "").len(), 2);
}

#[test]
fn the_level_is_part_of_the_row() {
    assert_eq!(
        differ("error!(\"a\");", "| WARN `a` | x |\n"),
        [
            "src/a.rs:1: ERROR `a` has no row on docs/log-messages.md",
            "docs/log-messages.md:3: WARN `a` is not logged anywhere in src",
        ]
    );
}

#[test]
fn a_row_given_twice_is_reported() {
    let rows = "| WARN `a` | x |\n| WARN `a` | y |\n";
    assert_eq!(
        differ("warn!(\"a\");", rows),
        ["docs/log-messages.md:4: WARN `a` has a row already, at line 3"]
    );
}

#[test]
fn a_row_that_is_not_a_level_and_a_message_is_reported() {
    assert_eq!(differ("", "| `a` | x |\n").len(), 1);
    assert_eq!(differ("", "| WARN a | x |\n").len(), 1);
}

#[test]
fn comments_and_strings_are_not_calls() {
    let code = "// warn!(\"a\")\n/* /* */ warn!(\"b\") */\nlet s = \"warn!(c)\";\n\
                let r = r#\"\" warn!(\"d\")\"#;\nlet q = '\"'; let e = '\\''; fn f<'a>() {}\n\
                warn!(\"e\");";
    assert_eq!(
        differ(code, ""),
        ["src/a.rs:6: WARN `e` has no row on docs/log-messages.md"]
    );
}

#[test]
fn a_call_with_no_literal_message_is_reported() {
    for code in [
        "warn!(x);",
        "warn!(a = 1);",
        "warn!(concat!(\"a\", \"b\"));",
    ] {
        let found = differ(code, "");
        assert_eq!(found.len(), 1, "{code}");
        assert!(found[0].contains("no literal message"), "{}", found[0]);
    }
    for code in [
        "tracing::event!(Level::WARN, \"a\");",
        "#[tracing::instrument(err)] fn f() {}",
    ] {
        let found = differ(code, "");
        assert_eq!(found.len(), 1, "{code}");
        assert!(found[0].contains("can't read"), "{}", found[0]);
    }
}

#[test]
fn a_literal_operation_is_in_the_row() {
    let code = "warn!(operation = \"load\", \"a\");";
    assert_eq!(differ(code, "| WARN `a` | `operation=\"load\"` |\n"), NONE);
    assert_eq!(
        differ(code, "| WARN `a` | x |\n"),
        ["src/a.rs:1: `operation=\"load\"` is not in the row of WARN `a`, docs/log-messages.md:3"]
    );
}

#[test]
fn a_value_the_source_does_not_hold_is_reported() {
    let code = "warn!(\"a\"); f(\"load\"); g(\"tried {n} times\");";
    let rows = "| WARN `a` | `operation=\"load\"`, `operation=\"lost\"` |\n\n\
                | Value | Meaning |\n|---|---|\n| `load` | x |\n| `tried` | x |\n| `gone` | x |\n";
    assert_eq!(
        differ(code, rows),
        [
            "docs/log-messages.md:3: the value `lost` is no string in src",
            "docs/log-messages.md:9: the value `gone` is no string in src",
        ]
    );
}

#[test]
fn an_audit_line_is_found_by_its_level_and_point() {
    let literal = "error!(target: \"janiform::audit\", point = \"check\", reason);";
    let variable = "tracing::$level!(target: \"janiform::audit\", point = $point);";
    let page = |rows: &str| read_page(&format!("| Audit line | x |\n|---|---|\n{rows}"));
    let source = |code: &str| {
        let mut source = Source::default();
        read_source("src/a.rs", code, &mut source);
        source
    };
    let check = page("| ERROR `point=\"check\"` | x |\n");
    // The page's value `check` is the call's own literal.
    assert_eq!(problems(&source(literal), &check, &[]), NONE);
    assert_eq!(problems(&source(literal), &page(""), &[]).len(), 1);

    let points: &[(&str, &[&str])] = &[("src/a.rs", &["in", "out"])];
    let code = format!("{variable} f(\"in\"); f(\"out\");");
    let both = page("| WARN, ERROR `point=\"in\"` | x |\n| WARN, ERROR `point=\"out\"` | x |\n");
    assert_eq!(problems(&source(&code), &both, points), NONE);
    assert_eq!(problems(&source(&code), &page(""), points).len(), 4);
    assert_eq!(problems(&source(variable), &page(""), &[]).len(), 2);
    assert_eq!(problems(&source(literal), &check, points).len(), 1);
}
