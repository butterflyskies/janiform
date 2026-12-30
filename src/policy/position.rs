//! Where in the source a policy's tests are.
//!
//! Cedar's JSON form of a policy, which [`super::answerable`] reads, holds
//! no positions, and its public API has none for an expression. So the
//! operators are found in the source by themselves. That needs strings,
//! comments and words told apart and nothing more: `in` and `has` are
//! reserved words in Cedar, so outside those they are always the operators.
//!
//! The caller matches them, in order, with the tests of the parsed policy,
//! and gives the policy's own position where the two differ.

/// The operators whose tests [`super::answerable`] looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    In,
    Has,
    /// `hasTag` or `getTag`.
    Tag,
}

/// A line and a column, both from 1. A column is one character, a tab
/// included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Position {
    pub(super) line: usize,
    pub(super) column: usize,
}

/// One policy of the source: where it starts, and its operators in order.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Located {
    pub(super) start: Position,
    pub(super) operators: Vec<(Operator, Position)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Text,
    Mark(char),
}

/// The policies of `src`, in order. `src` has parsed as Cedar.
pub(super) fn policies(src: &str) -> Vec<Located> {
    let tokens = tokens(src);
    let mut out = Vec::new();
    for policy in tokens.split_inclusive(|(t, _)| *t == Token::Mark(';')) {
        // What follows the last policy is not one.
        if policy.last().map(|(t, _)| *t) == Some(Token::Mark(';')) {
            out.push(Located {
                start: policy[0].1,
                operators: operators(policy),
            });
        }
    }
    out
}

fn operators(policy: &[(Token<'_>, Position)]) -> Vec<(Operator, Position)> {
    let token = |i: usize| policy.get(i).map(|(t, _)| *t);
    let before = |i: usize, back: usize| i.checked_sub(back).and_then(token);
    let mut out = Vec::new();
    for (i, (t, at)) in policy.iter().enumerate() {
        let after_dot = before(i, 1) == Some(Token::Mark('.'));
        match t {
            // An annotation may have any name: `@in("force")`.
            _ if before(i, 1) == Some(Token::Mark('@')) => {}
            Token::Word("in") => out.push((Operator::In, *at)),
            // One test for `a has b.c` too: Cedar keeps its names as a list.
            Token::Word("has") => out.push((Operator::Has, *at)),
            Token::Word("hasTag" | "getTag")
                if after_dot && token(i + 1) == Some(Token::Mark('(')) =>
            {
                out.push((Operator::Tag, *at));
            }
            _ => {}
        }
    }
    out
}

fn tokens(src: &str) -> Vec<(Token<'_>, Position)> {
    let mut out = Vec::new();
    let mut at = Position { line: 1, column: 1 };
    let mut rest = src;
    while let Some(c) = rest.chars().next() {
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let (len, token) = if rest.starts_with("//") {
            // Either ends a comment in Cedar.
            (rest.find(['\n', '\r']).unwrap_or(rest.len()), None)
        } else if c == '"' {
            (text(rest), Some(Token::Text))
        } else if word(c) {
            let len = rest.find(|c: char| !word(c)).unwrap_or(rest.len());
            (len, Some(Token::Word(&rest[..len])))
        } else {
            let mark = (!c.is_whitespace()).then_some(Token::Mark(c));
            (c.len_utf8(), mark)
        };
        out.extend(token.map(|t| (t, at)));
        let (taken, left) = rest.split_at(len);
        for c in taken.chars() {
            if c == '\n' {
                at.line += 1;
                at.column = 1;
            } else {
                at.column += 1;
            }
        }
        rest = left;
    }
    out
}

/// The length in bytes of the quoted string `rest` starts with.
fn text(rest: &str) -> usize {
    let mut escaped = false;
    for (i, c) in rest.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return i + 1,
            _ => {}
        }
    }
    rest.len()
}

#[cfg(test)]
mod tests {
    use super::{policies, Operator, Position};

    fn found(src: &str) -> Vec<Vec<(Operator, usize, usize)>> {
        let place = |(op, at): &(Operator, Position)| (*op, at.line, at.column);
        let of = |p: &super::Located| p.operators.iter().map(place).collect();
        policies(src).iter().map(of).collect()
    }

    /// The words are operators only where Cedar reads them as such: not in
    /// a string, a comment, an annotation's name or a longer word.
    #[test]
    fn only_the_operators_are_found() {
        use Operator::{Has, In, Tag};
        let src = concat!(
            "// principal in nothing; has\n",
            "@in(\"force; in\")\n",
            "permit(principal, action in [Action::\"in\"], resource is A::B in C::\"é \\\" in\")\n",
            "when { \"é\" == \"has\" && context.action in context.inner };\n",
            "\tforbid(principal, action, resource)\n",
            "when { resource has a.b && resource.hasTag(\"in\") && context.hasTag };\n",
            "// the end in\n",
        );
        assert_eq!(
            found(src),
            [
                vec![(In, 3, 26), (In, 3, 62), (In, 4, 39)],
                vec![(Has, 6, 17), (Tag, 6, 37)],
            ]
        );
        let starts: Vec<Position> = policies(src).iter().map(|p| p.start).collect();
        let at = |line, column| Position { line, column };
        assert_eq!(starts, [at(2, 1), at(5, 2)]);
    }

    #[test]
    fn a_source_with_no_policy_has_none() {
        for src in ["", "\n", "// in", "// permit(principal, action, resource);"] {
            assert!(policies(src).is_empty(), "{src:?}");
        }
    }
}
