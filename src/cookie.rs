//! Reading the cookies janiform sets.

use http::{header, HeaderMap};

/// The value of the one cookie called `name`. More than one cookie with that
/// name is ambiguous (for example, one tossed from a sibling domain), so it
/// yields none. So does an empty value, and a value that is not UTF-8.
///
/// The header is read as bytes. Another application on the host can set a
/// cookie that is not ASCII, and it must neither hide janiform's own nor be
/// left out of the count.
pub(crate) fn single_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    let cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'));
    for pair in cookies {
        let Some(value) = pair
            .trim_ascii()
            .strip_prefix(name.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"="))
        else {
            continue;
        };
        // Count every matching cookie, empty ones included, before judging
        // values: two of them are ambiguous whatever they hold.
        if found.is_some() {
            tracing::debug!(
                cookie = name,
                "multiple cookies with one name; ignoring all"
            );
            return None;
        }
        found = Some(value);
    }
    found
        .and_then(|v| std::str::from_utf8(v).ok())
        .filter(|v| !v.is_empty())
}
