//! Reading the cookies janiform sets.

use http::{header, HeaderMap};

/// The value of the one cookie called `name`. More than one cookie with that
/// name is ambiguous (for example, one tossed from a sibling domain), so it
/// yields none. So does an empty value.
pub(crate) fn single_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    let cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'));
    for pair in cookies {
        let Some((n, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if n != name {
            continue;
        }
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
    found.filter(|v| !v.is_empty())
}
