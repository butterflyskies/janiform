//! The host's scope declaration (ADR-0015): every scope janiform's
//! authorization server may grant, with its description, the scopes it
//! implies, and whether protected resource metadata advertises it.

use std::collections::{BTreeMap, BTreeSet};

/// One declared scope. Built by [`Scope::new`], then [`Scope::implies`]
/// and [`Scope::advertised`]; checked when [`Scopes::new`] takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    name: String,
    description: String,
    implies: Vec<String>,
    advertised: bool,
}

impl Scope {
    /// A scope named `name` (an RFC 6749 section 3.3 `scope-token`), with
    /// the plain-text `description` the consent page shows. It implies
    /// nothing and is not advertised.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            implies: Vec::new(),
            advertised: false,
        }
    }

    /// Adds `names` to the scopes this one implies: a grant of this scope
    /// satisfies a requirement of any of them. Each must be declared too.
    pub fn implies<I: IntoIterator<Item = S>, S: Into<String>>(mut self, names: I) -> Self {
        self.implies.extend(names.into_iter().map(Into::into));
        self
    }

    /// Lists this scope in protected resource metadata's
    /// `scopes_supported`.
    pub fn advertised(mut self) -> Self {
        self.advertised = true;
        self
    }

    /// The scope's name.
    #[allow(dead_code, reason = "read by the consent page from increment 3 (D14)")]
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The scope's description.
    #[allow(dead_code, reason = "read by the consent page from increment 3 (D14)")]
    pub(crate) fn description(&self) -> &str {
        &self.description
    }
}

/// What a token request with no `scope` receives (D9). Required at
/// construction, so no host gets "none" by omission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultScopes {
    /// The token carries an empty scope: it identifies its holder and passes
    /// only where no scope is required.
    None,
    /// These declared names. An undeclared name, or an empty list, is a
    /// [`ScopeError`]: [`DefaultScopes::None`] says "none".
    Some(Vec<String>),
}

/// The scope declaration was refused by [`Scopes::new`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// A name is not an RFC 6749 section 3.3 `scope-token`: empty, or
    /// holding a character outside `%x21 / %x23-5B / %x5D-7E`.
    #[error("{name:?} is not a scope token")]
    Malformed {
        /// The name as given.
        name: String,
    },
    /// `offline_access` asks for a refresh token, not for access to a
    /// resource, and is never declared (ADR-0011, ADR-0015).
    #[error("offline_access cannot be declared")]
    OfflineAccess,
    /// A name is declared twice.
    #[error("scope {name:?} is declared twice")]
    Duplicate {
        /// The name declared twice.
        name: String,
    },
    /// A scope implies, or the default names, a scope that is not declared.
    #[error("scope {name:?} is named but not declared")]
    Undeclared {
        /// The undeclared name.
        name: String,
    },
    /// The implications form a cycle through this scope.
    #[error("scope {name:?} implies itself through its implications")]
    Cycle {
        /// A scope on the cycle.
        name: String,
    },
    /// [`DefaultScopes::Some`] with an empty list; [`DefaultScopes::None`]
    /// says that.
    #[error("the default scope list is empty; use DefaultScopes::None")]
    EmptyDefault,
}

/// The validated scope declaration. [`Scopes::new`] is its only
/// constructor (ADR-0015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scopes {
    /// Every declared scope, by name.
    entries: BTreeMap<String, Scope>,
    /// The names a request with no `scope` receives; empty for
    /// [`DefaultScopes::None`].
    default: Vec<String>,
}

impl Scopes {
    /// Validates the declaration: every name is a `scope-token` declared
    /// once, never `offline_access`; every implied name and every default
    /// name is declared; the implications have no cycle; and a
    /// [`DefaultScopes::Some`] list is not empty.
    ///
    /// # Errors
    ///
    /// The first [`ScopeError`] found, in the order above.
    pub fn new(
        entries: impl IntoIterator<Item = Scope>,
        default: DefaultScopes,
    ) -> Result<Self, ScopeError> {
        let mut map = BTreeMap::new();
        for scope in entries {
            check_name(&scope.name)?;
            if map.contains_key(&scope.name) {
                return Err(ScopeError::Duplicate { name: scope.name });
            }
            map.insert(scope.name.clone(), scope);
        }
        for scope in map.values() {
            if let Some(name) = scope.implies.iter().find(|n| !map.contains_key(*n)) {
                return Err(ScopeError::Undeclared { name: name.clone() });
            }
        }
        if let Some(name) = cycle(&map) {
            return Err(ScopeError::Cycle { name });
        }
        let default = match default {
            DefaultScopes::None => Vec::new(),
            DefaultScopes::Some(names) if names.is_empty() => return Err(ScopeError::EmptyDefault),
            DefaultScopes::Some(names) => {
                if let Some(name) = names.iter().find(|n| !map.contains_key(*n)) {
                    return Err(ScopeError::Undeclared { name: name.clone() });
                }
                names
            }
        };
        Ok(Self {
            entries: map,
            default,
        })
    }

    /// Whether `granted` satisfies `required`: every required name is in the
    /// closure of the granted ones, that is the granted names that are
    /// declared, with everything reachable from them through
    /// [`Scope::implies`]. An undeclared granted name grants nothing, and an
    /// undeclared required name is never satisfied (ADR-0015).
    pub fn satisfies(&self, granted: &[&str], required: &[&str]) -> bool {
        let closure = self.closure(granted);
        required.iter().all(|r| closure.contains(*r))
    }

    /// The names `granted` satisfies: the closure [`Scopes::satisfies`]
    /// looks in.
    pub(crate) fn effective(&self, granted: &[&str]) -> BTreeSet<String> {
        self.closure(granted)
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Whether `name` is declared.
    pub(crate) fn is_declared(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Every declared name, in sorted order.
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// The declared names marked [`Scope::advertised`], in sorted order.
    pub(crate) fn advertised(&self) -> impl Iterator<Item = &str> {
        self.entries
            .values()
            .filter(|s| s.advertised)
            .map(|s| s.name.as_str())
    }

    /// The names a request with no `scope` receives: empty for
    /// [`DefaultScopes::None`].
    pub(crate) fn default_scopes(&self) -> &[String] {
        &self.default
    }

    /// A declared scope's description and the names it implies, directly or
    /// not, in sorted order, for the consent page (D14).
    pub(crate) fn describe(&self, name: &str) -> Option<(&str, Vec<String>)> {
        let scope = self.entries.get(name)?;
        let implied = self
            .closure(&[name])
            .into_iter()
            .filter(|n| *n != name)
            .map(str::to_string)
            .collect();
        Some((scope.description(), implied))
    }

    fn closure<'a>(&'a self, granted: &[&str]) -> BTreeSet<&'a str> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<&str> = granted
            .iter()
            .filter_map(|g| self.entries.get_key_value(*g).map(|(k, _)| k.as_str()))
            .collect();
        while let Some(name) = todo.pop() {
            if seen.insert(name) {
                todo.extend(self.entries[name].implies.iter().map(String::as_str));
            }
        }
        seen
    }
}

/// Checks one declared name: a `scope-token`, not `offline_access`.
fn check_name(name: &str) -> Result<(), ScopeError> {
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b));
    if !token {
        return Err(ScopeError::Malformed {
            name: name.to_string(),
        });
    }
    if name == "offline_access" {
        return Err(ScopeError::OfflineAccess);
    }
    Ok(())
}

/// A scope on a cycle of implications, if there is one: a depth-first
/// walk that meets a scope still on its own path.
fn cycle(map: &BTreeMap<String, Scope>) -> Option<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        OnPath,
        Done,
    }
    fn visit<'a>(
        name: &'a str,
        map: &'a BTreeMap<String, Scope>,
        marks: &mut BTreeMap<&'a str, Mark>,
    ) -> Option<String> {
        match marks.get(name) {
            Some(Mark::Done) => return None,
            Some(Mark::OnPath) => return Some(name.to_string()),
            None => {}
        }
        marks.insert(name, Mark::OnPath);
        for next in &map[name].implies {
            if let Some(found) = visit(next, map, marks) {
                return Some(found);
            }
        }
        marks.insert(name, Mark::Done);
        None
    }
    let mut marks = BTreeMap::new();
    map.keys().find_map(|name| visit(name, map, &mut marks))
}

#[cfg(test)]
mod model;
