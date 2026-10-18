//! A host's Cedar schema and policies for the check tests.

#![allow(dead_code)] // each test binary uses a different part of this

use janiform::Policies;

/// Notes owned by a principal, with a numeric level; `read` and `edit` act
/// on them and carry an optional `tenant` in the context.
pub const SCHEMA: &str = r#"
namespace Notes {
    entity Note = { owner: Janiform::Principal, level: Long };
}
action read, edit appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Note],
    context: { tenant?: String },
};
"#;

/// Parses `src` against [`SCHEMA`], panicking if it does not validate.
pub fn policies(src: &str) -> Policies {
    Policies::parse(src, SCHEMA).expect("test policies validate")
}
