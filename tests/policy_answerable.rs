//! A policy with a test `check` can never answer is refused when it is
//! parsed; one it can answer is accepted, and decides. A `forbid` is never
//! accepted and then ignored.

mod common;

use std::sync::Arc;

use common::policy::{caller, janiform, read};
use janiform::{
    Decision, EntityRef, FactValue, Facts, IssuerId, MemoryPolicyStore, Policies, PolicyError,
    Principal, Resource, SubjectId,
};

use Decision::{Allow, Deny};

/// `Doc` declares a parent and tags, `Flat` neither, and a `Folder` is a
/// resource itself, of another action.
const SCHEMA: &str = r#"
namespace Host {
    entity Group;
    entity Folder { secret?: Bool, locked: Bool };
    entity Doc in [Folder] {
        sealed: Bool,
        featured?: Bool,
        folder: Folder,
        filed?: Folder,
        owner: Janiform::Principal,
    } tags String;
}
action readers;
action read in [readers] appliesTo {
    principal: [Janiform::Principal],
    resource: [Host::Doc],
    context: {
        active?: Bool,
        folder?: Host::Folder,
        readers?: Set<Janiform::Principal>,
        box?: { folder?: Host::Folder, secret?: Bool },
    },
};
action open appliesTo { principal: [Janiform::Principal], resource: [Host::Doc, Host::Folder] };
"#;

/// The scopes that name the action `read`. How a policy names its action
/// makes no difference to what its tests may ask (#312).
const READ: [&str; 3] = [
    r#"action == Action::"read""#,
    r#"action in [Action::"read"]"#,
    r#"action in Action::"readers""#,
];

/// The same, with no parents and no tags declared anywhere.
fn flat() -> String {
    let flat = SCHEMA
        .replace("in [Folder] ", "")
        .replace("} tags String;", "};");
    assert!(!flat.contains("[Folder]") && !flat.contains("tags"));
    flat
}

fn person(name: &str) -> Principal {
    Principal {
        subject: SubjectId::new(name),
        issuer: IssuerId::new("https://idp.test"),
        session: None,
    }
}

fn facts() -> Facts {
    Facts::new()
        .attr("sealed", false)
        .attr("featured", true)
        .attr("folder", EntityRef::new("Host::Folder", "f1"))
        .attr("owner", Facts::entity_of(&person("alice")))
        .context("active", true)
}

fn with_readers(names: &[&str]) -> Facts {
    let readers: Vec<FactValue> = names
        .iter()
        .map(|name| Facts::entity_of(&person(name)).into())
        .collect();
    facts().context("readers", readers)
}

async fn decide(src: &str, schema: &str, facts: &Facts) -> Decision {
    let set = Policies::parse(src, schema).unwrap_or_else(|e| panic!("{src}\n{e}"));
    janiform(Arc::new(MemoryPolicyStore::new(set)))
        .check(
            &caller("alice").await,
            &read(),
            &Resource::new("Host::Doc", "d1"),
            facts,
        )
        .await
        .unwrap()
        .decision
}

#[test]
fn a_test_no_check_can_answer_is_refused() {
    for body in [
        // A parent, declared or not.
        r#"resource in Host::Folder::"sealed""#,
        r#"resource.sealed || resource in Host::Folder::"sealed""#,
        r#"resource is Host::Doc in Host::Folder::"sealed""#,
        r#"resource.sealed || resource is Host::Doc in Host::Folder::"sealed""#,
        r#"resource in [Host::Folder::"a", Host::Folder::"b"]"#,
        // A group of people.
        r#"principal in Host::Group::"banned""#,
        r#"resource.sealed || principal in Host::Group::"banned""#,
        r#"!(principal in Host::Group::"staff")"#,
        r#"if resource.sealed then false else principal in Host::Group::"banned""#,
        r#"resource.owner in Host::Group::"banned""#,
        r#"[principal in Host::Group::"banned"].contains(true)"#,
        // An attribute of an entity a fact only names.
        r#"resource.folder has secret"#,
        r#"resource.folder has secret && resource.folder.secret"#,
        r#"resource has folder.secret"#,
        r#"resource has filed && resource.filed has secret"#,
        r#"resource.owner has subject"#,
        r#"context has folder && context.folder has secret"#,
        r#"context has folder.secret"#,
        r#"context has box && context.box has folder && context.box.folder has secret"#,
        r#"Host::Folder::"f1" has secret"#,
        r#"(if resource.sealed then resource.folder else Host::Folder::"f1") has secret"#,
    ] {
        for schema in [SCHEMA.to_string(), flat()] {
            for (effect, action) in [
                ("forbid", READ[0]),
                ("permit", READ[0]),
                ("forbid", READ[1]),
                ("forbid", READ[2]),
            ] {
                let scope = format!("(principal, {action}, resource)");
                let src = format!(
                    "permit(principal, action, resource);\n{effect}{scope} when {{ {body} }};"
                );
                let err = Policies::parse(&src, &schema).expect_err(&src);
                let PolicyError::Invalid(msg) = err else {
                    panic!("{src}\n{err:?}")
                };
                assert!(msg.contains("policy `policy1`: it tests"), "{src}\n{msg}");
            }
        }
    }
}

/// The worse way round: the group is never matched, so this would allow the
/// people it means to leave out.
#[test]
fn a_permit_unless_someone_is_in_a_group_is_refused() {
    let src = r#"permit(principal, action, resource)
        unless { principal in Host::Group::"banned" };"#;
    for schema in [SCHEMA.to_string(), flat()] {
        let err = Policies::parse(src, &schema).unwrap_err();
        assert!(
            matches!(&err, PolicyError::Invalid(m) if m.contains("policy `policy0`: it tests")),
            "{err:?}"
        );
    }
}

#[test]
fn such_a_test_in_a_policys_scope_is_refused() {
    for scope in [
        r#"principal, action, resource in Host::Folder::"sealed""#,
        r#"principal, action == Action::"read", resource in Host::Folder::"sealed""#,
        r#"principal, action == Action::"read", resource is Host::Doc in Host::Folder::"sealed""#,
        r#"principal in Host::Group::"banned", action, resource"#,
        r#"principal is Janiform::Principal in Host::Group::"banned", action, resource"#,
    ] {
        // `open` applies to a folder too, so without an action the first is
        // a rule for the folder itself, unless the schema says a document
        // can be in one: then it is a rule for those as well.
        let own = scope.starts_with("principal, action, resource in");
        for (schema, live) in [(SCHEMA.to_string(), false), (flat(), own)] {
            let got = Policies::parse(&format!("forbid({scope});"), &schema);
            assert_eq!(got.is_ok(), live, "{scope}: {got:?}");
        }
    }
}

/// The schema may let another type call an action too, for other tools, but
/// a check's caller is always janiform's: a group is `in` itself, and that
/// is no reason to accept a rule about the people in it.
#[test]
fn another_type_of_caller_does_not_make_a_test_answerable() {
    let both = |schema: &str| {
        let schema = schema.replace(
            "principal: [Janiform::Principal]",
            "principal: [Janiform::Principal, Host::Group]",
        );
        assert!(schema.contains("Host::Group]"));
        schema
    };
    for schema in [both(SCHEMA), both(&flat())] {
        for src in [
            r#"forbid(principal in Host::Group::"banned", action, resource);"#,
            r#"forbid(principal, action, resource) when { principal in Host::Group::"banned" };"#,
            r#"permit(principal, action, resource) unless { principal in Host::Group::"banned" };"#,
        ] {
            let err = Policies::parse(src, &schema).expect_err(src);
            assert!(
                matches!(&err, PolicyError::Invalid(m) if m.contains("policy `policy0`: it tests")),
                "{src}\n{err:?}"
            );
        }
        // A rule for groups only is another tool's, and is left alone.
        let src = r#"forbid(principal == Host::Group::"banned", action, resource);"#;
        let got = Policies::parse(src, &schema);
        assert!(got.is_ok(), "{src}\n{got:?}");
    }
}

#[test]
fn a_tag_is_refused() {
    for body in [
        r#"resource.hasTag("secret")"#,
        r#"resource.sealed || (resource.hasTag("k") && resource.getTag("k") == "v")"#,
    ] {
        let src =
            format!(r#"forbid(principal, action == Action::"read", resource) when {{ {body} }};"#);
        let err = Policies::parse(&src, SCHEMA).unwrap_err();
        assert!(
            matches!(&err, PolicyError::Invalid(m) if m.contains("tags")),
            "{err:?}"
        );
    }
}

#[test]
fn a_template_is_refused() {
    for src in [
        "forbid(principal == ?principal, action, resource);",
        "forbid(principal, action, resource in ?resource);",
    ] {
        let err = Policies::parse(
            &format!("permit(principal, action, resource);\n{src}"),
            SCHEMA,
        )
        .unwrap_err();
        assert!(
            matches!(&err, PolicyError::Invalid(m) if m.contains("`policy1`")),
            "{err:?}"
        );
    }
}

/// What a check can answer is still accepted, and a `forbid` that rests on
/// it applies: each is Allow without the `forbid`, and Deny with it.
#[tokio::test]
async fn a_test_a_check_can_answer_is_accepted_and_applies() {
    let readers = with_readers(&["alice"]);
    for body in [
        r#"!resource.sealed"#,
        r#"resource has featured && resource.featured"#,
        r#"context has active && context.active"#,
        r#"resource.folder == Host::Folder::"f1""#,
        r#"resource.owner == principal && principal.subject == "alice""#,
        r#"principal has subject"#,
        r#"resource in Host::Doc::"d1""#,
        r#"principal in Janiform::Principal::"16:https://idp.testalice""#,
        r#"principal in resource.owner"#,
        r#"context has readers && principal in context.readers"#,
        r#"context has readers && context.readers.contains(principal)"#,
        r#"action in Action::"readers""#,
        r#"context has box.secret || context has active"#,
    ] {
        for schema in [SCHEMA.to_string(), flat()] {
            let permit = "permit(principal, action, resource);";
            assert_eq!(decide(permit, &schema, &readers).await, Allow);
            for action in READ {
                let src =
                    format!("{permit}\nforbid(principal, {action}, resource) when {{ {body} }};");
                assert_eq!(decide(&src, &schema, &readers).await, Deny, "{src}");
            }
        }
    }
}

/// An `in` of the action is never one of these tests: the schema supplies
/// the action's groups, so a check answers it, by a "no" too (#297).
#[tokio::test]
async fn an_action_in_no_group_named_is_accepted() {
    let permit = "permit(principal, action, resource);";
    for action in READ {
        let src = format!(
            "{permit}\nforbid(principal, {action}, resource) \
             unless {{ action in Action::\"open\" }};"
        );
        assert_eq!(decide(&src, SCHEMA, &facts()).await, Deny, "{src}");
    }
}

/// A policy is held to the actions and resources its scope lets it meet, not
/// to every one in the schema. `meta` and `box` are records there, which a
/// check gives whole, and elsewhere an entity, whose attributes it does not.
#[test]
fn a_test_is_judged_only_where_the_policys_scope_can_hold() {
    let schema = r#"
        namespace Host {
            entity Folder { secret?: Bool, meta: Folder };
            entity Doc { meta: { secret?: Bool } };
        }
        action readers;
        action read in [readers] appliesTo {
            principal: [Janiform::Principal],
            resource: [Host::Doc],
            context: { box: { secret?: Bool } },
        };
        action open appliesTo {
            principal: [Janiform::Principal],
            resource: [Host::Doc, Host::Folder],
            context: { box: Host::Folder },
        };
    "#;
    let parse = |scope: &str, body: &str| {
        Policies::parse(&format!("forbid({scope}) when {{ {body} }};"), schema)
    };
    let on_box = "context.box has secret";
    let on_meta = "resource.meta has secret";
    let mut scopes = vec![("principal, action, resource is Host::Doc".into(), on_meta)];
    for action in READ {
        scopes.push((format!("principal, {action}, resource"), on_box));
        scopes.push((format!("principal, {action}, resource"), on_meta));
    }
    for (scope, body) in scopes {
        let got = parse(&scope, body);
        assert!(got.is_ok(), "{scope}: {body}\n{got:?}");
    }
    for (scope, body) in [
        ("principal, action, resource", on_box),
        ("principal, action, resource", on_meta),
        ("principal, action, resource is Host::Folder", on_meta),
        (r#"principal, action == Action::"open", resource"#, on_box),
    ] {
        let err = parse(scope, body).expect_err(scope);
        assert!(
            matches!(&err, PolicyError::Invalid(m) if m.contains("policy `policy0`: it tests `has`")),
            "{scope}: {body}\n{err:?}"
        );
    }
}

/// The types refuse a policy, never the facts of one request (Cedar's `in`
/// over a set that is empty now and not at the next check).
#[tokio::test]
async fn a_set_that_is_empty_now_is_no_reason_to_refuse() {
    let src = r#"permit(principal, action == Action::"read", resource)
        when { context has readers && principal in context.readers };"#;
    assert_eq!(decide(src, SCHEMA, &with_readers(&[])).await, Deny);
    assert_eq!(decide(src, SCHEMA, &with_readers(&["alice"])).await, Allow);
}

/// A schema shared with other Cedar tools may declare parents and tags. It
/// is the policies that must not rest on them.
#[tokio::test]
async fn a_schema_that_declares_parents_and_tags_is_accepted() {
    assert_eq!(
        decide("permit(principal, action, resource);", SCHEMA, &facts()).await,
        Allow
    );
}

/// Reading what is missing is an evaluation error, and an error denies, so
/// it needs no refusal.
#[tokio::test]
async fn reading_an_attribute_of_an_entity_not_given_denies() {
    let src = r#"permit(principal, action, resource);
        forbid(principal, action == Action::"read", resource) when { resource.folder.locked };"#;
    assert_eq!(decide(src, SCHEMA, &facts()).await, Deny);
}

/// One policy over two resource types: true of a folder, never of a
/// document. Where the schema says a document can be in a folder, the
/// policy means the documents too, and a check would never apply it to them.
#[test]
fn an_in_one_resource_type_can_meet_is_accepted() {
    let src = r#"forbid(principal, action == Action::"open", resource)
        when { resource in Host::Folder::"f1" };"#;
    assert!(Policies::parse(src, &flat()).is_ok());
    assert!(Policies::parse(src, SCHEMA).is_err());
}

/// A folder is `in` itself, so the test looks answerable, but the folders
/// nested in it would be missed (Cedar's `in` is reflexive).
#[test]
fn an_in_between_nested_entities_of_one_type_is_refused() {
    let nest = |from: &str, to: &str| {
        let schema = flat().replace(from, to);
        assert_ne!(schema, flat());
        schema
    };
    let direct = nest("entity Folder {", "entity Folder in [Folder] {");
    // Through another type: a folder in a group, and a group in a folder.
    let around = nest("entity Folder {", "entity Folder in [Group] {")
        .replace("entity Group;", "entity Group in [Folder];");
    for schema in [direct, around] {
        for test in [
            r#"resource in Host::Folder::"sealed""#,
            r#"resource is Host::Folder in Host::Folder::"sealed""#,
            r#"resource is Host::Doc && resource.folder in Host::Folder::"sealed""#,
        ] {
            let src = format!(
                r#"forbid(principal, action == Action::"open", resource) when {{ {test} }};"#
            );
            let err = Policies::parse(&src, &schema).expect_err(&src);
            assert!(
                matches!(&err, PolicyError::Invalid(m) if m.contains("lets others be in")),
                "{src}\n{err:?}"
            );
        }
        // The one folder, and entities of a type that does not nest.
        for test in [
            r#"resource == Host::Folder::"sealed""#,
            r#"resource in Host::Doc::"d1""#,
            r#"principal in Janiform::Principal::"16:https://idp.testalice""#,
        ] {
            let src = format!(
                r#"forbid(principal, action == Action::"open", resource) when {{ {test} }};"#
            );
            let got = Policies::parse(&src, &schema);
            assert!(got.is_ok(), "{src}\n{got:?}");
        }
    }
}

#[test]
fn a_policy_that_is_switched_off_is_accepted() {
    let src = "forbid(principal, action, resource) when { false };";
    assert!(Policies::parse(src, SCHEMA).is_ok());
}

/// Each action's tests are put to Cedar with that action alone applying to
/// anything (#296), so a rule is read for every action it can meet: the
/// first, the last, one in a namespace, one whose name needs quoting, and
/// one reached only through its group. A rule for an action that has
/// nothing to do with the test's type still meets the others.
#[test]
fn a_test_is_refused_whichever_action_it_is_for() {
    let schema = r#"
        namespace Host {
            entity Group;
            entity Doc { sealed: Bool };
            action group;
            action "print \"all\"" in [group] appliesTo { principal: [Janiform::Principal], resource: [Doc] };
        }
        action first appliesTo { principal: [Janiform::Principal], resource: [Host::Doc] };
        action last appliesTo { principal: [Janiform::Principal], resource: [Host::Doc] };
    "#;
    for scope in [
        "action",
        r#"action == Action::"first""#,
        r#"action == Action::"last""#,
        r#"action in [Action::"first", Action::"last"]"#,
        r#"action == Host::Action::"print \"all\"""#,
        r#"action in Host::Action::"group""#,
    ] {
        let rule = |test: &str| format!("forbid(principal, {scope}, resource) when {{ {test} }};");
        let src = rule(r#"principal in Host::Group::"banned""#);
        let err = Policies::parse(&src, schema).expect_err(&src);
        assert!(
            matches!(&err, PolicyError::Invalid(m) if m.contains("policy `policy0`: it tests")),
            "{src}\n{err:?}"
        );
        // `resource.sealed` holds no test to put to Cedar; the `in` holds one,
        // and it can be true.
        for control in ["resource.sealed", r#"resource in Host::Doc::"d1""#] {
            let src = rule(control);
            let got = Policies::parse(&src, schema);
            assert!(got.is_ok(), "control: {src}\n{got:?}");
        }
    }
}

/// A refusal says which test it means by the line and column of its
/// operator (#297), and quotes nothing of the policy, whose entity ids may
/// not belong in a log. Where the operator cannot be told apart it gives
/// the policy's own position.
#[test]
fn a_refusal_says_where_the_test_is() {
    let refused = |src: &str| match Policies::parse(src, SCHEMA) {
        Err(PolicyError::Invalid(msg)) => msg,
        other => panic!("{src}\n{other:?}"),
    };
    let first = "// Nobody who is in Group \"x\".\npermit(principal, action, resource);\n";
    for (rule, place) in [
        // The second `in` of three words that look like one.
        (
            "forbid(principal, action in [Action::\"read\"], resource)\nwhen { context has readers && principal in context.readers\n  || principal in Host::Group::\"secret-name\" };",
            "(line 5, column 16)",
        ),
        (
            "forbid(principal in Host::Group::\"secret-name\", action, resource);",
            "(line 3, column 18)",
        ),
        (
            "forbid(principal, action, resource is Host::Doc in Host::Folder::\"secret-name\");",
            "(line 3, column 49)",
        ),
        // One test, though it names two attributes.
        (
            "forbid(principal, action == Action::\"read\", resource) when { resource has folder.secret };",
            "(line 3, column 71)",
        ),
        // And the next test keeps its own place.
        (
            "forbid(principal, action == Action::\"read\", resource)\nwhen { context has box.secret\n  && resource.folder has secret };",
            "(line 5, column 22)",
        ),
        (
            "forbid(principal, action == Action::\"read\", resource)\nwhen { resource.hasTag(\"secret-name\") };",
            "(line 4, column 17)",
        ),
        // Cedar's JSON form sorts the members, so which is which is lost.
        (
            "  forbid(principal, action, resource)\nwhen { {b: principal in Host::Group::\"secret-name\", a: principal in Host::Group::\"other\"}.a };",
            "(in the policy at line 3, column 3)",
        ),
    ] {
        let msg = refused(&format!("{first}{rule}"));
        assert!(msg.starts_with("policy `policy1`: it tests "), "{rule}\n{msg}");
        assert!(msg.contains(place), "{rule}\n{msg}");
        assert!(!msg.contains("secret-name"), "{rule}\n{msg}");
    }
    // Here `¦` stands just before the word the message points at, and is
    // taken out before the policy is read.
    let points_at = |schema: &str, marked: &str| {
        assert_eq!(marked.matches('¦').count(), 1, "{marked}");
        let (before, after) = marked.split_once('¦').unwrap();
        let line = before.matches('\n').count() + 1;
        let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
        let msg = match Policies::parse(&format!("{before}{after}"), schema) {
            Err(PolicyError::Invalid(msg)) => msg,
            other => panic!("{marked}\n{other:?}"),
        };
        let place = format!("(line {line}, column {column})");
        assert!(msg.contains(&place), "{marked}\nwant {place}\n{msg}");
    };
    for marked in [
        // A string may hold what looks like an operator or a comment.
        "forbid(principal, action == Action::\"read\", resource)\nunless { resource.sealed } when { resource.¦hasTag(\"in; //\") && resource.getTag(\"in; //\") == \"b\" };",
        "forbid(principal, action == Action::\"read\", resource)\nwhen { \"// ; in\" == \"x\" || principal ¦in Host::Group::\"g\" };",
    ] {
        points_at(SCHEMA, marked);
    }
    // An `in` of the action is no refused test, however it is written, and
    // an entity type may be named `action` too.
    for test in [
        r#"(action) in Action::"readers" && resource is Host::action ¦in Host::Folder::"f""#,
        r#"resource is Host::action ¦in Host::Folder::"f" && (action) in Action::"readers""#,
        r#"action in [Action::"readers"] && resource ¦in Host::Folder::"f""#,
    ] {
        points_at(
            r#"
            namespace Host { entity Folder; entity action in [Folder]; }
            action readers;
            action read in [readers] appliesTo {
                principal: [Janiform::Principal],
                resource: [Host::action],
            };
            "#,
            &format!(
                "forbid(principal, action in [Action::\"read\"], resource) when {{ {test} }};"
            ),
        );
    }
    // The type may be in no namespace, so that nothing stands before it.
    points_at(
        r#"
        entity Folder;
        entity action in [Folder];
        action read appliesTo { principal: [Janiform::Principal], resource: [action] };
        "#,
        "forbid(principal, action, resource) when { resource is action ¦in Folder::\"f\" ||\n((action)) in Action::\"read\" };",
    );
    // A lone carriage return ends a comment, so the first policy starts
    // after it, and the refused one is still the second.
    let msg = refused(concat!(
        "// note\rpermit(principal, action, resource);\n",
        "forbid(principal in Host::Group::\"x\", action, resource);\n",
        "permit(principal, action, resource);\n",
    ));
    assert!(msg.starts_with("policy `policy1`: "), "{msg}");
    assert!(msg.contains("(line 2, column 18)"), "{msg}");
}
