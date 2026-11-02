//! In external authorization server mode, `jf_idp` is ignored outright
//! (ADR-0017): a token from the configured issuer yields the principal of
//! its `sub` and the configured issuer whatever its `jf_idp` says, so an
//! outside issuer cannot name an upstream and claim that upstream's users.
//! Janiform's own mode, which reads the claim, is tested in
//! `src/issuer/round_trip.rs`.
//!
//! Mutant (ADR-0003), applied and seen to fail at `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `rt-jf-idp-external`): `jf_idp`
//! honoured in external mode.

mod common;

use common::bearer::{rs, USER};
use serde_json::json;

#[tokio::test]
async fn an_external_tokens_jf_idp_never_changes_the_principal() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    for jf_idp in [
        json!("https://another-upstream.test"),
        json!(rs.idp.issuer),
        json!(null),
        json!(7),
        json!(["https://another-upstream.test"]),
    ] {
        let token = rs.with(|_, c| c["jf_idp"] = jf_idp.clone());
        rs.accepted(rs.bearer(&token).await, USER);
    }
}
