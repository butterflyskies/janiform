#!/bin/sh
# The recorded mutants of the authorization code flow (#25 increment 3,
# ADR-0003): the invariants in the module doc of tests/authorize_model.rs
# (11, 12, 13, 14, 15, 16, 17, 18, 19, 27, 29 and 30), with the mutants
# the module docs of tests/grant_store_codes.rs, tests/code_replay.rs,
# tests/code_abandon.rs, tests/authorize_location.rs, tests/authorize_cors.rs,
# tests/authorize_upstream.rs, tests/authorize_trace.rs and tests/discovery_auth_time.rs
# list; the route mutants of tests/pending_model.rs (ADR-0024, #157);
# and the mutants of
# src/issuer/round_trip.rs and tests/bearer_upstream_claim.rs (ADR-0017);
# the mutants src/issuer/algorithms.rs and tests/remote_ml_dsa.rs list
# (ADR-0027); the mutants of an RS256 key that src/key_maker.rs,
# src/issuer/rs256.rs, tests/rs256_keys.rs and tests/export_versions.rs list;
# and the default admission caps, pinned by src/grants.rs's unit tests.
# The token endpoint's are in scripts/mutants-token.sh.
#
# Run from the repository root, or the root of an extracted tree (no
# network and no .git needed; the crates must be in cargo's cache):
#
#     sh scripts/mutants-authorize.sh
#
# `DRY=1` (any value but 0 or `check`) applies and shows each edit,
# restores the originals and runs no cargo; `DRY=check` runs only
# `cargo check --tests` on each mutant.
# `ONLY="name name"` runs the baseline and only the mutants named.
#
# Each mutant is one sed program, applied to a copy of the original file
# and written over the tree's file; the originals are restored before each
# mutant and on exit, so run it on a clean tree. A mutant is KILLED when a
# listed target's output shows a failed test, SURVIVED when every target
# passes, NOT APPLIED when the sed program changed nothing (the code
# moved: update it), NOT CHECKED when `diff` could not compare the two
# (not a pass), BUILD FAILED when cargo could not compile or link the
# mutant, INTERRUPTED when a process was killed by signal 9 (the OOM
# killer, on a small host), and FAILED WITH NO FAILING TEST when cargo
# failed otherwise, a target stopped after LIMIT seconds (1200) included;
# none of those three is a kill. A KILLED line
# names the target and the tests that failed in it.
#
# Every test target runs with `--skip dex_`: the tests named `dex_*` need
# a running Dex (tests/common/dex.rs), which a tree with no network lacks.
# A mutant only Dex tests would catch is listed at the end, not run.
#
# Exit status: 0 when the baseline passes and every mutant is KILLED; 1
# otherwise; 2 when not run from a janiform tree.

set -u

FILES="consent.rs token.rs grants.rs bearer.rs clients.rs oidc.rs pending.rs keys.rs remote_keys.rs key_maker.rs issuer.rs keys/rs256.rs export/format.rs"

for f in Cargo.toml $(for x in $FILES; do echo "src/$x"; done); do
    if [ ! -f "$f" ]; then
        echo "run from the root of the janiform tree ($f missing)" >&2
        exit 2
    fi
done

ORIG=$(mktemp -d)
mkdir "$ORIG/keys" "$ORIG/export"
for f in $FILES; do
    cp "src/$f" "$ORIG/$f"
done
echo "originals and logs: $ORIG"

restore() {
    for f in $FILES; do
        cp "$ORIG/$f" "src/$f"
    done
}
trap restore EXIT
trap 'restore; exit 130' INT TERM

DRY=${DRY:-0}
ONLY=${ONLY:-}
LIMIT=${LIMIT:-1200}
# The features a mutant needs of a dependency, as cargo's arguments.
FEATURES=
killed=0
survived=0
other=0
TSV="$ORIG/summary.tsv"
printf 'mutant\tverdict\ttarget\tfailed tests\n' > "$TSV"

# cargo_target NAME TARGET: runs one test target, or with `lib:FILTER`
# the library's unit tests whose names match FILTER; sets rc and log.
cargo_target() {
    case $2 in
        lib:*)
            log="$ORIG/$1.lib.log"
            timeout "$LIMIT" cargo test --offline -j 2 $FEATURES --lib "${2#lib:}" -- --skip dex_ > "$log" 2>&1
            ;;
        *)
            log="$ORIG/$1.$2.log"
            timeout "$LIMIT" cargo test --offline -j 2 $FEATURES --test "$2" -- --skip dex_ > "$log" 2>&1
            ;;
    esac
    rc=$?
}

# The names of the tests a log shows failing, on one line.
failed_tests() {
    grep -E '^test .* \.\.\. FAILED$' "$1" | sed 's/^test //; s/ \.\.\. FAILED$//' | tr '\n' ' ' | sed 's/ $//'
}

# Baseline: the unmutated targets must pass, or no kill below means much.
baseline=pass
if [ "$DRY" != 0 ]; then
    baseline="not run (DRY)"
else
    for t in authorize_model code_replay code_abandon grant_store_codes token_code consent consent_pending authorize_audit \
        authorize_endpoint authorize_location authorize_cors authorize_upstream token_endpoint \
        bearer_upstream_claim code_flow_limits authorize_trace discovery_auth_time pending_model lib:consent::tests \
        lib:issuer::round_trip lib:grants::tests lib:issuer::algorithms lib:keys::tests signing_keys remote_ml_dsa remote_rollover \
        lib:key_maker lib:keys::rs256 lib:issuer::rs256 rs256_keys export_versions; do
        cargo_target baseline "$t"
        if [ "$rc" -ne 0 ]; then
            baseline="FAIL ($t, exit $rc, $log)"
            break
        fi
    done
fi
echo "BASELINE: $baseline"

# mutant NAME FILE SED-PROGRAM TARGET...
mutant() {
    name=$1
    file=$2
    expr=$3
    shift 3
    if [ -n "$ONLY" ]; then
        case " $ONLY " in
            *" $name "*) ;;
            *) return ;;
        esac
    fi
    restore
    sed "$expr" "$ORIG/$file" > "src/$file"
    # diff answers 0 for the same, 1 for different; anything else (2, or
    # 127 with no diff) compared nothing, and is not a pass.
    diff -q "$ORIG/$file" "src/$file" > /dev/null
    case $? in
        0)
            echo "$name: NOT APPLIED (src/$file unchanged)"
            printf '%s\tNOT APPLIED\t\t\n' "$name" >> "$TSV"
            other=$((other + 1))
            return
            ;;
        1) ;;
        *)
            echo "$name: NOT CHECKED (diff could not compare src/$file)"
            printf '%s\tNOT CHECKED\t\t\n' "$name" >> "$TSV"
            other=$((other + 1))
            return
            ;;
    esac
    if [ "$DRY" = check ]; then
        log="$ORIG/$name.check.log"
        cargo check --offline $FEATURES --tests > "$log" 2>&1
        rc=$?
        echo "$name: APPLIED, cargo check exit $rc"
        if [ "$rc" -ne 0 ]; then
            other=$((other + 1))
        fi
        return
    fi
    # Any other value but 0 shows the edit and runs no cargo, as the
    # baseline reads it.
    if [ "$DRY" != 0 ]; then
        echo "$name: APPLIED (src/$file)"
        diff "$ORIG/$file" "src/$file"
        return
    fi
    verdict=SURVIVED
    target=""
    tests=""
    for t in "$@"; do
        cargo_target "$name" "$t"
        if [ "$rc" -ne 0 ]; then
            target=$t
            if grep -qE "could not compile|error: linking with" "$log"; then
                verdict="BUILD FAILED"
            elif grep -qE "signal: 9|SIGKILL|signal 9" "$log"; then
                # Killed, by the OOM killer most likely: no test failed.
                verdict="INTERRUPTED"
            elif grep -q "^test result: FAILED" "$log"; then
                verdict=KILLED
                tests=$(failed_tests "$log")
            else
                verdict="FAILED WITH NO FAILING TEST"
            fi
            break
        fi
    done
    case $verdict in
        KILLED)
            echo "$name: KILLED ($target, exit $rc: $tests)"
            killed=$((killed + 1))
            ;;
        SURVIVED)
            echo "$name: SURVIVED ($*)"
            target="$*"
            survived=$((survived + 1))
            ;;
        *)
            echo "$name: $verdict ($target, exit $rc, $log)"
            other=$((other + 1))
            ;;
    esac
    printf '%s\t%s\t%s\t%s\n' "$name" "$verdict" "$target" "$tests" >> "$TSV"
}

# ----- 11 (tier 1, replay): tests/code_replay.rs, tests/grant_store_codes.rs -----

# 11, a replayed code answered invalid_grant without revoking the grant
# the first redemption reserved.
mutant 11-no-revoke token.rs \
    '/^            let entry = grants$/{N;/revoke_grant(&first, now)$/{N;N;N;s#let entry = grants\n.*\n *e\.server\.revocations\.add_all(entry, now);$#let _ = (\&first, now);#;};}' \
    code_replay authorize_model

# 11, activate_grant's Revoked ignored: the token is issued anyway.
mutant 11-revoked-ignored token.rs \
    's#Ok(GrantActivation::Activated) => {}#Ok(GrantActivation::Activated | GrantActivation::Revoked) => {}#' \
    code_replay

# 11, the grant activated at the take, before the checks that follow it
# (one step instead of reserve, then activate).
mutant 11-activate-early token.rs \
    's#Ok(CodeTake::Fresh { code, generation }) => (code, generation),#Ok(CodeTake::Fresh { code, generation }) => { let _ = grants.activate_grant(\&grant, None, now).await; (code, generation) }#; /^        AfterAudit::Activate { grant, refresh } => {$/,/^                \.await$/{s#^            match e$#            match if true { Ok(GrantActivation::Activated) } else { e#;s#^                \.await$#                .await }#;}' \
    code_replay token_code authorize_audit

# 11, store half: activate_grant answers Activated for a revoked grant.
mutant 11-store-activate grants.rs \
    's#Some(g) if g\.state == GrantState::Pending && !clash => {#Some(g) if g.state != GrantState::Active \&\& !clash => {#' \
    grant_store_codes code_replay

# D48, a check after the take that refuses leaves the grant Pending.
mutant d48-check token.rs \
    '/if let Err(refused) = after_take(p, &id, &e.server.upstream, &rec, now) {/{n;s#abandon(e, &grant)\.await;#let _ = \&grant;#;}' \
    code_abandon

# D48, a rejected Token write leaves the grant Pending.
mutant d48-reject token.rs \
    '/trace_at(AuditPoint::Token, Outcome::Rejected("audit_write"), &facts);/,/return finish/s#abandon(&e, grant)\.await;#let _ = grant;#' \
    code_abandon

# D48, an issuance that fails after activation leaves the grant Active.
mutant d48-issue token.rs \
    '/^            issue_failed(&err);$/,/let decision/s#abandon(&e, grant)\.await;#let _ = grant;#' \
    code_abandon

# ----- 12 (tier 1, expiry and validation) -----

# 12, a code live at its expiry (`now < expires_at` written `<=`).
mutant 12-expiry token.rs \
    's#if now >= rec\.expires_at {#if now > rec.expires_at {#' \
    authorize_model token_code

# 12, the redirect URI check skipped.
mutant 12-redirect token.rs \
    's#if p\.get("redirect_uri") != Some(rec\.redirect_uri\.as_str()) {#if false {#' \
    authorize_model token_code

# 12, the verifier compared with the challenge unhashed (plain).
mutant 12-plain token.rs \
    '/^                base64::engine::general_purpose::URL_SAFE_NO_PAD$/{N;N;s#.*#                v.as_bytes(),#;}' \
    authorize_model token_code

# ----- 13 (tier 1, token handling) -----

# 13, put_code given the code's bytes as its digest.
mutant 13-code-bytes consent.rs \
    's#digest: TokenDigest::of(&code),#digest: TokenDigest::from_bytes(code.as_bytes()[..32].try_into().expect("a code is 43 bytes")),#' \
    consent authorize_audit

# ----- 14 (tier 1, redirect URIs): tests/authorize_location.rs -----

# 14, the redirect URI compared by prefix.
mutant 14-prefix consent.rs \
    's#if registered == given {#if given.starts_with(registered) {#' \
    authorize_location authorize_endpoint authorize_model

# 14, the loopback rule (any port) applied to localhost.
mutant 14-localhost consent.rs \
    's#for host in \["http://127\.0\.0\.1", "http://\[::1\]"\] {#for host in ["http://127.0.0.1", "http://[::1]", "http://localhost"] {#' \
    authorize_location authorize_endpoint

# 14, the loopback rule applied to any host: the registered URI's own
# scheme and host, on any port.
mutant 14-any-host consent.rs \
    's#for host in \["http://127\.0\.0\.1", "http://\[::1\]"\] {#for host in [Url::parse(registered).map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""))).unwrap_or_default()] {#; s#(registered\.strip_prefix(host), given\.strip_prefix(host))#(registered.strip_prefix(host.as_str()), given.strip_prefix(host.as_str()))#' \
    authorize_location authorize_endpoint

# 14, an error redirect sent before the client is known: an unknown
# client is redirected to the redirect_uri it gave.
mutant 14-early-redirect consent.rs \
    '/"authorize: unknown client"/{n;s#return error_page(StatusCode::BAD_REQUEST);#return q.get("redirect_uri").map_or_else(|| error_page(StatusCode::BAD_REQUEST), |r| error_redirect(\&e, r, q.get("state"), "invalid_request"));#;}' \
    authorize_location authorize_endpoint

# ----- 15, 16 -----

# 15, iss left off error redirects.
mutant 15-no-iss-on-errors consent.rs \
    's#^    q\.append_pair("iss", e\.server\.config\.issuer());$#    if !params.iter().any(|(k, _)| *k == "error") { q.append_pair("iss", e.server.config.issuer()); }#' \
    consent authorize_endpoint authorize_model

# 16 (tier 1, PKCE), a missing method read as S256.
mutant 16-missing-method consent.rs \
    's#q\.get("code_challenge_method") != Some("S256")#q.get("code_challenge_method").unwrap_or("S256") != "S256"#' \
    authorize_model authorize_endpoint

# ----- 17 (tier 1, the consent answer) -----

# 17, the Origin check skipped.
mutant 17-origin consent.rs \
    's#\.any(|o| o\.as_bytes() != origin\.as_bytes())#.any(|o| o.as_bytes() != o.as_bytes())#' \
    authorize_model consent authorize_cors

# 17, the pending entry not removed on use: the memory pending store's
# take hands the row out and holds it again (ADR-0024 Q4).
mutant 17-pending-kept pending.rs \
    's#let answer = match tables\.forget(key) {#let kept = tables.forget(key); if let Some((row, at)) = kept.clone() { tables.hold(key, row, at); } let answer = match kept {#' \
    authorize_model consent consent_pending

# 17, LOGIN_TTL compared with <=: the memory pending store's take hands
# out a pending authorization at its expires_at, its put plus LOGIN_TTL
# (ADR-0024 Q2).
mutant 17-ttl pending.rs \
    's#Some((row, expires_at)) if now < expires_at => PendingTake::Taken(row),#Some((row, expires_at)) if now <= expires_at => PendingTake::Taken(row),#' \
    authorize_model consent

# 17, the session principal not compared.
mutant 17-principal consent.rs \
    's#if p\.principal\.as_ref() != Some(&who) {#if false {#' \
    authorize_model consent

# ----- 18, 19 -----

# 18, X-Frame-Options dropped.
mutant 18-frame consent.rs \
    '/h\.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));/d' \
    consent

# 19 (tier 1, identity), the code's principal from the session at the
# page: the page binds the pending authorization to whoever views it,
# instead of keeping the principal it was started under or shown to.
mutant 19-page-session pending.rs \
    's#^        match &row\.principal {$#        match \&None::<PendingPrincipal> {#' \
    authorize_model consent consent_pending

# ----- 27, 29: tests/token_code.rs, tests/authorize_cors.rs -----

# 27, /token reads the session cookie: no_cookies returns the request
# unchanged, and a request with a cookie is refused.
mutant 27-token-cookie token.rs \
    's#req\.headers_mut()\.remove(header::COOKIE);#let _ = req.headers_mut();#; s#^    if !form {$#    if !form || headers.contains_key(header::COOKIE) {#' \
    token_code authorize_cors token_endpoint

# 29, CORS on the consent routes: no_cors adds CORS instead of removing it.
mutant 29-cors-consent token.rs \
    's#^async fn no_cors(mut resp: Response) -> Response {$#async fn no_cors(resp: Response) -> Response {\n    cors(resp)\n}\n\nasync fn no_cors_unused(mut resp: Response) -> Response {#' \
    authorize_cors

# 29, allow-credentials on: cors adds Access-Control-Allow-Credentials.
mutant 29-allow-credentials token.rs \
    '/^fn cors(mut resp: Response) -> Response {$/,/^}$/s#^    resp$#    resp.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));\n    resp#' \
    authorize_cors token_code

# ----- 30 (tier 1, atomicity): tests/grant_store_codes.rs -----

# 30, codes: the live-code counts compared with > instead of >=.
mutant 30-codes-gt grants.rs \
    '/fn put_code(/,/fn take_code</ { s#if by_principal >= principal_cap$#if by_principal > principal_cap#; s#^\( *\)|| by_client >= cap$#\1|| by_client > cap#; }' \
    grant_store_codes authorize_model

# 30, codes per client: only the principal's count checked.
mutant 30-codes-client grants.rs \
    's#^\( *\)|| by_client >= cap$#\1|| false#' \
    grant_store_codes

# 30, codes per principal: the principal's count held to the client's cap,
# so one person can fill a client's codes (review 2812, P2-D).
mutant 30-codes-principal-cap grants.rs \
    '/fn put_code(/,/fn take_code</ s#if by_principal >= principal_cap$#if by_principal >= cap#' \
    grant_store_codes code_flow_limits

# D47, a grant counted as live until it is revoked, whatever its until:
# the grant cap a lifetime quota again.
mutant d47-forever grants.rs \
    's#self\.state != GrantState::Revoked && self\.until\.is_none_or(|until| now < until)#self.state != GrantState::Revoked#' \
    grant_store_codes

# D47, a grant live at its until, dead only after it.
mutant d47-boundary grants.rs \
    's#self\.until\.is_none_or(|until| now < until)#self.until.is_none_or(|until| now <= until)#' \
    grant_store_codes

# D54, a person's live codes counted across every client, not at the
# code's client alone.
mutant d54-across-clients grants.rs \
    's#^            if here && theirs {$#            if theirs {#' \
    grant_store_codes

# D57, no cap across clients: one person holds the cap at each of
# unboundedly many client ids.
mutant d57-no-total grants.rs \
    's#^\( *\)|| across_clients >= total_cap$#\1|| false#' \
    grant_store_codes

# D57, the cap across clients one too high: the cap is reached and passed.
mutant d57-total-gt grants.rs \
    's#^\( *\)|| across_clients >= total_cap$#\1|| across_clients > total_cap#' \
    grant_store_codes

# D57, the cap across clients counted at the code's client alone, as D54's.
mutant d57-total-here grants.rs \
    's#^            if theirs {$#            if here \&\& theirs {#' \
    grant_store_codes

# D57, a principal counted by subject alone: the same subject at two
# issuers shares one cap.
mutant d57-total-no-issuer grants.rs \
    's#let theirs = rec\.issuer\.as_str() == principal\.0 && rec\.subject\.as_str() == principal\.1;#let theirs = rec.subject.as_str() == principal.1;#' \
    grant_store_codes

# 30, expiry: a code counted as live at and after its expires_at.
mutant 30-codes-expiry grants.rs \
    's#CodeSlot::Live(rec) if now < rec\.expires_at => Some(rec),#CodeSlot::Live(rec) => Some(rec),#' \
    grant_store_codes

# 30, grants: take_code reserves a grant without counting the
# principal's live grants.
mutant 30-grants-principal grants.rs \
    '/fn take_code</,/fn activate_grant</ { /^ *if by_principal >= principal_cap$/{N; s#if by_principal >= principal_cap\n *|| by_client#if by_client#; }; }' \
    grant_store_codes

# ----- D18a, D18b: tests/authorize_upstream.rs -----

# D18a, an authentication without auth_time passed as fresh.
mutant d18a-no-auth-time consent.rs \
    's#^        None => false,$#        None => true,#' \
    authorize_upstream lib:consent::tests

# D18a, `age > max_age` written `age >= max_age`: exactly max_age is stale.
mutant d18a-boundary consent.rs \
    's#whole_secs(at) - whole_secs(t) <= i128#whole_secs(at) - whole_secs(t) < i128#' \
    authorize_upstream lib:consent::tests

# D18b, freshness measured at the page and the answer, not at the
# request's creation.
mutant d18b-at-answer consent.rs \
    's#session\.auth_time, p\.created)#session.auth_time, now)#' \
    authorize_upstream

# D18a/D13, the remembered-consent shortcut taken before the freshness
# check.
mutant d18-remembered-first consent.rs \
    's#^    match session {$#    let remembered_first = match \&session { Some(s) => remembered(\&e, \&s.principal(), client_id, \&client, resource, \&scope).await, None => false };\n    match session {#; s#Some(s) if fresh_enough(max_age, s\.auth_time, now) => {#Some(s) if remembered_first || fresh_enough(max_age, s.auth_time, now) => {#' \
    authorize_upstream consent

# D50, a public client's remembered consent honoured.
mutant d50-public-remembered consent.rs \
    '/^async fn remembered(/,/^}$/s#^    if client\.public {$#    if false {#' \
    consent

# D50, a public client's consent written, though never honoured.
mutant d50-public-written consent.rs \
    's#^        \.is_none_or(|c| c\.public)$#        .is_some_and(|_| false)#' \
    consent

# D53, the stale consent page recorded on every refresh.
mutant d53-every-refresh consent.rs \
    's#^            Ok(PendingMark::First) => {}$#            Ok(PendingMark::First | PendingMark::Already) => {}#; s#^            Ok(PendingMark::Already | PendingMark::Gone) => {$#            Ok(PendingMark::Gone) => {#' \
    authorize_upstream consent_pending

# D53, the stale consent page not recorded.
mutant d53-unrecorded consent.rs \
    's#^            Ok(PendingMark::First) => {}$#            Ok(PendingMark::First) => return error_page(StatusCode::BAD_REQUEST),#' \
    authorize_upstream consent_pending

# D52, the warning on a claims_supported without auth_time logged at info.
mutant d52-warn-level oidc.rs \
    's#^        AuthTimeClaim::Unlisted => tracing::warn!($#        AuthTimeClaim::Unlisted => tracing::info!(#' \
    discovery_auth_time

# D52, no warning on a claims_supported without auth_time.
mutant d52-no-warning oidc.rs \
    's#^        AuthTimeClaim::Listed => {}$#        AuthTimeClaim::Listed | AuthTimeClaim::Unlisted => {}#; s#^        AuthTimeClaim::Unlisted => tracing::warn!($#        _ if false => tracing::warn!(#' \
    discovery_auth_time

# ----- Review 2812's gaps: behaviours no test failed on -----

# 11, revoke_grant ends only a Pending grant: an Active one stays live.
mutant 11-revoke-active grants.rs \
    's#^            held\.revoke(grant, now)$#            if held.grants.get(grant).is_some_and(|g| g.state == GrantState::Active) { None } else { held.revoke(grant, now) }#' \
    grant_store_codes

# A tombstone forgotten at its code's expiry, with no skew allowance.
mutant tomb-no-allowance grants.rs \
    '/fn forget_dead/,/^    }$/s#\.checked_add(ASSERTION_KEPT_AFTER_EXP)#.checked_add(Duration::ZERO)#' \
    grant_store_codes

# A tombstone kept at its code's expiry plus 60 s, not forgotten there.
mutant tomb-boundary grants.rs \
    '/fn forget_dead/,/^    }$/s#\.is_none_or(|end| end > now)#.is_none_or(|end| end >= now)#' \
    grant_store_codes

# 30, the code cap's AtCapacity treated as Stored at the consent answer.
mutant 30-code-cap-ignored consent.rs \
    's#Ok(CodePut::Stored) => {}#Ok(CodePut::Stored | CodePut::AtCapacity) => {}#' \
    code_flow_limits

# 30, the take's AtCapacity answered as a store error (500).
mutant 30-grant-cap-500 token.rs \
    's#Ok(CodeTake::AtCapacity) => return Err(Refused::InvalidGrant("grant_capacity")\.into()),#Ok(CodeTake::AtCapacity) => return Err(Failure::Store),#' \
    code_flow_limits

# A store error storing a code treated as stored: a code no store holds.
mutant store-error-put-ignored consent.rs \
    's#Ok(CodePut::Stored) => {}#Ok(CodePut::Stored) | Err(_) => {}#' \
    code_flow_limits

# A store error at the take answered invalid_grant (ADR-0012: errors are
# not answers).
mutant store-error-take-refused token.rs \
    's#Err(err) => return Err(store_failure("take_code")(err)),#Err(_) => return Err(Refused::InvalidGrant("invalid_grant").into()),#' \
    code_flow_limits

# A parameter given twice at /authorize let through.
mutant dup-param consent.rs \
    's#if !q\.twice\.is_empty() {#if false {#' \
    authorize_endpoint

# A public client's client_secret let through.
mutant pub-secret token.rs \
    '/^fn public_client/,/^}$/s#if p\.get("client_secret")\.is_some() {#if false {#' \
    token_code

# A public client's Authorization header let through.
mutant pub-auth-header token.rs \
    '/^fn public_client/,/^}$/s#refuse_authorization(headers)?;#let _ = headers;#' \
    token_code

# A public client's redemption not charged to the issuance limit (D35).
mutant pub-charge token.rs \
    's#if let Err(failure) = charge(e, &client, &share, now)\.await {#if let Err(failure) = Ok::<(), Failure>(()) {#' \
    code_flow_limits

# D49, a public client's charge made before the take, as janiform charged
# its deployment's bucket before the maintainer's answer to Decision 3,
# and none after. A stranger's junk codes then spend the buckets.
mutant d49-charge-early token.rs \
    '/^async fn authorization_code/,/^}$/s#^    facts\.client = Some(id\.clone());$#&\n    if public {\n        let early = ClientId::new(id.as_str());\n        charge(e, \&early, \&IssuanceShare::Client(early.clone()), e.clock.now()).await?;\n    }#; s#if let Err(failure) = charge(e, &client, &share, now)\.await {#if let Err(failure) = Ok::<(), Failure>(()) {#' \
    code_flow_limits

# D49, a public client's charge made once check 3 has passed, before
# checks 4 to 7: a code of this client sent with the wrong redirect URI or
# without its verifier spends the buckets. The charge after after_take is
# dropped and the same charge put before after_take, behind check 3's test.
mutant d49-share-after-check-3 token.rs \
    's#if let Err(failure) = charge(e, &client, &share, now)\.await {#if let Err(failure) = Ok::<(), Failure>(()) {#; s#^    if let Err(refused) = after_take(p, &id, &rec, now) {$#    if public \&\& rec.client_id.as_str() == id {\n        let early = ClientId::new(id.as_str());\n        if let Err(over) = charge(e, \&early, \&IssuanceShare::Client(early.clone()), now).await {\n            abandon(e, \&grant).await;\n            return Err(over);\n        }\n    }\n&#' \
    code_flow_limits

# D49, a public client over the limit after the take told to retry,
# though its code is spent.
mutant d49-spent-retry-after token.rs \
    's#Failure::Limited(_) => Failure::Spent("issuance_limit_code_spent"),#Failure::Limited(r) => Failure::Limited(r),#' \
    code_flow_limits

# D57, a CIMD redemption charged to a share of its id (review 2877,
# P2-1): ten ids of one person hold ten shares.
mutant d57-cimd-id-share token.rs \
    's#^        let share = match taken {$#        let share = match TakenAs::PreRegistered {#' \
    lib:ten_cimd_ids_of_one_principal_hold_one_share

# D57, every public client charged to its principal: a pre-registered
# client's users share their principals' shares, not the client's.
mutant d57-registered-principal token.rs \
    's#^        let share = match taken {$#        let share = match TakenAs::MetadataDocument {#' \
    lib:ten_cimd_ids_of_one_principal_hold_one_share

# D49, a public client disputed after the take told to retry.
mutant d49-spent-clock-retry-after token.rs \
    's#Failure::ClockDisputed(_) => Failure::Spent("issuance_clock_code_spent"),#Failure::ClockDisputed(r) => Failure::ClockDisputed(r),#' \
    code_flow_limits

# D49, a refusal over the limit after the take recorded under the tag of
# one before it, which leaves the code redeemable.
mutant d49-spent-tag token.rs \
    's#Failure::Spent("issuance_limit_code_spent")#Failure::Spent("issuance_limit")#' \
    code_flow_limits

# D48, a public client's charge refused after the take leaving the grant
# the take reserved unrevoked (#63; review 2843, M3): it counts toward
# the grant cap until its code's expiry plus 60 s.
mutant d49-spent-grant-kept token.rs \
    '/^            abandon(e, &grant)\.await;$/d' \
    code_flow_limits

# 12, the verifier's length clause dropped (RFC 7636, section 4.1).
mutant pkce-length token.rs \
    's#(43\.\.=128)\.contains(&v\.len())#true#' \
    token_code

# 12, the verifier's alphabet clause dropped.
mutant pkce-alphabet token.rs \
    's#b\.is_ascii_alphanumeric() || matches!#true || matches!#' \
    token_code

# 26, a registered redirect URI's fragment let through (RFC 6749,
# section 3.1.2).
mutant redirect-fragment clients.rs \
    's#is_ok_and(|u| u\.fragment()\.is_none() && #is_ok_and(|u| #' \
    authorize_endpoint

# ----- Review round 2: reviews 2812 and 2813 -----

# 18, the consent pages served no-referrer again: a browser posts the
# form with Origin: null, which check 1 refuses (review 2813, P1).
mutant 18-no-referrer consent.rs \
    's#HeaderValue::from_static("same-origin"),#HeaderValue::from_static("no-referrer"),#' \
    lib:consent::tests consent

# An over-long state let through, stored and echoed.
mutant state-unbounded consent.rs \
    's#if state\.is_some_and(|s| s\.len() > MAX_STATE_BYTES) {#if false {#' \
    authorize_endpoint

# The state bound off by one: exactly MAX_STATE_BYTES refused.
mutant state-boundary consent.rs \
    's#s\.len() > MAX_STATE_BYTES#s.len() >= MAX_STATE_BYTES#' \
    authorize_endpoint

# A code grant's token record names the client, not the code's person
# (review 2813, P2.2).
mutant audit-person-dropped token.rs \
    's#if let Some((subject, issuer)) = facts\.who(self\.server\.config\.issuer()) {#if let Some((subject, issuer)) = facts.client.as_deref().map(|id| (id, self.server.config.issuer())) {#' \
    authorize_audit

# ----- Review round 3 -----

# 30, the default cap of live codes per client changed: a host that sets
# no caps gets a cap other than the documented one.
mutant 30-default-code-cap grants.rs \
    's#^pub const DEFAULT_CODE_CAP: usize = 1_000;$#pub const DEFAULT_CODE_CAP: usize = 10_000;#' \
    lib:grants::tests

# 30, the default cap of live codes per principal changed.
mutant 30-default-principal-code-cap grants.rs \
    's#^pub const DEFAULT_PRINCIPAL_CODE_CAP: usize = 20;$#pub const DEFAULT_PRINCIPAL_CODE_CAP: usize = 1_000;#' \
    lib:grants::tests

# 30, the default cap of live grants changed.
mutant 30-default-grant-cap grants.rs \
    's#^pub const DEFAULT_GRANT_CAP: usize = 100_000;$#pub const DEFAULT_GRANT_CAP: usize = 1_000_000;#' \
    lib:grants::tests

# D18a, max_age sent upstream only when a stale session exists: a browser
# with no session signs in with no max_age asked.
mutant d18a-no-max-age-signed-out consent.rs \
    's#let resp = oidc\.start(max_age, Some(key))\.await;#let resp = oidc.start(max_age.filter(|_| session.is_some()), Some(key)).await;#' \
    authorize_upstream

# A repeated resource refused as a parameter given twice (RFC 8707 lets
# it repeat): several resources answer invalid_request, not invalid_target.
mutant dup-resource consent.rs \
    's#if name != "resource" && !seen\.insert(name\.to_string()) {#if !seen.insert(name.to_string()) {#' \
    authorize_endpoint

# ----- ADR-0017: src/issuer/round_trip.rs, tests/bearer_upstream_claim.rs -----

# The principal's issuer taken from iss (janiform's) for a user token.
mutant rt-iss-for-user bearer.rs \
    's#(Mode::Own { \.\. }, Upstream::Absent) => self\.issuer\.clone(),#(Mode::Own { .. }, Upstream::Absent | Upstream::Named(_)) => self.issuer.clone(),#' \
    lib:issuer::round_trip

# jf_idp copied into the principal when it names no configured upstream.
mutant rt-jf-idp-copied bearer.rs \
    's#\.ok_or(Refusal::Upstream)?,#.unwrap_or(named),#' \
    lib:issuer::round_trip

# jf_idp honoured in external mode.
mutant rt-jf-idp-external bearer.rs \
    's#(Mode::External, _) => Upstream::Absent,#(Mode::External, Some(serde_json::Value::String(s))) => Upstream::Named(s),\n                (Mode::External, _) => Upstream::Absent,#; s#(Mode::External, _) => self\.issuer\.clone(),#(Mode::External, Upstream::Named(n)) => n,\n            (Mode::External, _) => self.issuer.clone(),#' \
    bearer_upstream_claim

# The scope check reverted to an exact match (fails on admin).
mutant rt-scope-exact bearer.rs \
    's#if !granted\.contains(required) {#if !self::listed(valid.scope.as_ref()).contains(\&required.as_str()) {#' \
    lib:issuer::round_trip

# Any non-empty scope taken as satisfying (fails on calendar:read).
mutant rt-scope-any bearer.rs \
    's#if !granted\.contains(required) {#if !(match \&self.mode { Mode::External => granted.contains(required), Mode::Own { .. } => !self::listed(valid.scope.as_ref()).is_empty() }) {#' \
    lib:issuer::round_trip

# An own token may have any `alg` at all.
mutant rt-own-alg-any keys.rs \
    's#matches!(alg, "EdDSA" | "Ed25519")#!alg.is_empty()#' \
    lib:issuer::round_trip

# An own token that says Ed25519 for EdDSA refused.
mutant rt-own-alg-eddsa-only keys.rs \
    's#matches!(alg, "EdDSA" | "Ed25519")#alg == "EdDSA"#' \
    lib:issuer::round_trip

# An own token with no `kid` checked with the ring's first key.
mutant rt-own-kid-optional bearer.rs \
    's#let kid = jws\.kid\.as_deref()\.ok_or(Refusal::NoKey)?;#let first = set.first().map(|k| k.kid().to_string());\n    let kid = jws.kid.as_deref().or(first.as_deref()).ok_or(Refusal::NoKey)?;#' \
    lib:issuer::round_trip

# The ring's copy asked for, and so reloaded when due, before `alg` is read.
mutant rt-own-alg-after-copy bearer.rs \
    's#^    if !SigningAlgorithm::any_accepts(&jws\.alg) {#    let _ = keys.fresh(clock).await;\n&#' \
    lib:issuer::round_trip

# ----- ADR-0027: src/issuer/algorithms.rs, src/keys.rs, tests/signing_keys.rs -----

# An own token may have the `alg` of any algorithm janiform has keys for,
# not its own key's alone.
mutant rt-own-alg-per-key bearer.rs \
    's#if !key\.algorithm()\.accepts(&jws\.alg) {#if false {#' \
    lib:issuer::algorithms

# ML-DSA signatures made under a context string of janiform's own. Only
# aws-lc-rs's `unstable` feature takes one, so the feature is on for these
# two mutants alone.
FEATURES="--features aws-lc-rs/unstable"
mutant ml-dsa-context-signed keys.rs \
    's#\.sign(input, &mut signature)#.sign_with_context(input, b"janiform", \&mut signature)#' \
    lib:keys::tests

# And checked under it too: every token janiform makes still passes at
# janiform, and at no other validator.
mutant ml-dsa-context-both keys.rs \
    's#\.sign(input, &mut signature)#.sign_with_context(input, b"janiform", \&mut signature)#; s#^    algorithm: &PqdsaVerificationAlgorithm,$#    algorithm: \&'"'"'static PqdsaVerificationAlgorithm,#; s#^    algorithm\.verify_sig(public, input, signature)\.is_ok()$#    aws_lc_rs::signature::ParsedPublicKey::new(algorithm, public).is_ok_and(|key| aws_lc_rs::signature::PqdsaVerifier::new(\&key).is_ok_and(|v| v.verify_with_context(input, b"janiform", signature).is_ok()))#' \
    lib:keys::tests
FEATURES=

# D116, nothing selected: a new key is ML-DSA-65 whatever the Current key
# is.
mutant new-alg-unset-ml-dsa-65 keys.rs \
    '/^            \.or_else(|| ring\.current()\.map(SigningKey::algorithm))$/d' \
    lib:issuer::algorithms

# D116, the host's selection ignored.
mutant new-alg-selection-ignored keys.rs \
    's#^        self\.algorithm$#        None#' \
    lib:issuer::algorithms

# D117, a stored key that names an algorithm beside the old seed read as
# Ed25519.
mutant stored-alg-with-old-seed keys.rs \
    's#(None, (Some(text), None, None)) =>#(_, (Some(text), None, None)) =>#' \
    signing_keys

# ----- ADR-0027 D123 to D126: an RS256 key -----

# An RS256 key's token may name PS256, and its own signature then passes.
mutant rs256-accepts-ps256 keys.rs \
    's#^                alg == self\.name()$#                alg == self.name() || (self == Self::Rs256 \&\& alg == "PS256")#' \
    lib:issuer::rs256

# A PSS signature by the key accepted as RS256.
mutant rs256-verifies-pss keys/rs256.rs \
    's#^        RsaPublicKeyComponents {$#        RsaPublicKeyComponents { n: \&self.n, e: \&self.e }.verify(\&aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256, input, signature).is_ok() || RsaPublicKeyComponents {#' \
    lib:issuer::rs256

# The key id taken over the members in another order.
mutant rs256-kid-order keys.rs \
    's#{{"e":"{e}","kty":"RSA","n":"{n}"}}#{{"kty":"RSA","e":"{e}","n":"{n}"}}#' \
    lib:keys::rs256

# A published RSA key with a member of the private one's name.
mutant rs256-jwk-private-member keys.rs \
    's#"n": b64url(&public\.n),#"n": b64url(\&public.n), "d": "",#' \
    lib:keys::rs256

# A key of another size made.
mutant rs256-generates-2048 keys/rs256.rs \
    's#KeyPair::generate(KeySize::Rsa3072)#KeyPair::generate(KeySize::Rsa2048)#' \
    lib:keys::rs256

# A stored RSA key of any size read.
mutant rs256-any-size keys/rs256.rs \
    's#0x02, 0x82, 0x01, 0x81, 0x00, rest @#0x02, 0x82, hi, lo, 0x00, rest @#; s#rest\.split_at_checked(MODULUS_LEN)#rest.split_at_checked(usize::from(u16::from_be_bytes([*hi, *lo])) - 1)#' \
    rs256_keys

# One with bytes after it read.
mutant rs256-trailing-bytes keys/rs256.rs \
    's#if !is_whole(pkcs8) {#if pkcs8.is_empty() \&\& !is_whole(pkcs8) {#' \
    rs256_keys

# An `alg` other than RS256 read with `rsa_pkcs8`.
mutant rs256-stored-any-alg keys.rs \
    's#if alg != SigningAlgorithm::Rs256\.name() {#if alg.is_empty() {#' \
    rs256_keys

# A seed beside the document ignored.
mutant rs256-stored-two-halves keys.rs \
    's#(Some(alg), (None, None, Some(text))) =>#(Some(alg), (_, _, Some(text))) =>#' \
    rs256_keys

# The error for a document janiform refuses quotes it.
mutant rs256-error-quotes-document keys.rs \
    's#\.ok_or("a key.s rsa_pkcs8 is an RSA key of 3,072 bits in PKCS\#8")#.ok_or_else(|| format!("not a key: {text}"))#' \
    rs256_keys

# A key's Debug output shows its private half.
mutant rs256-debug-shows-key keys.rs \
    's#\.field("private", &"<redacted>")#.field("private", \&StoredKey::from(self.clone()).rsa_pkcs8)#' \
    lib:keys::rs256 rs256_keys

# An RS256 key read from a version 1 or 2 export.
mutant rs256-export-old-version export/format.rs \
    's#if version < 3 && (#if version < 1 \&\& (#' \
    export_versions

# A seed beside the document in an export ignored.
mutant rs256-export-two-halves export/format.rs \
    's#(SigningAlgorithm::Rs256, None, Some(Pkcs8(pkcs8))) =>#(SigningAlgorithm::Rs256, _, Some(Pkcs8(pkcs8))) =>#' \
    export_versions

# A document given as null read as left out: with the private keys asked for
# it is refused all the same, for another reason.
mutant rs256-export-null export/format.rs \
    '/deserialize_with = "present_pkcs8",/d' \
    export_versions

# The generation run on the thread that asks for it. One test only: where a
# key is made, this mutant deadlocks on the maker's own lock.
mutant rs256-on-worker key_maker.rs \
    '/fn join(/,/fn making(/{s#tokio::task::spawn_blocking(move || {#let run = move || {#; s#^                });$#                }; run();#;}' \
    lib:key_maker::tests::callers_share_one_generation_which_holds_no_worker

# Each caller, the one after a cancelled one included, begins its own.
mutant rs256-no-sharing key_maker.rs \
    's#\.get_or_insert_with(|| {#.insert({#' \
    lib:key_maker lib:issuer::rs256

# A generation's key, or its failure, given to later callers too.
mutant rs256-key-kept key_maker.rs \
    's#^            \*slot = None;$##' \
    lib:key_maker

# A caller that waited clears the slot of the generation after its own.
mutant rs256-clears-another key_maker.rs \
    's#m\.same_channel(&making)#m.same_channel(\&making) || true#' \
    lib:key_maker

# A compromise rotation takes a key begun before it.
mutant rs256-compromise-old-key key_maker.rs \
    's#^        state\.making = None;$##' \
    lib:issuer::rs256

# A compromise rotation keeps a key begun before it that an earlier call
# wrote after its first read.
mutant rs256-compromise-live-writer issuer.rs \
    's#self\.maker\.may_predate(epoch, kid)#false \&\& self.maker.may_predate(epoch, kid)#' \
    lib:issuer::rs256

# A compromise rotation keeps such a key once the maker no longer holds its
# id.
mutant rs256-compromise-evicted-id key_maker.rs \
    's#^            None => state\.evicted,$#            None => state.evicted.filter(|_| false),#' \
    lib:issuer::ring_model

# A compromise rotation keeps a key already Retired at its first read, if
# another instance made it.
mutant rs256-compromise-keeps-retired issuer.rs \
    's#= first\.keys()\.iter()\.map(#= first.keys().iter().filter(|k| !matches!(k.state(), crate::keys::KeyState::Retired { .. })).map(#' \
    lib:issuer::ring_model

# A compromise rotation leaves an empty ring to a call that waits for a key.
mutant rs256-compromise-empty-ring issuer.rs \
    's#None if compromised && self\.maker\.has_begun()#None if false \&\& self.maker.has_begun()#' \
    lib:issuer::rs256

# A Next key dated before it was made, so its making counts towards its lead.
mutant rs256-lead-from-making issuer.rs \
    's#^                        planned_at = clock\.now();$#                        planned_at = now;#' \
    lib:issuer::rs256

# A rotation dated before its key was made.
mutant rs256-rotation-date issuer.rs \
    '/let dropped: Option/,/let make = /{s#^            let mut made = None;$#            let mut made = None; let now = clock.now();#; s#^                let now = clock\.now();$##;}' \
    lib:issuer::rs256

# The time a key took not counted towards the signing budget.
mutant rs256-budget-doubled issuer.rs \
    's#saturating_sub(started) > SIGNING_BUDGET {#saturating_sub(started) > SIGNING_BUDGET * 2 {#' \
    lib:issuer::rs256

# ----- ADR-0027 D118, D119: src/remote_keys.rs, tests/remote_ml_dsa.rs -----
# ML-DSA let into the ID token list is not here: ASYMMETRIC_ALGS is of
# openidconnect's type, which has no value for it, so no edit of the list
# builds.

# Another issuer's ML-DSA key verifies whichever ML-DSA `alg` the token
# names.
mutant remote-alg-per-key remote_keys.rs \
    's#&& self\.material\.algorithm() == algorithm#\&\& (true || self.material.algorithm() == algorithm)#' \
    remote_ml_dsa

# And whatever its `use` says.
mutant remote-use-ignored remote_keys.rs \
    's#self\.key_use\.as_ref()\.is_none_or(|u| u\.allows_signature())#self.key_use.as_ref().is_none_or(|u| true || u.allows_signature())#' \
    remote_ml_dsa

# And whatever its `key_ops` hold.
mutant remote-key-ops-ignored remote_keys.rs \
    's#o\.contains("verify")#true || o.contains("verify")#' \
    remote_ml_dsa

# A `key_ops` of null read as absent.
mutant remote-key-ops-null remote_keys.rs \
    's#let given = Vec::<String>::deserialize(d)?;#let Some(given) = Option::<Vec<String>>::deserialize(d)? else { return Ok(None) };#' \
    remote_ml_dsa

# An operation given twice in `key_ops` read as given once.
mutant remote-key-ops-twice remote_keys.rs \
    's#if operations\.len() < count {#if false \&\& operations.len() < count {#' \
    remote_ml_dsa

# A list of an AKP key's values read as the key.
mutant remote-key-from-list remote_keys.rs \
    's|MlDsa(#\[serde(deserialize_with = "object")\] Box<MlDsaKey>)|MlDsa(Box<MlDsaKey>)|' \
    remote_ml_dsa

# A key with the members of an AKP key read as one, whatever its `kty`.
mutant remote-any-kty remote_keys.rs \
    's#if jwk\.kty != "AKP" {#if jwk.kty.is_empty() {#' \
    remote_ml_dsa

# A `pub` of any length taken as the key its `alg` names.
mutant remote-pub-any-length keys.rs \
    's#(SigningAlgorithm::MlDsa65, 1952) =>#(SigningAlgorithm::MlDsa65, _) =>#; s#(SigningAlgorithm::MlDsa87, 2592) =>#(SigningAlgorithm::MlDsa87, _) =>#' \
    remote_ml_dsa

# The first key that fits a token taken when several do.
mutant remote-first-of-several bearer.rs \
    's#^        (Some(key), None) => Ok(key),#        (Some(key), _) => Ok(key),#' \
    remote_ml_dsa

# Discovery, and then a refetch, keep only the keys openidconnect reads.
mutant remote-discovery-core-only remote_keys.rs \
    's#Self::read(metadata\.jwks()\.clone(), &http\.into_body())#Self::read(metadata.jwks().clone(), b"{}")#' \
    remote_ml_dsa remote_rollover
mutant remote-refetch-core-only remote_keys.rs \
    's#Self::read(core, &http\.into_body())#Self::read(core, b"{}")#' \
    remote_ml_dsa remote_rollover

# ----- Review 2815 -----

# A code grant's person named only once check 3 has passed: a code
# presented by another client is recorded naming that client, not the
# person whose code it was.
mutant audit-person-after-check-3 token.rs \
    's#^    facts\.person = Some((rec\.subject#    facts.person = (rec.client_id.as_str() == id).then(|| (rec.subject#' \
    authorize_audit

# 30, the code cap's refusal recorded with another tag: the answer is
# unchanged, the tag a host alerts on is not code_capacity.
mutant code-capacity-tag consent.rs \
    's#Outcome::Rejected("code_capacity")#Outcome::Rejected("code_reused")#' \
    code_flow_limits

# 30, the take at the grant cap recorded as a plain invalid_grant.
mutant grant-capacity-tag token.rs \
    's#Refused::InvalidGrant("grant_capacity")#Refused::InvalidGrant("invalid_grant")#' \
    code_flow_limits

# An over-long state logged at debug only, invisible to an operator.
mutant state-log-debug consent.rs \
    '/if state\.is_some_and(|s| s\.len() > MAX_STATE_BYTES) {/,/return error_page/s#tracing::warn!(#tracing::debug!(#' \
    authorize_trace

# An over-long state logged with the state itself.
mutant state-logged consent.rs \
    's#state_len = state\.map_or(0, str::len),#state_len = state.map_or(0, str::len), state,#' \
    authorize_trace

# 14, a registered redirect URI taken as the parser reads it: one with
# trailing whitespace, or `https:host/cb`, registers.
mutant redirect-round-trip clients.rs \
    's# && u\.as_str() == uri)#)#' \
    authorize_endpoint

# 14, only the first of a client's redirect URIs checked at registration.
mutant redirect-first-only clients.rs \
    's#client\.redirect_uris\.iter()\.find(#client.redirect_uris.iter().take(1).find(#' \
    authorize_endpoint

# ----- ADR-0024 Q3, D53: tests/pending_model.rs (#157) -----
# The target is every test in tests/pending_model.rs: the property test,
# which finds each mutant from a random seed, and the replay_* test of
# each mutant's shrunk sequence, which fails on it whatever the seed.

# Q3, /login sends the browser to the provider when its row's write
# failed (the model's IgnoreFailedWrite).
mutant pm-login-ignores-failed-write oidc.rs \
    's#Ok(PendingPut::Exists) | Err(_) => Some("pending_store"),#Ok(PendingPut::Exists) => Some("pending_store"), Err(_) => None,#' \
    pending_model

# Q3, a callback whose bind failed continues to the consent route, its
# pending authorization left as the failed call left it.
mutant pm-callback-ignores-failed-bind oidc.rs \
    's#^            Ok(PendingBind::Gone) => {}$#            Ok(PendingBind::Gone) | Err(_) => {}#' \
    pending_model

# D53, the consent page reads the stale mark from the row its bind
# answered, writes the auth_stale record if it was unset, and sets the
# mark only after the write (the model's SplitStaleMark).
mutant pm-page-reads-then-marks consent.rs \
    's#match e\.pending\.mark_stale(key)\.await {#match Ok::<PendingMark, ()>(if p.stale { PendingMark::Already } else { PendingMark::First }) {#; s#let decision = match e\.authorize_write(outcome, &facts)\.await {#let written = e.authorize_write(outcome, \&facts).await;\n        let _ = e.pending.mark_stale(key).await;\n        let decision = match written {#' \
    pending_model

restore
echo "NOT RUN (needs Dex): D17, the callback's continuation read from a request parameter (tests/authorize_upstream.rs, the dex_ tests)"
if [ "$DRY" != 0 ]; then
    if [ "$other" -ne 0 ]; then
        echo "NOT APPLIED OR NOT CHECKED: $other"
        exit 1
    fi
    exit 0
fi
echo "SUMMARY (TSV):"
cat "$TSV"
if [ "$other" -ne 0 ]; then
    echo "NOT COUNTED: $other (not applied or did not build)"
fi
echo "MUTANTS: $killed killed, $survived survived"
if [ "$baseline" = pass ] && [ "$survived" -eq 0 ] && [ "$other" -eq 0 ]; then
    exit 0
fi
exit 1
