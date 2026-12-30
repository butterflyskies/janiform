#!/bin/sh
# The recorded mutants of the authorization server's token endpoint
# (ADR-0003): the tier-1 tables in the module docs of
# tests/token_model.rs (invariants 23, 4, 6 and 26), tests/grant_store.rs
# (23 and the issuance limit, D35, whose cases by example are the
# harness's, run by tests/grant_store_contract.rs), tests/token_issuance.rs (D35),
# tests/token_audit.rs (28) and tests/token_endpoint.rs, with the other
# mutants those docs list. Invariant 27's mutant is in
# scripts/mutants-authorize.sh.
#
# Run from the repository root, or the root of an extracted tree (no
# network and no .git needed; the crates must be in cargo's cache):
#
#     sh scripts/mutants-token.sh
#
# `DRY=1 sh scripts/mutants-token.sh` (any value but 0 or `check`)
# applies and shows each edit, restores the originals and runs no cargo;
# `DRY=check` runs only `cargo check --tests` on each mutant. `ONLY="name name"` runs the
# baseline and only the mutants named. A full run takes a few minutes.
#
# Each mutant is one sed edit, applied to a copy of the original file and
# written over the tree's file; the originals are restored before each
# mutant and on exit, so run it on a clean tree. A mutant is KILLED when a
# listed target's output shows a failed test, SURVIVED when every target
# passes, NOT APPLIED when the sed edit changed nothing (the code moved:
# update the edit), NOT CHECKED when `diff` could not compare the two
# (not a pass), BUILD FAILED when cargo could not compile or link the
# mutant, INTERRUPTED when a process was killed by signal 9 (the OOM
# killer, on a small host), and FAILED WITH NO FAILING TEST when cargo
# failed otherwise; none of those three is a kill. The targets are
# run in the order listed and the first that fails is the verdict, so a
# mutant of the grant store lists grant_store_contract before
# grant_store: a kill then shows whether the host's contract catches it,
# not only the memory store's own tests (review 2970, P3). cargo's output
# goes to one log per run in a temp dir, never through a pipe, so its exit
# status is the one recorded.
#
# Exit status: 0 when the baseline passes and every mutant is KILLED; 1
# otherwise; 2 when not run from a janiform tree.

set -u

FILES="token.rs grants.rs clients.rs lib.rs issuer.rs"

for f in Cargo.toml $(for x in $FILES; do echo "src/$x"; done); do
    if [ ! -f "$f" ]; then
        echo "run from the root of the janiform tree ($f missing)" >&2
        exit 2
    fi
done

ORIG=$(mktemp -d)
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
killed=0
survived=0
other=0

# cargo_target NAME TARGET: runs one test target, or with `lib:FILTER`
# the library's unit tests whose names match FILTER; sets rc and log.
cargo_target() {
    case $2 in
        lib:*)
            log="$ORIG/$1.lib.log"
            cargo test --offline -j 2 --lib "${2#lib:}" > "$log" 2>&1
            ;;
        *)
            log="$ORIG/$1.$2.log"
            cargo test --offline -j 2 --test "$2" > "$log" 2>&1
            ;;
    esac
    rc=$?
}

# Baseline: the unmutated targets must pass, or no kill below means much.
baseline=pass
if [ "$DRY" != 0 ]; then
    baseline="not run (DRY)"
else
    for t in token_model grant_store grant_store_contract token_endpoint token_audit token_issuance token_issuance_clock \
        lib:each_issuance_failure_has_its_documented_tag \
        lib:a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then \
        lib:at_most_64_disputes_are_kept_and_a_trusted_call_ends_them_all \
        lib:at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them \
        lib:a_retry_after_is_whole_seconds_rounded_up_and_at_least_1; do
        cargo_target baseline "$t"
        if [ "$rc" -ne 0 ]; then
            baseline="FAIL ($t, exit $rc, $log)"
            break
        fi
    done
fi
echo "BASELINE: $baseline"

# mutant NAME FILE SED-EXPR TARGET...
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
            other=$((other + 1))
            return
            ;;
        1) ;;
        *)
            echo "$name: NOT CHECKED (diff could not compare src/$file)"
            other=$((other + 1))
            return
            ;;
    esac
    if [ "$DRY" = check ]; then
        log="$ORIG/$name.check.log"
        cargo check --offline --tests > "$log" 2>&1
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
    for t in "$@"; do
        cargo_target "$name" "$t"
        if [ "$rc" -ne 0 ]; then
            if grep -qE "could not compile|error: linking with" "$log"; then
                verdict="BUILD FAILED ($t, exit $rc, $log)"
            elif grep -qE "signal: 9|SIGKILL|signal 9" "$log"; then
                # Killed, by the OOM killer most likely: no test failed.
                verdict="INTERRUPTED ($t, exit $rc, signal 9, $log)"
            elif grep -q "^test result: FAILED" "$log"; then
                verdict="KILLED ($t, exit $rc)"
            else
                verdict="FAILED WITH NO FAILING TEST ($t, exit $rc, $log)"
            fi
            break
        fi
    done
    echo "$name: $verdict"
    case $verdict in
        KILLED*) killed=$((killed + 1)) ;;
        SURVIVED) survived=$((survived + 1)) ;;
        *) other=$((other + 1)) ;;
    esac
}

# ----- tests/token_model.rs (and tests/grant_store.rs) -----

# 23, aud: the issuer anywhere in an audience list is accepted.
mutant 23-aud token.rs \
    's#matches!(&list\[\.\.\], \[serde_json::Value::String(a)\] if a == issuer)#list.iter().any(|v| v == issuer)#' \
    token_model

# 23, replay: a replayed jti authenticates.
mutant 23-replay token.rs \
    's#Ok(AssertionUse::Replayed) => Err(bad("a replayed jti")),#Ok(AssertionUse::Replayed) => Ok((id, client)),#' \
    token_model grant_store grant_store_contract

# 23, iss: the iss = sub check removed.
mutant 23-iss token.rs \
    's#if text(&claims\.iss)\.as_deref() != Some(id\.as_str()) {#if false {#' \
    token_model

# 23, lifetime: an exp exactly the maximum ahead is refused.
mutant 23-lifetime token.rs \
    's#\.is_ok_and(|left| left > MAX_ASSERTION_LIFETIME)#.is_ok_and(|left| left >= MAX_ASSERTION_LIFETIME)#' \
    token_model

# 23, one method: a client secret beside the assertion is not refused.
mutant 23-one-method token.rs \
    's#if p\.get("client_secret")\.is_some() {#if false {#' \
    token_model

# 23, store: one client's jti replays another's.
mutant 23-store grants.rs \
    's#let key = AssertionDigest::of(client, jti);#let key = AssertionDigest::of(\&ClientId::new(""), jti);#' \
    grant_store_contract grant_store token_model

# 23, store expiry: a use kept past its exp is still a replay.
mutant 23-store-expiry grants.rs \
    's#Occupied(slot) if \*slot\.get() > now =>#Occupied(slot) if true =>#' \
    grant_store_contract grant_store

# 23, store skew: a use is forgotten at its exp by the earliest clock to
# reach it, not kept for the 60 s other instances' clocks may lag.
mutant 23-store-skew grants.rs \
    's#\.checked_add(ASSERTION_KEPT_AFTER_EXP)#.checked_add(Duration::ZERO)#' \
    grant_store_contract grant_store

# Store bound: a use is never forgotten, so the map grows without limit.
mutant 23-store-forget grants.rs \
    's#\.is_none_or(|end| end > now)#.is_none_or(|_| true)#' \
    lib:a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then

# Store bound: a use is kept one instant longer, at exp + 60 s itself.
mutant 23-store-forget-at grants.rs \
    's#\.is_none_or(|end| end > now)#.is_none_or(|end| end >= now)#' \
    lib:a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then

# D47, an Active grant forgotten at its live_until, not at the later of
# it and its absolute end: refresh-token users logged out when their
# access token expires, in both stores, since the SQL stores share
# grant_forget (review 3129, P2-8). Not yet confirmed by a run.
mutant d47-active-forget grants.rs \
    's#(GrantState::Active, Some(until)) => Forget::At(ends_at\.map_or(until, |e| e\.max(until))),#(GrantState::Active, Some(until)) => Forget::At({ let _ = ends_at; until }),#' \
    grant_store_contract grant_store

# 23, typ: the application/ prefix is not removed.
mutant 23-typ-prefix token.rs \
    's#let t = t\.strip_prefix("application/")\.unwrap_or(&t);#let t = t.as_str();#' \
    token_model

# 4, several resources: the first of several resources is used.
mutant 4-several token.rs \
    's#let \[resource\] = &p\.resources\[\.\.\] else {#let Some(resource) = p.resources.first() else {#' \
    token_model

# 4, client resources: a resource the client is not allowed is issued.
mutant 4-client token.rs \
    's# || !client\.resources\.contains(resource) {# {#' \
    token_model

# 6, default: every default name is granted, allowed or not.
mutant 6-default token.rs \
    's#\.filter(|s| scopes\.satisfies(&allowed, &\[s\.as_str()\]))#.filter(|_| true)#' \
    token_model token_endpoint

# 6, requested: the client-allowed check on a requested name removed.
mutant 6-requested token.rs \
    's#if !scopes\.satisfies(&allowed, &\[name\]) {#if false {#' \
    token_model

# 6, implications, requested: names matched exactly, not through
# Scopes::satisfies.
mutant 6-exact-requested token.rs \
    's#if !scopes\.satisfies(&allowed, &\[name\]) {#if !client.scopes.iter().any(|c| c == name) {#' \
    token_model

# 6, implications, default: the default intersected by exact name.
mutant 6-exact-default token.rs \
    's#\.filter(|s| scopes\.satisfies(&allowed, &\[s\.as_str()\]))#.filter(|s| client.scopes.contains(s))#' \
    token_model

# 26, Cache-Control: no-store became private.
mutant 26-no-store token.rs \
    's#HeaderValue::from_static("no-store")#HeaderValue::from_static("private")#' \
    token_model

# ----- tests/token_issuance.rs (and tests/grant_store.rs): D35 -----

# D35, the limit ignored: an exhausted charge passes.
mutant d35-no-limit token.rs \
    's#^            Err(Failure::Limited(retry_after))$#            Ok(())#' \
    token_issuance

# D35, the share ignored: a client's bucket is fitted as the deployment's.
mutant d35-no-share grants.rs \
    's#&limit\.client,#\&limit.deployment,#' \
    grant_store_contract grant_store token_issuance

# D35, a refusal takes from the deployment when the deployment had room.
mutant d35-refusal-takes grants.rs \
    's#^            retry_after: deployment$#            retry_after: { held.deployment = deployment.ok().or(held.deployment); deployment }#' \
    grant_store_contract grant_store token_issuance

# D35, the last charge a bucket holds is refused.
mutant d35-fit-boundary grants.rs \
    's#if ahead <= window {#if ahead < window {#' \
    grant_store_contract grant_store token_issuance

# D35, the store's clock ignored: a clock behind is refused for the skew.
mutant d35-store-clock grants.rs \
    's#let t = held\.clock\.map_or(now, |clock| clock\.max(now));#let t = now;#' \
    grant_store_contract grant_store

# D35, the wait counted from the store's clock: a caller behind is told
# to retry too soon.
mutant d35-retry-store-clock grants.rs \
    's#\.saturating_add(t\.duration_since(now)\.unwrap_or_default()),#,#' \
    grant_store_contract grant_store

# D35, no dispute: a clock far behind is served on its own clock, and a
# clock far ahead freezes the others.
mutant d35-dispute-off grants.rs \
    's#\.filter(|behind| \*behind > MAX_CLOCK_SKEW);#.filter(|_| false);#' \
    grant_store_contract grant_store token_issuance_clock token_issuance

# D35, never giving way: a clock far ahead holds the others off until real
# time catches up.
mutant d35-never-give-way grants.rs \
    's#if !wait\.is_zero() {#if true {#' \
    grant_store_contract grant_store token_issuance

# D35, a dispute outliving a trusted call: a clock far behind gets its
# way while correct clocks charge.
mutant d35-dispute-kept grants.rs \
    '/^                held\.disputes\.clear();$/d' \
    grant_store_contract grant_store

# D35, disputes ended only by a charge: a trusted refusal leaves them, and
# giving way leaves another instance's stale `since` to win at once.
mutant d35-dispute-kept-refused grants.rs \
    '/^                held\.disputes\.clear();$/d; s#^                held\.shares\.insert(share\.clone(), own);$#                held.shares.insert(share.clone(), own);\n                held.disputes.clear();#' \
    grant_store_contract grant_store

# D35, one dispute shared by every instance: two clocks behind by amounts
# within the window of each other make the store give way at once.
mutant d35-dispute-shared grants.rs \
    's#held\.disputes\.get(instance\.as_str())#held.disputes.get("")#; s#held\.disputes\.set(instance\.as_str(), now);#held.disputes.set("", now);#' \
    grant_store_contract grant_store

# D35, no window: one clock that jumps forward while disputed ends its
# dispute at once.
mutant d35-window-off grants.rs \
    's#\.filter(|lasted| \*lasted <= DISPUTE_WINDOW);#.filter(|_| true);#' \
    grant_store_contract grant_store

# D35, disputes and give-ways not capped: the store keeps one per
# instance without limit.
mutant d35-dispute-cap grants.rs \
    's#if self\.0\.len() >= MAX_DISPUTES {#if false {#' \
    lib:at_most_64_disputes_are_kept_and_a_trusted_call_ends_them_all \
    lib:at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them

# D35, a give-way made again keeps its first place: the next one made ends
# the cooldown that has just begun (janiform#191).
mutant d35-give-way-first-place grants.rs \
    's#^        self\.0\.retain(|(id, _)| id != instance);$#        if let Some(held) = self.0.iter_mut().find(|(id, _)| id == instance) { held.1 = at; return; }#' \
    grant_store_contract grant_store

# D35, the give-way dropped is the one whose clock is furthest behind, as
# before janiform#191.
mutant d35-give-way-by-clock grants.rs \
    's#^            self\.0\.remove(0);$#            let i = (0..self.0.len()).min_by_key(|i| self.0[*i].1).unwrap_or(0); self.0.remove(i);#' \
    grant_store_contract grant_store

# D35, no cooldown: one clock flapping within the window makes the store
# give way on every flap.
mutant d35-cooldown-off grants.rs \
    's#^            \.max(cooling\.min(MAX_CLOCK_SKEW));$#;#' \
    grant_store_contract grant_store

# D35, one give-way record shared by every instance: an instance's
# cooldown is measured from another's give-way, on another clock.
mutant d35-cooldown-shared grants.rs \
    's#held\.gave_way\.get(instance\.as_str())#held.gave_way.get("")#; s#held\.gave_way\.set(instance\.as_str(), now);#held.gave_way.set("", now);#' \
    grant_store_contract grant_store

# D35, the cooldown 1 ns longer: at exactly 60 s past its last give-way
# on its clock, an instance is still refused.
mutant d35-cooldown-late grants.rs \
    's#\.and_then(|at| at\.checked_add(MAX_CLOCK_SKEW))#.and_then(|at| at.checked_add(MAX_CLOCK_SKEW + Duration::from_nanos(1)))#' \
    grant_store_contract grant_store

# D35, the cooldown 1 ns shorter: 1 ns before 60 s past its last give-way,
# an instance is given way to.
mutant d35-cooldown-early grants.rs \
    's#\.and_then(|at| at\.checked_add(MAX_CLOCK_SKEW))#.and_then(|at| at.checked_add(MAX_CLOCK_SKEW - Duration::from_nanos(1)))#' \
    grant_store_contract grant_store

# D35, the cooldown's wait not capped: a clock stepped a day back after a
# give-way is told to retry in a day.
mutant d35-cooldown-uncapped grants.rs \
    's#^            \.max(cooling\.min(MAX_CLOCK_SKEW));$#            .max(cooling);#' \
    grant_store_contract grant_store

# D35, the cooldown ended by a trusted call: wiped with the disputes, it
# no longer outlasts the correct clocks' calls.
mutant d35-cooldown-cleared grants.rs \
    's#^                held\.disputes\.clear();$#                held.disputes.clear();\n                held.gave_way.clear();#' \
    grant_store_contract grant_store lib:at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them

# D57, a full share never forgotten: the map grows by one bucket for
# every share ever charged.
mutant d57-shares-kept grants.rs \
    's#held\.shares\.retain(|_, full_at| \*full_at > clock);#let _ = clock;#' \
    lib:a_full_share_is_forgotten_at_the_store_clock_and_not_before

# D57, a share forgotten 1 ns early: one that is not yet full is dropped.
mutant d57-shares-early grants.rs \
    's#held\.shares\.retain(|_, full_at| \*full_at > clock);#held.shares.retain(|_, full_at| *full_at > clock + Duration::from_nanos(1));#' \
    lib:a_full_share_is_forgotten_at_the_store_clock_and_not_before

# D35, giving way without emptying: the far clock's buckets stay empty
# until real time catches up.
mutant d35-full-at-kept grants.rs \
    's#Some(most) => full_at\.min(most),#Some(_) => full_at,#' \
    grant_store_contract grant_store token_issuance

# D35, a failed charge passes: a store whose buckets are down issues
# tokens without limit.
mutant d35-charge-error-open token.rs \
    '/^async fn charge(/,/^}/s#^            Err(Failure::Store)$#            Ok(())#' \
    token_issuance

# D35, the charge before the jti checks: a request with no jti, or one
# over the cap, is charged.
mutant d35-charge-before-jti token.rs \
    '/^    charge(e, &client_id, &share, now)\.await?;$/d; s#^    let jti = text(&claims\.jti)#    charge(e, \&ClientId::new(id.as_str()), \&IssuanceShare::Client(ClientId::new(id.as_str())), now).await?;\n    let jti = text(\&claims.jti)#' \
    token_issuance

# D35, the clock warning not rate-limited: every disputed request warns.
mutant d35-warn-every token.rs \
    's#Some(at) => now\.saturating_sub(at) >= crate::MAX_CLOCK_SKEW,#Some(_) => true,#' \
    token_issuance_clock

# D35, Retry-After rounded down, so a client that waits it is refused again.
mutant d35-retry-floor token.rs \
    's#(retry_after\.as_secs() + u64::from(retry_after\.subsec_nanos() > 0))\.max(1)#retry_after.as_secs().max(1)#' \
    lib:a_retry_after_is_whole_seconds_rounded_up_and_at_least_1 token_issuance

# D35, Retry-After of 0 for a store that answers a zero wait.
mutant d35-retry-zero token.rs \
    's#u64::from(retry_after\.subsec_nanos() > 0))\.max(1)#u64::from(retry_after.subsec_nanos() > 0))#' \
    lib:a_retry_after_is_whole_seconds_rounded_up_and_at_least_1

# ----- tests/token_audit.rs -----

# 28, Reject ignored: the Ok record's write is made and its Reject unread.
mutant 28-reject token.rs \
    's#if let OnFail::Reject(status) = e\.write(Outcome::Ok, &facts)\.await {#let _ = e.write(Outcome::Ok, \&facts).await; if let OnFail::Reject(status) = OnFail::Proceed {#' \
    token_audit

# 26, the audit Reject before issuance answered without finish.
mutant 26-reject-unfinished token.rs \
    's#return finish(status\.into_response());#return status.into_response();#' \
    token_audit

# 13, the grant store's 500 carries a text body naming the backend.
mutant 13-store-named token.rs \
    '/Outcome::Error("grant_store")/,/));/s#StatusCode::INTERNAL_SERVER_ERROR\.into_response()#(StatusCode::INTERNAL_SERVER_ERROR, "grant store backend failed: the test store is down").into_response()#' \
    token_audit

# The issuance failure's tag: every failure tagged key_store.
mutant issue-tag token.rs \
    's#Outcome::Error(err\.reason())#Outcome::Error("key_store")#' \
    token_audit

# The issuance failure's tag: the random generator's failure tagged
# not_configured.
mutant issue-tag-random issuer.rs \
    's#SigningKeyError::Random(_) => "random",#SigningKeyError::Random(_) => "not_configured",#' \
    lib:each_issuance_failure_has_its_documented_tag

# ----- tests/token_endpoint.rs -----

# 27: 27-cookie and 27-cookie-token are retired as equivalent mutants
# since D45's route table strips cookies on cookie-free routes, so /token
# never sees one; invariant 27 is held by 27-token-cookie in
# scripts/mutants-authorize.sh (tests/token_code.rs).

# D19a, the issuer-path shadow check in compose disabled.
mutant d19a-shadow lib.rs \
    's#if url\.origin() == issuer\.origin() && reserves(path, url\.path()) {#if false \&\& url.origin() == issuer.origin() \&\& reserves(path, url.path()) {#' \
    token_endpoint

# /jwks on a failing key store answers 200 {"keys":[]}.
mutant jwks-failing token.rs \
    's#cors(StatusCode::INTERNAL_SERVER_ERROR\.into_response())#cors(json(StatusCode::OK, \&serde_json::json!({ "keys": [] })))#' \
    token_endpoint

# expires_in from the assertion maximum, not the configured lifetime.
mutant expires-in token.rs \
    's#issued\.expires_in,#MAX_ASSERTION_LIFETIME.as_secs(),#' \
    token_endpoint

# expires_in the configured lifetime, however long the signing took (#234).
mutant expires-in-full token.rs \
    's#issued\.expires_in,#e.server.config.access_token_ttl().as_secs(),#' \
    token_endpoint

# A token that expired while the ring was read is answered all the same (#234).
mutant expires-in-spent issuer.rs \
    's#\.ok_or(IssueError::Expired)?#.unwrap_or(1)#' \
    token_endpoint

# D12a, iat read as the ring is, not when the record's live_until was (#245).
mutant iat-late issuer.rs \
    's#^        let iat = from$#        let iat = now#' \
    token_endpoint

# 23, one key by kid: an assertion with no kid takes the first key.
mutant 23-key-choice token.rs \
    's#^        (Some(k), None) => k,$#        (Some(k), _) => k,#' \
    token_endpoint

# The jti cap: a jti one byte over the cap reaches the store.
mutant jti-cap-over token.rs \
    's#if jti\.len() > crate::MAX_JTI_BYTES {#if jti.len() > crate::MAX_JTI_BYTES + 1 {#' \
    token_endpoint

# The jti cap: a jti exactly at the cap is refused.
mutant jti-cap-at token.rs \
    's#if jti\.len() > crate::MAX_JTI_BYTES {#if jti.len() >= crate::MAX_JTI_BYTES {#' \
    token_endpoint

# Registration: a key with no kid beside another is accepted.
mutant keys-kidless clients.rs \
    's#if keys\.len() > 1 && keys\.iter()\.any(|k| k\.kid\.is_none()) {#if false {#' \
    token_endpoint

# Registration: a small-order key is accepted.
mutant keys-weak clients.rs \
    's#\.filter(|k| !k\.is_weak())#.filter(|_| true)#' \
    token_endpoint

restore
if [ "$DRY" != 0 ]; then
    if [ "$other" -ne 0 ]; then
        echo "NOT APPLIED OR NOT CHECKED: $other"
        exit 1
    fi
    exit 0
fi
if [ "$other" -ne 0 ]; then
    echo "NOT COUNTED: $other (not applied or did not build)"
fi
echo "MUTANTS: $killed killed, $survived survived"
if [ "$baseline" = pass ] && [ "$survived" -eq 0 ] && [ "$other" -eq 0 ]; then
    exit 0
fi
exit 1
