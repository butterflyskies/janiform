#!/bin/sh
# The recorded mutants of the host contracts (#25 increment 6; ADR-0003):
# the cases increment 6 added to grant_store_contract (src/grants/contract/)
# and signing_key_store_contract (src/keys/contract.rs), each shown to fail
# under a mutant of the memory store. The table, with the case each mutant
# is to fail, is in the module doc of src/grants/contract.rs. The restart
# case's mutants are stores in tests/grant_store_contract_restart.rs and
# tests/signing_key_store_contract.rs, since the memory store cannot be
# reopened; they run with the suite. A mutant of the restart case itself,
# a check deleted, is here, and is killed when one of those stores
# passes.
#
# Run from the repository root, or the root of an extracted tree (no
# network and no .git needed; the crates must be in cargo's cache):
#
#     sh scripts/mutants-contract.sh
#
# `DRY=1` (any value but 0) applies and shows each edit and runs no
# cargo. `ONLY="name
# name"` runs the baseline and only the mutants named.
#
# A mutant is one sed edit, or a patch in scripts/mutants-contract/ for
# one that moves code across an await (applied with `git apply`, which
# needs no repository, else `patch -p1`). The originals are restored
# before each mutant and on exit, so run it on a clean tree. A mutant is
# KILLED when a listed target fails without a build failure, and the
# verdict names the contract cases the memory store failed, read from
# the `left:` side of its own contract test's assertion in the target's
# output (none named when that test did not fail on its assertion);
# SURVIVED when every target passes; NOT APPLIED when the edit
# changed nothing; NOT CHECKED when `diff` could not compare the sed
# edit's file with the original; BUILD FAILED when cargo could not compile or link it;
# INTERRUPTED when a process was killed by signal 9 (the OOM killer, on a
# small host); FAILED WITH NO FAILING TEST when cargo failed otherwise.
# Only a target whose output shows a failed test kills a mutant.
#
# Exit status: 0 when the baseline passes and every mutant is KILLED; 1
# otherwise; 2 when not run from a janiform tree.

set -u

FILES="grants.rs keys.rs grants/contract/restart.rs"

for f in Cargo.toml src/grants.rs src/keys.rs src/grants/contract/restart.rs; do
    if [ ! -f "$f" ]; then
        echo "run from the root of the janiform tree ($f missing)" >&2
        exit 2
    fi
done

ORIG=$(mktemp -d)
mkdir -p "$ORIG/grants/contract"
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
TARGETS="grant_store_contract grant_store_contract_restart signing_key_store_contract"

# cargo_target NAME TARGET: runs one test target, or with
# `TARGET:FILTER` only its tests whose names hold FILTER (a filter that
# names none passes, so reads as SURVIVED, never as a kill); sets rc and
# log.
cargo_target() {
    target=${2%%:*}
    filter=${2#"$target"}
    filter=${filter#:}
    log="$ORIG/$1.$target${filter:+.$filter}.log"
    if [ -n "$filter" ]; then
        cargo test --offline -j 2 --test "$target" -- "$filter" > "$log" 2>&1
    else
        cargo test --offline -j 2 --test "$target" > "$log" 2>&1
    fi
    rc=$?
}

baseline=pass
if [ "$DRY" != 0 ]; then
    baseline="not run (DRY)"
else
    for t in $TARGETS; do
        cargo_target baseline "$t"
        if [ "$rc" -ne 0 ]; then
            baseline="FAIL ($t, exit $rc, $log)"
            break
        fi
    done
fi
echo "BASELINE: $baseline"

selected() {
    [ -z "$ONLY" ] && return 0
    case " $ONLY " in
        *" $1 "*) return 0 ;;
    esac
    return 1
}

# memory_cases LOG: the contract cases the memory store failed, read from
# the `left:` side of the assertion in the memory store's own contract
# test (MEMORY_TESTS) in LOG, on one line. Only that test's cases: the
# fixture tests in the same target print the cases they expect, and fail
# under any mutant of the memory store they wrap, so their lines would
# name cases the mutant did not fail.
MEMORY_TESTS="the_memory_store_passes_the_host_contract the_memory_store_passes_the_host_contract_at_a_grant_cap_of_two the_memory_store_passes_the_key_store_contract"
memory_cases() {
    awk -v tests=" $MEMORY_TESTS " '
        /^---- .* stdout ----$/ { inside = index(tests, " " $2 " ") > 0; next }
        /^failures:$/ { inside = 0 }
        inside && /^ *left: / { print }
    ' "$1" | grep -o 'case: "[a-z0-9_]*"' | sed 's/case: "\(.*\)"/\1/' | sort -u | tr '\n' ' '
}

# judge NAME TARGET...: runs the targets on the mutated tree.
judge() {
    name=$1
    shift
    if [ "$DRY" != 0 ]; then
        for f in $FILES; do
            diff "$ORIG/$f" "src/$f"
        done
        echo "$name: APPLIED"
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
                cases=$(memory_cases "$log")
                verdict="KILLED ($t, exit $rc; cases: ${cases:-none named})"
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

# mutant NAME FILE SED-EXPR TARGET...
mutant() {
    name=$1
    file=$2
    expr=$3
    shift 3
    selected "$name" || return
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
    judge "$name" "$@"
}

# pmutant NAME TARGET...: applies scripts/mutants-contract/NAME.patch.
pmutant() {
    name=$1
    shift
    selected "$name" || return
    restore
    p="scripts/mutants-contract/$name.patch"
    if command -v git > /dev/null 2>&1; then
        git apply "$p" > "$ORIG/$name.apply.log" 2>&1
    else
        patch -p1 < "$p" > "$ORIG/$name.apply.log" 2>&1
    fi
    if [ $? -ne 0 ]; then
        echo "$name: NOT APPLIED ($p; $ORIG/$name.apply.log)"
        other=$((other + 1))
        return
    fi
    judge "$name" "$@"
}

# ----- Consent (D13; src/grants/contract/consent.rs) -----

# The resource left out of a consent's key.
mutant consent-no-resource grants.rs \
    's#ConsentDigest::of(issuer, subject, client, resource)#ConsentDigest::of(issuer, subject, client, "")#g' \
    grant_store_contract

# Issuer and subject joined into one string, with no separator.
mutant consent-joined grants.rs \
    's#ConsentDigest::of(issuer, subject, client, resource)#ConsentDigest::of(\&IssuerId::new(format!("{}{}", issuer.as_str(), subject.as_str())), \&SubjectId::new(""), client, resource)#g' \
    grant_store_contract

# A put keeps what was remembered instead of replacing it.
mutant consent-put-keeps grants.rs \
    's#self\.codes()\.consents\.insert(key, scope\.to_vec());#self.codes().consents.entry(key).or_insert(scope.to_vec());#' \
    grant_store_contract

# A revocation forgets every consent.
mutant consent-revoke-all grants.rs \
    's#self\.codes()\.consents\.remove(&key);#self.codes().consents.clear();#' \
    grant_store_contract

# An add replaces what was remembered instead of adding to it (#74).
mutant consent-add-replaces grants.rs \
    '/fn add_consent_scopes</,/^    }$/s#^            let names = held\.consents\.entry(key)\.or_default();$#            let names = held.consents.entry(key).or_default();\n            names.clear();#' \
    grant_store_contract

# An add keeps a name it already holds twice (#74).
mutant consent-add-twice grants.rs \
    '/fn add_consent_scopes</,/^    }$/s#if !names\.contains(s) {#if !s.is_empty() {#' \
    grant_store_contract

# An add that reads the consent under the lock, then, after an await,
# writes the union under the lock again (#74; a patch).
pmutant consent-add-split grant_store_contract

# ----- The caps, raced (30, 43; src/grants/contract/races.rs) -----

# The cap per principal one too high.
mutant cap-off-by-one grants.rs \
    '/fn put_code(/,/fn take_code</ s#if by_principal >= principal_cap$#if by_principal > principal_cap#' \
    grant_store_contract

# put_code counts and decides under the lock, then inserts after an
# await, so racing puts all count the same codes.
pmutant put-split grant_store_contract

# take_code counts live grants under the lock, then takes after an
# await, so racing takes all count the same grants.
pmutant take-split grant_store_contract

# charge_issuance decides under the lock and stores the buckets after an
# await, so racing charges all spend the same tokens (review 2970, P3,
# the Tests lens's).
pmutant charge-split grant_store_contract

# ----- The cursor (51; src/grants/contract/cursor.rs) -----

# A poll's cursor one past the last entry written.
mutant cursor-skip grants.rs \
    's#cursor: RevocationCursor(held\.written\.max(after)),#cursor: RevocationCursor(held.written.max(after) + 1),#' \
    grant_store_contract

# revoke_token takes its number under the lock and pushes the entry after
# an await: numbers handed out in one order, written in another, as a
# bare sequence does.
pmutant cursor-gap grant_store_contract

# The same split in revoke_grant: its grant entry is numbered under the
# lock and pushed after an await (review 2970, P2-3, the Safety lens's).
pmutant grant-cursor-gap grant_store_contract

# A subject's replaced entry keeps the old one's number, so a poller
# already past it never reads the new cutoff (review 2970, P2-7).
pmutant subject-in-place grant_store_contract

# ----- The key store (src/keys/contract.rs) -----

# replace ignores the generation.
mutant key-cas-ignored keys.rs \
    's#if stored\.generation == expected_generation {#if true {#' \
    signing_key_store_contract

# load answers the empty ring whatever is stored.
mutant key-load-empty keys.rs \
    's#let ring = self\.ring()\.clone();#let ring = { drop(self.ring()); KeyRing::default() };#' \
    signing_key_store_contract

# replace keeps the generation one past the one expected, not the ring's
# own (review 3129, P2-9).
mutant key-generation-expected keys.rs \
    's#^                \*stored = ring;$#                *stored = KeyRing { generation: expected_generation.wrapping_add(1), ..ring };#' \
    signing_key_store_contract

# replace compares under the lock and stores after an await, so racing
# writes at one generation all succeed.
pmutant key-split signing_key_store_contract

# The first write of a store never written compares under the lock and
# stores after an await, so racing first writes all succeed (review
# 2970, P2-6, the Tests lens's).
pmutant key-first-write-split signing_key_store_contract

# ----- The caps, one call at a time (30, D47; review 2970, P2-8) -----

# Active grants left out of the grant cap's count (M11).
mutant active-uncounted grants.rs \
    's#self\.state != GrantState::Revoked && self\.until#self.state == GrantState::Pending \&\& self.until#' \
    grant_store_contract

# A grant counted past its live_until (M12).
mutant dead-grant-counted grants.rs \
    's#self\.until\.is_none_or(|until| now < until)#true#' \
    grant_store_contract

# A code counted at and after its expires_at (M13).
mutant dead-code-counted grants.rs \
    's#CodeSlot::Live(rec) if now < rec\.expires_at => Some(rec),#CodeSlot::Live(rec) => Some(rec),#' \
    grant_store_contract

# A take refused at the grant cap leaves its code live (M14).
mutant capped-take-unspent grants.rs \
    '/fn take_code</,/fn activate_grant</ s#held\.codes\.remove(digest);#;#' \
    grant_store_contract

# ----- What a store answers is what was put (D6 to D8; review 2970) -----

# A fresh take answers the code with its code_challenge blank (M1).
mutant fresh-code-blank grants.rs \
    '/fn take_code</,/fn activate_grant</ s#code: rec,#code: CodeRecord { code_challenge: String::new(), ..rec },#' \
    grant_store_contract

# refresh answers the grant's scope empty (M2).
mutant view-scope-empty grants.rs \
    '/fn refresh</,/fn rotate_refresh</ s#scope: g\.scope\.clone(),#scope: Vec::new(),#' \
    grant_store_contract

# refresh answers the grant's resource blank (M3).
mutant view-resource-blank grants.rs \
    '/fn refresh</,/fn rotate_refresh</ s#resource: g\.resource\.clone(),#resource: String::new(),#' \
    grant_store_contract

# refresh answers the token's expiry as the grant's end (M4).
mutant view-end-wrong grants.rs \
    '/fn refresh</,/fn rotate_refresh</ s#grant_ends_at: ends,#grant_ends_at: slot.expires_at,#' \
    grant_store_contract

# ----- Values round-trip (55; review 2969) -----

# A jti kept to its first 255 bytes, as a VARCHAR(255) would.
mutant jti-255 grants.rs \
    's#let key = AssertionDigest::of(client, jti);#let key = AssertionDigest::of(client, jti.get(..255).unwrap_or(jti));#' \
    grant_store_contract

# An assertion's exp kept to whole seconds.
mutant exp-whole-seconds grants.rs \
    '/fn use_assertion</,/fn charge_issuance</ s#slot\.insert(exp);#slot.insert(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(exp.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())));#' \
    grant_store_contract

# A code whose expiry plus the allowance is past what a SystemTime holds
# is forgotten at once, not kept until never.
mutant never-forgotten grants.rs \
    '/fn forget_dead(&mut self, now: SystemTime)/,/fn live_codes/ s#\.is_none_or(|end| end > now)#.is_some_and(|end| end > now)#' \
    grant_store_contract

# The same for a tombstone alone: a live code past what a SystemTime holds
# is kept, a taken one forgotten at once (review 2977, the Tests lens's).
mutant never-forgotten-tombstone grants.rs \
    '/fn forget_dead(&mut self, now: SystemTime)/,/fn live_codes/ s#\.is_none_or(|end| end > now)#.is_some_and(|end| end > now) || (matches!(slot, CodeSlot::Live(_)) \&\& slot.expires_at().checked_add(ASSERTION_KEPT_AFTER_EXP).is_none())#' \
    grant_store_contract

# A take and a refresh answer the scope sorted (review 2977, P3, the
# Tests lens's): records_come_back_as_stored now puts it unsorted.
mutant scope-sorted grants.rs \
    '/fn take_code</,/fn activate_grant</ s#code: rec,#code: CodeRecord { scope: { let mut s = rec.scope.clone(); s.sort(); s }, ..rec },#; /fn refresh</,/fn rotate_refresh</ s#scope: g\.scope\.clone(),#scope: { let mut s = g.scope.clone(); s.sort(); s },#' \
    grant_store_contract

# ----- The caps' edges (30, D47; review 2977, the Tests lens's) -----

# A take counts no grant cap per client.
mutant grant-cap-client-dropped grants.rs \
    '/fn take_code</,/fn activate_grant</ { /^ *|| by_client >= client_cap$/d; }' \
    grant_store_contract

# A take counts no grant cap per principal.
mutant grant-cap-principal-dropped grants.rs \
    '/fn take_code</,/fn activate_grant</ { /^ *if by_principal >= principal_cap$/{N; s#if by_principal >= principal_cap\n *|| by_client#if by_client#; }; }' \
    grant_store_contract

# A grant still counted at its live_until.
mutant dead-grant-counted-at-end grants.rs \
    '/fn is_live_at/ ,/^    }/ s#now < until)#now <= until)#' \
    grant_store_contract

# A grant freed two seconds before its live_until.
mutant dead-grant-freed-early grants.rs \
    '/fn is_live_at/ ,/^    }/ s#now < until)#now + std::time::Duration::from_secs(2) < until)#' \
    grant_store_contract

# A code still counted at its expires_at.
mutant dead-code-counted-at-end grants.rs \
    's#CodeSlot::Live(rec) if now < rec\.expires_at => Some(rec),#CodeSlot::Live(rec) if now <= rec.expires_at => Some(rec),#' \
    grant_store_contract

# ----- Revocations (45, 49, 51, D74; review 2969 and 2970) -----

# revoke_client skips the client's Pending grants (review 2969).
mutant rc-skips-pending grants.rs \
    '/fn revoke_client</,/fn revoke_token</ s#g\.state != GrantState::Revoked#g.state == GrantState::Active#' \
    grant_store_contract

# revoke_client answers its grant entries but leaves none on the list, so
# other instances keep accepting the grants' tokens (review 2970, M8).
mutant rc-no-list-entry grants.rs \
    '/fn revoke_client</,/fn revoke_token</ s#\.filter_map(|id| held\.revoke(id, now))#.filter_map(|id| { let e = held.revoke(id, now); if let Some(x) = \&e { held.revocations.retain(|(_, y)| y != x); } e })#' \
    grant_store_contract

# revoke_client revokes the client's grants, then forgets its codes after
# an await, so a take between the two makes a grant that activates
# (review 2970, P2-2, the Security lens's).
pmutant revoke-client-split grant_store_contract

# revoke_subject revokes the principal's grants, then forgets its codes
# and advances the generation after an await (review 2970, P2-2, the
# Tests lens's).
pmutant revoke-subject-split grant_store_contract

# revoke_subject revokes one of the principal's grants (review 2970, M5).
mutant rs-one-grant grants.rs \
    '/fn revoke_subject</,/fn revoke_client</ s#\.map(|(id, _)| id\.clone())#.map(|(id, _)| id.clone()).take(1)#' \
    grant_store_contract

# The same, judged on the memory store's run at a grant cap of two alone,
# where the cases that reach every grant went to not_run and it survived
# (review 2977, P3, the Security lens's).
mutant rs-one-grant-at-two grants.rs \
    '/fn revoke_subject</,/fn revoke_client</ s#\.map(|(id, _)| id\.clone())#.map(|(id, _)| id.clone()).take(1)#' \
    grant_store_contract:at_a_grant_cap_of_two

# revoke_subject leaves no grant entry on the list (review 2970, M6).
mutant rs-no-list-entry grants.rs \
    '/fn revoke_subject</,/fn revoke_client</ s#\.filter_map(|id| held\.revoke(id, now))#.filter_map(|id| { let e = held.revoke(id, now); held.revocations.retain(|(_, y)| !matches!(y, Revocation::Grant { .. })); e })#' \
    grant_store_contract

# revoke_subject lists its grant entries and answers none (review 2970, M7).
mutant rs-entries-dropped grants.rs \
    '/fn revoke_subject</,/fn revoke_client</ s#\.filter_map(|id| held\.revoke(id, now))#.filter_map(|id| { held.revoke(id, now); None })#' \
    grant_store_contract

# ----- The restart case (52; src/grants/contract/restart.rs) -----

# The check of the lowest code cap after the restart, jack's, deleted: it
# was pinned by nothing (review 2977, P3, the Safety lens's), and is now
# by Unkept::PrincipalCodeCap.
pmutant restart-jack-unchecked grant_store_contract_restart

restore
echo "KILLED $killed, SURVIVED $survived, OTHER $other"
if [ "$baseline" = pass ] && [ "$survived" -eq 0 ] && [ "$other" -eq 0 ]; then
    exit 0
fi
exit 1
