#!/usr/bin/env bash
# Run the C++ self-tests that report pass or fail, and fail on anything else.
# The test binary exits 0 whatever a test finds, so each one is judged by what
# it prints: no failure marker anywhere, and its own success line present.
#
# usage: scripts/ci-cpp-tests.sh <path to the Onion-PIR binary>
set -euo pipefail

BIN=${1:?usage: ci-cpp-tests.sh <path to the Onion-PIR binary>}
failed=0

# name, then the fixed text of the line that reports success. A line
# "Passed A/B ..." also needs A = B.
run() {
    local name=$1 want=$2 out line
    if ! out=$("$BIN" --test "$name" --experiments 1 --warmup 0 2>&1); then
        printf 'FAIL %s: the test binary exited with an error\n' "$name"
        tail -n 20 <<<"$out"
        failed=1
        return
    fi
    out=$(sed 's/\x1b\[[0-9;]*m//g' <<<"$out")
    line=$(grep -F -- "$want" <<<"$out" | tail -n 1 || true)
    if [[ -z "$line" ]] || grep -qE 'WRONG|Failure!|FAIL' <<<"$out"; then
        printf 'FAIL %s\n' "$name"
        tail -n 30 <<<"$out"
        failed=1
        return
    fi
    if [[ "$line" =~ Passed\ ([0-9]+)/([0-9]+) ]] && [[ "${BASH_REMATCH[1]}" != "${BASH_REMATCH[2]}" ]]; then
        printf 'FAIL %s: %s\n' "$name" "$line"
        failed=1
        return
    fi
    printf 'ok   %s: %s\n' "$name" "$line"
}

run wire         'Passed '
run shared_store 'Passed '
run mat_mat_32   'Success!'
run fst_dim      'Correctness check: PASS'
run db_shape     'calculate_db_shape unit checks: PASS'
run hexl_ntt     'Passed '
run utils_arith  'Passed '
run secure_rng   'RFC 8439 vector, block continuity and exhaustion: PASS'

exit "$failed"
