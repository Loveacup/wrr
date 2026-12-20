#!/bin/sh
set -eu
# Deterministic offline regression runner. No network endpoints are configured or contacted.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
output=$(cargo test --test wave2_query_regression 2>&1)
printf '%s\n' "$output"
passed=$(printf '%s\n' "$output" | sed -n 's/.*test result: ok\. \([0-9][0-9]*\) passed.*/\1/p' | tail -1)
passed=${passed:-0}
printf '{"suite":"wave2_query_regression","passed":%s,"network":"disabled"}\n' "$passed"
