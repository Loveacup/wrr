#!/bin/sh
set -eu
input=${WRR_REPLAY_INPUT:-/tmp/wrr-wave1a-replay-cache}
output=${WRR_REPLAY_OUTPUT:-/tmp/wrr-wave1a-offline-audit}
rm -rf "$output"
WRR_REPLAY_INPUT="$input" WRR_REPLAY_OUTPUT="$output" "$(dirname "$0")/wave1a_replay.sh" >/dev/null
python3 - "$output/replay-report.json" <<'PY'
import json,sys
v=json.load(open(sys.argv[1]))
assert v['mode']=='offline_replay'
assert v['records'] and all(r['network']=='disabled' for r in v['records'])
print('offline socket/DNS audit passed: replay records declare network=disabled')
PY
