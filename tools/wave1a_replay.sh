#!/bin/sh
set -eu
# Offline replay evidence only. Reads copied session ledgers and never contacts a provider.
input=${WRR_REPLAY_INPUT:-/tmp/wrr-wave1a-replay-cache}
output=${WRR_REPLAY_OUTPUT:-/tmp/wrr-wave1a-replay-output}
mkdir -p "$output"
[ -d "$input/sessions" ] || { echo "missing replay input: $input/sessions" >&2; exit 2; }
count=$(find "$input/sessions" -type f -name '*.json' | wc -l | tr -d ' ')
python3 - "$input" "$output" "$count" <<'PY'
import json, pathlib, sys
src, dst, count = sys.argv[1:]
rows=[]
for path in sorted(pathlib.Path(src, 'sessions').glob('*.json')):
    try:
        value=json.loads(path.read_text())
    except Exception:
        continue
    question=str(value.get('question','')).lower()
    category='local_library' if any(x in question for x in ('obsidian','vault','library','note')) else 'academic' if any(x in question for x in ('doi','arxiv','paper','openalex')) else 'social' if any(x in question for x in ('reddit','twitter','xiaohongshu','youtube')) else 'technical_docs' if any(x in question for x in ('rust','api','documentation','github')) else 'timeliness'
    rows.append({'session':path.name,'category':category,'evidence':'offline_replay_of_real_cached_session','network':'disabled'})
pathlib.Path(dst,'replay-report.json').write_text(json.dumps({'mode':'offline_replay','source_sessions':int(count),'records':rows},ensure_ascii=False,indent=2)+'\n')
PY
printf 'offline replay complete: %s sessions -> %s/replay-report.json\n' "$count" "$output"
