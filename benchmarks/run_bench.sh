#!/usr/bin/env bash
# Usage: benchmarks/run_bench.sh <label>      e.g. iter0, iter1, iter2
# Runs cxsast over both targets with --mock-llm, then with live Gemma 4 if a
# gemma4 tag is served by local Ollama, and scores each run.
set -euo pipefail
cd "$(dirname "$0")"
LABEL=${1:?label required, e.g. iter0}
mkdir -p results

# ---- EDIT ME: I wrote these without seeing the cxsast CLI. Check `cxsast scan --help`.
CXSAST=${CXSAST:-cxsast scan}
scan() {            # scan <target-dir> <out.sarif> [extra flags...]
  local target=$1 out=$2; shift 2
  local log=()
  case " $* " in *" --llm-model "*) log=(--triage-log "${out%.sarif}-triage.jsonl");; esac
  $CXSAST "$target" --format sarif --output "$out" "${log[@]}" "$@"
}
MOCK_FLAGS=${MOCK_FLAGS:---mock-llm}
live_flags() { echo "--llm-url http://localhost:11434 --llm-model $1 --triage-mode suppress"; }
# -------------------------------------------------------------------------------

now() { python3 -c 'import time; print(time.time())'; }

run() {             # run <mode> <model-or-empty> <flags...>
  local mode=$1 model=$2; shift 2
  local start; start=$(now)
  for t in py-target js-target; do scan "$t" "results/$LABEL-$mode-$t.sarif" "$@"; done
  local secs; secs=$(python3 -c "print(round($(now) - $start, 2))")
  python3 score.py score --sarif "results/$LABEL-$mode-py-target.sarif" "results/$LABEL-$mode-js-target.sarif" \
    --label "$LABEL ($mode)" --scan-seconds "$secs" ${model:+--model "$model"} --out "results/$LABEL-$mode.json"
}

# shellcheck disable=SC2086
run mock "" $MOCK_FLAGS

# Model policy: Gemma 4 (Google) by default. TRIAGE_MODEL=<tag> overrides it, but
# tags from Chinese-origin model families are refused, never used as a fallback.
BLOCKED='qwen|qwq|deepseek|glm|baichuan|internlm|minicpm|kimi|moonshot|hunyuan|ernie|doubao|codegeex|(^|/)yi([:-]|$)'
MODEL=$(curl -fsS -m 3 http://localhost:11434/api/tags 2>/dev/null | WANT="${TRIAGE_MODEL:-}" python3 -c '
import json, os, sys
try:
    models = json.load(sys.stdin).get("models", [])
except Exception:
    models = []
want = os.environ["WANT"].lower()
for m in models:
    name = m["name"].lower()
    if (want and name == want) or (not want and name.split("/")[-1].startswith("gemma4")):
        print(m["name"] + "@" + m.get("details", {}).get("quantization_level", "unknown-quant")); break
' || true)
if [ -n "$MODEL" ] && printf '%s' "${MODEL%@*}" | grep -qiE "$BLOCKED"; then
  echo "Refusing triage model ${MODEL%@*}: blocked model family. Live run skipped." >&2
  MODEL=""
fi

if [ -n "$MODEL" ]; then
  echo "Live triage model: $MODEL"
  # shellcheck disable=SC2046
  run live "$MODEL" $(live_flags "${MODEL%@*}")
else
  echo "No permitted triage model served at localhost:11434 - live run skipped (not scored as zero)."
fi
