# cxsast-lite benchmark workspace

Drop this folder into the repo root as `benchmarks/` and add `benchmarks/` to `.gitignore`.

| Path | What it is |
|---|---|
| `py-target/` | Flask + FastAPI + LangChain-style app, 16 files, vulpy/DVWA-style flaws |
| `js-target/` | Express/Sequelize/Angular TypeScript app, 19 files, Juice-Shop-style flaws |
| `ground_truth.json` | 56 vulnerable sinks and 36 safe look-alikes, each with file, line, CWE, class and language-feature tags |
| `_annotated/` | The same sources with the answer key as trailing comments. Never scan this folder. |
| `build_targets.py` | Regenerates the clean targets and `ground_truth.json` from `_annotated/` |
| `score.py` | Scores SARIF against the ground truth; `compare` prints the progression table |
| `run_bench.sh` | Mock-LLM run, then live Gemma 4 run if Ollama serves a `gemma4` tag |

## Run

    benchmarks/run_bench.sh iter0        # baseline
    # ...patch engine/rules/prompts...
    benchmarks/run_bench.sh iter1
    benchmarks/run_bench.sh iter2 && pytest tests/test_engine.py
    python3 benchmarks/score.py compare benchmarks/results/iter{0,1,2}-live.json

The flags under `EDIT ME` in `run_bench.sh` match the cxsast-lite CLI.

## Triage model policy

The live run uses the first `gemma4` tag Ollama serves (Gemma is Google's model).
`TRIAGE_MODEL=<tag>` selects another model. Tags from Chinese-origin families (Qwen,
DeepSeek, Yi, GLM, Baichuan, InternLM, MiniCPM, Kimi, Hunyuan, ERNIE, Doubao) are
refused and the live run is skipped; there is no silent fallback to another model.

## How scoring works

- A finding matches an entry when it is in the same file, within one line, and in
  the same CWE family. Cross-file sinks also accept the call site.
- `[CRITICAL]` = a vulnerable entry missing from the final output, with the cause
  split into "not raised by rules/taint" and "dropped by triage".
- `[MAJOR]` = a finding on a labelled safe pattern (parameterised query, ORM
  expression, autoescaped template, `defusedxml`, Pydantic-validated field, ...).
- `[REVIEW]` = a finding on an unlabelled line. Counted as FP until someone reviews
  it; either add it to `_annotated/` or pass `--unlabelled ignore`.
- Triage filter rate needs pre-triage findings. Either pass `--raw <pre-triage.sarif>`
  or have the tool keep filtered results in the SARIF with a `suppressions` entry.
- `recall_by_tag` in each result JSON attributes misses to language features
  (`async`, `cross-file`, `destructuring`, `orm-builder`, `template-literal`,
  `llm-output`, ...), which is the input to the Iteration 1 FN audit.
- `--scope taint,config` drops the four access-control entries, which need
  authorisation reasoning rather than taint tracking.

## Limits

- These are fixtures modelled on vulpy and Juice Shop, not the upstream repos, so
  results are not "Juice Shop recall". To score real clones, add entries for their
  known-vulnerable lines to `ground_truth.json`.
- File names, identifiers and comments are neutral (no `vuln`/`safe` hints) so the
  triage model has to judge the code, not the naming.
