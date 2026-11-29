# cxsast-lite

Taint-based SAST for Python and JS/TS, with optional triage by a local Gemma 4 model through Ollama.

## Install

Requirements: Python 3.10+, Node.js 18+ and TypeScript 5.x or 6.x (for JS/TS files).
TypeScript 7 (the native Go port) lacks the JS compiler API and is not supported.

    pip install -e .     # editable install; rules are read from ./rules
    npm install          # installs a compatible TypeScript from package.json into ./node_modules
    cxsast doctor        # checks Python, Node.js, TypeScript and Ollama

Windows PowerShell works the same way (`pip install -e .` in the repo folder).

## Scan

    cxsast scan src/ --mock-llm --sarif cxsast.sarif --html report.html   # open report.html in a browser
    cxsast scan src/ --llm-model gemma4:<tag> --sarif cxsast.sarif     # live triage via Ollama
    cxsast scan src/ --no-triage --fail-on high                         # deterministic CI gate

Key flags: `--format sarif|markdown|json|html` with `-o FILE`, `--sarif FILE`, `--markdown FILE`, `--html FILE`,
`--mock-llm`, `--no-triage`, `--llm-url` (default http://localhost:11434), `--llm-model`,
`--triage-mode advisory|suppress`, `--triage-log FILE`, `--triage-threshold` (default 0.85;
critical findings need 0.95), `--fail-on`, `--changed-files`, `--allow-partial`, `--exclude GLOB`,
`--rules DIR`.

Triage defaults to **advisory**: it records a verdict on each finding (and `would_suppress`)
but hides nothing. With `--triage-mode suppress`, likely false positives get a SARIF
`suppressions` entry and move to a collapsed section of the Markdown report; they are never
deleted. Errors and unparseable replies keep the finding. `--triage-log` writes every prompt,
reply and verdict to JSONL for auditing. Tags from Chinese-origin model families are refused.

If JS/TS files are present but Node.js or TypeScript is missing, the scan exits with code 2
unless `--allow-partial` is given.

## Coverage

Python: Flask, FastAPI (typed params, Pydantic fields), Django (request.GET/POST, raw SQL,
mark_safe, HttpResponse, redirects), SQLAlchemy, LangChain (system-prompt injection, LLM output,
tool arguments). JS/TS: Express, Fastify, Sequelize, MongoDB, Angular, child_process, vm,
libxmljs. Jinja2, EJS, Pug and Handlebars templates are checked for unescaped output
(`|safe`, `autoescape false`, `<%-`, `!{}`, `{{{ }}}`). Values stored on `self.x` / `this.x`
are tracked across methods and through constructors.

## Layout

| Path | Purpose |
|---|---|
| `engine/py_frontend.py`, `engine/js_frontend.js` | Python `ast` / TypeScript compiler to a shared IR (`engine/ir.py`) |
| `engine/taint.py` | Taint tracking with function summaries (cross-file), guards, typed receivers |
| `engine/logic.py` | Authorization checks (missing auth on DELETE routes, IDOR) |
| `engine/predicates.py` | `when=` conditions for sinks (shell=True, unsafe XML parsers, ...) |
| `rules/*.cxql` | Sources, sanitizers, types and rules |
| `llm_bridge/` | Triage prompts, Ollama/mock clients, suppression policy |
| `cxsast/` | CLI, SARIF and Markdown output |
| `tests/test_engine.py` | Unit tests (`pytest tests/test_engine.py`) |
| `benchmarks/` | Benchmark targets, ground truth, scorer, results for iterations 0-2 |

## Benchmark

    benchmarks/run_bench.sh iter2        # Git Bash or WSL on Windows
    python benchmarks/score.py compare benchmarks/results/iter{0,1,2}-mock.json

### Real Juice Shop (recall against the project's own vulnerable-line markers)

    git clone --depth 1 https://github.com/juice-shop/juice-shop benchmarks/juice-shop
    python benchmarks/import_juiceshop_gt.py benchmarks/juice-shop -o benchmarks/ground_truth_juiceshop.json
    cxsast scan benchmarks/juice-shop --no-triage -o benchmarks/results/juice-shop.sarif
    python benchmarks/score.py score --gt benchmarks/ground_truth_juiceshop.json \
        --sarif benchmarks/results/juice-shop.sarif --scope taint,config,logic --label juice-shop

Juice Shop does not mark safe code, so findings outside the markers print as `[REVIEW]`;
judge precision by reviewing a sample of them.
