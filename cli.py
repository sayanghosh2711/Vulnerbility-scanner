"""cxsast command line."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.rules import load_rules
from engine.scanner import scan

from . import __version__
from .html_report import to_html
from .report import ORDER, to_markdown, to_sarif


def build_parser():
    ap = argparse.ArgumentParser(prog="cxsast", description="cxsast-lite: taint-based SAST for Python and JS/TS "
                                 "with optional local-LLM triage")
    ap.add_argument("--version", action="version", version=f"cxsast-lite {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="+")
    s.add_argument("--format", choices=["sarif", "markdown", "json", "html"], default="sarif",
                   help="format for --output (default sarif)")
    s.add_argument("-o", "--output", help="write --format output here (default: stdout)")
    s.add_argument("--sarif", help="also write SARIF to this file")
    s.add_argument("--markdown", help="also write a Markdown report to this file")
    s.add_argument("--html", help="also write an interactive HTML report (one file, opens in any browser)")
    tri = s.add_mutually_exclusive_group()
    tri.add_argument("--mock-llm", action="store_true", help="deterministic mock triage (keeps every finding)")
    tri.add_argument("--no-triage", action="store_true", help="skip LLM triage")
    s.add_argument("--llm-url", default="http://localhost:11434", help="Ollama base URL")
    s.add_argument("--llm-model", help="Ollama model tag (default: first gemma4 tag served)")
    s.add_argument("--triage-mode", choices=["advisory", "suppress"], default="advisory",
                   help="advisory (default): record verdicts only; suppress: mark likely false positives suppressed")
    s.add_argument("--triage-log", help="write every triage prompt, reply and verdict to this JSONL file")
    s.add_argument("--allow-partial", action="store_true",
                   help="do not fail when JS/TS files are skipped because Node.js or TypeScript is missing")
    s.add_argument("--triage-threshold", type=float, default=0.85,
                   help="minimum model confidence to suppress a finding (critical findings need 0.95)")
    s.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
                   help="exit 1 if an unsuppressed finding at or above this severity remains")
    s.add_argument("--changed-files", help="file listing changed paths (one per line); report only those")
    s.add_argument("--exclude", action="append", default=[], help="glob to exclude (repeatable)")
    s.add_argument("--include-tests", action="store_true",
                   help="also scan test code (test/ and tests/ folders, *.spec.ts, *.test.js, test_*.py, ...)")
    s.add_argument("--rules", help="directory of .cxql rule files")
    s.add_argument("-v", "--verbose", action="store_true")
    d = sub.add_parser("doctor", help="check that Python, Node.js, TypeScript and Ollama are usable")
    d.add_argument("--llm-url", default="http://localhost:11434")
    return ap


def doctor(args):
    import platform
    from engine.scanner import js_frontend_status
    ok_all = True
    print(f"[ok]   python {platform.python_version()} ({sys.executable})")
    ok, detail = js_frontend_status()
    ok_all &= ok
    print(f"[{'ok' if ok else 'FAIL'}]{'   ' if ok else ' '}JS/TS front end: {detail}")
    rules = load_rules()
    print(f"[ok]   {len(rules.rules)} rules loaded from {', '.join(rules.files)}")
    try:
        import urllib.request
        from llm_bridge.client import BLOCKED_FAMILIES
        with urllib.request.urlopen(args.llm_url.rstrip("/") + "/api/tags", timeout=5) as r:
            tags = [m["name"] for m in json.loads(r.read().decode()).get("models", [])]
        gemma = [t for t in tags if t.split("/")[-1].lower().startswith("gemma4") and not BLOCKED_FAMILIES.search(t)]
        print(f"[{'ok' if gemma else 'info'}]{'   ' if gemma else ' '}Ollama at {args.llm_url}: "
              + (f"gemma4 tags {gemma}" if gemma else f"no gemma4 tag (served: {tags or 'none'}); run `ollama pull gemma4`"))
    except Exception as exc:  # noqa: BLE001
        print(f"[info] Ollama not reachable at {args.llm_url} ({type(exc).__name__}); only needed for live triage")
    return 0 if ok_all else 1


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd == "doctor":
        return doctor(args)
    err = lambda m: print(f"cxsast: {m}", file=sys.stderr)  # noqa: E731
    rules = load_rules(args.rules)
    findings, stats = scan(args.paths, rules=rules, excludes=args.exclude, include_tests=args.include_tests)
    if args.changed_files:
        changed = {l.strip().replace("\\", "/") for l in Path(args.changed_files).read_text().splitlines() if l.strip()}
        findings = [f for f in findings if any(f["uri"].endswith(c) or c.endswith(f["uri"]) for c in changed)]
    if not args.no_triage:
        from llm_bridge.client import MockClient, ModelPolicyError, OllamaClient
        from llm_bridge.triage import triage
        client = None
        if args.mock_llm:
            client = MockClient()
        else:
            try:
                client = OllamaClient(args.llm_url, args.llm_model)
            except ModelPolicyError as exc:
                err(str(exc))
                return 2
            except OSError as exc:
                err(f"Ollama not reachable at {args.llm_url} ({exc}); findings kept untriaged. "
                    f"Use --mock-llm or --no-triage to silence this.")
        if client is not None:
            stats["triage"] = triage(findings, client, args.triage_threshold, log=err if args.verbose else None,
                                     mode=args.triage_mode, audit_path=args.triage_log)
            if getattr(client, "quantization", None):
                stats["triage"]["quantization"] = client.quantization
    outputs = {"sarif": lambda: json.dumps(to_sarif(findings, rules, stats), indent=2),
               "markdown": lambda: to_markdown(findings, stats),
               "json": lambda: json.dumps({"stats": stats, "findings": findings}, indent=2, default=str),
               "html": lambda: to_html(findings, stats)}
    text = outputs[args.format]()
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    for fmt, dest in (("sarif", args.sarif), ("markdown", args.markdown), ("html", args.html)):
        if dest:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_text(outputs[fmt](), encoding="utf-8")
    active = [f for f in findings if not (f.get("triage") or {}).get("suppressed")]
    sup = len(findings) - len(active)
    skipped_note = (f"; skipped {stats['test_paths_skipped']} test files/folders (use --include-tests to scan them)"
                    if stats.get("test_paths_skipped") else "")
    err(f"{stats['files']} files, {len(findings)} findings ({sup} suppressed by triage) in {stats['seconds']} s"
        f"{skipped_note}")
    if stats.get("js_skipped") and not args.allow_partial:
        err(f"error: {stats['js_skipped']} JS/TS files were not analysed (Node.js or TypeScript missing). "
            f"Install them (npm install -g typescript) or pass --allow-partial.")
        return 2
    if args.fail_on != "none" and any(ORDER[f["severity"]] <= ORDER[args.fail_on] for f in active):
        return 1
    return 0
