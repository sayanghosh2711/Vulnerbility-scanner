"""File discovery and per-root analysis."""
from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .ir import Module
from .py_frontend import parse_python
from .rules import RuleSet, load_rules
from .taint import Project

PY_EXT = {".py"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
DEFAULT_EXCLUDES = ["node_modules", ".git", "dist", "build", "coverage", "__pycache__", ".venv", "venv",
                    ".tox", ".mypy_cache", "*.min.js", "*.d.ts", "*.bundle.js"]
JS_FRONTEND = Path(__file__).resolve().parent / "js_frontend.js"


def js_frontend_status():
    """(ok, detail) - whether Node.js and the TypeScript compiler are usable."""
    node = shutil.which("node")
    if not node:
        return False, "node not found on PATH (install Node.js 18+ from nodejs.org, then open a new terminal)"
    try:
        proc = subprocess.run([node, str(JS_FRONTEND), "--version"], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"could not run node: {exc}"
    if proc.returncode != 0:
        return False, (proc.stderr.strip() or f"front end exited with code {proc.returncode}")[:600]
    info = json.loads(proc.stdout)
    return True, f"node {info['node']}, typescript {info['typescript']} ({node})"


def discover(root: Path, excludes):
    py, js = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not any(fnmatch.fnmatch(d, x) for x in excludes)]
        for name in filenames:
            if any(fnmatch.fnmatch(name, x) for x in excludes):
                continue
            rel = Path(dirpath, name).relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, x) for x in excludes):
                continue
            ext = Path(name).suffix
            if ext in PY_EXT:
                py.append(rel)
            elif ext in JS_EXT:
                js.append(rel)
    return sorted(py), sorted(js)


def parse_js(root: Path, files, warn):
    """Returns (modules, front_end_ok). front_end_ok is False when no JS/TS file could be analysed at all."""
    if not files:
        return [], True
    node = shutil.which("node")
    if not node:
        warn(f"node not found on PATH; skipped {len(files)} JS/TS files")
        return [], False
    proc = subprocess.run([node, str(JS_FRONTEND)], input=json.dumps({"root": str(root), "files": files}),
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if proc.returncode != 0:
        warn(f"JS/TS front end failed ({proc.returncode}): {proc.stderr.strip()[:300]}")
        return [], False
    mods = []
    for d in json.loads(proc.stdout):
        if "error" in d:
            warn(f"could not parse {d['path']}: {d['error'].splitlines()[0][:200]}")
        else:
            mods.append(Module.from_json(d))
    return mods, True


def scan(paths, rules: RuleSet | None = None, excludes=None, warn=None):
    """Scan each path (directory or file). Returns (findings, stats)."""
    rules = rules or load_rules()
    excludes = list(DEFAULT_EXCLUDES) + list(excludes or [])
    warn = warn or (lambda msg: print(f"cxsast: warning: {msg}", file=sys.stderr))
    findings, stats = [], {"files": 0, "python_files": 0, "js_files": 0, "parse_errors": 0, "js_skipped": 0,
                           "seconds": 0.0}
    started = time.perf_counter()
    for raw in paths:
        root = Path(raw).resolve()
        single = None
        if root.is_file():
            single, root = root.name, root.parent
        py, js = discover(root, excludes)
        if single:
            py, js = [f for f in py if f == single], [f for f in js if f == single]
        mods = []
        for rel in py:
            try:
                mods.append(parse_python(root / rel, rel))
            except SyntaxError as exc:
                stats["parse_errors"] += 1
                warn(f"could not parse {rel}: {exc.msg} (line {exc.lineno})")
        js_mods, js_ok = parse_js(root, js, warn)
        if js_ok:
            stats["parse_errors"] += len(js) - len(js_mods)
        else:
            stats["js_skipped"] += len(js)
        stats["python_files"] += len(py)
        stats["js_files"] += len(js_mods)
        stats["files"] += len(py) + len(js_mods)
        try:
            prefix = root.relative_to(Path.cwd()).as_posix()
        except ValueError:
            prefix = root.as_posix()
        for lang_mods in ([m for m in mods], js_mods):
            if not lang_mods:
                continue
            project = Project(lang_mods, rules, root=root)
            for f in project.run():
                f["uri"] = f"{prefix}/{f['file']}" if prefix not in ("", ".") else f["file"]
                for step in f["path"]:
                    step["uri"] = f"{prefix}/{step['file']}" if prefix not in ("", ".") else step["file"]
                findings.append(f)
    stats["seconds"] = round(time.perf_counter() - started, 3)
    stats["raw_findings"] = len(findings)
    return findings, stats
