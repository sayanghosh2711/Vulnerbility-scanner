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
from .cpp_frontend import parse_cpp
from .py_frontend import parse_python
from . import suppress
from .rules import RuleSet, load_rules
from .taint import Project

PY_EXT = {".py"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
JAVA_EXT = {".java"}
CPP_EXT = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".ino"}
LANG_OF_EXT = {**{e: "python" for e in PY_EXT}, **{e: "js" for e in JS_EXT}, **{e: "java" for e in JAVA_EXT},
               **{e: "cpp" for e in CPP_EXT}}
JAVA_FRONTEND = Path(__file__).resolve().parent / "JavaFrontend.java"
DEFAULT_EXCLUDES = ["node_modules", ".git", "dist", "build", "coverage", "__pycache__", ".venv", "venv",
                    ".tox", ".mypy_cache", "*.min.js", "*.d.ts", "*.bundle.js"]
JS_FRONTEND = Path(__file__).resolve().parent / "js_frontend.js"
# Test code is skipped by default: fake secrets and deliberately unsafe fixtures are normal there.
TEST_DIRS = {"test", "tests", "__tests__", "__mocks__", "spec", "specs", "e2e", "cypress", "testing", "fixtures"}
TEST_FILES = ["*.spec.ts", "*.spec.tsx", "*.spec.js", "*.spec.jsx", "*.test.ts", "*.test.tsx", "*.test.js",
              "*.test.jsx", "*.e2e.ts", "test_*.py", "*_test.py", "conftest.py", "*Test.java", "*Tests.java",
              "*IT.java", "*_test.c", "*_test.cc", "*_test.cpp", "*_unittest.cc", "*_unittest.cpp", "test_*.c",
              "test_*.cpp", "*Test.cpp"]


def _java():
    java = shutil.which("java")
    if java:
        return java
    home = os.environ.get("JAVA_HOME")
    if home:
        for cand in (Path(home, "bin", "java"), Path(home, "bin", "java.exe")):
            if cand.exists():
                return str(cand)
    return None


def java_frontend_status():
    """(ok, detail) - whether a JDK with the compiler module is available."""
    java = _java()
    if not java:
        return False, "java not found on PATH (install a JDK 11+ such as Eclipse Temurin, then open a new terminal)"
    try:
        proc = subprocess.run([java, str(JAVA_FRONTEND), "--version"], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"could not run java: {exc}"
    if proc.returncode != 0:
        msg = "\n".join(l for l in proc.stderr.splitlines() if "JAVA_TOOL_OPTIONS" not in l).strip()
        return False, (msg or f"front end exited with code {proc.returncode}")[:600]
    return True, f"java {json.loads(proc.stdout)['java']} ({java})"


def parse_java(root: Path, files, warn):
    if not files:
        return [], True
    java = _java()
    if not java:
        warn(f"java not found on PATH; skipped {len(files)} Java files")
        return [], False
    proc = subprocess.run([java, "-Xss8m", str(JAVA_FRONTEND), str(root)], input="\n".join(files), capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=1800)
    if proc.returncode != 0:
        msg = "\n".join(l for l in proc.stderr.splitlines() if "JAVA_TOOL_OPTIONS" not in l).strip()
        warn(f"Java front end failed ({proc.returncode}): {msg[:400]}")
        return [], False
    mods = []
    for d in json.loads(proc.stdout):
        if "error" in d:
            warn(f"could not parse {d['path']}: {d['error'][:200]}")
        else:
            mods.append(Module.from_json(d))
    return mods, True


def parse_cpp_files(root: Path, files, warn):
    mods = []
    for rel in files:
        try:
            mods.append(parse_cpp(root / rel, rel))
        except Exception as exc:  # noqa: BLE001 - the parser is tolerant; anything left is a bug to report
            warn(f"could not parse {rel}: {type(exc).__name__}: {exc}"[:240])
    return mods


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


def discover(root: Path, excludes, include_tests=False, skipped=None):
    """{language: [relative paths]} for every supported source file under root."""
    found = {"python": [], "js": [], "java": [], "cpp": []}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not any(fnmatch.fnmatch(d, x) for x in excludes)]
        if not include_tests:
            dropped = [d for d in dirnames if d.lower() in TEST_DIRS]
            dirnames[:] = [d for d in dirnames if d.lower() not in TEST_DIRS]
            if skipped is not None:
                skipped.extend(Path(dirpath, d).relative_to(root).as_posix() + "/" for d in dropped)
        for name in filenames:
            if any(fnmatch.fnmatch(name, x) for x in excludes):
                continue
            if not include_tests and any(fnmatch.fnmatch(name, x) for x in TEST_FILES):
                if skipped is not None:
                    skipped.append(Path(dirpath, name).relative_to(root).as_posix())
                continue
            rel = Path(dirpath, name).relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, x) for x in excludes):
                continue
            lang = LANG_OF_EXT.get(Path(name).suffix.lower())
            if lang:
                found[lang].append(rel)
    return {k: sorted(v) for k, v in found.items()}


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


def scan(paths, rules: RuleSet | None = None, excludes=None, warn=None, include_tests=False, inline_ignore=True):
    """Scan each path (directory or file). Returns (findings, stats)."""
    rules = rules or load_rules()
    excludes = list(DEFAULT_EXCLUDES) + list(excludes or [])
    warn = warn or (lambda msg: print(f"cxsast: warning: {msg}", file=sys.stderr))
    findings, stats = [], {"files": 0, "python_files": 0, "js_files": 0, "java_files": 0, "cpp_files": 0,
                           "parse_errors": 0, "js_skipped": 0, "java_skipped": 0, "test_paths_skipped": 0,
                           "seconds": 0.0}
    started = time.perf_counter()
    for raw in paths:
        root = Path(raw).resolve()
        single = None
        if root.is_file():
            single, root = root.name, root.parent
        skipped = []
        files = discover(root, excludes, include_tests=include_tests or bool(single), skipped=skipped)
        stats["test_paths_skipped"] += len(skipped)
        if single:
            files = {k: [f for f in v if f == single] for k, v in files.items()}
        py, js = files["python"], files["js"]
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
        java_mods, java_ok = parse_java(root, files["java"], warn)
        if java_ok:
            stats["parse_errors"] += len(files["java"]) - len(java_mods)
        else:
            stats["java_skipped"] += len(files["java"])
        cpp_mods = parse_cpp_files(root, files["cpp"], warn)
        stats["parse_errors"] += len(files["cpp"]) - len(cpp_mods)
        stats["python_files"] += len(mods)
        stats["js_files"] += len(js_mods)
        stats["java_files"] += len(java_mods)
        stats["cpp_files"] += len(cpp_mods)
        stats["files"] += len(mods) + len(js_mods) + len(java_mods) + len(cpp_mods)
        try:
            prefix = root.relative_to(Path.cwd()).as_posix()
        except ValueError:
            prefix = root.as_posix()
        for lang_mods in (mods, js_mods, java_mods, cpp_mods):
            if not lang_mods:
                continue
            project = Project(lang_mods, rules, root=root)
            found = project.run()
            suppress.apply(found, {m.path: m for m in lang_mods}, rules, inline=inline_ignore, stats=stats)
            for f in found:
                f["uri"] = f"{prefix}/{f['file']}" if prefix not in ("", ".") else f["file"]
                for step in f["path"]:
                    step["uri"] = f"{prefix}/{step['file']}" if prefix not in ("", ".") else step["file"]
                findings.append(f)
    stats["seconds"] = round(time.perf_counter() - started, 3)
    stats["raw_findings"] = len(findings)
    return findings, stats
