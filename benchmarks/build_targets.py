#!/usr/bin/env python3
"""Build clean scan targets + ground_truth.json from the annotated sources.

Annotated sources live in _annotated/ and carry trailing markers on sink lines:

    <code>  # GT:<ID>|<vuln|safe>|<CWE-n>|<class-or-safe-pattern>|<tag,tag>
    <code>  # GTALT:<ID>        (extra acceptable report site, e.g. the call
                                 site of a cross-file sink)

The markers are stripped from the copies written to py-target/ and js-target/
so that neither the rules nor the LLM triage step can read the answer key.
Stripping only removes a trailing comment, so line numbers are unchanged.
"""
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "_annotated"
MARK = re.compile(r"\s*(?:#|//)\s*(GT|GTALT):(.*)$")
CATEGORY = {
    "SQLI": "SQL injection", "NOSQL": "NoSQL injection", "XSS": "XSS",
    "CMDI": "Command injection", "CODE": "Code injection / SSTI",
    "SSRF": "SSRF", "XXE": "XXE", "PATH": "Path traversal",
    "DESER": "Insecure deserialization", "AUTH": "Broken authentication",
    "AC": "Broken access control", "LLM": "LLM prompt / tool sink",
}


def main():
    entries, alts, errors = {}, [], []
    for target in sorted(p for p in SRC.iterdir() if p.is_dir()):
        out_root = HERE / target.name
        if out_root.exists():
            shutil.rmtree(out_root)
        for src in sorted(target.rglob("*")):
            if src.is_dir():
                continue
            rel = src.relative_to(SRC).as_posix()
            dst = HERE / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            clean = []
            for lineno, line in enumerate(src.read_text().split("\n"), 1):
                m = MARK.search(line)
                if not m:
                    clean.append(line)
                    continue
                clean.append(line[: m.start()])
                kind, body = m.group(1), m.group(2).strip()
                if kind == "GTALT":
                    alts.append((body, rel, lineno))
                    continue
                parts = [p.strip() for p in body.split("|")]
                if len(parts) != 5 or parts[1] not in ("vuln", "safe"):
                    errors.append(f"{rel}:{lineno}: malformed marker {body!r}")
                    continue
                gid, label, cwe, klass, tags = parts
                if gid in entries:
                    errors.append(f"{rel}:{lineno}: duplicate id {gid}")
                lang, cat = gid.split("-")[0], gid.split("-")[1]
                entries[gid] = {
                    "id": gid, "label": label, "cwe": cwe,
                    "language": {"PY": "python", "JS": "js/ts"}[lang],
                    "category": CATEGORY[cat],
                    ("class" if label == "vuln" else "safe_pattern"): klass,
                    "tags": [t for t in tags.split(",") if t],
                    "file": rel, "line": lineno, "alt_sites": [],
                }
            dst.write_text("\n".join(clean))
    for gid, rel, lineno in alts:
        if gid not in entries:
            errors.append(f"{rel}:{lineno}: GTALT for unknown id {gid}")
        else:
            entries[gid]["alt_sites"].append({"file": rel, "line": lineno})
    seen = {}
    for e in entries.values():
        key = (e["file"], e["line"])
        if key in seen:
            errors.append(f"{e['file']}:{e['line']}: {e['id']} shares a line with {seen[key]}")
        seen[key] = e["id"]
    if errors:
        sys.exit("\n".join(errors))
    for path in HERE.glob("*-target/**/*"):
        if path.is_file() and "GT:" in path.read_text():
            sys.exit(f"marker leaked into clean target: {path}")
    ordered = sorted(entries.values(), key=lambda e: (e["file"], e["line"]))
    (HERE / "ground_truth.json").write_text(json.dumps(ordered, indent=2) + "\n")
    vuln = sum(e["label"] == "vuln" for e in ordered)
    print(f"ground_truth.json: {vuln} vulnerable sinks, {len(ordered) - vuln} safe look-alikes")


if __name__ == "__main__":
    main()
