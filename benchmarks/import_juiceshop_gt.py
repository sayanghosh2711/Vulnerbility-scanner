#!/usr/bin/env python3
"""Build ground truth from a real OWASP Juice Shop clone.

Juice Shop marks the vulnerable lines behind its coding challenges with comments:

    ... // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge

This script collects every such line (skipping node_modules, tests and the
data/static/codefixes alternatives) and writes ground-truth entries the scorer
understands. Each challenge key is mapped to a CWE by keyword; keys that match
no keyword get cwe "any" and class "unmapped" (count them with --scope to
include or exclude). Juice Shop does not mark safe code, so this measures
recall; review the scorer's [REVIEW] list to judge precision.

    git clone --depth 1 https://github.com/juice-shop/juice-shop benchmarks/juice-shop
    python benchmarks/import_juiceshop_gt.py benchmarks/juice-shop -o benchmarks/ground_truth_juiceshop.json
    cxsast scan benchmarks/juice-shop --no-triage --allow-partial -o benchmarks/results/js-real.sarif
    python benchmarks/score.py score --gt benchmarks/ground_truth_juiceshop.json \\
        --sarif benchmarks/results/js-real.sarif --unlabelled ignore --scope taint,config,logic --label juice-shop
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

MARK = re.compile(r"vuln-code-snippet\s+vuln-line\s+([\w ]+)")
CODE_EXT = {".ts", ".js", ".py", ".yml", ".yaml", ".html"}
SKIP = {"node_modules", ".git", "dist", "build", "test", "tests", "cypress", "codefixes", "coverage", "i18n"}

# keyword (case-insensitive, matched against the challenge key) -> (CWE, class)
KEYWORDS = [
    (r"nosql", "CWE-943", "taint"), (r"sql|login(admin|bender|jim)|dbschema|union|ephemeral", "CWE-89", "taint"),
    (r"xss", "CWE-79", "taint"), (r"xxe", "CWE-611", "taint"), (r"ssrf", "CWE-918", "taint"),
    (r"ssti", "CWE-1336", "taint"), (r"rce", "CWE-94", "taint"), (r"redirect", "CWE-601", "taint"),
    (r"directorylisting|accesslog|nullbyte|filewrite|poison|easterEgg", "CWE-22", "taint"),
    (r"jwt|unsigned|forgedsigned", "CWE-347", "config"), (r"weakpassword|passwordstrength", "CWE-521", "config"),
    (r"forged(review|feedback)|adminsection|changeproduct|basket|deluxe|registeradmin|feedback", "CWE-639", "logic"),
]


def classify(key):
    for rx, cwe, klass in KEYWORDS:
        if re.search(rx, key, re.I):
            return cwe, klass
    return "any", "unmapped"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("clone")
    ap.add_argument("-o", "--out", default="ground_truth_juiceshop.json")
    a = ap.parse_args()
    root = Path(a.clone).resolve()
    entries, n = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in filenames:
            path = Path(dirpath, name)
            if path.suffix not in CODE_EXT:
                continue
            rel = path.relative_to(root).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
                m = MARK.search(line)
                if not m:
                    continue
                keys = m.group(1).split()
                cwe, klass = classify(keys[0])
                n += 1
                entries.append({"id": f"JS-{keys[0]}-{n}", "label": "vuln", "cwe": cwe, "class": klass,
                                "language": "js/ts" if path.suffix in (".ts", ".js") else "other",
                                "category": keys[0], "challenges": keys, "tags": [], "file": rel,
                                "line": lineno, "alt_sites": []})
    entries.sort(key=lambda e: (e["file"], e["line"]))
    if not entries:
        sys.exit(f"no 'vuln-code-snippet vuln-line' markers found under {root}; is this a Juice Shop clone?")
    Path(a.out).write_text(json.dumps(entries, indent=2) + "\n")
    by = {}
    for e in entries:
        by[e["class"]] = by.get(e["class"], 0) + 1
    print(f"{len(entries)} vulnerable lines from {len({e['file'] for e in entries})} files: {by}")


if __name__ == "__main__":
    main()
