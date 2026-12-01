"""Accepted-risk suppressions: inline `cxsast-ignore` comments and `suppress` blocks in .cxql files.

A suppressed finding is never deleted: it stays in SARIF (with a `suppressions` entry and the reason),
in the Markdown/HTML reports, and in the JSON output, so reviewers can audit what was accepted.

Inline syntax (the comment may be on the finding's line or on the line directly above it):

    cursor.execute(q)   # cxsast-ignore: PY-SQLI -- q is built from a constant table name
    // cxsast-ignore: JS-XSS, JS-REDIRECT -- sanitised by the gateway
    # cxsast-ignore                          (all rules on that line; give a reason)
"""
from __future__ import annotations

import fnmatch
import re

INLINE = re.compile(
    r"(?:#|//|/\*)\s*cxsast-ignore"
    r"(?:\s*:\s*(?P<rules>[A-Z][A-Z0-9*-]*(?:\s*,\s*[A-Z][A-Z0-9*-]*)*))?"
    r"(?:\s*--\s*(?P<reason>.*?))?\s*(?:\*/|-->)?\s*$")
COMMENT_ONLY = ("#", "//", "/*", "*")


def is_suppressed(f: dict) -> bool:
    return bool(f.get("suppression")) or bool((f.get("triage") or {}).get("suppressed"))


def reason_of(f: dict) -> str:
    sp = f.get("suppression")
    if sp:
        return sp["reason"]
    return (f.get("triage") or {}).get("reason", "")


def source_of(f: dict) -> str:
    sp = f.get("suppression")
    if sp:
        return "inline comment" if sp["kind"] == "inline" else f"rule file ({sp['by']})"
    return "LLM triage" if (f.get("triage") or {}).get("suppressed") else ""


def _inline(f, mod):
    if mod is None:
        return None
    candidates = [f["line"]]
    if f["line"] >= 2 and mod.lines[f["line"] - 2].strip().startswith(COMMENT_ONLY):
        candidates.append(f["line"] - 1)
    for n in candidates:
        if not (1 <= n <= len(mod.lines)):
            continue
        m = INLINE.search(mod.lines[n - 1])
        if not m:
            continue
        rules = [r.strip() for r in (m.group("rules") or "").split(",") if r.strip()]
        if rules and not any(fnmatch.fnmatchcase(f["rule"], r) for r in rules):
            continue
        return {"kind": "inline", "by": f"line {n}", "reason": (m.group("reason") or "").strip() or "no reason given"}
    return None


def _config(f, suppressions):
    for s in suppressions:
        if not fnmatch.fnmatchcase(f["rule"], s["rule"]):
            continue
        if s["path"] and not fnmatch.fnmatchcase(f["file"], s["path"]):
            continue
        return {"kind": "config", "by": s["id"], "reason": s["reason"]}
    return None


def apply(findings, mods_by_path, rules, inline=True, stats=None):
    counts = {"inline": 0, "config": 0}
    for f in findings:
        sp = _inline(f, mods_by_path.get(f["file"])) if inline else None
        sp = sp or _config(f, rules.suppressions)
        if sp:
            f["suppression"] = sp
            counts[sp["kind"]] += 1
    if stats is not None:
        stats["suppressed_inline"] = stats.get("suppressed_inline", 0) + counts["inline"]
        stats["suppressed_config"] = stats.get("suppressed_config", 0) + counts["config"]
