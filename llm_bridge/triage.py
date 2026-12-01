"""Apply LLM triage to raw findings without ever losing them.

Suppressed findings stay in the output, marked with a SARIF `suppressions`
entry, so reviewers can audit what triage removed and the filter rate is
measurable. Errors, timeouts and malformed replies keep the finding.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .prompts import PROMPT_VERSION, build_messages, parse_verdict

STRICT = {"critical": 0.95}


def _lines_for(finding, cache):
    uri = finding.get("uri") or finding["file"]
    if uri not in cache:
        try:
            cache[uri] = Path(uri).read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            cache[uri] = finding.get("snippet", "").split("\n")
    return cache[uri]


def triage(findings, client, threshold=0.85, log=None, mode="advisory", audit_path=None):
    """mode "advisory": record verdicts only (would_suppress); mode "suppress": also mark findings suppressed."""
    if mode not in ("advisory", "suppress"):
        raise ValueError(f"unknown triage mode {mode!r}")
    cache, stats = {}, {"model": getattr(client, "model", "?"), "prompt": PROMPT_VERSION, "mode": mode, "calls": 0,
                        "errors": 0, "suppressed": 0, "would_suppress": 0, "seconds": 0.0}
    audit = open(audit_path, "w", encoding="utf-8") if audit_path else None
    started = time.perf_counter()
    for f in findings:
        if f.get("suppression"):
            stats["already_suppressed"] = stats.get("already_suppressed", 0) + 1
            continue
        lines = _lines_for(f, cache)
        others = {}
        for s in f.get("path", []):
            if s["file"] != f["file"] and s["file"] not in others:
                others[s["file"]] = _lines_for({"uri": s.get("uri", s["file"]), "file": s["file"]}, cache)
        messages, reply = build_messages(f, lines, other_files=others), None
        try:
            reply = client.complete(messages)
            stats["calls"] += 1
            v = parse_verdict(reply)
        except Exception as exc:  # fail open: a triage error never hides a finding
            stats["errors"] += 1
            v = {"verdict": "needs_review", "confidence": 0.0, "evidence_line": None,
                 "reason": f"triage error: {type(exc).__name__}"}
        need = max(threshold, STRICT.get(f["severity"], threshold))
        evidence_ok = v["evidence_line"] is None or abs(v["evidence_line"] - f["line"]) <= 40
        v["would_suppress"] = v["verdict"] == "false_positive" and v["confidence"] >= need and evidence_ok
        v["suppressed"] = v["would_suppress"] and mode == "suppress"
        v["model"] = stats["model"]
        f["triage"] = v
        stats["suppressed"] += v["suppressed"]
        stats["would_suppress"] += v["would_suppress"]
        if audit:
            audit.write(json.dumps({"rule": f["rule"], "file": f["file"], "line": f["line"], "model": stats["model"],
                                    "prompt_version": PROMPT_VERSION, "messages": messages, "reply": reply,
                                    "verdict": v}) + "\n")
        if log:
            log(f"triage {f['rule']} {f['file']}:{f['line']} -> {v['verdict']} ({v['confidence']:.2f})")
    if audit:
        audit.close()
    stats["seconds"] = round(time.perf_counter() - started, 3)
    return stats
