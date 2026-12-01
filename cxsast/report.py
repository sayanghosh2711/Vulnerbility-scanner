"""SARIF 2.1.0 and Markdown output."""
from __future__ import annotations

import hashlib
import re

from engine.suppress import is_suppressed, reason_of, source_of

from . import __version__

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _cwe_num(cwe):
    m = re.search(r"(\d+)", cwe or "")
    return m.group(1) if m else None


def _flow_text(f):
    if not f["path"] or f["kind"] != "taint":
        return ""
    src, sink = f["path"][0], f["path"][-1]
    return f" Flow: {src['note']} ({src['file']}:{src['line']}) to {sink['note']} ({sink['file']}:{sink['line']})."


def to_sarif(findings, rules, stats=None):
    used = {f["rule"] for f in findings}
    by_id = {r.id: r for r in rules.rules}
    sarif_rules, index = [], {}
    for rid in sorted(used):
        r = by_id[rid]
        n = _cwe_num(r.cwe)
        index[rid] = len(sarif_rules)
        sarif_rules.append({
            "id": rid, "name": re.sub(r"\W+", "", r.title.title()) or rid,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.message},
            "help": {"text": f"{r.message}\n\nFix: {r.fix}",
                     "markdown": f"**{r.title}** ({r.cwe})\n\n{r.message}\n\n**Fix:** {r.fix}"},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{n}.html" if n else None,
            "defaultConfiguration": {"level": LEVEL.get(r.severity, "warning")},
            "properties": {"tags": ["security", f"external/cwe/cwe-{n}"] if n else ["security"],
                           "security-severity": SCORE.get(r.severity, "5.0"), "precision": "high"
                           if r.kind == "taint" else "medium", "cwe": r.cwe},
        })
    results = []
    for f in findings:
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["uri"]},
                                    "region": {"startLine": f["line"], "snippet": {"text": f["snippet"]}}}}
        res = {"ruleId": f["rule"], "ruleIndex": index[f["rule"]], "level": LEVEL.get(f["severity"], "warning"),
               "message": {"text": f"{f['title']} ({f['cwe']}): {f['message']}{_flow_text(f)} Fix: {f['fix']}"},
               "locations": [loc],
               "partialFingerprints": {"cxsast/v1": hashlib.sha256(
                   f"{f['rule']}|{f['uri']}|{f['snippet']}".encode()).hexdigest()[:32]},
               "properties": {"cwe": f["cwe"], "severity": f["severity"], "sourceLabel": f.get("label")}}
        if f["kind"] == "taint" and len(f["path"]) > 1:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": s["uri"]},
                                                   "region": {"startLine": s["line"]}},
                              "message": {"text": s["note"]}}} for s in f["path"]]}]}]
        sp = f.get("suppression")
        if sp:
            res["properties"]["suppression"] = sp
            res["suppressions"] = [{"kind": "inSource" if sp["kind"] == "inline" else "external", "status": "accepted",
                                    "justification": sp["reason"]}]
        t = f.get("triage")
        if t:
            res["properties"]["triage"] = {k: t.get(k) for k in ("verdict", "confidence", "reason", "model",
                                                                  "would_suppress")}
            if t["suppressed"] and not sp:
                res["suppressions"] = [{"kind": "external", "status": "accepted",
                                        "justification": f"LLM triage ({t['model']}): {t['reason']}"}]
        results.append(res)
    run = {"tool": {"driver": {"name": "cxsast-lite", "version": __version__,
                               "informationUri": "https://example.invalid/cxsast-lite", "rules": sarif_rules}},
           "results": results, "columnKind": "utf16CodeUnits"}
    if stats:
        run["properties"] = {"stats": stats}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def to_markdown(findings, stats=None):
    active = [f for f in findings if not is_suppressed(f)]
    hidden = [f for f in findings if is_suppressed(f)]
    active.sort(key=lambda f: (ORDER.get(f["severity"], 9), f["uri"], f["line"]))
    counts = {s: sum(f["severity"] == s for f in active) for s in ORDER}
    out = ["# cxsast-lite report", ""]
    out.append("| Critical | High | Medium | Low | Suppressed |")
    out.append("|---:|---:|---:|---:|---:|")
    out.append(f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {len(hidden)} |")
    if stats:
        out += ["", f"Scanned {stats.get('files', 0)} files in {stats.get('seconds', 0)} s"
                    + (f"; triage model `{stats['triage']['model']}`" if stats.get("triage") else "") + "."]
    for f in active:
        out += _md_finding(f)
    if hidden:
        out += ["", "<details><summary>Suppressed findings (" + str(len(hidden)) + ")</summary>", ""]
        for f in hidden:
            out.append(f"- `{f['uri']}:{f['line']}` {f['title']} ({source_of(f)}): {reason_of(f)}")
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


def _md_finding(f):
    n = _cwe_num(f["cwe"])
    lang = {"python": "python", "js": "ts", "java": "java", "cpp": "cpp"}.get(f["lang"], "")
    lines = ["", f"## [{f['severity'].upper()}] {f['title']} in `{f['uri']}:{f['line']}`", "",
             f"Rule `{f['rule']}` · [{f['cwe']}](https://cwe.mitre.org/data/definitions/{n}.html)" if n
             else f"Rule `{f['rule']}`", "", f["message"], "", f"```{lang}", f"{f['line']}: {f['snippet']}", "```"]
    if f["kind"] == "taint" and len(f["path"]) > 1:
        lines += ["", "**Source to sink:**", ""]
        lines += [f"{i}. `{s['uri']}:{s['line']}` {s['note']}" for i, s in enumerate(f["path"], 1)]
    lines += ["", f"**Fix:** {f['fix']}"]
    t = f.get("triage")
    if t and (t["verdict"] != "needs_review" or (t["reason"] and not t["reason"].startswith("mock"))):
        note = " (advisory: triage would hide this finding)" if t.get("would_suppress") and not t["suppressed"] else ""
        lines += ["", f"_Triage ({t['model']}): {t['verdict']}, confidence {t['confidence']:.2f}{note}. {t['reason']}_"]
    return lines
