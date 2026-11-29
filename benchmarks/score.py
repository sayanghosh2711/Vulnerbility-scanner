#!/usr/bin/env python3
"""Score SARIF output against benchmarks/ground_truth.json.

    score.py score   --sarif out.sarif [more.sarif] [--raw pre_triage.sarif ...]
                     [--label "Iteration 0 (mock)"] [--scan-seconds 3.2]
                     [--model gemma4:...] [--out results/iter0.json]
    score.py compare results/iter0.json results/iter1.json results/iter2.json

Definitions
  TP  a vulnerable ground-truth sink reported in the final (post-triage) output
  FN  a vulnerable ground-truth sink absent from the final output
  FP  a final finding on a labelled safe look-alike, or on an unlabelled line
      (use --unlabelled ignore to exclude the latter after reviewing them)
  Triage filter rate  (raw - final) / raw, where "raw" is --raw if given,
      otherwise every result in --sarif including those carrying SARIF
      `suppressions`; "final" is the unsuppressed results in --sarif.
  TP dropped  vulnerable sink matched in raw but missing from final.

A finding matches a ground-truth entry when it is in the same file, within
--tolerance lines of the entry (or one of its alt sites), and its CWE is in the
same family. Findings with no CWE anywhere in the SARIF match on location only.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
CWE_FAMILIES = [
    {89, 564, 943}, {79, 80, 83, 116}, {78, 77, 88}, {94, 95, 96, 1336, 913},
    {918}, {611, 776, 827}, {22, 23, 36, 73}, {502}, {798, 259, 321, 547},
    {327, 328, 916, 326, 759, 760}, {347, 345, 287}, {862, 863, 639, 284, 285, 306},
    {1427, 1426, 74}, {601},
]
CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.I)


def family(n):
    for fam in CWE_FAMILIES:
        if n in fam:
            return frozenset(fam)
    return frozenset({n})


def norm_path(uri, known):
    p = re.sub(r"^file:/+", "/", uri).replace("\\", "/")
    for marker in ("py-target/", "js-target/"):
        i = p.rfind(marker)
        if i != -1:
            return p[i:]
    hits = [k for k in known if k.endswith("/" + p.lstrip("./")) or p.endswith("/" + k)]
    return max(hits, key=len) if hits else p.lstrip("./")


def cwes_of(*blobs):
    found = set()
    for blob in blobs:
        if blob:
            found |= {int(n) for n in CWE_RE.findall(blob if isinstance(blob, str) else json.dumps(blob))}
    return found


def spans_of(result, known):
    locs = list(result.get("locations", []))
    for flow in result.get("codeFlows", []):
        for thread in flow.get("threadFlows", []):
            steps = thread.get("locations", [])
            if steps:
                locs.append(steps[-1].get("location", {}))  # sink end of the path
    spans = []
    for loc in locs:
        phys = loc.get("physicalLocation", {})
        uri = phys.get("artifactLocation", {}).get("uri")
        start = phys.get("region", {}).get("startLine")
        if uri and start:
            spans.append((norm_path(uri, known), start, phys["region"].get("endLine", start)))
    return spans


def load_findings(paths, known):
    """Return (all_findings, unsuppressed_findings), de-duplicated."""
    seen, every, final = set(), [], []
    for path in paths:
        doc = json.loads(Path(path).read_text())
        for run in doc.get("runs", []):
            rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for res in run.get("results", []):
                spans = spans_of(res, known)
                if not spans:
                    continue
                rule = rules.get(res.get("ruleId"), {})
                cwes = cwes_of(res.get("ruleId"), rule.get("name"), rule.get("properties"),
                               rule.get("relationships"), res.get("properties"), res.get("taxa"))
                if not cwes:
                    cwes = cwes_of(res.get("message", {}).get("text"))
                has_flow = any(len(t.get("locations", [])) > 1 for f in res.get("codeFlows", [])
                               for t in f.get("threadFlows", []))
                f = {"rule": res.get("ruleId", "?"), "cwes": sorted(cwes), "spans": spans,
                     "file": spans[0][0], "line": spans[0][1], "has_flow": has_flow,
                     "has_fix": bool(res.get("fixes") or rule.get("help") or rule.get("helpUri")),
                     "suppressed": bool(res.get("suppressions"))}
                key = (f["file"], f["line"], f["rule"], f["suppressed"])
                if key in seen:
                    continue
                seen.add(key)
                every.append(f)
                if not f["suppressed"]:
                    final.append(f)
    return every, final


def evaluate(findings, gt, tol):
    hit_vuln, hit_safe, unlabelled, dups = defaultdict(list), defaultdict(list), [], 0
    for f in findings:
        best, near = None, None
        for g in gt:
            sites = [(g["file"], g["line"])] + [(a["file"], a["line"]) for a in g["alt_sites"]]
            dist = min((0 if s <= line <= e else min(abs(line - s), abs(line - e))
                        for (ff, s, e) in f["spans"] for (gf, line) in sites if ff == gf),
                       default=None)
            if dist is None or dist > tol:
                continue
            compatible = (not f["cwes"] or g["cwe"] == "any"
                          or any(family(c) == family(int(g["cwe"].split("-")[1])) for c in f["cwes"]))
            rank = (dist, 0 if g["label"] == "vuln" else 1)
            if compatible and (best is None or rank < best[0]):
                best = (rank, g)
            elif not compatible and near is None:
                near = g
        if best is None:
            f["note"] = f"near {near['id']} but CWE family differs" if near else "no ground-truth entry here"
            unlabelled.append(f)
        elif best[1]["label"] == "vuln":
            dups += bool(hit_vuln[best[1]["id"]])
            hit_vuln[best[1]["id"]].append(f)
        else:
            hit_safe[best[1]["id"]].append(f)
    return hit_vuln, hit_safe, unlabelled, dups


def pct(num, den):
    return round(100.0 * num / den, 1) if den else None


def cmd_score(a):
    gt = json.loads(Path(a.gt).read_text())
    if a.scope:
        keep = set(a.scope.split(","))
        gt = [g for g in gt if g["label"] == "safe" or g["class"] in keep]
    known = {g["file"] for g in gt}
    all_main, final = load_findings(a.sarif, known)
    raw = load_findings(a.raw, known)[0] if a.raw else all_main
    for g in gt:
        g.setdefault("alt_sites", [])
        g.setdefault("tags", [])
        g.setdefault("class", "taint" if g["label"] == "vuln" else None)
    vulns = [g for g in gt if g["label"] == "vuln"]
    fv, fs, fu, dups = evaluate(final, gt, a.tolerance)
    rv, _, _, _ = evaluate(raw, gt, a.tolerance)

    tp = len(fv)
    fn_ids = [g["id"] for g in vulns if g["id"] not in fv]
    dropped = [gid for gid in rv if gid not in fv]
    fp_safe = sum(len(v) for v in fs.values())
    fp_unl = 0 if a.unlabelled == "ignore" else len(fu)
    fp = fp_safe + fp_unl
    by_id = {g["id"]: g for g in gt}

    def recall_by(key):
        groups = defaultdict(lambda: [0, 0])
        for g in vulns:
            for k in (g[key] if isinstance(g[key], list) else [g[key]]):
                groups[k][1] += 1
                groups[k][0] += g["id"] in fv
        return {k: {"found": v[0], "total": v[1], "recall_pct": pct(*v)} for k, v in sorted(groups.items())}

    tps = [f for hits in fv.values() for f in hits[:1]]
    out = {
        "label": a.label, "model": a.model, "scan_seconds": a.scan_seconds,
        "tolerance": a.tolerance, "scope": a.scope or "all",
        "totals": {
            "ground_truth_vulnerable": len(vulns), "raw_findings": len(raw), "final_findings": len(final),
            "triage_filter_rate_pct": pct(len(raw) - len(final), len(raw)),
            "tp": tp, "fp": fp, "fp_on_safe_patterns": fp_safe, "fp_unlabelled": len(fu),
            "fn": len(fn_ids), "duplicates": dups, "tp_dropped_by_triage": len(dropped),
            "precision_pct": pct(tp, tp + fp), "recall_pct": pct(tp, tp + len(fn_ids)),
            "tp_with_source_to_sink_path_pct": pct(sum(f["has_flow"] for f in tps), len(tps)),
            "tp_with_fix_guidance_pct": pct(sum(f["has_fix"] for f in tps), len(tps)),
        },
        "recall_by_language": recall_by("language"), "recall_by_category": recall_by("category"),
        "recall_by_class": recall_by("class"), "recall_by_tag": recall_by("tags"),
        "critical_false_negatives": [
            {**{k: by_id[i][k] for k in ("id", "cwe", "file", "line", "class", "tags")},
             "cause": "dropped by triage" if i in dropped else "not raised by rules/taint"} for i in fn_ids],
        "major_false_positives": [
            {"id": gid, "safe_pattern": by_id[gid]["safe_pattern"], "cwe": by_id[gid]["cwe"],
             "file": by_id[gid]["file"], "line": by_id[gid]["line"], "rule": hits[0]["rule"]}
            for gid, hits in sorted(fs.items())],
        "unlabelled_findings": [
            {"file": f["file"], "line": f["line"], "rule": f["rule"], "cwes": f["cwes"], "note": f["note"]} for f in fu],
    }
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(out, indent=2) + "\n")
    t = out["totals"]
    print(f"## {a.label}" + (f"  (triage model: {a.model})" if a.model else ""))
    print(f"TP {t['tp']}  FP {t['fp']} ({t['fp_on_safe_patterns']} on safe patterns, {t['fp_unlabelled']} unlabelled)  "
          f"FN {t['fn']}  precision {t['precision_pct']}%  recall {t['recall_pct']}%")
    print(f"raw {t['raw_findings']} -> final {t['final_findings']}  filter rate {t['triage_filter_rate_pct']}%  "
          f"TPs dropped by triage: {t['tp_dropped_by_triage']}")
    for row in out["critical_false_negatives"]:
        print(f"[CRITICAL] FN {row['id']} {row['cwe']} {row['file']}:{row['line']} ({row['cause']}; tags: {','.join(row['tags']) or '-'})")
    for row in out["major_false_positives"]:
        print(f"[MAJOR] FP {row['id']} {row['cwe']} {row['file']}:{row['line']} safe pattern: {row['safe_pattern']} (rule {row['rule']})")
    for row in out["unlabelled_findings"]:
        print(f"[REVIEW] unlabelled {row['file']}:{row['line']} rule {row['rule']} - {row['note']}")
    return 0


def cmd_compare(a):
    runs = [json.loads(Path(p).read_text()) for p in a.results]
    rows = [
        ("Scan time (s)", lambda r: r["scan_seconds"]),
        ("Raw findings", lambda r: r["totals"]["raw_findings"]),
        ("TP", lambda r: r["totals"]["tp"]),
        ("FP", lambda r: r["totals"]["fp"]),
        ("FN", lambda r: r["totals"]["fn"]),
        ("Precision %", lambda r: r["totals"]["precision_pct"]),
        ("Recall %", lambda r: r["totals"]["recall_pct"]),
        ("Triage filter rate %", lambda r: r["totals"]["triage_filter_rate_pct"]),
        ("TPs dropped by triage", lambda r: r["totals"]["tp_dropped_by_triage"]),
    ]
    print("| Metric | " + " | ".join(r["label"] for r in runs) + " |")
    print("|---|" + "---:|" * len(runs))
    for name, get in rows:
        print(f"| {name} | " + " | ".join("n/a" if get(r) is None else str(get(r)) for r in runs) + " |")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--gt", default=str(HERE / "ground_truth.json"))
    s.add_argument("--sarif", nargs="+", required=True)
    s.add_argument("--raw", nargs="+")
    s.add_argument("--label", default="run")
    s.add_argument("--model")
    s.add_argument("--scan-seconds", type=float)
    s.add_argument("--tolerance", type=int, default=1)
    s.add_argument("--unlabelled", choices=("fp", "ignore"), default="fp")
    s.add_argument("--scope", help="comma list of classes to keep: taint,config,logic")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_score)
    c = sub.add_parser("compare")
    c.add_argument("results", nargs="+")
    c.set_defaults(fn=cmd_compare)
    a = ap.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
