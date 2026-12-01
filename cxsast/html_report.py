"""Self-contained HTML report: one file, no network, opens in any browser.

The report shows source code from the scanned project, which is untrusted text,
so the page never uses innerHTML for data: everything is built with
textContent, and the embedded JSON is escaped so it cannot close its <script>.
"""
from __future__ import annotations

import json
from pathlib import Path

from engine.suppress import is_suppressed

from . import __version__

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _read(uri, cache):
    if uri not in cache:
        try:
            cache[uri] = Path(uri).read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            cache[uri] = None
    return cache[uri]


def _excerpt(lines, line, before, after):
    if not lines:
        return []
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return [[n, lines[n - 1]] for n in range(lo, hi + 1)]


def build_data(findings, stats=None):
    cache, items = {}, []
    for i, f in enumerate(sorted(findings, key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["uri"], f["line"]))):
        path = f.get("path") or [{"uri": f["uri"], "file": f["file"], "line": f["line"], "note": "match"}]
        groups = []  # consecutive steps in one file within a few lines share one code block
        for s in path:
            uri = s.get("uri", s["file"])
            g = groups[-1] if groups else None
            if g and g["uri"] == uri and 0 <= s["line"] - g["lines"][-1] <= 6:
                g["notes"].append([s["note"], s["line"]])
                g["lines"].append(s["line"])
            else:
                groups.append({"uri": uri, "notes": [[s["note"], s["line"]]], "lines": [s["line"]]})
        steps = []
        for j, g in enumerate(groups):
            src = _read(g["uri"], cache)
            pad = 2 if j in (0, len(groups) - 1) else 1
            lo, hi = min(g["lines"]), max(g["lines"])
            code = _excerpt(src, lo, pad, hi - lo + pad)
            steps.append({"uri": g["uri"], "notes": g["notes"], "hits": g["lines"], "code": code})
        t = f.get("triage") or {}
        items.append({
            "id": f"f{i + 1}", "rule": f["rule"], "cwe": f["cwe"], "severity": f["severity"], "title": f["title"],
            "message": f["message"], "fix": f["fix"], "uri": f["uri"], "line": f["line"], "kind": f["kind"],
            "lang": f["lang"], "label": f.get("label"), "steps": steps,
            "hidden": is_suppressed(f), "suppression": f.get("suppression"),
            "triage": {k: t.get(k) for k in ("verdict", "confidence", "reason", "model", "suppressed", "would_suppress")}
            if t else None,
        })
    meta = {"version": __version__, "files": (stats or {}).get("files"), "seconds": (stats or {}).get("seconds"),
            "triage": (((stats or {}).get("triage") or {}).get("model") or "").replace("mock-llm", "") or None}
    return {"meta": meta, "findings": items}


def to_html(findings, stats=None) -> str:
    data = json.dumps(build_data(findings, stats), ensure_ascii=False)
    data = data.replace("</", "<\\/").replace("<!--", "<\\!--")
    return TEMPLATE.replace("/*__DATA__*/", data)


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>cxsast-lite report</title>
<style>
:root {
  color-scheme: light;
  --paper: #eef1f5; --surface: #ffffff; --ink: #1b2330; --muted: #5a6577; --rule: #d5dbe4;
  --trace: #0f7b8a; --trace-soft: #d9eff1; --code-bg: #f7f9fb; --hit: #fff4cc;
  --critical: #a4161a; --high: #c2410c; --medium: #a16207; --low: #4b5563;
  --mono: ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --paper: #131a22; --surface: #1b2430; --ink: #e6eaf0; --muted: #9aa6b8; --rule: #2c3846;
    --trace: #4fc1cf; --trace-soft: #143840; --code-bg: #16202b; --hit: #3a3317;
    --critical: #ff6b6b; --high: #fb923c; --medium: #facc15; --low: #9ca3af;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; }
body { background: var(--paper); color: var(--ink); font: 15px/1.5 var(--sans); }
header { padding: 18px 24px 14px; border-bottom: 1px solid var(--rule); background: var(--surface); }
h1 { margin: 0; font-size: 20px; font-weight: 650; letter-spacing: -0.01em; }
.sub { color: var(--muted); font-size: 13px; margin-top: 2px; }
.controls { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; margin-top: 14px; }
.sev-toggle { display: inline-flex; align-items: center; gap: 6px; border: 1px solid var(--rule); background: var(--paper);
  color: var(--ink); border-radius: 999px; padding: 4px 12px 4px 10px; font: inherit; font-size: 13px; cursor: pointer; }
.sev-toggle[aria-pressed="false"] { opacity: .45; text-decoration: line-through; }
.sev-toggle b { font-variant-numeric: tabular-nums; }
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; flex: none; }
.controls input[type=search], .controls select { max-width: 100%; font: inherit; font-size: 13px; color: var(--ink); background: var(--surface);
  border: 1px solid var(--rule); border-radius: 6px; padding: 5px 8px; }
.controls input[type=search] { min-width: 220px; }
.controls label { font-size: 13px; color: var(--muted); display: inline-flex; gap: 6px; align-items: center; }
main { display: grid; grid-template-columns: minmax(300px, 400px) 1fr; height: calc(100% - var(--head, 120px)); }
#list { overflow-y: auto; border-right: 1px solid var(--rule); background: var(--surface); margin: 0; padding: 0; list-style: none; }
#list button { all: unset; display: grid; grid-template-columns: 9px 1fr; gap: 4px 10px; width: 100%; padding: 11px 18px;
  border-bottom: 1px solid var(--rule); cursor: pointer; box-sizing: border-box; }
#list button .dot { margin-top: 7px; }
#list button[aria-current="true"] { background: var(--trace-soft); box-shadow: inset 3px 0 0 var(--trace); }
#list button:hover { background: var(--code-bg); }
#list button[aria-current="true"]:hover { background: var(--trace-soft); }
.li-title { font-weight: 600; font-size: 14px; }
.li-loc { grid-column: 2; font-family: var(--mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.li-hidden { grid-column: 2; font-size: 12px; color: var(--muted); }
#detail { overflow-y: auto; padding: 26px 34px 60px; }
#detail > * { max-width: 920px; }
.d-sev { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; }
.d-title { font-size: 26px; line-height: 1.2; font-weight: 700; margin: 6px 0 4px; letter-spacing: -0.015em; }
.d-loc { font-family: var(--mono); font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
.d-msg { margin: 14px 0 26px; max-width: 70ch; }
.d-meta a { color: var(--trace); }
h2 { font-size: 15px; font-weight: 650; margin: 30px 0 12px; }
.trace { list-style: none; margin: 0; padding: 0; position: relative; }
.trace::before { content: ""; position: absolute; left: 11px; top: 14px; bottom: 14px; width: 2px; background: var(--trace); }
.trace.single::before { display: none; }
.step { position: relative; padding: 0 0 18px 38px; }
.step::before { content: ""; position: absolute; left: 5px; top: 6px; width: 10px; height: 10px; border-radius: 50%;
  background: var(--surface); border: 2px solid var(--trace); }
.step.edge::before { background: var(--trace); }
.step-note { font-size: 14px; }
.step-note code { font-family: var(--mono); font-size: 0.9em; background: var(--code-bg); border: 1px solid var(--rule);
  border-radius: 4px; padding: 0 4px; }
.step-note .where { font-family: var(--mono); font-size: 12px; color: var(--muted); margin-left: 8px; overflow-wrap: anywhere; }
.code { margin: 6px 0 0; background: var(--code-bg); border: 1px solid var(--rule); border-radius: 6px; overflow-x: auto;
  font: 12.5px/1.6 var(--mono); }
.code div { display: grid; grid-template-columns: 4.5em 1fr; white-space: pre; }
.code .n { color: var(--muted); text-align: right; padding-right: 12px; user-select: none; }
.code .hit { background: var(--hit); }
.fix { border-left: 3px solid var(--trace); padding: 2px 0 2px 14px; max-width: 70ch; }
.triage { margin-top: 26px; font-size: 14px; color: var(--muted); max-width: 70ch; }
.empty { color: var(--muted); padding: 30px 24px; }
:focus-visible { outline: 2px solid var(--trace); outline-offset: 2px; }
#list button:focus-visible { outline: 2px solid var(--trace); outline-offset: -2px; }
@media (max-width: 820px) {
  main { display: block; height: auto; }
  #list { max-height: 45vh; border-right: 0; border-bottom: 1px solid var(--rule); }
  #detail { padding: 20px 16px 50px; }
  header { padding: 16px; }
  .controls input[type=search], .controls select { width: 100%; min-width: 0; }
  .d-title { font-size: 21px; }
}
@media print { header .controls, #list { display: none; } main { display: block; } }
</style>
</head>
<body>
<header>
  <h1>Security findings</h1>
  <div class="sub" id="sub"></div>
  <div class="controls" id="controls">
    <span id="sevs"></span>
    <input type="search" id="q" placeholder="Search file, rule or title" aria-label="Search findings">
    <select id="rule" aria-label="Filter by rule"><option value="">All rules</option></select>
    <label><input type="checkbox" id="showHidden"> Show suppressed findings</label>
  </div>
</header>
<main>
  <ul id="list" aria-label="Findings"></ul>
  <section id="detail" aria-live="polite"></section>
</main>
<script type="application/json" id="data">/*__DATA__*/</script>
<script>
(function () {
  "use strict";
  var DATA = JSON.parse(document.getElementById("data").textContent);
  var SEVS = ["critical", "high", "medium", "low"];
  var LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  var state = { sev: { critical: true, high: true, medium: true, low: true }, q: "", rule: "", hidden: false, current: null };
  var all = DATA.findings;

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === "text") n.textContent = attrs[k];
      else if (k === "class") n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    }
    (kids || []).forEach(function (c) { if (c) n.appendChild(c); });
    return n;
  }
  function dot(sev) { var d = el("span", { "class": "dot", "aria-hidden": "true" }); d.style.background = "var(--" + sev + ")"; return d; }
  function hidden(f) { return !!f.hidden; }

  var m = DATA.meta, sub = [];
  sub.push(all.length + (all.length === 1 ? " finding" : " findings"));
  if (m.files) sub.push("in " + m.files + " files");
  if (m.triage) sub.push("triaged by " + m.triage);
  document.getElementById("sub").textContent = sub.join(", ") + ". Generated by cxsast-lite " + m.version + ".";

  var sevBox = document.getElementById("sevs");
  SEVS.forEach(function (s) {
    var count = all.filter(function (f) { return f.severity === s && !hidden(f); }).length;
    if (!all.some(function (f) { return f.severity === s; })) return;
    var b = el("button", { "class": "sev-toggle", type: "button", "aria-pressed": "true", title: "Show or hide " + LABEL[s].toLowerCase() + " findings" },
      [dot(s), el("span", { text: LABEL[s] }), el("b", { text: String(count) })]);
    b.addEventListener("click", function () { state.sev[s] = !state.sev[s]; b.setAttribute("aria-pressed", String(state.sev[s])); render(); });
    sevBox.appendChild(b);
    sevBox.appendChild(document.createTextNode(" "));
  });

  var ruleSel = document.getElementById("rule");
  Array.from(new Set(all.map(function (f) { return f.rule; }))).sort().forEach(function (r) {
    var f = all.find(function (x) { return x.rule === r; });
    ruleSel.appendChild(el("option", { value: r, text: r + " (" + f.title + ")" }));
  });
  ruleSel.addEventListener("change", function () { state.rule = ruleSel.value; render(); });
  document.getElementById("q").addEventListener("input", function (e) { state.q = e.target.value.toLowerCase(); render(); });
  document.getElementById("showHidden").addEventListener("change", function (e) { state.hidden = e.target.checked; render(); });
  if (!all.some(hidden)) document.getElementById("showHidden").parentNode.style.display = "none";

  function visible() {
    return all.filter(function (f) {
      if (!state.sev[f.severity]) return false;
      if (hidden(f) && !state.hidden) return false;
      if (state.rule && f.rule !== state.rule) return false;
      if (state.q && (f.uri + " " + f.rule + " " + f.title + " " + f.cwe).toLowerCase().indexOf(state.q) === -1) return false;
      return true;
    });
  }

  function render() {
    var list = document.getElementById("list"), items = visible();
    list.textContent = "";
    if (!items.length) {
      list.appendChild(el("li", { "class": "empty", text: all.length ? "No findings match these filters." : "No findings. The scan found nothing to report." }));
    }
    items.forEach(function (f) {
      var b = el("button", { type: "button", "data-id": f.id, "aria-current": String(state.current === f.id) }, [
        dot(f.severity), el("span", { "class": "li-title", text: f.title }),
        el("span", { "class": "li-loc", text: f.uri + ":" + f.line }),
        hidden(f) ? el("span", { "class": "li-hidden", text: f.suppression ? "Suppressed (" + (f.suppression.kind === "inline" ? "inline comment" : "rule file") + ")" : "Hidden by triage" }) : null
      ]);
      b.addEventListener("click", function () { select(f.id, true); });
      list.appendChild(el("li", null, [b]));
    });
    if (!items.some(function (f) { return f.id === state.current; })) select(items.length ? items[0].id : null, false);
  }

  function codeBlock(rows, hits) {
    var pre = el("div", { "class": "code", role: "group", "aria-label": "Code" });
    rows.forEach(function (r) {
      pre.appendChild(el("div", { "class": hits.indexOf(r[0]) !== -1 ? "hit" : "" }, [el("span", { "class": "n", text: String(r[0]) }), el("span", { text: r[1] })]));
    });
    return pre;
  }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function noteEl(text) {  // `code` segments become <code>, built with textContent only
    var span = el("span");
    cap(text).split("`").forEach(function (part, i) {
      if (part) span.appendChild(i % 2 ? el("code", { text: part }) : document.createTextNode(part));
    });
    return span;
  }

  function select(id, focusDetail) {
    state.current = id;
    document.querySelectorAll("#list button").forEach(function (b) { b.setAttribute("aria-current", String(b.getAttribute("data-id") === id)); });
    var d = document.getElementById("detail");
    d.textContent = "";
    var f = all.find(function (x) { return x.id === id; });
    if (!f) { d.appendChild(el("p", { "class": "empty", text: "Select a finding to see where the data comes from and how to fix it." })); return; }
    if (history.replaceState) history.replaceState(null, "", "#" + id);
    var cweNum = (f.cwe.match(/\d+/) || [""])[0];
    var cwe = cweNum ? el("a", { href: "https://cwe.mitre.org/data/definitions/" + cweNum + ".html", target: "_blank", rel: "noopener noreferrer", text: f.cwe }) : el("span", { text: f.cwe });
    d.appendChild(el("div", { "class": "d-sev" }, [dot(f.severity), el("span", { text: LABEL[f.severity] + " severity" })]));
    d.appendChild(el("h1", { "class": "d-title", text: f.title }));
    d.appendChild(el("div", { "class": "d-loc", text: f.uri + ":" + f.line }));
    d.appendChild(el("p", { "class": "d-msg" }, [document.createTextNode(f.message + " "), el("span", { "class": "d-meta" }, [document.createTextNode("Rule " + f.rule + ", "), cwe, document.createTextNode(".")])]));

    var flow = f.kind === "taint" && f.steps.reduce(function (n, s) { return n + s.notes.length; }, 0) > 1;
    d.appendChild(el("h2", { text: flow ? "How untrusted data reaches this line" : "Where it is" }));
    var ol = el("ol", { "class": "trace" });
    f.steps.forEach(function (s, i) {
      var edge = i === 0 || i === f.steps.length - 1;
      var notes = s.notes.map(function (n, k) {
        return el("div", { "class": "step-note" }, [noteEl(n[0]), el("span", { "class": "where", text: (k === 0 ? s.uri + ":" : "line ") + n[1] })]);
      });
      ol.appendChild(el("li", { "class": "step" + (edge ? " edge" : "") }, notes.concat([s.code.length ? codeBlock(s.code, s.hits) : null])));
    });
    if (!flow) ol.className = "trace single";
    d.appendChild(ol);

    d.appendChild(el("h2", { text: "How to fix it" }));
    d.appendChild(el("p", { "class": "fix", text: f.fix }));

    if (f.suppression) {
      d.appendChild(el("p", { "class": "triage", text: "Suppressed by " + (f.suppression.kind === "inline" ? "an inline cxsast-ignore comment" : "rule file entry " + f.suppression.by) + ": " + f.suppression.reason }));
    }
    var t = f.triage;
    if (t && t.verdict && !(t.reason || "").startsWith("mock")) {
      var verdict = { true_positive: "real issue", false_positive: "false positive", needs_review: "needs review" }[t.verdict] || t.verdict;
      var txt = "Triage by " + t.model + ": " + verdict + " (confidence " + Math.round((t.confidence || 0) * 100) + "%). " + (t.reason || "");
      if (t.suppressed) txt += " This finding is hidden from the default view.";
      else if (t.would_suppress) txt += " In suppress mode this finding would be hidden.";
      d.appendChild(el("p", { "class": "triage", text: txt }));
    }
    if (focusDetail && window.matchMedia("(max-width: 820px)").matches) d.scrollIntoView({ block: "start" });
  }

  document.getElementById("list").addEventListener("keydown", function (e) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    var btns = Array.from(document.querySelectorAll("#list button"));
    var i = btns.indexOf(document.activeElement);
    var next = btns[Math.max(0, Math.min(btns.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) { e.preventDefault(); next.focus(); select(next.getAttribute("data-id"), false); }
  });

  function sizeMain() { document.documentElement.style.setProperty("--head", document.querySelector("header").offsetHeight + "px"); }
  window.addEventListener("resize", sizeMain);
  sizeMain();
  var fromHash = location.hash.slice(1);
  if (all.some(function (f) { return f.id === fromHash; })) state.current = fromHash;
  render();
  if (state.current) select(state.current, false);
})();
</script>
</body>
</html>
"""
