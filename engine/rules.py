"""Loader for .cxql rule files.

A .cxql file is a list of blocks. A block starts with `<kind> <id>` at column 0
and continues with indented `<key> <value>` lines; repeated keys accumulate.
`#` starts a comment. Kinds:

  source <id>      lang, label, attr <qual>, call-result <qual>,
                   route-params <decorator-qual>, decorated-params <decorator-qual>,
                   param-name <name> <type>
  sanitizer <id>   lang, call <qual>..., clears <family|all>...
  types <id>       lang, returns <callee-qual> <type>, alias <callee-qual> (result
                   aliases arg 0), ctor-prefix <qual-prefix>
  rule <id>        lang, kind taint|pattern|logic, cwe, severity, title,
                   sink <qual|@special> [arg=N|kw=name] [when=pred[,pred]]
                   match <qual|@special> [arg=..] [when=..]     (pattern rules)
                   labels <label>...   (taint labels allowed to reach the sink)
                   message <text>, fix <text>, safe <text>

Qualified-name patterns use fnmatch globs; unknown receivers resolve to `$`, so
`*.execute` matches `$.execute` and `sqlite3.Cursor.execute` alike.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

FAMILY_OF_CWE = {
    89: "sqli", 564: "sqli", 943: "nosqli", 79: "xss", 80: "xss", 78: "cmdi", 77: "cmdi", 88: "cmdi",
    94: "code", 95: "code", 1336: "code", 918: "ssrf", 611: "xxe", 22: "path", 23: "path", 73: "path",
    502: "deser", 1427: "prompt", 798: "secret", 327: "crypto", 328: "crypto", 347: "jwt",
    862: "authz", 639: "authz", 601: "redirect",
}
ALL_LABELS = ("user-input", "llm-output", "tool-arg")


def family(cwe: str) -> str:
    m = re.search(r"(\d+)", cwe or "")
    return FAMILY_OF_CWE.get(int(m.group(1)), cwe) if m else cwe


@dataclass
class SinkSpec:
    pattern: str
    arg: object = 0          # int index, "*" for any, None for n/a
    kw: str | None = None    # Python keyword / JS options key alternative
    when: tuple = ()
    special: str | None = None
    extra: tuple = ()

    def matches(self, qual: str | None) -> bool:
        return bool(qual) and fnmatch.fnmatchcase(qual, self.pattern)


@dataclass
class Rule:
    id: str
    lang: str
    kind: str = "taint"
    cwe: str = ""
    severity: str = "medium"
    title: str = ""
    sinks: list = field(default_factory=list)
    labels: tuple = ALL_LABELS
    message: str = ""
    fix: str = ""
    safe: list = field(default_factory=list)
    file: str = ""

    @property
    def family(self) -> str:
        return family(self.cwe)


@dataclass
class RuleSet:
    rules: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    sanitizers: list = field(default_factory=list)
    returns: dict = field(default_factory=dict)      # lang -> [(pattern, type)]
    aliases: dict = field(default_factory=dict)      # lang -> [pattern]
    files: list = field(default_factory=list)

    def for_lang(self, lang: str):
        return [r for r in self.rules if r.lang in (lang, "any")]

    # ---- queries used by the taint engine ----
    def source_attr(self, lang, qual):
        for s in self.sources:
            if s["lang"] in (lang, "any"):
                for p in s.get("attr", []):
                    if qual == p or qual.startswith(p + ".") or fnmatch.fnmatchcase(qual, p):
                        return s
        return None

    def source_call(self, lang, qual):
        for s in self.sources:
            if s["lang"] in (lang, "any") and any(fnmatch.fnmatchcase(qual, p) for p in s.get("call-result", [])):
                return s
        return None

    def sources_with(self, lang, key):
        return [s for s in self.sources if s["lang"] in (lang, "any") and s.get(key)]

    def sanitizer(self, lang, qual):
        for s in self.sanitizers:
            if s["lang"] in (lang, "any") and any(fnmatch.fnmatchcase(qual, p) for p in s.get("call", [])):
                return s
        return None

    def return_type(self, lang, qual):
        for pat, typ in self.returns.get(lang, []):
            if fnmatch.fnmatchcase(qual, pat):
                return typ
        return None

    def is_alias(self, lang, qual):
        return any(fnmatch.fnmatchcase(qual, p) for p in self.aliases.get(lang, []))


def _parse_sink(value: str) -> SinkSpec:
    toks = value.split()
    spec = SinkSpec(pattern=toks[0])
    if re.fullmatch(r"@[a-z][a-z-]*", spec.pattern):  # @return-html etc.; not @angular/... package names
        spec.special, spec.pattern, spec.arg = spec.pattern[1:], "*", None
    extra = []
    for t in toks[1:]:
        if t.startswith("arg="):
            v = t[4:]
            spec.arg = int(v) if v.lstrip("-").isdigit() else v
        elif t.startswith("kw="):
            spec.kw = t[3:]
        elif t.startswith("when="):
            spec.when = tuple(t[5:].split(","))
        else:
            extra.append(t)
    spec.extra = tuple(extra)
    return spec


def load_rules(rule_dir: Path | str | None = None) -> RuleSet:
    rule_dir = Path(rule_dir) if rule_dir else Path(__file__).resolve().parent.parent / "rules"
    rs = RuleSet()
    for path in sorted(rule_dir.glob("*.cxql")):
        rs.files.append(path.name)
        block = None
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split(" #")[0].rstrip() if not raw.lstrip().startswith("#") else ""
            if not line.strip():
                continue
            if not raw[0].isspace():
                kind, _, ident = line.partition(" ")
                block = {"_kind": kind.strip(), "_id": ident.strip(), "lang": "any", "_file": path.name}
                _commit(rs, block)
                continue
            if block is None:
                raise ValueError(f"{path.name}: indented line outside a block: {raw!r}")
            key, _, value = line.strip().partition(" ")
            block.setdefault("_lines", []).append((key, value.strip()))
        _finalize(rs)
    return rs


def _commit(rs, block):
    rs.__dict__.setdefault("_pending", []).append(block)


def _finalize(rs):
    for b in rs.__dict__.pop("_pending", []):
        kind, lines = b["_kind"], b.get("_lines", [])
        lang = next((v for k, v in lines if k == "lang"), "any")
        if kind == "source":
            s = {"id": b["_id"], "lang": lang, "label": "user-input"}
            for k, v in lines:
                if k == "label":
                    s["label"] = v
                elif k in ("attr", "call-result", "route-params", "decorated-params"):
                    s.setdefault(k, []).extend(v.split())
                elif k == "param-name":
                    name, typ = v.split()
                    s.setdefault("param-name", {})[name] = typ
            rs.sources.append(s)
        elif kind == "sanitizer":
            s = {"id": b["_id"], "lang": lang, "call": [], "clears": []}
            for k, v in lines:
                if k in ("call", "clears"):
                    s[k].extend(v.split())
            rs.sanitizers.append(s)
        elif kind == "types":
            for k, v in lines:
                if k == "returns":
                    pat, typ = v.split()
                    rs.returns.setdefault(lang, []).append((pat, typ))
                elif k == "alias":
                    rs.aliases.setdefault(lang, []).extend(v.split())
        elif kind == "rule":
            r = Rule(id=b["_id"], lang=lang, file=b["_file"])
            for k, v in lines:
                if k in ("kind", "cwe", "severity", "title", "message", "fix"):
                    setattr(r, k, v)
                elif k in ("sink", "match"):
                    r.sinks.append(_parse_sink(v))
                elif k == "labels":
                    r.labels = tuple(v.split())
                elif k == "safe":
                    r.safe.append(v)
            rs.rules.append(r)
        elif kind == "lang":
            continue
        else:
            raise ValueError(f"{b['_file']}: unknown block kind {kind!r}")
