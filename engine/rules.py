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
    120: "memory", 119: "memory", 787: "memory", 242: "memory", 134: "format", 90: "ldap", 643: "xpath",
    114: "process", 611: "xxe",
}
ALL_LABELS = ("user-input", "llm-output", "tool-arg")
LANGS = ("python", "js", "java", "cpp", "any")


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
    custom: bool = False     # loaded from a user rule directory (may match calls to project functions)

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
    suppressions: list = field(default_factory=list)  # [{"id", "rule", "path", "reason"}]
    writes: dict = field(default_factory=dict)        # lang -> [(callee pattern, src spec, dst spec)]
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

    def sanitizer(self, lang, qual, custom_only=False):
        for s in self.sanitizers:
            if custom_only and not s.get("custom"):
                continue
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


BUILTIN_DIR = Path(__file__).resolve().parent.parent / "rules"

SCHEMA = {
    "source": {"lang", "label", "attr", "call-result", "route-params", "decorated-params", "param-name", "param",
               "out-arg"},
    "sanitizer": {"lang", "call", "clears"},
    "types": {"lang", "returns", "alias", "writes"},
    "rule": {"lang", "kind", "cwe", "severity", "title", "sink", "match", "labels", "message", "fix", "safe"},
    "suppress": {"rule", "path", "reason"},
}
KNOWN_SPECIALS = {"return-html", "assign-attr", "unescaped-template", "hardcoded-secret", "missing-authz", "idor"}


def parse_file(path: Path) -> list:
    """Split a .cxql file into blocks: {"_kind", "_id", "_file", "_line", "_lines": [(key, value, lineno)]}."""
    blocks, block = [], None
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split(" #")[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        if not raw[0].isspace():
            kind, _, ident = line.partition(" ")
            block = {"_kind": kind.strip(), "_id": ident.strip(), "_file": path.name, "_line": n, "_lines": []}
            blocks.append(block)
            continue
        if block is None:
            raise ValueError(f"{path.name}:{n}: indented line outside a block: {raw!r}")
        key, _, value = line.strip().partition(" ")
        block["_lines"].append((key, value.strip(), n))
    return blocks


def _files_in(path: Path) -> list:
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise FileNotFoundError(f"rule path not found: {path}")
    files = sorted(path.glob("*.cxql"))
    if not files:
        raise ValueError(f"no .cxql files in {path}")
    return files


def _load_dir(path: Path, custom: bool) -> RuleSet:
    rs = RuleSet()
    for f in _files_in(path):
        rs.files.append(("custom:" if custom else "") + f.name)
        for b in parse_file(f):
            _finalize_block(rs, b, custom)
    return rs


def _merge(dst: RuleSet, src: RuleSet):
    """Later definitions replace earlier ones with the same id; type facts accumulate."""
    def replace(old, new, key):
        ids = {key(x) for x in new}
        old[:] = [x for x in old if key(x) not in ids] + new
    replace(dst.rules, src.rules, lambda r: r.id)
    replace(dst.sources, src.sources, lambda s: s["id"])
    replace(dst.sanitizers, src.sanitizers, lambda s: s["id"])
    replace(dst.suppressions, src.suppressions, lambda s: s["id"])
    for lang, items in src.returns.items():
        dst.returns.setdefault(lang, []).extend(items)
    for lang, items in src.aliases.items():
        dst.aliases.setdefault(lang, []).extend(items)
    for lang, items in src.writes.items():
        dst.writes.setdefault(lang, []).extend(items)
    dst.files.extend(src.files)


def load_rules(rule_dirs=None, builtin: bool = True) -> RuleSet:
    """Built-in rules plus any user directories/files (later ones win on equal ids)."""
    if rule_dirs is None:
        dirs = []
    elif isinstance(rule_dirs, (str, Path)):
        dirs = [rule_dirs]
    else:
        dirs = list(rule_dirs)
    rs = RuleSet()
    if builtin:
        _merge(rs, _load_dir(BUILTIN_DIR, custom=False))
    for d in dirs:
        _merge(rs, _load_dir(Path(d), custom=True))
    return rs


def _finalize_block(rs: RuleSet, b: dict, custom: bool):
    kind, lines = b["_kind"], [(k, v) for k, v, _ in b["_lines"]]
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
            elif k == "param":                      # param <function glob> <parameter glob>
                fn_pat, p_pat = v.split()
                s.setdefault("param", []).append((fn_pat, p_pat))
            elif k == "out-arg":                    # out-arg fgets:0 scanf:1+
                s.setdefault("out-arg", []).extend(v.split())
        rs.sources.append(s)
    elif kind == "sanitizer":
        s = {"id": b["_id"], "lang": lang, "call": [], "clears": [], "custom": custom}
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
            elif k == "writes":                     # writes strcpy 1>0   |  writes *.append 0>recv
                pat, spec = v.split()
                src, dst = spec.split(">", 1)
                rs.writes.setdefault(lang, []).append((pat, src, dst))
    elif kind == "rule":
        r = Rule(id=b["_id"], lang=lang, file=b["_file"], custom=custom)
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
    elif kind == "suppress":
        d = {"id": b["_id"], "rule": "*", "path": None, "reason": ""}
        for k, v in lines:
            if k in ("rule", "path", "reason"):
                d[k] = v
        rs.suppressions.append(d)
    elif kind == "lang":
        return
    else:
        raise ValueError(f"{b['_file']}:{b['_line']}: unknown block kind {kind!r}")


# ------------------------------------------------------------------ checking
def lint(paths) -> tuple:
    """Check user rule files. Returns (errors, warnings), each a list of 'file:line: message' strings."""
    from . import predicates
    errors, warnings = [], []
    known_families = set(FAMILY_OF_CWE.values()) | {"all"}
    seen = {}
    for p in ([paths] if isinstance(paths, (str, Path)) else paths):
        try:
            files = _files_in(Path(p))
        except (FileNotFoundError, ValueError) as exc:
            errors.append(str(exc))
            continue
        for f in files:
            try:
                blocks = parse_file(f)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            for b in blocks:
                kind, where = b["_kind"], f"{b['_file']}:{b['_line']}"
                if kind not in SCHEMA:
                    errors.append(f"{where}: unknown block kind {kind!r} (use: {', '.join(sorted(SCHEMA))})")
                    continue
                if not b["_id"]:
                    errors.append(f"{where}: {kind} block needs an id")
                if (kind, b["_id"]) in seen:
                    warnings.append(f"{where}: {kind} {b['_id']} is defined twice; the later one wins")
                seen[(kind, b["_id"])] = where
                keys = {}
                for k, v, n in b["_lines"]:
                    keys.setdefault(k, []).append((v, n))
                    if k not in SCHEMA[kind] and k != "lang":
                        errors.append(f"{b['_file']}:{n}: unknown key {k!r} in {kind} {b['_id']} "
                                      f"(allowed: {', '.join(sorted(SCHEMA[kind]))})")
                    if not v and k not in ("lang",):
                        errors.append(f"{b['_file']}:{n}: key {k!r} has no value")
                lang = keys.get("lang", [("any", 0)])[0][0]
                if kind != "suppress" and lang not in LANGS:
                    errors.append(f"{where}: lang must be one of {', '.join(LANGS)} (got {lang!r})")
                if kind == "rule":
                    _lint_rule(b, keys, errors, warnings, predicates)
                elif kind == "sanitizer":
                    for need in ("call", "clears"):
                        if need not in keys:
                            errors.append(f"{where}: sanitizer {b['_id']} needs a '{need}' line")
                    for v, n in keys.get("clears", []):
                        for fam in v.split():
                            if fam not in known_families and not re.fullmatch(r"CWE-\d+", fam):
                                warnings.append(f"{b['_file']}:{n}: unknown vulnerability family {fam!r} "
                                                f"(known: {', '.join(sorted(known_families))}, or a CWE-n id)")
                elif kind == "source":
                    for v, n in keys.get("param", []):
                        if len(v.split()) != 2:
                            errors.append(f"{b['_file']}:{n}: param needs <function> <parameter> (got {v!r})")
                    for v, n in keys.get("out-arg", []):
                        for spec in v.split():
                            if not re.fullmatch(r"[^:\s]+:\d+\+?(,\d+\+?)*", spec):
                                errors.append(f"{b['_file']}:{n}: out-arg must look like fgets:0 or scanf:1+ (got {spec!r})")
                    if not any(k in keys for k in ("attr", "call-result", "route-params", "decorated-params", "param-name",
                                                    "param", "out-arg")):
                        errors.append(f"{where}: source {b['_id']} needs attr, call-result, route-params, "
                                      f"decorated-params or param-name")
                    for v, n in keys.get("label", []):
                        if v not in ALL_LABELS:
                            errors.append(f"{b['_file']}:{n}: label must be one of {', '.join(ALL_LABELS)}")
                elif kind == "types":
                    for v, n in keys.get("writes", []):
                        parts = v.split()
                        if len(parts) != 2 or not re.fullmatch(r"(\*|\d+\+?)>(recv|\d+\+?)", parts[1]):
                            errors.append(f"{b['_file']}:{n}: writes needs <callee> <src>><dst>, e.g. strcpy 1>0 "
                                          f"or *.append 0>recv (got {v!r})")
                elif kind == "suppress":
                    if "rule" not in keys:
                        errors.append(f"{where}: suppress {b['_id']} needs a 'rule' line")
                    if "reason" not in keys:
                        errors.append(f"{where}: suppress {b['_id']} needs a 'reason' line (say why it is safe to ignore)")
    return errors, warnings


def _lint_rule(b, keys, errors, warnings, predicates):
    where, name = f"{b['_file']}:{b['_line']}", b["_id"]
    for need in ("kind", "cwe", "severity", "title", "message", "fix"):
        if need not in keys:
            errors.append(f"{where}: rule {name} needs a '{need}' line")
    if not any(k in keys for k in ("sink", "match")):
        errors.append(f"{where}: rule {name} needs at least one 'sink' (taint) or 'match' (pattern) line")
    for v, n in keys.get("kind", []):
        if v not in ("taint", "pattern", "logic"):
            errors.append(f"{b['_file']}:{n}: kind must be taint, pattern or logic (got {v!r})")
    for v, n in keys.get("severity", []):
        if v not in ("critical", "high", "medium", "low"):
            errors.append(f"{b['_file']}:{n}: severity must be critical, high, medium or low (got {v!r})")
    for v, n in keys.get("cwe", []):
        if not re.fullmatch(r"CWE-\d+", v):
            errors.append(f"{b['_file']}:{n}: cwe must look like CWE-89 (got {v!r})")
    for v, n in keys.get("labels", []):
        for lab in v.split():
            if lab not in ALL_LABELS:
                errors.append(f"{b['_file']}:{n}: unknown label {lab!r} (use: {', '.join(ALL_LABELS)})")
    for key in ("sink", "match"):
        for v, n in keys.get(key, []):
            try:
                spec = _parse_sink(v)
            except Exception:  # noqa: BLE001
                errors.append(f"{b['_file']}:{n}: cannot parse {key} {v!r}")
                continue
            if spec.special and spec.special not in KNOWN_SPECIALS:
                errors.append(f"{b['_file']}:{n}: unknown special matcher @{spec.special} "
                              f"(known: {', '.join('@' + x for x in sorted(KNOWN_SPECIALS))})")
            if spec.arg not in (None, "*") and not isinstance(spec.arg, int):
                errors.append(f"{b['_file']}:{n}: arg= must be a number or * (got {spec.arg!r})")
            for w in spec.when:
                if w not in predicates.PREDICATES:
                    errors.append(f"{b['_file']}:{n}: unknown condition when={w} "
                                  f"(known: {', '.join(sorted(predicates.PREDICATES))})")
            if key == "sink" and not spec.special and spec.arg is None and not spec.kw:
                warnings.append(f"{b['_file']}:{n}: sink {spec.pattern} has no arg= or kw=; it will never match")
