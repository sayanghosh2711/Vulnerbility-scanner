"""Taint engine over the shared IR.

Per function, a forward pass tracks a Value for each variable: taint origins
(source label + path steps), sanitizer-cleared vulnerability families, a
qualified type/name used for rule matching, and a few facts (constructor call,
method calls made on the object, string shape). Calls to project functions use
memoised summaries: which parameters reach which sinks, and which parameters
reach the return value. That gives cross-function and cross-file flows.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from . import logic, predicates
from .templates import Templates
from .ir import Module, dotted, str_value
from .rules import FAMILY_OF_CWE, RuleSet

NON_MEMORY_FAMILIES = frozenset(set(FAMILY_OF_CWE.values()) - {"memory"})
MAX_ORIGINS = 6
MAX_STEPS = 12
REAL_LABELS = ("user-input", "llm-output", "tool-arg")
SCALAR_NAMES = {
    # Python / TypeScript
    "int", "float", "bool", "UUID", "uuid.UUID", "datetime", "date", "datetime.date", "datetime.datetime", "Decimal",
    "PositiveInt", "NonNegativeInt", "StrictInt", "StrictBool", "StrictFloat", "number", "boolean", "bigint",
    # Java
    "long", "short", "byte", "double", "char", "Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean",
    "Character", "BigDecimal", "BigInteger", "LocalDate", "LocalDateTime", "Instant", "java.util.UUID",
    # C / C++
    "unsigned", "signed", "size_t", "ssize_t", "ptrdiff_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
    "uint16_t", "uint32_t", "uint64_t", "intptr_t", "uintptr_t", "off_t", "time_t", "pid_t", "uid_t", "gid_t",
}
SCALAR_PREFIX = re.compile(r"^(?:Optional\[)?(Literal\[|conint|condecimal|confloat)")


def is_scalar_ann(ann: str) -> bool:
    """True for annotations whose values cannot carry injection payloads (numbers, booleans, enums of literals)."""
    a = re.sub(r"\b(const|final|volatile|signed|unsigned|static|long|short)\b(?=\s+\w)", "", (ann or "")).strip()
    if not a:
        return False
    if SCALAR_PREFIX.match(a):
        return True
    parts = [p.strip() for p in re.split(r"\|", a.replace("Optional[", "").rstrip("]"))]
    parts = [p for p in parts if p not in ("None", "null", "undefined")]
    return bool(parts) and all(p in SCALAR_NAMES for p in parts)
HTML_RE = re.compile(r"<\s*/?\s*[a-zA-Z!]")
SQL_RE = re.compile(r"\b(select|insert|update|delete|replace)\b[\s\S]*\b(from|into|set|where|values)\b", re.I)
SECRET_NAME = re.compile(r"(secret|passw(or)?d|passwd|private_?key|api_?key|access_?key|signing_?key|auth_?token|"
                         r"^token$|_token$|_key$|^key$)", re.I)
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
UNTYPED_ANN = {"any", "unknown", "object", "Object", "{}", "Any", "typing.Any", "var", "auto", "decltype"}
STATIC_LANGS = ("java", "cpp")           # declared types are enforced, so typed locals are trustworthy
HOST_ATTRS = {"hostname", "host", "netloc", "origin"}
EXIT_CALLS = {"abort", "exit", "_exit", "fail", "reject", "redirect"}
CONST_CTORS = {"Set", "set", "frozenset", "Object.freeze", "Map", "tuple", "list"}


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    note: str


@dataclass(frozen=True)
class Origin:
    label: str
    steps: tuple

    def extend(self, step: Step, force: bool = False) -> "Origin":
        if not force and self.steps and (self.steps[-1].file, self.steps[-1].line) == (step.file, step.line):
            return self
        steps = self.steps + (step,)
        if len(steps) > MAX_STEPS:
            steps = steps[:2] + steps[-(MAX_STEPS - 2):]
        return Origin(self.label, steps)

    @property
    def real(self) -> bool:
        return not self.label.startswith("param:")


class Value:
    __slots__ = ("origins", "cleared", "qual", "model", "facts", "ctor", "derived", "fn", "ns", "shape", "const", "via")

    def __init__(self, origins=(), cleared=frozenset(), qual=None, model=None, facts=None, ctor=None,
                 derived=frozenset(), fn=None, ns=None, shape=frozenset(), const=False, via=None):
        self.origins = tuple(origins)
        self.cleared = frozenset(cleared)
        self.qual = qual
        self.model = model
        self.facts = facts if facts is not None else []
        self.ctor = ctor
        self.derived = frozenset(derived)
        self.fn = fn
        self.ns = ns
        self.shape = frozenset(shape)
        self.const = const
        self.via = via

    @property
    def tainted(self) -> bool:
        return bool(self.origins)

    def copy(self, **kw) -> "Value":
        v = Value(self.origins, self.cleared, self.qual, self.model, self.facts, self.ctor, self.derived,
                  self.fn, self.ns, self.shape, self.const, self.via)
        for k, val in kw.items():
            setattr(v, k, val)
        return v

    def taint_only(self) -> "Value":
        return Value(self.origins, self.cleared, derived=self.derived, shape=self.shape)

    def with_step(self, step: Step) -> "Value":
        if not self.origins:
            return self
        return self.copy(origins=tuple(o.extend(step) for o in self.origins))

    def is_cleared(self, fam: str) -> bool:
        return "all" in self.cleared or fam in self.cleared


def _cap(origins):
    seen, out = set(), []
    for o in sorted(origins, key=lambda o: (not o.real, len(o.steps))):
        key = (o.label, o.steps[0] if o.steps else None)
        if key not in seen:
            seen.add(key)
            out.append(o)
    return tuple(out[:MAX_ORIGINS])


def join(values, qual=None) -> Value:
    values = [v for v in values if v is not None]
    tainted = [v for v in values if v.tainted]
    origins = _cap([o for v in tainted for o in v.origins])
    cleared = frozenset.intersection(*[v.cleared for v in tainted]) if tainted else frozenset()
    derived = frozenset().union(*[v.derived for v in values]) if values else frozenset()
    shape = frozenset().union(*[v.shape for v in values]) if values else frozenset()
    return Value(origins, cleared, qual=qual, derived=derived, shape=shape)


@dataclass
class Summary:
    sinks: list = field(default_factory=list)        # (param_index, rule, sink_step, steps_after_param)
    ret_params: dict = field(default_factory=dict)   # param_index -> cleared frozenset
    ret_value: Value | None = None                   # return value from real sources / types
    ret_fn: tuple | None = None


EMPTY = Summary()


class Project:
    def __init__(self, modules: list, rules: RuleSet, root=None):
        self.mods = {m.module: m for m in modules}
        self.templates = Templates(root)
        self.field_store: dict = {}      # (module, class, attr) -> Value with real origins
        self.ctor_fields: dict = {}      # (module, class) -> {param index: {attr, ...}} set in the constructor
        self.field_changed = False
        self.rules = rules
        self.findings: dict = {}
        self._summaries: dict = {}
        self._progress: set = set()
        self._active_env: dict = {}
        self._final_env: dict = {}
        self._menv: dict = {}
        self._menv_progress: set = set()
        self.top_funcs = {}
        self.methods = {}
        for m in modules:
            tf, me = {}, {}
            for i, f in enumerate(m.functions):
                if f["parent"] is None and not f["callback"]:
                    if f["cls"]:
                        me.setdefault(f["cls"], {})[f["name"]] = i
                    elif f["name"] not in ("<anon>", "<lambda>"):
                        tf[f["name"]] = i
            self.top_funcs[m.module], self.methods[m.module] = tf, me
        # C/C++ has no import graph: resolve free functions, classes and out-of-line methods by name project-wide
        self.global_funcs, self.global_classes, self.global_methods = {}, {}, {}
        for m in modules:
            if m.lang != "cpp":
                continue
            for name, i in self.top_funcs[m.module].items():
                if m.functions[i]["body"] or name not in self.global_funcs:
                    self.global_funcs[name] = (m.module, i)
            for cls in m.classes:
                self.global_classes.setdefault(cls, m.module)
            for cls, methods in self.methods[m.module].items():
                for name, i in methods.items():
                    if m.functions[i]["body"] or (cls, name) not in self.global_methods:
                        self.global_methods[(cls, name)] = (m.module, i)

    # ------------------------------------------------------------ driver
    def run(self) -> list:
        for mid in self.mods:
            self.module_env(mid)
        for _round in range(3):  # re-run while new tainted class fields are discovered
            self.field_changed = False
            for mid, m in self.mods.items():
                for i, f in enumerate(m.functions):
                    if not f["callback"]:
                        self.summary(mid, i)
            if not self.field_changed:
                break
            self._summaries.clear()
            self._final_env.clear()
            self._active_env = {k: v for k, v in self._active_env.items() if k[0] == "module"}
        for m in self.mods.values():
            logic.check_module(self, Analyzer, m, self._logic_report)
        return sorted(self.findings.values(), key=lambda f: (f["file"], f["line"], f["rule"]))

    def module_env(self, mid: str) -> dict:
        if mid in self._menv:
            return self._menv[mid]
        if mid in self._menv_progress:
            return self._active_env.get(("module", mid), {})
        self._menv_progress.add(mid)
        an = Analyzer(self, self.mods[mid], None)
        self._active_env[("module", mid)] = an.env
        an.run_module()
        self._menv[mid] = an.env
        self._menv_progress.discard(mid)
        return an.env

    def env_chain(self, mid: str, idx):
        chain = []
        while idx is not None:
            key = (mid, idx)
            env = self._final_env.get(key) or self._active_env.get(key)
            if env is None:
                self.summary(mid, idx)
                env = self._final_env.get(key) or self._active_env.get(key) or {}
            chain.append(env)
            idx = self.mods[mid].functions[idx]["parent"]
        return chain

    def summary(self, mid: str, idx: int) -> Summary:
        key = (mid, idx)
        if key in self._summaries:
            return self._summaries[key]
        if key in self._progress:
            return EMPTY
        self._progress.add(key)
        m = self.mods[mid]
        parent = m.functions[idx]["parent"]
        closures = self.env_chain(mid, parent) if parent is not None else []
        an = Analyzer(self, m, idx, closures=closures)
        self._active_env[key] = an.env
        an.run_function()
        self._final_env[key] = an.env
        self._summaries[key] = an.summary
        self._progress.discard(key)
        return an.summary

    # ------------------------------------------------------------ naming
    def export(self, mid: str, name: str) -> Value:
        env = self.module_env(mid)
        if name in env:
            return env[name]
        if name in self.top_funcs.get(mid, {}):
            return Value(fn=(mid, self.top_funcs[mid][name]))
        m = self.mods[mid]
        if name in m.classes:
            return self.class_value(mid, name)
        sub = f"{mid}.{name}" if m.lang in ("python", "java") else f"{mid}/{name}"
        if sub in self.mods:
            return Value(ns=("module", sub))
        return Value()

    def class_value(self, mid: str, name: str) -> Value:
        return Value(qual=f"{mid}.{name}", ns=("class", mid, name))

    def class_info(self, qual: str):
        mid, _, name = qual.rpartition(".")
        m = self.mods.get(mid)
        if m and name in m.classes:
            return m, m.classes[name]
        gm = self.global_classes.get(qual)
        if gm:
            return self.mods[gm], self.mods[gm].classes[qual]
        return None, None

    def class_record(self, mid: str, cls: str) -> dict:
        info = self.mods[mid].classes.get(cls) if mid in self.mods else None
        if info is None and cls in self.global_classes:
            info = self.mods[self.global_classes[cls]].classes.get(cls)
        return info or {}

    def method_index(self, mid: str, cls: str, name: str):
        """(module, function index) of cls.name, also finding C++ methods defined out of line in another file."""
        idx = self.methods.get(mid, {}).get(cls, {}).get(name)
        if idx is not None:
            return (mid, idx)
        if cls in self.global_classes or (cls, name) in self.global_methods:
            return self.global_methods.get((cls, name))
        return None

    def is_model(self, qual: str, depth=0) -> bool:
        m, info = self.class_info(qual)
        if not info or depth > 5:
            return False
        for b in info["bases"]:
            if b.split(".")[-1] in ("BaseModel", "BaseSettings", "SQLModel"):
                return True
            sub = Analyzer(self, m, None).resolve_type(b)[0]
            if sub and self.is_model(sub, depth + 1):
                return True
        return False

    def resolve_import(self, imp: dict) -> Value:
        mod, name = imp["module"], imp["name"]
        if name and f"{mod}.{name}" in self.mods and mod not in self.mods:
            target = self.mods[f"{mod}.{name}"]
            if target.lang == "java":                      # import com.acme.Util  ->  class Util in Util.java
                return self.export(target.module, name)
            return Value(ns=("module", target.module))     # Python namespace package
        if mod in self.mods:
            if name is None:
                return Value(ns=("module", mod))
            if name == "default":
                return self.export(mod, "default")
            return self.export(mod, name)
        if name in (None, "default"):
            return Value(qual=mod)
        return Value(qual=f"{mod}.{name}")

    # ------------------------------------------------------------ findings
    def _logic_report(self, rule, mod, line, note):
        self.add_finding({"rule": rule.id, "cwe": rule.cwe, "severity": rule.severity, "title": rule.title,
                          "message": rule.message, "fix": rule.fix, "kind": rule.kind, "file": mod.path,
                          "line": line, "label": None, "lang": rule.lang, "snippet": mod.snippet(line).strip(),
                          "path": [{"file": mod.path, "line": line, "note": note}]})

    def add_finding(self, f: dict):
        key = (f["rule"], f["file"], f["line"])
        old = self.findings.get(key)
        if old is None or (old["kind"] == "taint" and len(f["path"]) > len(old["path"]) and not old.get("_locked")):
            self.findings[key] = f


class Analyzer:
    def __init__(self, proj: Project, mod: Module, fidx, closures=None, summary=None, recv_taint=None):
        self.p = proj
        self.m = mod
        self.lang = mod.lang
        self.fidx = fidx
        self.fn = mod.functions[fidx] if fidx is not None else None
        self.env: dict = {}
        self.closures = closures or []
        self.summary = summary if summary is not None else Summary()
        self.recv_taint = recv_taint
        self.returns: list = []
        self.route = None       # {"framework": "flask"|"fastapi"|..., "path": str}
        self.is_module = fidx is None

    # ------------------------------------------------------------ entry points
    def run_module(self):
        self.exec(self.m.body)

    def run_function(self):
        self.seed_params()
        self.exec(self.fn["body"])
        self.finish()

    def finish(self):
        s = self.summary
        real_rets = []
        for v in self.returns:
            for o in v.origins:
                if not o.real:
                    i = int(o.label.split(":")[1])
                    prev = s.ret_params.get(i)
                    s.ret_params[i] = v.cleared if prev is None else (prev & v.cleared)
            real_rets.append(v)
            if v.fn and s.ret_fn is None:
                s.ret_fn = v.fn
        if real_rets:
            j = join([r.copy(origins=tuple(o for o in r.origins if o.real)) for r in real_rets])
            quals = {r.qual for r in real_rets if r.qual}
            j.qual = quals.pop() if len(quals) == 1 else None
            models = {r.model for r in real_rets if r.model}
            j.model = models.pop() if len(models) == 1 else None
            s.ret_value = j

    # ------------------------------------------------------------ parameters / sources
    def step(self, line, note) -> Step:
        return Step(self.m.path, line, note)

    def decorator_quals(self):
        out = []
        for d in self.fn.get("decorators", []):
            target = d["func"] if d["k"] == "call" else d
            out.append((self.ev(target).qual or "", d))
        return out

    def seed_params(self):
        fn = self.fn
        decos = self.decorator_quals()
        route_src, tool_src = None, None
        for q, d in decos:
            for s in self.p.rules.sources_with(self.lang, "route-params"):
                if any(fnmatch.fnmatchcase(q, pat) for pat in s["route-params"]):
                    path = str_value(d["args"][0]) if d["k"] == "call" and d["args"] else None
                    self.route = {"framework": q.split(".")[0], "path": path or "", "decorator": d, "source": s}
                    route_src = s
            for s in self.p.rules.sources_with(self.lang, "decorated-params"):
                if any(fnmatch.fnmatchcase(q, pat) for pat in s["decorated-params"]):
                    tool_src = s
        converters = {}
        if self.route and self.route["path"]:
            for conv, name in re.findall(r"<(?:(\w+):)?(\w+)>", self.route["path"]):
                converters[name] = conv or "string"
        index = 0
        for p in fn["params"]:
            if p.get("self"):
                self.env[p["name"]] = Value(ns=("this", self.m.module, fn["cls"]))
                continue
            pname = p["name"] or "{…}"
            qual, model = self.resolve_type(p["ann"]) if p["ann"] else (None, None)
            if qual in UNTYPED_ANN:
                qual = None
            if not qual and p["name"]:
                for s in self.p.rules.sources_with(self.lang, "param-name"):
                    qual = s["param-name"].get(p["name"]) or qual
            origins = [Origin(f"param:{index}", (self.step(fn["line"], f"enters `{fn['name']}()` as `{pname}`"),))]
            if self.recv_taint is not None and index == 0 and self.recv_taint.tainted:
                origins += [o.extend(self.step(fn["line"], f"callback parameter `{pname}`"))
                            for o in self.recv_taint.origins]
            if route_src and self._route_param_tainted(p, qual, converters):
                origins.append(Origin(route_src["label"], (self.step(fn["line"], f"request parameter `{pname}`"),)))
            if tool_src:
                origins.append(Origin(tool_src["label"], (self.step(fn["line"], f"LLM tool argument `{pname}`"),)))
            for s in self.p.rules.sources_with(self.lang, "param"):
                if p["name"] and any(fnmatch.fnmatchcase(fn["name"], fp) and fnmatch.fnmatchcase(p["name"], pp)
                                     for fp, pp in s["param"]):
                    origins.append(Origin(s["label"], (self.step(fn["line"], f"source: `{pname}` of `{fn['name']}()`"),)))
            v = Value(_cap(origins), qual=qual, model=model)
            if p["name"]:
                self.env[p["name"]] = v
            elif p["pattern"]:
                self.bind(p["pattern"], v, None, fn["line"])
            index += 1
        if fn.get("cls") and "this" not in self.env and self.lang != "python":
            self.env["this"] = Value(ns=("this", self.m.module, fn["cls"]))

    def _route_param_tainted(self, p, qual, converters) -> bool:
        d = p.get("default")
        if d and d["k"] == "call":
            dq = self.ev(d["func"]).qual or ""
            if dq.endswith(".Depends") or dq.endswith(".Security"):
                return False
        if qual and qual.split(".")[-1] in ("Request", "Response", "BackgroundTasks", "WebSocket", "AsyncSession", "Session",
                                            "HttpServletRequest", "HttpServletResponse", "Model", "ModelMap", "Principal",
                                            "Authentication", "BindingResult", "HttpSession", "Locale", "Pageable",
                                            "RedirectAttributes", "Errors", "WebRequest", "ServerWebExchange"):
            return False
        if p["ann"] and is_scalar_ann(p["ann"]):
            return False
        if p["name"] in converters and converters[p["name"]] in ("int", "float", "uuid"):
            return False
        return True

    def resolve_type(self, ann: str):
        ann = (ann or "").strip()
        m = re.match(r"^(?:Optional|Annotated|Union)\[\s*([^\],]+)", ann)
        if m:
            ann = m.group(1).strip()
        m = re.match(r"[A-Za-z_$][\w.$]*", ann)
        if not m:
            return None, None
        name = m.group(0)
        head, _, rest = name.partition(".")
        if head in self.m.classes and not rest:
            q = f"{self.m.module}.{head}"
            return q, (q if self.p.is_model(q) else None)
        if head in self.m.imports:
            v = self.p.resolve_import(self.m.imports[head])
            if v.ns and v.ns[0] == "class":
                return v.qual, (v.qual if self.p.is_model(v.qual) else None)
            if v.ns and v.ns[0] == "module" and rest:
                v = self.p.export(v.ns[1], rest)
                if v.ns and v.ns[0] == "class":
                    return v.qual, (v.qual if self.p.is_model(v.qual) else None)
                return v.qual, None
            if v.qual:
                return (v.qual + ("." + rest if rest else "")), None
        return name, None

    # ------------------------------------------------------------ names
    def lookup(self, name: str) -> Value:
        if name in self.env:
            return self.env[name]
        for env in self.closures:
            if name in env:
                return env[name]
        if self.lang in STATIC_LANGS and name != "this":
            implicit = self._implicit_this(name)
            if implicit is not None:
                return implicit
        if self.is_module:
            menv = self.p._menv.get(self.m.module, self.env)  # finished module env, or the one being built
        else:
            menv = self.p.module_env(self.m.module)
        if name in menv:
            return menv[name]
        if name in self.p.top_funcs[self.m.module]:
            return Value(fn=(self.m.module, self.p.top_funcs[self.m.module][name]))
        if name in self.m.classes:
            return self.p.class_value(self.m.module, name)
        if name in self.m.imports:
            return self.p.resolve_import(self.m.imports[name])
        if self.lang == "java":
            pkg = self.m.module.rpartition(".")[0]
            cand = f"{pkg}.{name}" if pkg else name
            if cand in self.p.mods and name in self.p.mods[cand].classes:
                return self.p.class_value(cand, name)
        if self.lang == "cpp":
            if name in self.p.global_funcs:
                return Value(fn=self.p.global_funcs[name])
            if name in self.p.global_classes:
                return self.p.class_value(self.p.global_classes[name], name)
        return Value(qual=name)

    def _implicit_this(self, name: str):
        """Java/C++ code reads fields and calls methods of its own class without `this.`"""
        this = self.env.get("this") or next((env["this"] for env in self.closures if "this" in env), None)
        if this is None or not this.ns or this.ns[0] != "this":
            return None
        _, mid, cls = this.ns
        info = self.p.class_record(mid, cls)
        if name in info.get("fields", {}) or (mid, cls, name) in self.p.field_store:
            return self.member(this, name, 0)
        ref = self.p.method_index(mid, cls, name)
        if ref is not None:
            return Value(fn=ref)
        return None

    # ------------------------------------------------------------ expressions
    def ev(self, e) -> Value:
        if e is None:
            return Value()
        k = e["k"]
        if k == "name":
            v = self.lookup(e["id"])
            if v.qual == e["id"] and not v.ns and not v.fn and e["id"] not in self.env:
                v = self._source_check(v, e["id"], e["line"], text=e["id"])
            return v.copy(derived=v.derived | {e["id"]}) if (e["id"] in self.env or v.tainted) else v
        if k == "lit":
            return Value(qual="str" if e["t"] == "str" else None)
        if k == "attr":
            d = dotted(e)
            if d and d in self.env:
                return self.env[d]
            return self.member(self.ev(e["obj"]), e["attr"], e["line"], text=d)
        if k == "sub":
            base = self.ev(e["obj"])
            self.ev(e["key"])
            key = str_value(e["key"])
            if key is not None and (base.ns or base.model or base.qual):
                return self.member(base, key, e["line"])
            return Value(base.origins, base.cleared, derived=base.derived)
        if k == "call":
            return self.ev_call(e)
        if k == "str":
            parts = [self.ev(p) for p in e["parts"]]
            lits = "".join(str(p["v"]) for p in e["parts"] if p["k"] == "lit" and p["t"] == "str")
            v = join(parts, qual="str")
            shape = set(v.shape)
            if HTML_RE.search(lits):
                shape.add("html")
            if SQL_RE.search(lits):
                shape.add("sql")
            return v.copy(shape=frozenset(shape))
        if k == "bin":
            return join([self.ev(e["l"]), self.ev(e["r"])])
        if k == "cmp":
            self.ev(e["l"])
            for r in e["rs"]:
                self.ev(r)
            return Value()
        if k == "boolop":
            return join([self.ev(v) for v in e["vals"]])
        if k == "not":
            self.ev(e["v"])
            return Value()
        if k == "ifexp":
            self.ev(e["test"])
            body, orelse = self.ev(e["body"]), self.ev(e["orelse"])
            x, positive = self.membership(e["test"])
            kept = e["body"] if positive else e["orelse"]
            if x is not None and dotted(x) and dotted(x) == dotted(kept):
                if positive:
                    body = body.copy(cleared=body.cleared | {"all"})
                else:
                    orelse = orelse.copy(cleared=orelse.cleared | {"all"})
            return join([body, orelse])
        if k == "coll":
            items = [self.ev(x) for x in e["items"] if x]
            keys = [self.ev(x) for x in e.get("keys", []) if isinstance(x, dict)]
            v = join(items + keys, qual=e["t"])
            v.const = self.is_module and all(x and x["k"] == "lit" for x in e["items"]) and bool(e["items"])
            v.ctor = e
            return v
        if k == "func":
            return Value(fn=(self.m.module, e["fn"]))
        if k == "other":
            return join([self.ev(c) for c in e["ch"]])
        return Value()

    def member(self, base: Value, attr: str, line: int, text: str | None = None) -> Value:
        if base.ns:
            kind = base.ns[0]
            if kind == "module":
                return self.p.export(base.ns[1], attr)
            if kind == "this":
                _, mid, cls = base.ns
                key = f"this.{attr}"
                if key in self.env:
                    return self.env[key]
                for env in self.closures:
                    if key in env:
                        return env[key]
                mod = self.p.mods[mid]
                info = self.p.class_record(mid, cls)
                stored = self.p.field_store.get((mid, cls, attr))
                if attr in info.get("fields", {}):
                    sub = Analyzer(self.p, mod, None)
                    qual, model = sub.resolve_type(info["fields"][attr])
                    v = self._source_check(Value(qual=qual, model=model), qual, line)
                    if stored is not None:
                        v = v.copy(origins=_cap(v.origins + stored.origins), cleared=stored.cleared)
                    return v
                if stored is not None:
                    return stored.copy(qual=f"$.{attr}")
                ref = self.p.method_index(mid, cls, attr)
                if ref is not None:
                    return Value(fn=ref)
                return Value(qual=f"$.{attr}")
            if kind == "class":
                ref = self.p.method_index(base.ns[1], base.ns[2], attr)
                if ref is not None:                              # static method: Util.run(x)
                    return Value(fn=ref)
                menv = self.p.module_env(base.ns[1]) if self.p.mods[base.ns[1]].lang == "java" else {}
                if attr in menv:                                 # static field: Config.KEY
                    return menv[attr]
                return Value(qual=f"{base.qual}.{attr}")
        if base.model:
            _, info = self.p.class_info(base.model)
            ann = (info or {}).get("fields", {}).get(attr)
            if ann is not None:
                if is_scalar_ann(ann):
                    return Value(qual=ann)
                sub_q, sub_model = Analyzer(self.p, self.p.class_info(base.model)[0], None).resolve_type(ann)
                return Value(base.origins, base.cleared, qual=sub_q, model=sub_model, derived=base.derived)
        if base.qual and not base.ns:
            cmod, cinfo = self.p.class_info(base.qual)
            if cinfo is not None:
                cls = base.qual.rsplit(".", 1)[-1]
                ref = self.p.method_index(cmod.module, cls, attr)
                if ref is not None:
                    return Value(fn=ref, ns=None)
                stored = self.p.field_store.get((cmod.module, cls, attr))
                if stored is not None:
                    return stored.copy(qual=f"$.{attr}")
        q = f"{base.qual or '$'}.{attr}"
        v = Value(base.origins, base.cleared, qual=q, derived=base.derived)
        return self._source_check(v, q, line, text)

    def _source_check(self, v: Value, q: str | None, line: int, text: str | None = None) -> Value:
        if q and not q.startswith("$"):
            src = self.p.rules.source_attr(self.lang, q)
            if src:
                short = text or (q.split(".", 1)[-1] if q.count(".") > 1 else q)
                o = Origin(src["label"], (self.step(line, f"source: {short}"),))
                return v.copy(origins=_cap(v.origins + (o,)))
        return v

    # ------------------------------------------------------------ calls
    def ev_call(self, e) -> Value:
        f = e["func"]
        recv, recv_expr = None, None
        if f["k"] == "attr":
            recv_expr = f["obj"]
            d = dotted(f)
            recv = self.ev(recv_expr)
            callee = self.env[d] if d and d in self.env else self.member(recv, f["attr"], f["line"])
        else:
            callee = self.ev(f)
        qual = callee.qual or "$"
        args, callbacks = [], []
        for a in e["args"]:
            if a["k"] == "func":
                callbacks.append(a)
                args.append(Value(fn=(self.m.module, a["fn"])))
            else:
                args.append(self.ev(a))
        kwv = {}
        for k2, a in e["kw"].items():
            if a["k"] == "func":
                callbacks.append(a)
                kwv[k2] = Value(fn=(self.m.module, a["fn"]))
            else:
                kwv[k2] = self.ev(a)
        rules = self.p.rules
        line = e["line"]
        fn_qual = self.p.mods[callee.fn[0]].functions[callee.fn[1]]["qual"] if callee.fn else None
        ctx = {"call": e, "args": e["args"], "kw": e["kw"], "argv": args, "kwv": kwv, "recv": recv,
               "an": self, "qual": qual, "fn_qual": fn_qual}

        if qual != "$" and rules.is_alias(self.lang, qual) and args:
            result = args[0].copy(origins=(), facts=[])
        elif fn_qual and rules.sanitizer(self.lang, fn_qual, custom_only=True):
            # only user-written sanitizers may vouch for functions defined in the scanned project
            result = self._sanitized(rules.sanitizer(self.lang, fn_qual, custom_only=True), args, kwv, fn_qual)
        elif callee.fn:
            result = self.apply_summary(callee.fn, args, kwv, e, method=f["k"] == "attr" and recv is not None
                                        and recv.ns is not None and recv.ns[0] == "this")
        elif callee.ns and callee.ns[0] == "class":
            model = callee.qual if self.p.is_model(callee.qual) else None
            result = join(args + list(kwv.values()), qual=callee.qual)
            result.model, result.ctor = model, e
            self.construct(callee.ns[1], callee.ns[2], args, kwv, e)
        else:
            result = self._external_call(e, qual, callee, recv, args, kwv)

        self.check_sinks(ctx, line)
        if qual != "$" or fn_qual:
            self.apply_writes(e, fn_qual or qual, args, recv_expr, line)
        if recv is not None and recv_expr is not None and recv_expr["k"] == "name":
            target = self.env.get(recv_expr["id"]) or self.lookup(recv_expr["id"])
            target.facts.append((f["attr"], e))
        for cb in callbacks:
            self.run_callback(cb["fn"], recv if recv is not None and recv.tainted else None)
        return result

    def _external_call(self, e, qual, callee, recv, args, kwv) -> Value:
        rules = self.p.rules
        everything = [callee] + args + list(kwv.values())
        if qual != "$":
            san = rules.sanitizer(self.lang, qual)
            if san:
                return self._sanitized(san, args, kwv, qual)
            src = rules.source_call(self.lang, qual)
            if src:
                o = Origin(src["label"], (self.step(e["line"], f"source: {qual.rsplit('.', 1)[-1]}() result"),))
                return Value((o,), qual=f"{qual}()", model=(recv.model if recv is not None else None))
            if qual.endswith(".with_structured_output") and args and args[0].ns and args[0].ns[0] == "class":
                return Value(qual=qual.rsplit(".", 1)[0], model=args[0].qual)
        result = join(everything)
        if qual in CONST_CTORS and args and args[0].const:
            result.const = True
        rt = rules.return_type(self.lang, qual) if qual != "$" else None
        last = qual.rsplit(".", 1)[-1].split("/")[-1]
        if rt:
            result.qual = rt
        elif qual != "$" and (e.get("new") or (last[:1].isupper() and not qual.startswith("$"))):
            result.qual = qual
            result.ctor = e
        if qual == "require" and e["args"] and str_value(e["args"][0]):
            result = Value(qual=str_value(e["args"][0]))
        if e["args"] and dotted(e["args"][0]):
            result.via = dotted(e["args"][0])
        return result

    def _sanitized(self, san, args, kwv, qual=None) -> Value:
        if "all" in san["clears"]:
            return Value(qual=qual)
        v = join(args + list(kwv.values()))
        return v.copy(cleared=v.cleared | frozenset(san["clears"]))

    def apply_summary(self, fnref, args, kwv, e, method=False) -> Value:
        mid, idx = fnref
        callee_fn = self.p.mods[mid].functions[idx]
        s = self.p.summary(mid, idx)
        params = [p for p in callee_fn["params"] if not p.get("self")]
        by_index = {}
        for i, a in enumerate(args):
            if i < len(params):
                by_index[i] = a
        for name, a in kwv.items():
            for i, p in enumerate(params):
                if p["name"] == name:
                    by_index[i] = a
        call_step = self.step(e["line"], f"passed to `{callee_fn['name']}()`")
        for (i, rule, sink_step, steps) in s.sinks:
            a = by_index.get(i)
            if a is None or not a.tainted:
                continue
            fam = rule.family
            if a.is_cleared(fam):
                continue
            for o in a.origins:
                path = o.extend(call_step, force=True).steps + tuple(steps)
                if o.real and o.label in rule.labels:
                    self.p.add_finding(self._finding(rule, sink_step.file, sink_step.line, path, o.label))
                elif not o.real:
                    self.summary.sinks.append((int(o.label.split(":")[1]), rule, sink_step, tuple(path)))
        parts = []
        for i, cleared in s.ret_params.items():
            a = by_index.get(i)
            if a is not None and a.tainted:
                parts.append(a.copy(cleared=a.cleared | cleared).with_step(call_step).taint_only())
        if s.ret_value is not None:
            parts.append(s.ret_value)
        result = join(parts)
        if s.ret_value is not None:
            result.qual, result.model = s.ret_value.qual, s.ret_value.model
            result.shape = result.shape | s.ret_value.shape
        if s.ret_fn:
            result.fn = s.ret_fn
        return result

    def construct(self, mid, cls, args, kwv, e):
        ctor_name = "__init__" if self.p.mods[mid].lang == "python" else "constructor"
        ref = self.p.method_index(mid, cls, ctor_name)
        if ref is None:
            return
        self.apply_summary(ref, args, kwv, e)
        params = [p for p in self.p.mods[ref[0]].functions[ref[1]]["params"] if not p.get("self")]
        for i, attrs in self.p.ctor_fields.get((mid, cls), {}).items():
            a = args[i] if i < len(args) else kwv.get(params[i]["name"]) if i < len(params) else None
            if a is not None and a.tainted:
                step = self.step(e["line"], f"passed to `{cls}()`")
                for attr in attrs:
                    self.store_field((mid, cls, attr), a.with_step(step), e["line"])

    @staticmethod
    def _select(items, spec):
        """Indices named by `0`, `2+` (2 and later), `*` (all) or `0,2`."""
        n, out = len(items), []
        for part in spec.split(","):
            if part == "*":
                out.extend(range(n))
            elif part.endswith("+"):
                out.extend(range(int(part[:-1]), n))
            elif part.isdigit() and int(part) < n:
                out.append(int(part))
        return out

    def lvalue_name(self, e):
        """Variable that a write through this argument expression lands in (&buf, buf[i], *p, sb.append(a))."""
        if e is None:
            return None
        k = e["k"]
        if k == "name":
            return e["id"]
        if k == "attr":
            return dotted(e) or self.lvalue_name(e["obj"])
        if k == "sub":
            return self.lvalue_name(e["obj"])
        if k == "other" and len(e["ch"]) == 1:
            return self.lvalue_name(e["ch"][0])
        if k == "call" and e["func"]["k"] == "attr":
            return self.lvalue_name(e["func"]["obj"])
        return None

    def _is_variable(self, name):
        if name.startswith(("this.", "self.")):
            return True
        return any(name in env for env in [self.env] + self.closures) or \
            bool(self.lang in STATIC_LANGS and self._implicit_this(name.split(".")[0]))

    def _merge_into(self, name, v):
        for env in [self.env] + self.closures:
            if name in env:
                old = env[name]
                merged = join([old, v])
                env[name] = merged.copy(qual=old.qual, model=old.model, ns=old.ns, fn=old.fn, ctor=old.ctor,
                                        facts=old.facts)
                return
        self.env[name] = v

    def apply_writes(self, e, qual, args, recv_expr, line):
        short = qual.rsplit(".", 1)[-1]
        for s in self.p.rules.sources_with(self.lang, "out-arg"):
            for spec in s["out-arg"]:
                pat, _, idx = spec.partition(":")
                if fnmatch.fnmatchcase(qual, pat):
                    for i in self._select(e["args"], idx):
                        name = self.lvalue_name(e["args"][i])
                        if name:
                            o = Origin(s["label"], (self.step(line, f"source: {short}() writes into `{name}`"),))
                            self._merge_into(name, Value((o,)))
        for pat, src, dst in self.p.rules.writes.get(self.lang, []):
            if not fnmatch.fnmatchcase(qual, pat):
                continue
            v = join([args[i] for i in self._select(args, src)])
            if not v.tainted:
                continue
            targets = [recv_expr] if dst == "recv" else [e["args"][i] for i in self._select(e["args"], dst)]
            for t in targets:
                name = self.lvalue_name(t)
                if name and dst == "recv" and not self._is_variable(name):
                    continue                      # std::getline(...) must not taint the namespace `std`
                if name:
                    self._merge_into(name, v.taint_only().with_step(self.step(line, f"written into `{name}` by {short}()")))

    def run_callback(self, idx, recv_taint):
        cb = Analyzer(self.p, self.m, idx, closures=[self.env] + self.closures, summary=self.summary,
                      recv_taint=recv_taint)
        cb.route = None
        cb.seed_params()
        cb.exec(cb.fn["body"])

    # ------------------------------------------------------------ sinks
    def check_sinks(self, ctx, line):
        for rule in self.p.rules.for_lang(self.lang):
            # user rules may name calls to functions defined in the scanned project; built-ins keep using the call name
            qual = ctx["fn_qual"] if (ctx.get("fn_qual") and rule.custom) else ctx["qual"]
            for spec in rule.sinks:
                if spec.special == "unescaped-template" and any(fnmatch.fnmatchcase(qual, x) for x in spec.extra):
                    self.check_template(rule, ctx, line)
                    continue
                if spec.special or not spec.matches(qual):
                    continue
                if not all(predicates.check(w, ctx) for w in spec.when):
                    continue
                if rule.kind == "pattern":
                    self.p.add_finding(self._finding(rule, self.m.path, line,
                                                     (self.step(line, f"call to {qual}"),), None))
                    continue
                value = None
                if spec.kw and spec.kw in ctx["kwv"]:
                    value = ctx["kwv"][spec.kw]
                elif spec.arg == "*":
                    value = join(ctx["argv"])
                elif isinstance(spec.arg, int) and spec.arg < len(ctx["argv"]):
                    value = ctx["argv"][spec.arg]
                if value is not None:
                    self.report(rule, value, line, f"sink: {qual.rsplit('.', 1)[-1] if '.' in qual else qual}()")

    def check_template(self, rule, ctx, line):
        name = next((str_value(a) for a in ctx["args"] if str_value(a)), None)
        if not name:
            return
        unsafe = self.p.templates.unescaped(self.lang, name)
        if not unsafe:
            return
        variables = dict(ctx["kwv"])
        for a in ctx["args"]:
            if a["k"] == "coll" and a["t"] in ("dict", "object"):
                for k, v in zip(a["keys"], a["items"]):
                    if str_value(k):
                        variables[str_value(k)] = self.ev(v)
        for var, (tfile, tline) in unsafe.items():
            top = var.split(".")[0]
            if top in variables:
                self.report(rule, variables[top], line, f"sink: `{var}` rendered unescaped in {tfile}:{tline}")

    def report(self, rule, value: Value, line: int, desc: str):
        if not value.tainted or value.is_cleared(rule.family):
            return
        sink = self.step(line, desc)
        for o in value.origins:
            if o.real and o.label in rule.labels:
                path = o.extend(sink, force=True).steps
                self.p.add_finding(self._finding(rule, self.m.path, line, path, o.label))
            elif not o.real:
                # summary paths start with this function's own parameter step
                self.summary.sinks.append((int(o.label.split(":")[1]), rule, sink, o.extend(sink, force=True).steps))

    def _finding(self, rule, file, line, path, label) -> dict:
        mod = next((m for m in self.p.mods.values() if m.path == file), self.m)
        return {"rule": rule.id, "cwe": rule.cwe, "severity": rule.severity, "title": rule.title,
                "message": rule.message, "fix": rule.fix, "kind": rule.kind, "file": file, "line": line,
                "label": label, "lang": rule.lang, "snippet": mod.snippet(line).strip(),
                "path": [{"file": s.file, "line": s.line, "note": s.note} for s in path]}

    def special_rules(self, name):
        for rule in self.p.rules.for_lang(self.lang):
            for spec in rule.sinks:
                if spec.special == name:
                    yield rule, spec

    # ------------------------------------------------------------ statements
    def exec(self, stmts):
        for s in stmts:
            k = s["k"]
            if k == "assign":
                v = self.ev(s["value"])
                if self.lang in STATIC_LANGS and s.get("ann"):
                    v = self.typed(v, s["ann"])
                for t in s["targets"]:
                    self.bind(t, v, s["value"], s["line"])
                self.check_secret(s)
            elif k == "expr":
                self.ev(s["value"])
            elif k == "ret":
                if s.get("value") is not None:
                    v = self.ev(s["value"])
                    self.returns.append(v)
                    if self.route and self.route["framework"] == "flask" and "html" in v.shape:
                        for rule, _ in self.special_rules("return-html"):
                            self.report(rule, v, s["line"], "sink: HTML response body")
            elif k == "if":
                self.ev(s["test"])
                self.exec(s["body"])
                self.exec(s["orelse"])
                if not s["orelse"] and self.exits(s["body"]):
                    self.apply_guard(s["test"])
            elif k == "loop":
                it = self.ev(s["iter"]) if s.get("iter") else Value()
                if s.get("target"):
                    self.bind(s["target"], Value(it.origins, it.cleared, derived=it.derived), None, s["line"])
                self.exec(s["body"])
            elif k == "try":
                self.exec(s["body"])
                for h in s["handlers"]:
                    self.exec(h)
                self.exec(s["final"])
            elif k == "with":
                for item in s["items"]:
                    v = self.ev(item["ctx"])
                    if item.get("target"):
                        self.bind(item["target"], v, item["ctx"], s["line"])
                self.exec(s["body"])
            elif k == "def":
                fn = self.m.functions[s["fn"]]
                self.env[fn["name"]] = Value(fn=(self.m.module, s["fn"]))

    # ------------------------------------------------------------ validation guards
    def is_const(self, e) -> bool:
        if e is None:
            return False
        if e["k"] == "coll":
            return bool(e["items"]) and all(x and x["k"] == "lit" for x in e["items"])
        if e["k"] in ("name", "attr"):
            return self.ev(e).const
        if e["k"] == "call":
            q = self.ev(e["func"]).qual or ""
            return q in CONST_CTORS and bool(e["args"]) and self.is_const(e["args"][0])
        return False

    def membership(self, t):
        """(X, True) for `X in CONST` / CONST.has(X); (X, False) for the negated forms."""
        if t["k"] == "cmp" and len(t["ops"]) == 1 and t["ops"][0] in ("in", "notin") and self.is_const(t["rs"][0]):
            return t["l"], t["ops"][0] == "in"
        if t["k"] == "call" and t["func"]["k"] == "attr" and t["func"]["attr"] in ("has", "includes", "__contains__") \
                and t["args"] and self.is_const(t["func"]["obj"]):
            return t["args"][0], True
        if t["k"] == "not":
            x, pos = self.membership(t["v"])
            return (x, not pos) if x is not None else (None, False)
        return None, False

    def exits(self, body) -> bool:
        if not body:
            return False
        last = body[-1]
        if last["k"] in ("ret", "raise"):
            return True
        if last["k"] == "expr" and last["value"]["k"] == "call":
            name = dotted(last["value"]["func"]) or ""
            return name.split(".")[-1] in EXIT_CALLS
        return False

    def apply_guard(self, test):
        """Code after `if <reject-condition>: return/abort` only runs when the condition is false."""
        disjuncts = test["vals"] if test["k"] == "boolop" and test["op"] == "or" else [test]
        for d in disjuncts:
            x, positive = self.membership(d)
            if x is not None and not positive:          # `X not in ALLOWED` / `!ALLOWED.has(X)`
                self.mark_validated(x)
            elif d["k"] == "cmp" and d["ops"] == ["ne"] and (d["rs"][0]["k"] == "lit" or d["l"]["k"] == "lit"):
                self.mark_validated(d["l"] if d["rs"][0]["k"] == "lit" else d["rs"][0], pinned=True)
            elif d["k"] == "cmp" and d["ops"] == ["eq"] and d["rs"][0]["k"] == "lit" and d["l"]["k"] == "call" \
                    and (dotted(d["l"]["func"]) or "").split(".")[-1] in ("isIP", "isIPv4", "isIPv6", "isUUID", "isInt"):
                if d["l"]["args"]:
                    self.mark_validated(d["l"]["args"][0])

    def _clear(self, name, fams):
        for env in [self.env] + self.closures:
            if name in env:
                v = env[name]
                env[name] = v.copy(cleared=v.cleared | frozenset(fams))
                return

    def mark_validated(self, x, pinned=False):
        d = dotted(x)
        if x["k"] == "name" or (pinned and d and d in self.env):
            self._clear(d, {"all"})
        elif x["k"] == "attr" and x["attr"] in HOST_ATTRS:
            base = x["obj"]
            bd = dotted(base)
            if bd:
                via = self.ev(base).via
                self._clear(bd, {"ssrf"})
                if via and via != bd:
                    self._clear(via, {"ssrf"})

    def bind(self, t, v: Value, value_expr, line):
        k = t["k"]
        if k == "name":
            nv = v.with_step(self.step(line, f"assigned to `{t['id']}`")) if v.tainted else v
            self.env[t["id"]] = nv
        elif k == "attr":
            for rule, spec in self.special_rules("assign-attr"):
                if t["attr"] in spec.extra:
                    self.report(rule, v, line, f"sink: .{t['attr']} assignment")
            d = dotted(t)
            if d:
                self.env[d] = v
            elif t["obj"]["k"] == "name" and t["obj"]["id"] == "this":
                self.env[f"this.{t['attr']}"] = v
            else:
                self.ev(t["obj"])
            if t["obj"]["k"] == "name":
                owner = self.lookup(t["obj"]["id"])
                if owner.ns and owner.ns[0] == "this":
                    self.store_field((owner.ns[1], owner.ns[2], t["attr"]), v, line)
        elif k == "sub":
            self.ev(t["obj"])
            if self.lang in STATIC_LANGS and v.tainted:             # buf[i] = c taints buf
                name = self.lvalue_name(t)
                if name:
                    self._merge_into(name, v.taint_only())
        elif k == "pattern":
            items = value_expr["items"] if value_expr and value_expr["k"] == "coll" else None
            for el in t["elts"]:
                if el.get("key") is not None:
                    sub = self.member(v, el["key"], line)
                elif items is not None and el.get("index") is not None and el["index"] < len(items):
                    sub = self.ev(items[el["index"]])
                else:
                    sub = Value(v.origins, v.cleared, derived=v.derived)
                if el.get("default"):
                    sub = join([sub, self.ev(el["default"])], qual=sub.qual).copy(model=sub.model)
                self.bind(el["target"], sub, None, line)
            if t.get("rest"):
                self.bind(t["rest"], Value(v.origins, v.cleared, derived=v.derived), None, line)

    def typed(self, v: Value, ann: str) -> Value:
        """Apply a Java/C++ declared type: gives the variable its class for rule matching, and numbers carry no payload."""
        if v.ns or v.fn:
            return v
        qual, model = self.resolve_type(ann.rstrip("*&[] "))
        if v.qual is None and qual and qual not in UNTYPED_ANN:
            v = v.copy(qual=qual, model=model)
        if v.tainted and is_scalar_ann(ann):
            v = v.copy(cleared=v.cleared | NON_MEMORY_FAMILIES)   # a tainted length can still overflow a buffer
        return v

    def store_field(self, key, v: Value, line):
        if self.fn and self.fn["name"] in ("__init__", "constructor"):
            for o in v.origins:
                if not o.real:
                    i = int(o.label.split(":")[1])
                    self.p.ctor_fields.setdefault(key[:2], {}).setdefault(i, set()).add(key[2])
        real = tuple(o.extend(self.step(line, f"stored in field `{key[2]}`"), force=True) for o in v.origins if o.real)
        if not real:
            return
        old = self.p.field_store.get(key)
        new = join([old, Value(real, v.cleared, shape=v.shape)]) if old else Value(_cap(real), v.cleared, shape=v.shape)
        sig = lambda val: {(o.label, o.steps[0]) for o in val.origins} if val else set()  # noqa: E731
        if sig(new) != sig(old):
            self.p.field_changed = True
        self.p.field_store[key] = new

    def check_secret(self, s):
        value = s["value"]
        lit = str_value(value)
        if lit is None:
            return
        for t in s["targets"]:
            name = None
            if t["k"] == "name":
                name = t["id"]
            elif t["k"] == "attr":
                name = t["attr"]
            elif t["k"] == "sub":
                name = str_value(t["key"])
            hit = PEM_RE.search(lit) or (name and SECRET_NAME.search(name) and len(lit) >= 8
                                         and not re.fullmatch(r"[A-Z0-9_]+", lit) and " " not in lit.strip())
            if hit:
                for rule, _ in self.special_rules("hardcoded-secret"):
                    self.p.add_finding(self._finding(rule, self.m.path, s["line"],
                                                     (self.step(s["line"], f"literal assigned to `{name}`"),), None))
                return
