"""Structural authorization checks (`kind logic` rules matched by @missing-authz and @idor).

These need route context rather than data flow:
  missing-authz  a DELETE route with no auth decorator, dependency or middleware
  idor           an authenticated route that loads a record by an id taken from the
                 URL path, without any reference to the current user in that lookup
"""
from __future__ import annotations

import re

from .ir import dotted, str_value, walk, walk_stmts, stmt_exprs

AUTH_RE = re.compile(r"(login_required|auth|authori[sz]|permission|require_?role|admin_required|jwt_required|"
                     r"current_user|verify_token|isAuthenticated|isAuthorized|requireAuth|ensureLoggedIn|passport|"
                     r"denyAll|roles?_required|security\.)", re.I)
USER_RE = re.compile(r"(\bg\.user\b|current_user|request\.user|req\.user|\.user\b|\buser_?id\b|\bowner|UserId\b|session\[)",
                     re.I)
ID_KEY = re.compile(r"^(id|_id|\w+_id|\w+Id)$")
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "all"}
ORM_METHODS = {"findOne", "findByPk", "findAll", "findById", "update", "destroy", "deleteOne", "findOneAndUpdate"}


def text(e) -> str:
    """Compact source-like rendering of an IR expression for pattern checks."""
    if not isinstance(e, dict):
        return ""
    k = e["k"]
    if k == "name":
        return e["id"]
    if k == "attr":
        return f"{text(e['obj'])}.{e['attr']}"
    if k == "sub":
        return f"{text(e['obj'])}[{text(e['key'])}]"
    if k == "call":
        return f"{text(e['func'])}({', '.join(text(a) for a in e['args'])})"
    if k == "lit":
        return repr(e["v"])
    if k == "coll":
        if e["t"] in ("dict", "object"):
            return "{" + ", ".join(f"{text(k2) if k2 else '...'}: {text(v)}" for k2, v in zip(e["keys"], e["items"])) + "}"
        return "[" + ", ".join(text(x) for x in e["items"]) + "]"
    return " ".join(text(c) for c in walk(e) if c is not e and c["k"] in ("name", "attr"))[:200]


def _calls(fn):
    for s in walk_stmts(fn["body"]):
        for e in stmt_exprs(s):
            for node in walk(e):
                if node["k"] == "call":
                    yield node


def check_module(project, analyzer_cls, mod, report):
    rules = {r.sinks[0].special: r for r in project.rules.for_lang(mod.lang)
             if r.kind == "logic" and r.sinks and r.sinks[0].special}
    if not rules:
        return
    if mod.lang == "python":
        _python(project, analyzer_cls, mod, rules, report)
    else:
        _js(project, analyzer_cls, mod, rules, report)


# ------------------------------------------------------------------ Python
def _python(project, analyzer_cls, mod, rules, report):
    an = analyzer_cls(project, mod, None)
    for fn in mod.functions:
        if fn["parent"] is not None or fn["callback"]:
            continue
        route, auth, methods, path = None, False, set(), ""
        for d in fn["decorators"]:
            target = d["func"] if d["k"] == "call" else d
            q = an.ev(target).qual or dotted(target) or ""
            if re.match(r"(flask\.(Blueprint|Flask)\.route|fastapi\.(FastAPI|APIRouter)\.\w+)$", q):
                route = q
                verb = q.rsplit(".", 1)[-1]
                if verb != "route":
                    methods.add(verb.upper())
                if d["k"] == "call":
                    path = str_value(d["args"][0]) if d["args"] else ""
                    for m in (d["kw"].get("methods") or {}).get("items", []):
                        if str_value(m):
                            methods.add(str_value(m).upper())
            elif AUTH_RE.search(text(target)):
                auth = True
        if not route:
            continue
        for p in fn["params"]:
            dflt = p.get("default")
            if dflt and dflt["k"] == "call" and AUTH_RE.search(text(dflt)):
                auth = True
        if "DELETE" in methods and not auth and "missing-authz" in rules:
            report(rules["missing-authz"], mod, fn["line"], f"DELETE {path} has no auth decorator or dependency")
        if auth and "idor" in rules:
            path_params = set(re.findall(r"<(?:\w+:)?(\w+)>", path or "")) | set(re.findall(r"\{(\w+)\}", path or ""))
            for call in _calls(fn):
                if call["func"]["k"] != "attr" or call["func"]["attr"] != "execute" or len(call["args"]) < 2:
                    continue
                params = text(call["args"][1])
                sql = str_value(call["args"][0]) or ""
                used = {p for p in path_params if re.search(rf"\b{p}\b", params)}
                if used and not USER_RE.search(params) and not USER_RE.search(sql) and re.search(r"\bselect\b", sql, re.I):
                    report(rules["idor"], mod, call["line"],
                           f"lookup by URL parameter `{sorted(used)[0]}` without an owner condition")


# ------------------------------------------------------------------ JS / Express
def _js(project, analyzer_cls, mod, rules, report):
    an = analyzer_cls(project, mod, None)
    for s in walk_stmts(mod.body):
        for e in stmt_exprs(s):
            for call in walk(e):
                if call["k"] != "call" or call["func"]["k"] != "attr" or call["func"]["attr"] not in ROUTE_METHODS:
                    continue
                path = str_value(call["args"][0]) if call["args"] else None
                if not path or not path.startswith("/"):
                    continue
                recv_q = an.ev(call["func"]["obj"]).qual or ""
                if not recv_q.startswith("express"):
                    continue
                handlers = call["args"][1:]
                if not handlers:
                    continue
                middleware, final = handlers[:-1], handlers[-1]
                auth = any(AUTH_RE.search(text(h)) for h in middleware)
                verb = call["func"]["attr"].upper()
                if verb == "DELETE" and not auth and "missing-authz" in rules:
                    report(rules["missing-authz"], mod, call["line"], f"DELETE {path} has no auth middleware")
                if auth and "idor" in rules and ":" in path:
                    for hmod, hfn in _handler_functions(project, mod, final):
                        _js_idor(hmod, hfn, rules["idor"], report)


def _handler_functions(project, mod, h):
    """Resolve a handler argument (inline function or `factory()` call) to function records."""
    if h["k"] == "func":
        return [(mod, mod.functions[h["fn"]])]
    if h["k"] == "call" and h["func"]["k"] in ("name", "attr"):
        name = h["func"]["id"] if h["func"]["k"] == "name" else h["func"]["attr"]
        target_mod, target_name = mod, name
        if h["func"]["k"] == "name" and name in mod.imports:
            imp = mod.imports[name]
            target_mod = project.mods.get(imp["module"])
            target_name = imp["name"] or name
        elif h["func"]["k"] == "attr" and h["func"]["obj"]["k"] == "name" and h["func"]["obj"]["id"] in mod.imports:
            target_mod = project.mods.get(mod.imports[h["func"]["obj"]["id"]]["module"])
        if target_mod is None:
            return []
        idx = project.top_funcs.get(target_mod.module, {}).get(target_name)
        if idx is None:
            return []
        inner = [(target_mod, f) for f in target_mod.functions if f["parent"] == idx and not f["callback"]]
        return inner or [(target_mod, target_mod.functions[idx])]
    return []


def _js_idor(mod, fn, rule, report):
    for call in _calls(fn):
        if call["func"]["k"] != "attr" or call["func"]["attr"] not in ORM_METHODS or not call["args"]:
            continue
        arg = call["args"][0]
        where = arg
        if arg["k"] == "coll" and arg["t"] == "object":
            for k, v in zip(arg["keys"], arg["items"]):
                if str_value(k) == "where":
                    where = v
        rendered = text(where)
        if "params" not in rendered or USER_RE.search(rendered):
            continue
        keyed_by_id = call["func"]["attr"] in ("findByPk", "findById") or (
            where["k"] == "coll" and any(ID_KEY.match(str_value(k) or "") and "params" in text(v)
                                         for k, v in zip(where["keys"], where["items"])))
        if keyed_by_id:
            report(rule, mod, call["line"], "lookup by req.params id without an owner condition")
