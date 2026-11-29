"""Language-neutral intermediate representation.

Both front ends (Python via `ast`, JS/TS via the TypeScript compiler) emit the
same plain-dict shapes, so the taint engine never sees a language AST.

Expressions  {"k": kind, "line": n, ...}
  name   id                         variable or imported name
  attr   obj, attr                  obj.attr   (JS optional chaining folds in)
  sub    obj, key                   obj[key]
  call   func, args, kw, new        f(*args, **kw); kw holds Python keywords
  lit    v, t                       t in str|num|bool|none|regex
  str    op, parts                  string building: concat|fstring|format|percent|template
  bin    op, l, r                   arithmetic / other binary operator
  cmp    ops, l, rs                 comparison chain (result is a boolean)
  boolop op, vals                   and/or, || / && / ?? (value-producing)
  not    v                          logical negation
  ifexp  test, body, orelse         conditional expression
  coll   t, items, keys             list|tuple|set|dict|object; keys parallel items
  func   fn                         inline function/lambda (index into module functions)
  other  ch                         anything else; children propagate taint

Statements  {"k": kind, "line": n, ...}
  assign  targets, value, aug       targets are patterns (see below)
  expr    value
  ret     value
  if      test, body, orelse
  loop    target, iter, body
  try     body, handlers, final
  with    items[{ctx, target}], body
  raise
  def     fn                        nested function definition (index)

Patterns (assignment targets / parameters)
  {"k": "name", "id"} | {"k": "attr", ...} | {"k": "sub", ...}
  {"k": "pattern", "elts": [{"key"|"index", "target", "default"}], "rest"}

Functions  name, qual, params[{name|pattern, ann, default}], decorators[expr],
           body, line, end_line, is_async, parent (index|None), callback (bool),
           cls (class name|None)
Modules    path, lang, module, imports{local: {"module", "name"}}, functions,
           classes{name: {bases, fields{name: ann}, line}}, body (top level),
           routes (JS route registrations), lines (source text)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

Expr = dict
Stmt = dict


def E(k: str, line: int = 0, **kw: Any) -> Expr:
    node = {"k": k, "line": line}
    node.update(kw)
    return node


def children(e: Expr):
    """Direct sub-expressions of an expression (for generic walks)."""
    if not isinstance(e, dict):
        return []
    k = e.get("k")
    if k == "attr":
        return [e["obj"]]
    if k == "sub":
        return [e["obj"], e["key"]]
    if k == "call":
        return [e["func"], *e["args"], *e["kw"].values()]
    if k == "str":
        return list(e["parts"])
    if k == "bin":
        return [e["l"], e["r"]]
    if k == "cmp":
        return [e["l"], *e["rs"]]
    if k == "boolop":
        return list(e["vals"])
    if k == "not":
        return [e["v"]]
    if k == "ifexp":
        return [e["test"], e["body"], e["orelse"]]
    if k == "coll":
        return [x for x in e["items"] if x] + [x for x in e.get("keys", []) if isinstance(x, dict)]
    if k == "other":
        return list(e["ch"])
    return []


def walk(e: Expr):
    stack = [e]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            yield node
            stack.extend(children(node))


def dotted(e: Expr) -> str | None:
    """`a.b.c` for pure name/attr chains, else None."""
    parts = []
    while isinstance(e, dict) and e.get("k") == "attr":
        parts.append(e["attr"])
        e = e["obj"]
    if isinstance(e, dict) and e.get("k") == "name":
        parts.append(e["id"])
        return ".".join(reversed(parts))
    return None


def str_value(e: Expr) -> str | None:
    if isinstance(e, dict) and e.get("k") == "lit" and e.get("t") == "str":
        return e["v"]
    return None


def walk_stmts(stmts):
    """Yield every statement, descending into blocks (not nested functions)."""
    for s in stmts:
        yield s
        k = s["k"]
        if k == "if":
            yield from walk_stmts(s["body"])
            yield from walk_stmts(s["orelse"])
        elif k in ("loop", "with"):
            yield from walk_stmts(s["body"])
        elif k == "try":
            yield from walk_stmts(s["body"])
            for h in s["handlers"]:
                yield from walk_stmts(h)
            yield from walk_stmts(s["final"])


def stmt_exprs(s: Stmt):
    k = s["k"]
    if k == "assign":
        return [s["value"]] + [t for t in s["targets"] if t.get("k") in ("attr", "sub")]
    if k in ("expr", "ret"):
        return [s["value"]] if s.get("value") else []
    if k == "if":
        return [s["test"]]
    if k == "loop":
        return [s["iter"]] if s.get("iter") else []
    if k == "with":
        return [i["ctx"] for i in s["items"]]
    return []


@dataclass
class Module:
    path: str
    lang: str
    module: str
    imports: dict
    functions: list
    classes: dict
    body: list
    routes: list = field(default_factory=list)
    lines: list = field(default_factory=list)

    @classmethod
    def from_json(cls, d: dict) -> "Module":
        return cls(path=d["path"], lang=d["lang"], module=d["module"], imports=d["imports"],
                   functions=d["functions"], classes=d["classes"], body=d["body"],
                   routes=d.get("routes", []), lines=d.get("lines", []))

    def snippet(self, line: int, before: int = 0, after: int = 0) -> str:
        lo, hi = max(1, line - before), min(len(self.lines), line + after)
        return "\n".join(self.lines[lo - 1:hi])
