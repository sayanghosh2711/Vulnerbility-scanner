"""Python front end: lowers `ast` into the shared IR (see engine/ir.py)."""
from __future__ import annotations

import ast
from pathlib import Path

from .ir import E, Module

CMP = {ast.Eq: "eq", ast.NotEq: "ne", ast.Lt: "lt", ast.LtE: "le", ast.Gt: "gt", ast.GtE: "ge",
       ast.Is: "is", ast.IsNot: "isnot", ast.In: "in", ast.NotIn: "notin"}


def module_id(rel: str) -> str:
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _is_strish(e: dict) -> bool:
    return (e["k"] == "lit" and e.get("t") == "str") or e["k"] == "str"


class _Lower:
    def __init__(self, rel: str, source: str):
        self.rel = rel
        self.module = module_id(rel)
        self.package = self.module if rel.endswith("__init__.py") else self.module.rpartition(".")[0]
        self.imports: dict = {}
        self.functions: list = []
        self.classes: dict = {}
        self.source = source

    # ---------------- imports ----------------
    def _import(self, node):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    self.imports[a.asname] = {"module": a.name, "name": None}
                else:
                    top = a.name.split(".")[0]
                    self.imports[top] = {"module": top, "name": None}
        else:
            base = node.module or ""
            if node.level:
                pkg = self.package.split(".") if self.package else []
                if node.level > 1:
                    pkg = pkg[: len(pkg) - (node.level - 1)]
                base = ".".join([p for p in pkg + ([node.module] if node.module else []) if p])
            for a in node.names:
                if a.name == "*":
                    continue
                self.imports[a.asname or a.name] = {"module": base, "name": a.name}

    # ---------------- expressions ----------------
    def expr(self, n, callback=False, parent=None):
        if n is None:
            return E("lit", 0, v=None, t="none")
        line = getattr(n, "lineno", 0)
        if isinstance(n, ast.Name):
            return E("name", line, id=n.id)
        if isinstance(n, ast.Attribute):
            return E("attr", line, obj=self.expr(n.value, parent=parent), attr=n.attr)
        if isinstance(n, ast.Subscript):
            return E("sub", line, obj=self.expr(n.value, parent=parent), key=self.expr(n.slice, parent=parent))
        if isinstance(n, ast.Constant):
            v = n.value
            t = ("bool" if isinstance(v, bool) else "num" if isinstance(v, (int, float, complex))
                 else "str" if isinstance(v, (str, bytes)) else "none")
            return E("lit", line, v=v.decode("latin-1") if isinstance(v, bytes) else v, t=t)
        if isinstance(n, ast.JoinedStr):
            parts = []
            for p in n.values:
                if isinstance(p, ast.FormattedValue):
                    parts.append(self.expr(p.value, parent=parent))
                else:
                    parts.append(self.expr(p, parent=parent))
            return E("str", line, op="fstring", parts=parts)
        if isinstance(n, ast.Call):
            if (isinstance(n.func, ast.Attribute) and n.func.attr == "format"
                    and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str)):
                parts = [self.expr(n.func.value)] + [self.expr(a, parent=parent) for a in n.args]
                parts += [self.expr(k.value, parent=parent) for k in n.keywords]
                return E("str", line, op="format", parts=parts)
            args = [self.expr(a.value if isinstance(a, ast.Starred) else a, callback=True, parent=parent)
                    for a in n.args]
            kw = {(k.arg or "**"): self.expr(k.value, callback=True, parent=parent) for k in n.keywords}
            return E("call", line, func=self.expr(n.func, parent=parent), args=args, kw=kw, new=False)
        if isinstance(n, ast.BinOp):
            l, r = self.expr(n.left, parent=parent), self.expr(n.right, parent=parent)
            if isinstance(n.op, ast.Mod) and _is_strish(l):
                rest = r["items"] if r["k"] == "coll" and r["t"] == "tuple" else [r]
                return E("str", line, op="percent", parts=[l, *rest])
            if isinstance(n.op, ast.Add) and (_is_strish(l) or _is_strish(r)):
                parts = []
                for side in (l, r):
                    parts.extend(side["parts"] if side["k"] == "str" and side["op"] == "concat" else [side])
                return E("str", line, op="concat", parts=parts)
            return E("bin", line, op=type(n.op).__name__, l=l, r=r)
        if isinstance(n, ast.Compare):
            return E("cmp", line, ops=[CMP.get(type(o), "other") for o in n.ops],
                     l=self.expr(n.left, parent=parent), rs=[self.expr(c, parent=parent) for c in n.comparators])
        if isinstance(n, ast.BoolOp):
            return E("boolop", line, op="and" if isinstance(n.op, ast.And) else "or",
                     vals=[self.expr(v, parent=parent) for v in n.values])
        if isinstance(n, ast.UnaryOp):
            inner = self.expr(n.operand, parent=parent)
            return E("not", line, v=inner) if isinstance(n.op, ast.Not) else E("other", line, ch=[inner])
        if isinstance(n, ast.IfExp):
            return E("ifexp", line, test=self.expr(n.test, parent=parent),
                     body=self.expr(n.body, parent=parent), orelse=self.expr(n.orelse, parent=parent))
        if isinstance(n, ast.Await):
            return self.expr(n.value, callback=callback, parent=parent)
        if isinstance(n, ast.Starred):
            return self.expr(n.value, parent=parent)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            t = {ast.List: "list", ast.Tuple: "tuple", ast.Set: "set"}[type(n)]
            return E("coll", line, t=t, items=[self.expr(x, parent=parent) for x in n.elts], keys=[])
        if isinstance(n, ast.Dict):
            return E("coll", line, t="dict", items=[self.expr(v, parent=parent) for v in n.values],
                     keys=[self.expr(k, parent=parent) if k is not None else None for k in n.keys])
        if isinstance(n, ast.Lambda):
            idx = self.function(n, parent=parent, callback=callback)
            return E("func", line, fn=idx)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            ch = [self.expr(n.elt, parent=parent)] + [self.expr(g.iter, parent=parent) for g in n.generators]
            return E("other", line, ch=ch)
        if isinstance(n, ast.DictComp):
            ch = [self.expr(n.key, parent=parent), self.expr(n.value, parent=parent)]
            ch += [self.expr(g.iter, parent=parent) for g in n.generators]
            return E("other", line, ch=ch)
        if isinstance(n, ast.NamedExpr):
            return self.expr(n.value, parent=parent)
        if isinstance(n, ast.Slice):
            return E("other", line, ch=[self.expr(x, parent=parent) for x in (n.lower, n.upper, n.step) if x])
        return E("other", line, ch=[self.expr(c, parent=parent) for c in ast.iter_child_nodes(n)
                                    if isinstance(c, ast.expr)])

    def target(self, n, parent=None):
        if isinstance(n, ast.Name):
            return E("name", n.lineno, id=n.id)
        if isinstance(n, (ast.Tuple, ast.List)):
            elts, rest = [], None
            for i, x in enumerate(n.elts):
                if isinstance(x, ast.Starred):
                    rest = self.target(x.value, parent)
                else:
                    elts.append({"index": i, "key": None, "target": self.target(x, parent), "default": None})
            return E("pattern", n.lineno, elts=elts, rest=rest)
        if isinstance(n, ast.Starred):
            return self.target(n.value, parent)
        return self.expr(n, parent=parent)  # attr / sub targets

    # ---------------- statements ----------------
    def stmts(self, body, parent):
        out = []
        for s in body:
            out.extend(self.stmt(s, parent))
        return out

    def stmt(self, s, parent):
        line = getattr(s, "lineno", 0)
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            self._import(s)
            return []
        if isinstance(s, ast.Assign):
            return [E("assign", line, targets=[self.target(t, parent) for t in s.targets],
                      value=self.expr(s.value, parent=parent), aug=False)]
        if isinstance(s, ast.AnnAssign):
            if s.value is None:
                return []
            return [E("assign", line, targets=[self.target(s.target, parent)],
                      value=self.expr(s.value, parent=parent), aug=False, ann=ast.unparse(s.annotation))]
        if isinstance(s, ast.AugAssign):
            tgt = self.target(s.target, parent)
            val = E("bin", line, op=type(s.op).__name__, l=self.expr(s.target, parent=parent),
                    r=self.expr(s.value, parent=parent))
            return [E("assign", line, targets=[tgt], value=val, aug=True)]
        if isinstance(s, ast.Expr):
            return [E("expr", line, value=self.expr(s.value, parent=parent))]
        if isinstance(s, ast.Return):
            return [E("ret", line, value=self.expr(s.value, parent=parent) if s.value else None)]
        if isinstance(s, ast.If):
            return [E("if", line, test=self.expr(s.test, parent=parent), body=self.stmts(s.body, parent),
                      orelse=self.stmts(s.orelse, parent))]
        if isinstance(s, (ast.For, ast.AsyncFor)):
            return [E("loop", line, target=self.target(s.target, parent), iter=self.expr(s.iter, parent=parent),
                      body=self.stmts(s.body + s.orelse, parent))]
        if isinstance(s, ast.While):
            return [E("loop", line, target=None, iter=self.expr(s.test, parent=parent),
                      body=self.stmts(s.body + s.orelse, parent))]
        if isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            return [E("try", line, body=self.stmts(s.body + s.orelse, parent),
                      handlers=[self.stmts(h.body, parent) for h in s.handlers],
                      final=self.stmts(s.finalbody, parent))]
        if isinstance(s, (ast.With, ast.AsyncWith)):
            items = [{"ctx": self.expr(i.context_expr, parent=parent),
                      "target": self.target(i.optional_vars, parent) if i.optional_vars else None} for i in s.items]
            return [E("with", line, items=items, body=self.stmts(s.body, parent))]
        if isinstance(s, ast.Raise):
            return [E("raise", line)]
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return [E("def", line, fn=self.function(s, parent=parent))]
        if isinstance(s, ast.ClassDef):
            self._class(s, parent)
            return []
        return []

    def _class(self, c, parent):
        fields = {}
        for s in c.body:
            if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                fields[s.target.id] = ast.unparse(s.annotation)
        self.classes[c.name] = {"bases": [ast.unparse(b) for b in c.bases], "fields": fields, "line": c.lineno,
                                "decorators": [self.expr(d) for d in c.decorator_list]}
        for s in c.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.function(s, parent=parent, cls=c.name)

    def function(self, f, parent=None, callback=False, cls=None):
        idx = len(self.functions)
        rec = {"name": getattr(f, "name", "<lambda>"), "params": [], "decorators": [], "body": [],
               "line": f.lineno, "end_line": getattr(f, "end_lineno", f.lineno),
               "is_async": isinstance(f, ast.AsyncFunctionDef), "parent": parent, "callback": callback,
               "cls": cls}
        rec["qual"] = f"{self.module}.{(cls + '.') if cls else ''}{rec['name']}"
        self.functions.append(rec)
        a = f.args
        pos = a.posonlyargs + a.args
        defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
        for arg, d in zip(pos, defaults):
            rec["params"].append({"name": arg.arg, "pattern": None,
                                  "ann": ast.unparse(arg.annotation) if arg.annotation else "",
                                  "default": self.expr(d, parent=idx) if d is not None else None})
        for arg, d in zip(a.kwonlyargs, a.kw_defaults):
            rec["params"].append({"name": arg.arg, "pattern": None,
                                  "ann": ast.unparse(arg.annotation) if arg.annotation else "",
                                  "default": self.expr(d, parent=idx) if d is not None else None})
        for extra in (a.vararg, a.kwarg):
            if extra:
                rec["params"].append({"name": extra.arg, "pattern": None, "ann": "", "default": None})
        if cls and rec["params"] and rec["params"][0]["name"] in ("self", "cls"):
            rec["params"][0]["self"] = True
        if isinstance(f, ast.Lambda):
            rec["body"] = [E("ret", f.lineno, value=self.expr(f.body, parent=idx))]
        else:
            rec["decorators"] = [self.expr(d, parent=parent) for d in f.decorator_list]
            rec["body"] = self.stmts(f.body, idx)
        return idx


def parse_python(path: Path, rel: str) -> Module:
    source = path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(source, filename=rel)
    low = _Lower(rel, source)
    body = low.stmts(tree.body, None)
    return Module(path=rel, lang="python", module=low.module, imports=low.imports, functions=low.functions,
                  classes=low.classes, body=body, routes=[], lines=source.split("\n"))
