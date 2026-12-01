"""C and C++ front end: a tolerant hand-written parser that lowers code into the shared IR.

It does not run the preprocessor (macros are not expanded, #include is ignored) and does not resolve
templates or overloads. It recovers what security rules need: functions and methods, declarations,
calls, assignments, string building, stream I/O and control flow. A construct it cannot parse is
skipped one statement at a time, so a single odd line never loses the whole file.
"""
from __future__ import annotations

import re
from pathlib import Path

from .ir import E, Module

TOKEN = re.compile(r"""
  (?P<ws>[ \t\r\f\v]+)
| (?P<nl>\n)
| (?P<lc>//[^\n]*)
| (?P<bc>/\*.*?\*/)
| (?P<raw>(?:u8|u|U|L)?R"(?P<delim>[^()\\\s]{0,16})\((?P<rawbody>.*?)\)(?P=delim)")
| (?P<str>(?:u8|u|U|L)?"(?:\\.|[^"\\\n])*")
| (?P<chr>(?:u8|u|U|L)?'(?:\\.|[^'\\\n])+')
| (?P<num>(?:0[xX][0-9a-fA-F']+|0[bB][01']+|\d[\d']*\.?[\d']*(?:[eE][+-]?\d+)?|\.\d[\d']*(?:[eE][+-]?\d+)?)[a-zA-Z_]*)
| (?P<id>[A-Za-z_]\w*)
| (?P<op>->\*|<<=|>>=|\.\.\.|<=>|::|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|\.\*|[{}()\[\];,.<>+\-*/%&|^!~?:=#@\\])
""", re.S | re.X)

ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}
BUILTIN_TYPES = {"void", "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t", "short", "int", "long", "float",
                 "double", "signed", "unsigned", "auto", "size_t", "ssize_t"}
SPECIFIERS = {"const", "volatile", "static", "extern", "register", "inline", "constexpr", "consteval", "constinit",
              "thread_local", "mutable", "typename", "struct", "class", "enum", "union", "virtual", "explicit",
              "friend", "__restrict", "restrict", "__inline", "__forceinline", "signed", "unsigned", "long", "short"}
STMT_KEYWORDS = {"if", "else", "for", "while", "do", "switch", "case", "default", "return", "break", "continue",
                 "goto", "try", "catch", "throw", "co_return", "delete", "new", "sizeof", "using", "typedef",
                 "static_assert", "asm", "__asm__", "namespace", "template", "operator", "this", "nullptr", "true",
                 "false", "public", "private", "protected"}
BINARY = {"||": 4, "&&": 5, "|": 6, "^": 7, "&": 8, "==": 9, "!=": 9, "<": 10, ">": 10, "<=": 10, ">=": 10, "<=>": 10,
          "<<": 11, ">>": 11, "+": 12, "-": 12, "*": 13, "/": 13, "%": 13, ".*": 14, "->*": 14}
ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^="}
CMP = {"==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge"}
CASTS = {"static_cast", "dynamic_cast", "reinterpret_cast", "const_cast"}
OUT_STREAMS = {"cout", "cerr", "clog", "wcout", "wcerr", "std.cout", "std.cerr", "std.clog", "std.wcout", "qDebug",
               "qWarning", "qInfo"}


class ParseError(Exception):
    pass


class Tok:
    __slots__ = ("kind", "text", "line", "value")

    def __init__(self, kind, text, line, value=None):
        self.kind, self.text, self.line, self.value = kind, text, line, value

    def __repr__(self):
        return f"{self.kind}:{self.text}@{self.line}"


def _unescape(body):
    return re.sub(r"\\(.)", lambda m: ESCAPES.get(m.group(1), m.group(1)), body)


def lex(text: str):
    toks, pos, line, line_start = [], 0, 1, True
    n = len(text)
    while pos < n:
        if line_start:
            j = pos
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] == "#":                 # preprocessor directive, with \ continuations
                while j < n:
                    nl = text.find("\n", j)
                    if nl == -1:
                        j = n
                        break
                    cont = text[j:nl].rstrip().endswith("\\")
                    line += 1
                    j = nl + 1
                    if not cont:
                        break
                pos = j
                continue
        m = TOKEN.match(text, pos)
        if not m:
            pos += 1
            continue
        kind = m.lastgroup if m.lastgroup not in ("delim", "rawbody") else "raw"
        s = m.group(0)
        if kind == "nl":
            line += 1
            line_start = True
            pos = m.end()
            continue
        line_start = False
        if kind in ("ws", "lc"):
            pos = m.end()
            continue
        if kind == "bc":
            line += s.count("\n")
            pos = m.end()
            continue
        if kind == "raw":
            toks.append(Tok("str", s, line, m.group("rawbody")))
            line += s.count("\n")
        elif kind == "str":
            toks.append(Tok("str", s, line, _unescape(s[s.index('"') + 1:-1])))
        elif kind == "chr":
            toks.append(Tok("chr", s, line, s[s.index("'") + 1:-1]))
        else:
            toks.append(Tok(kind, s, line))
        pos = m.end()
    return _drop_attributes(toks)


def _drop_attributes(toks):
    """Remove [[attributes]], __attribute__((...)), __declspec(...) and alignas(...)."""
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t.text == "[" and i + 1 < len(toks) and toks[i + 1].text == "[":
            depth, j = 0, i
            while j < len(toks):
                if toks[j].text == "[":
                    depth += 1
                elif toks[j].text == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            i = j + 1
            continue
        if t.kind == "id" and t.text in ("__attribute__", "__declspec", "alignas") and i + 1 < len(toks) \
                and toks[i + 1].text == "(":
            depth, j = 0, i + 1
            while j < len(toks):
                if toks[j].text == "(":
                    depth += 1
                elif toks[j].text == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            i = j + 1
            continue
        out.append(t)
        i += 1
    return out


def module_id(rel: str) -> str:
    return rel.replace("\\", "/")   # keep the extension: foo.h and foo.cpp are different modules


class Parser:
    def __init__(self, toks, rel):
        self.t = toks
        self.i = 0
        self.rel = rel
        self.module = module_id(rel)
        self.functions = []
        self.classes = {}
        self.body = []
        self.EOF = Tok("eof", "", toks[-1].line if toks else 1)

    # ------------------------------------------------------------ token helpers
    def peek(self, k=0):
        j = self.i + k
        return self.t[j] if j < len(self.t) else self.EOF

    def next(self):
        t = self.peek()
        self.i += 1
        return t

    def at(self, text):
        t = self.peek()
        return t.text == text and t.kind in ("op", "id")

    def accept(self, text):
        if self.at(text):
            self.i += 1
            return True
        return False

    def expect(self, text):
        if not self.accept(text):
            raise ParseError(f"expected {text!r} at line {self.peek().line}, got {self.peek().text!r}")

    def skip_balanced(self):
        """At an opening bracket: move past its matching close."""
        open_ = self.peek().text
        close = {"(": ")", "[": "]", "{": "}", "<": ">"}[open_]
        depth = 0
        while self.peek().kind != "eof":
            t = self.next().text
            if t == open_:
                depth += 1
            elif t == close:
                depth -= 1
                if depth == 0:
                    return
            elif open_ == "<" and t == ">>":
                depth -= 2
                if depth <= 0:
                    return
            elif open_ == "<" and t in (";", "{", "}"):
                raise ParseError("unterminated template argument list")

    def skip_stmt(self):
        """Skip to the end of the current declaration/statement (past ';' or a top-level {...})."""
        depth = 0
        while self.peek().kind != "eof":
            t = self.peek().text
            if t in ("(", "["):
                depth += 1
            elif t in (")", "]"):
                depth -= 1
            elif t == "{":
                self.skip_balanced()
                if depth <= 0 and self.at(";"):
                    self.next()
                    return
                if depth <= 0 and not self.at(";"):
                    # struct X {...} var;  or a block: keep going to ';' only if a declarator follows
                    if self.peek().kind == "id" or self.at("*"):
                        continue
                    return
                continue
            elif t == "}" and depth <= 0:
                return
            elif t == ";" and depth <= 0:
                self.next()
                return
            self.next()

    def recover(self):
        depth = 0
        while self.peek().kind != "eof":
            t = self.peek().text
            if t in ("(", "["):
                depth += 1
            elif t in (")", "]"):
                depth = max(0, depth - 1)
            elif t == "{":
                self.skip_balanced()
                if depth == 0:
                    return
                continue
            elif t == "}" and depth == 0:
                return
            elif t == ";" and depth == 0:
                self.next()
                return
            self.next()

    def template_ahead(self):
        """At '<': does it look like a template argument list (closed before ; { and followed by ( :: { etc.)?"""
        if not self.at("<"):
            return False
        depth, j = 0, self.i
        while j < len(self.t) and j - self.i < 60:
            x = self.t[j].text
            if x == "<":
                depth += 1
            elif x == ">":
                depth -= 1
            elif x == ">>":
                depth -= 2
            elif x in (";", "{", "}", "&&", "||", "?") or (x == "=" and depth == 1):
                return False
            if depth <= 0:
                nxt = self.t[j + 1].text if j + 1 < len(self.t) else ""
                return nxt in ("(", "::", "{", ")", ",", ";", ">", "&", "*", "&&", "[", "]") or \
                    (self.t[j + 1].kind == "id" if j + 1 < len(self.t) else False)
            j += 1
        return False

    # ------------------------------------------------------------ top level
    def parse(self):
        self.decls(None, False)
        return self

    def decls(self, cls, until_close):
        while self.peek().kind != "eof":
            t = self.peek()
            before = self.i
            try:
                if until_close and t.text == "}":
                    self.next()
                    return
                if t.text == ";":
                    self.next()
                elif t.text in ("public", "private", "protected", "signals", "slots") and self.peek(1).text == ":":
                    self.next()
                    self.next()
                elif t.text in ("public", "protected", "private") and self.peek(1).text in ("slots", "Q_SLOTS"):
                    self.next()
                    self.next()
                    self.accept(":")
                elif t.text == "namespace":
                    self.next()
                    while self.peek().kind == "id" or self.at("::") or self.at("inline"):
                        self.next()
                    if self.accept("{"):
                        self.decls(cls, True)
                    else:
                        self.skip_stmt()
                elif t.text in ("using", "typedef", "static_assert", "friend", "enum") or \
                        (t.text == "template" and self.peek(1).text != "<"):
                    self.skip_stmt()
                elif t.text == "template":
                    self.next()
                    if self.at("<"):
                        self.skip_balanced()
                elif t.text == "extern" and self.peek(1).kind == "str":
                    self.next()
                    self.next()
                    if self.accept("{"):
                        self.decls(cls, True)
                elif t.text in ("class", "struct", "union") and self.class_def():
                    pass
                else:
                    self.declaration(cls)
            except ParseError:
                self.recover()
                if until_close and self.at("}"):
                    self.next()
                    return
            if self.i == before:                 # never loop on a token nobody consumed (stray '}' etc.)
                self.next()

    def class_def(self):
        """class Name [final] [: bases] { ... } [declarators];  Returns False if this is not a definition."""
        start = self.i
        line = self.next().line
        name = None
        if self.peek().kind == "id":
            name = self.next().text
            while self.at("::") and self.peek(1).kind == "id":
                self.next()
                name = self.next().text
            if self.template_ahead():
                self.skip_balanced()
        self.accept("final")
        bases = []
        if self.at(":"):
            self.next()
            while not self.at("{") and self.peek().kind != "eof" and not self.at(";"):
                t = self.next()
                if t.kind == "id" and t.text not in ("public", "private", "protected", "virtual"):
                    bases.append(t.text)
                elif t.text == "<":
                    self.i -= 1
                    self.skip_balanced()
        if not self.at("{"):
            self.i = start
            return False
        self.next()
        name = name or f"<anon@{line}>"
        self.classes[name] = {"bases": bases, "fields": {}, "line": line, "decorators": []}
        self.decls(name, True)
        if not self.accept(";"):
            self.skip_stmt()
        return True

    def declaration(self, cls):
        """A function definition, prototype, or variable declaration at namespace or class scope."""
        start = self.i
        depth, paren_open, paren_close = 0, None, None
        while True:
            t = self.peek()
            if t.kind == "eof":
                return
            x = t.text
            if x == "operator" and depth == 0 and paren_open is None:
                self.next()
                if self.at("(") and self.peek(1).text == ")":
                    self.next()
                    self.next()
                while not self.at("(") and self.peek().kind != "eof" and not self.at(";"):
                    self.next()
                continue
            if x in ("(", "["):
                if x == "(" and depth == 0 and paren_open is None:
                    paren_open = self.i
                depth += 1
            elif x in (")", "]"):
                depth -= 1
                if x == ")" and depth == 0 and paren_close is None and paren_open is not None:
                    paren_close = self.i
            elif depth == 0 and x == ";":
                self.i = start
                return self.variable_decl(cls)
            elif depth == 0 and x == "=" and paren_open is None:
                self.i = start
                return self.variable_decl(cls)
            elif depth == 0 and x == ":" and paren_close is not None:
                self.next()
                self.skip_member_inits()
                continue
            elif depth == 0 and x == "{":
                if paren_open is None:
                    self.i = start
                    return self.variable_decl(cls)
                break
            elif depth == 0 and x == "}":
                return
            self.next()
        header = self.t[start:paren_open]
        params = self.t[paren_open + 1:paren_close]
        self.function(header, params, cls)

    def skip_member_inits(self):
        while self.peek().kind != "eof":
            while self.peek().kind == "id" or self.at("::"):
                self.next()
            if self.template_ahead():
                self.skip_balanced()
            if self.at("(") or self.at("{"):
                self.skip_balanced()
            if not self.accept(","):
                return

    def variable_decl(self, cls):
        line = self.peek().line
        stmts = self.try_decl(None, end=(";",))
        if stmts is None:
            self.skip_stmt()
            return
        self.accept(";")
        for s in stmts:
            name = s["targets"][0]["id"] if s["targets"][0]["k"] == "name" else None
            if cls and name:
                self.classes[cls]["fields"][name] = s.get("ann", "")
            if not (s["value"]["k"] == "lit" and s["value"]["t"] == "none"):
                s["line"] = s.get("line", line)
                self.body.append(s)

    def function(self, header, params, cls):
        names = [t for t in header if t.kind == "id" or t.text in ("::", "~", "operator")]
        name, owner = None, cls
        for k in range(len(header) - 1, -1, -1):
            if header[k].kind == "id" and header[k].text not in SPECIFIERS:
                name = header[k].text
                if k >= 1 and header[k - 1].text == "~":
                    name = "~" + name
                if k >= 2 and header[k - 1].text == "::" and header[k - 2].kind == "id":
                    owner = header[k - 2].text
                break
            if header[k].text in (">",):        # template<...> name
                continue
        if any(t.text == "operator" for t in header):
            idx = [t.text for t in header].index("operator")
            name = "operator" + "".join(t.text for t in header[idx + 1:])
            if idx >= 2 and header[idx - 1].text == "::":
                owner = header[idx - 2].text
        if not name or name in STMT_KEYWORDS:
            self.skip_balanced()
            return
        if owner and name == owner:
            name = "constructor"
        line = header[0].line if header else self.peek().line
        idx = len(self.functions)
        rec = {"name": name, "qual": f"{self.module}.{(owner + '.') if owner else ''}{name}", "params": [],
               "decorators": [], "body": [], "line": line, "end_line": line, "is_async": False, "parent": None,
               "callback": False, "cls": owner}
        self.functions.append(rec)
        rec["params"] = self.params(params)
        rec["body"] = self.block(idx)
        rec["end_line"] = self.t[self.i - 1].line if self.i else line
        _ = names

    def params(self, toks):
        out, cur, depth = [], [], 0
        for t in toks + [Tok("op", ",", 0)]:
            if t.text in ("(", "[", "<", "{"):
                depth += 1
            elif t.text in (")", "]", ">", "}"):
                depth -= 1
            if t.text == "," and depth == 0:
                if cur:
                    out.append(cur)
                cur = []
            else:
                cur.append(t)
        res = []
        for i, p in enumerate(out):
            texts = [t.text for t in p]
            if texts in (["void"], ["..."]):
                continue
            if "=" in texts:
                p = p[:texts.index("=")]
                texts = texts[:texts.index("=")]
            name, kpos = None, None
            fp = [k for k in range(len(p) - 2) if p[k].text == "(" and p[k + 1].text == "*" and p[k + 2].kind == "id"]
            if fp:
                kpos = fp[0] + 2
            else:
                for k in range(len(p) - 1, -1, -1):
                    if p[k].text in ("]", "["):
                        continue
                    if p[k].kind == "id" and p[k].text not in BUILTIN_TYPES and p[k].text not in SPECIFIERS and k > 0:
                        kpos = k
                    break
            if kpos is not None:
                name = p[kpos].text
            type_toks = [t for k, t in enumerate(p) if k != kpos]
            res.append({"name": name or f"_p{i}", "pattern": None, "ann": type_text(type_toks), "default": None})
        return res

    # ------------------------------------------------------------ statements
    def block(self, fn):
        self.expect("{")
        out = []
        while not self.at("}") and self.peek().kind != "eof":
            start = self.i
            try:
                out.extend(self.stmt(fn))
            except ParseError:
                self.i = start
                self.recover()
            if self.i == start:
                self.next()
        self.accept("}")
        return out

    def stmt(self, fn):
        t = self.peek()
        x, line = t.text, t.line
        if x == "{":
            return self.block(fn)
        if x == ";":
            self.next()
            return []
        if t.kind == "id":
            if x == "if":
                self.next()
                self.accept("constexpr")
                self.accept("!")
                self.expect("(")
                pre, cond = self.condition(fn)
                self.expect(")")
                body = self.stmt(fn)
                orelse = []
                if self.accept("else"):
                    orelse = self.stmt(fn)
                return pre + [E("if", line, test=cond, body=body, orelse=orelse)]
            if x == "for":
                return self.for_stmt(fn)
            if x == "while":
                self.next()
                self.expect("(")
                pre, cond = self.condition(fn)
                self.expect(")")
                return pre + [E("loop", line, target=None, iter=cond, body=self.stmt(fn))]
            if x == "do":
                self.next()
                body = self.stmt(fn)
                self.expect("while")
                self.expect("(")
                cond = self.clean(self.expr(fn))
                self.expect(")")
                self.accept(";")
                return [E("loop", line, target=None, iter=cond, body=body)]
            if x == "switch":
                self.next()
                self.expect("(")
                pre, cond = self.condition(fn)
                self.expect(")")
                return pre + [E("if", line, test=cond, body=self.stmt(fn), orelse=[])]
            if x == "case":
                while not (self.at(":") and self.peek(1).text != ":") and self.peek().kind != "eof":
                    self.next()
                self.accept(":")
                return []
            if x == "default" and self.peek(1).text == ":":
                self.next()
                self.next()
                return []
            if x in ("return", "co_return"):
                self.next()
                if self.accept(";"):
                    return [E("ret", line, value=None)]
                v = self.clean(self.expr(fn))
                self.accept(";")
                return [E("ret", line, value=v)]
            if x == "throw":
                self.next()
                out = []
                if not self.at(";"):
                    out.append(E("expr", line, value=self.clean(self.expr(fn))))
                self.accept(";")
                return out + [E("raise", line)]
            if x in ("break", "continue"):
                self.next()
                self.accept(";")
                return []
            if x == "goto":
                self.skip_stmt()
                return []
            if x == "try":
                self.next()
                body = self.block(fn)
                handlers = []
                while self.accept("catch"):
                    if self.at("("):
                        self.skip_balanced()
                    handlers.append(self.block(fn))
                return [E("try", line, body=body, handlers=handlers, final=[])]
            if x in ("using", "typedef", "static_assert", "asm", "__asm__", "namespace"):
                self.skip_stmt()
                return []
            if x in ("class", "struct", "union", "enum") and self.peek(1).kind == "id" and \
                    self.peek(2).text in ("{", ":", "final"):
                self.skip_stmt()
                return []
            if x == "else":
                self.next()
                return []
            if self.peek(1).text == ":" and self.peek(2).text != ":" and x not in ("default",) and \
                    x not in BUILTIN_TYPES:
                self.next()
                self.next()
                return []
            decl = self.try_decl(fn, end=(";",))
            if decl is not None:
                self.accept(";")
                return decl
        e = self.expr(fn)
        if not self.accept(";"):
            raise ParseError(f"expected ';' at line {self.peek().line}")
        return self.expr_stmt(e, line)

    def condition(self, fn):
        """Condition of if/while/switch, with C++17 init-statements and declarations: returns (pre, cond)."""
        pre = []
        depth, j, has_semi = 0, self.i, False
        while j < len(self.t):
            x = self.t[j].text
            if x in ("(", "[", "{"):
                depth += 1
            elif x in (")", "]", "}"):
                if depth == 0:
                    break
                depth -= 1
            elif x == ";" and depth == 0:
                has_semi = True
                break
            j += 1
        if has_semi:
            d = self.try_decl(fn, end=(";",))
            if d is not None:
                pre.extend(d)
            else:
                pre.extend(self.expr_stmt(self.expr(fn), self.peek().line))
            self.expect(";")
        start = self.i
        d = self.try_decl(fn, end=(")",))
        if d and d[-1]["targets"][0].get("k") == "name":
            pre.extend(d)
            tgt = d[-1]["targets"][0]
            return pre, E("name", tgt["line"], id=tgt["id"])
        self.i = start
        return pre, self.clean(self.expr(fn))

    def for_stmt(self, fn):
        line = self.next().line
        self.expect("(")
        depth, j, semi, colon = 0, self.i, None, None
        while j < len(self.t):
            x = self.t[j].text
            if x in ("(", "[", "{"):
                depth += 1
            elif x in (")", "]", "}"):
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and x == ";" and semi is None:
                semi = j
            elif depth == 0 and x == ":" and colon is None:
                colon = j
            j += 1
        if semi is None and colon is not None:          # range-for
            decl = self.t[self.i:colon]
            names = [t.text for t in decl if t.kind == "id" and t.text not in BUILTIN_TYPES and t.text not in SPECIFIERS]
            if "[" in [t.text for t in decl]:
                inside = decl[[t.text for t in decl].index("["):]
                ids = [t.text for t in inside if t.kind == "id"]
                target = E("pattern", line, elts=[{"index": k, "key": None, "target": E("name", line, id=n),
                                                    "default": None} for k, n in enumerate(ids)], rest=None)
            else:
                target = E("name", line, id=names[-1] if names else "_")
            self.i = colon + 1
            it = self.clean(self.expr(fn))
            self.expect(")")
            return [E("loop", line, target=target, iter=it, body=self.stmt(fn))]
        pre = []
        if not self.at(";"):
            d = self.try_decl(fn, end=(";",))
            pre = d if d is not None else self.expr_stmt(self.expr(fn), line)
        self.expect(";")
        cond = self.clean(self.expr(fn)) if not self.at(";") else E("lit", line, v=True, t="bool")
        self.expect(";")
        step = self.expr_stmt(self.expr(fn), line) if not self.at(")") else []
        self.expect(")")
        body = self.stmt(fn)
        return pre + [E("loop", line, target=None, iter=cond, body=body + step)]

    # ------------------------------------------------------------ declarations
    def try_decl(self, fn, end):
        start = self.i
        try:
            res = self.decl(fn, end)
        except ParseError:
            res = None
        if res is None:
            self.i = start
        return res

    def parse_type(self):
        saw = False
        while self.peek().kind == "id" and self.peek().text in SPECIFIERS:
            if self.peek().text in ("signed", "unsigned", "long", "short"):
                saw = True
            self.next()
        t = self.peek()
        if t.kind != "id":
            return "int" if saw else None
        if t.text in BUILTIN_TYPES:
            base = []
            while self.peek().kind == "id" and (self.peek().text in BUILTIN_TYPES or self.peek().text in
                                                ("signed", "unsigned", "long", "short", "const")):
                base.append(self.next().text)
            words = [w for w in base if w != "const"]
            core = [w for w in words if w not in ("signed", "unsigned", "long", "short")]
            return core[-1] if core else "int"
        if t.text in STMT_KEYWORDS or t.text in ("decltype",):
            return "int" if saw else None
        parts = [self.next().text]
        if self.template_ahead():
            self.skip_balanced()
        while self.at("::") and self.peek(1).kind == "id":
            self.next()
            parts.append(self.next().text)
            if self.template_ahead():
                self.skip_balanced()
        while self.peek().text in ("const", "volatile"):
            self.next()
        return ".".join(parts)

    def decl(self, fn, end):
        line = self.peek().line
        base = self.parse_type()
        if base is None:
            return None
        out, first = [], True
        while True:
            ptr = False
            while self.peek().text in ("*", "&", "&&", "const", "volatile", "__restrict", "restrict") or \
                    self.peek().text in ("__ptr32", "__ptr64"):
                if self.peek().text == "*":
                    ptr = True
                self.next()
            if self.at("["):                              # auto [a, b] = ...
                self.next()
                ids = []
                while not self.at("]") and self.peek().kind != "eof":
                    t = self.next()
                    if t.kind == "id":
                        ids.append(t.text)
                self.expect("]")
                target = E("pattern", line, elts=[{"index": k, "key": None, "target": E("name", line, id=n),
                                                    "default": None} for k, n in enumerate(ids)], rest=None)
                self.expect("=")
                out.append(E("assign", line, targets=[target], value=self.clean(self.assign_expr(fn)), aug=False,
                             ann=base))
            else:
                t = self.peek()
                if t.kind != "id" or t.text in STMT_KEYWORDS or t.text in BUILTIN_TYPES:
                    return None
                name = self.next().text
                while self.at("::") and self.peek(1).kind == "id":
                    self.next()
                    name = self.next().text
                array = False
                while self.at("["):
                    self.skip_balanced()
                    array = True
                ann = base + ("*" if (ptr or array) else "")
                tgt = E("name", line, id=name)
                if self.accept("="):
                    value = self.brace_list(fn) if self.at("{") else self.assign_expr(fn)
                elif self.at("("):
                    if first and not ptr and self._looks_like_prototype():
                        if fn is None or end != (";",):
                            return None
                        self.skip_balanced()             # local prototype: int helper(int);
                        while not self.at(";") and self.peek().kind != "eof" and not self.at("}"):
                            self.next()
                        return []
                    args = self.call_args(fn)
                    value = E("call", line, func=_type_expr(base, line), args=args, kw={}, new=True)
                elif self.at("{"):
                    items = self.brace_list(fn)
                    value = E("call", line, func=_type_expr(base, line), args=items["items"], kw={}, new=True)
                else:
                    if self.peek().text not in end and not self.at(","):
                        return None
                    value = E("lit", line, v=None, t="none")
                out.append(E("assign", line, targets=[tgt], value=self.clean(value), aug=False, ann=ann))
            first = False
            if self.accept(","):
                continue
            break
        if self.peek().text not in end:
            return None
        return out

    def _looks_like_prototype(self):
        """`int f(int a, char *b)` (a declaration) vs `std::string s(buf)` (a constructor call)."""
        j, depth = self.i + 1, 1
        toks = []
        while j < len(self.t) and depth:
            x = self.t[j].text
            if x == "(":
                depth += 1
            elif x == ")":
                depth -= 1
            if depth:
                toks.append(self.t[j])
            j += 1
        if not toks:
            return False
        if toks[0].text in BUILTIN_TYPES or toks[0].text in SPECIFIERS:
            return True
        # Type name followed by a parameter name: `Foo bar, Baz qux`
        return len(toks) >= 2 and toks[0].kind == "id" and toks[1].kind == "id"

    # ------------------------------------------------------------ expression statements
    def expr_stmt(self, e, line):
        if e["k"] == "_comma":
            out = []
            for x in e["items"]:
                out.extend(self.expr_stmt(x, line))
            return out
        if e["k"] == "_assign":
            targets, cur, op = [], e, e["op"]
            while cur["k"] == "_assign":
                targets.append(cur["target"])
                if cur is not e and cur["op"] != "=":
                    break
                cur = cur["value"]
            value = self.clean(cur)
            if op != "=":
                value = E("bin", line, op=op[:-1], l=self.clean(targets[0]), r=value)
            return [E("assign", line, targets=[self.target(t) for t in targets], value=value, aug=op != "=")]
        if e["k"] == "bin" and e["op"] in ("<<", ">>"):
            chain, cur = [], e
            while cur["k"] == "bin" and cur["op"] == e["op"]:
                chain.append(cur["r"])
                cur = cur["l"]
            chain.reverse()
            left = cur
            name = _dotted(left)
            if e["op"] == ">>":
                src = E("attr", line, obj=E("name", line, id="std"), attr="cin") if name in ("cin", "std.cin") \
                    else self.clean(left)
                return [E("assign", line, targets=[self.target(r)], value=src, aug=False) for r in chain]
            if name and name not in OUT_STREAMS:
                value = E("bin", line, op="<<", l=self.clean(left), r=E("other", line, ch=[self.clean(r) for r in chain]))
                return [E("assign", line, targets=[self.target(left)], value=value, aug=True)]
        return [E("expr", line, value=self.clean(e))]

    def target(self, t):
        t = self.clean(t)
        while t["k"] == "other" and len(t["ch"]) == 1:      # *p = x, (x) = y
            t = t["ch"][0]
        return t

    def clean(self, e):
        return _clean(e)

    # ------------------------------------------------------------ expressions
    def expr(self, fn):
        e = self.assign_expr(fn)
        if self.at(","):
            items = [e]
            while self.accept(","):
                items.append(self.assign_expr(fn))
            return {"k": "_comma", "line": e["line"], "items": items}
        return e

    def assign_expr(self, fn):
        lhs = self.ternary(fn)
        t = self.peek()
        if t.kind == "op" and t.text in ASSIGN_OPS:
            self.next()
            rhs = self.brace_list(fn) if self.at("{") else self.assign_expr(fn)
            return {"k": "_assign", "line": lhs["line"], "op": t.text, "target": lhs, "value": rhs}
        return lhs

    def ternary(self, fn):
        c = self.binary(0, fn)
        if self.accept("?"):
            a = self.assign_expr(fn)
            self.expect(":")
            b = self.assign_expr(fn)
            return E("ifexp", c["line"], test=self.clean(c), body=self.clean(a), orelse=self.clean(b))
        return c

    def binary(self, minp, fn):
        left = self.unary(fn)
        while True:
            t = self.peek()
            p = BINARY.get(t.text) if t.kind == "op" else None
            if p is None or p < minp:
                return left
            self.next()
            right = self.binary(p + 1, fn)
            left = _combine(t.text, left, right)

    def unary(self, fn):
        t = self.peek()
        if t.kind == "op":
            if t.text == "!":
                self.next()
                return E("not", t.line, v=self.clean(self.unary(fn)))
            if t.text in ("-", "+", "~", "++", "--", "*", "&", "&&"):
                self.next()
                return E("other", t.line, ch=[self.clean(self.unary(fn))])
            if t.text == "(" and self.is_cast():
                self.skip_balanced()
                return self.unary(fn)
            if t.text == "::":
                self.next()
                return self.unary(fn)
        if t.kind == "id":
            if t.text in ("sizeof", "alignof", "noexcept", "decltype", "typeid"):
                self.next()
                self.accept("...")
                if self.at("("):
                    self.skip_balanced()
                else:
                    self.unary(fn)
                return E("lit", t.line, v=0, t="num")
            if t.text == "new":
                return self.new_expr(fn)
            if t.text == "delete":
                self.next()
                if self.at("["):
                    self.skip_balanced()
                return E("other", t.line, ch=[self.clean(self.unary(fn))])
            if t.text == "throw":
                self.next()
                v = [] if self.peek().text in (";", ")", ",") else [self.clean(self.assign_expr(fn))]
                return E("other", t.line, ch=v)
            if t.text in ("co_await", "co_yield"):
                self.next()
                return self.unary(fn)
        return self.postfix(self.primary(fn), fn)

    def is_cast(self):
        j, depth, toks = self.i + 1, 1, []
        while j < len(self.t):
            x = self.t[j].text
            if x == "(":
                depth += 1
            elif x == ")":
                depth -= 1
                if depth == 0:
                    break
            toks.append(self.t[j])
            j += 1
        if not toks or j + 1 >= len(self.t):
            return False
        allowed = {"::", "*", "&", "&&", "<", ">", ",", "const", "volatile"}
        if not all(t.kind == "id" or t.text in allowed for t in toks):
            return False
        nxt = self.t[j + 1]
        starts = nxt.kind in ("id", "num", "str", "chr") or nxt.text in ("(", "!", "~", "::")
        typeish = any(t.text in BUILTIN_TYPES or t.text in ("*", "&", "::", "<") or t.text in SPECIFIERS for t in toks)
        if typeish:
            return starts or nxt.text in ("*", "&", "-", "+")
        return len(toks) == 1 and starts and nxt.kind != "id" or (len(toks) == 1 and nxt.kind in ("id", "str", "num"))

    def new_expr(self, fn):
        line = self.next().line
        if self.at("("):
            self.skip_balanced()
        parts = []
        while self.peek().kind == "id" and self.peek().text in SPECIFIERS:
            self.next()
        if self.peek().kind == "id":
            parts.append(self.next().text)
            if self.template_ahead():
                self.skip_balanced()
            while self.at("::") and self.peek(1).kind == "id":
                self.next()
                parts.append(self.next().text)
                if self.template_ahead():
                    self.skip_balanced()
        while self.peek().text in ("*", "&"):
            self.next()
        func = _type_expr(".".join(parts) or "_", line)
        if self.at("["):
            self.next()
            size = self.clean(self.expr(fn)) if not self.at("]") else E("lit", line, v=0, t="num")
            self.expect("]")
            if self.at("{"):
                self.brace_list(fn)
            return E("other", line, ch=[size])
        if self.at("("):
            return E("call", line, func=func, args=self.call_args(fn), kw={}, new=True)
        if self.at("{"):
            return E("call", line, func=func, args=self.brace_list(fn)["items"], kw={}, new=True)
        return E("call", line, func=func, args=[], kw={}, new=True)

    def primary(self, fn):
        t = self.next()
        line = t.line
        if t.kind == "num":
            return E("lit", line, v=t.text, t="num")
        if t.kind == "chr":
            return E("lit", line, v=t.value, t="num")
        if t.kind == "str":
            v = t.value
            while self.peek().kind == "str":
                v += self.next().value
            if self.peek().kind == "id" and self.peek().text in ("s", "sv") and self.peek().line == line:
                self.next()
            return E("lit", line, v=v, t="str")
        if t.kind == "id":
            if t.text == "this":
                return E("name", line, id="this")
            if t.text in ("nullptr", "NULL"):
                return E("lit", line, v=None, t="none")
            if t.text in ("true", "false"):
                return E("lit", line, v=t.text == "true", t="bool")
            if t.text in CASTS:
                if self.at("<"):
                    self.skip_balanced()
                self.expect("(")
                e = self.expr(fn)
                self.expect(")")
                return e
            if t.text in STMT_KEYWORDS and t.text not in ("operator",):
                raise ParseError(f"unexpected keyword {t.text!r} at line {line}")
            e = E("name", line, id=t.text)
            if self.template_ahead():
                self.skip_balanced()
            while self.at("::"):
                self.next()
                self.accept("template")
                nt = self.next()
                if nt.text == "~":
                    nt = self.next()
                if nt.kind != "id":
                    raise ParseError("bad qualified name")
                e = E("attr", line, obj=e, attr=nt.text)
                if self.template_ahead():
                    self.skip_balanced()
            return e
        if t.text == "(":
            e = self.expr(fn)
            self.expect(")")
            return e
        if t.text == "{":
            self.i -= 1
            return self.brace_list(fn)
        if t.text == "[":
            self.i -= 1
            return self.lambda_expr(fn)
        raise ParseError(f"unexpected {t.text!r} at line {line}")

    def postfix(self, e, fn):
        while True:
            t = self.peek()
            if t.text == "(":
                e = E("call", e["line"], func=self.clean(e), args=self.call_args(fn), kw={}, new=False)
            elif t.text == "[":
                self.next()
                key = self.clean(self.expr(fn)) if not self.at("]") else E("lit", t.line, v=None, t="none")
                self.expect("]")
                e = E("sub", e["line"], obj=self.clean(e), key=key)
            elif t.text in (".", "->"):
                self.next()
                self.accept("template")
                nt = self.next()
                if nt.text == "~":
                    nt = self.next()
                if nt.kind != "id":
                    raise ParseError("bad member access")
                e = E("attr", e["line"], obj=self.clean(e), attr=nt.text)
                if self.template_ahead():
                    self.skip_balanced()
            elif t.text in ("++", "--"):
                self.next()
                e = E("other", e["line"], ch=[self.clean(e)])
            elif t.text == "{" and e["k"] in ("name", "attr") and fn is not None:
                e = E("call", e["line"], func=self.clean(e), args=self.brace_list(fn)["items"], kw={}, new=True)
            else:
                return e

    def call_args(self, fn):
        self.expect("(")
        args = []
        while not self.at(")") and self.peek().kind != "eof":
            a = self.clean(self.brace_list(fn) if self.at("{") else self.assign_expr(fn))
            if a["k"] == "func":
                self.functions[a["fn"]]["callback"] = True
            args.append(a)
            self.accept("...")
            if not self.accept(","):
                break
        self.expect(")")
        return args

    def brace_list(self, fn):
        line = self.next().line
        items = []
        while not self.at("}") and self.peek().kind != "eof":
            if self.at(".") and self.peek(1).kind == "id" and self.peek(2).text == "=":   # designated init
                self.next()
                self.next()
                self.next()
            items.append(self.clean(self.brace_list(fn) if self.at("{") else self.assign_expr(fn)))
            if not self.accept(","):
                break
        self.expect("}")
        return E("coll", line, t="list", items=items, keys=[])

    def lambda_expr(self, fn):
        line = self.peek().line
        self.skip_balanced()                           # captures
        params = []
        if self.at("("):
            j, depth = self.i, 0
            while j < len(self.t):
                if self.t[j].text == "(":
                    depth += 1
                elif self.t[j].text == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            params = self.params(self.t[self.i + 1:j])
            self.i = j + 1
        while not self.at("{") and self.peek().kind != "eof":
            if self.at("("):
                self.skip_balanced()
            else:
                self.next()
        idx = len(self.functions)
        rec = {"name": "<lambda>", "qual": f"{self.module}.<lambda>", "params": params, "decorators": [], "body": [],
               "line": line, "end_line": line, "is_async": False, "parent": fn, "callback": False, "cls": None}
        self.functions.append(rec)
        rec["body"] = self.block(idx)
        return E("func", line, fn=idx)


def _clean(e):
    """Replace parser-internal nodes (nested assignments, comma lists) with plain IR."""
    if not isinstance(e, dict):
        return e
    k = e.get("k")
    if k == "_assign":
        return E("other", e["line"], ch=[_clean(e["target"]), _clean(e["value"])])
    if k == "_comma":
        return E("other", e["line"], ch=[_clean(x) for x in e["items"]])
    out = {}
    for key, v in e.items():
        if isinstance(v, dict) and "k" in v:
            out[key] = _clean(v)
        elif isinstance(v, list):
            out[key] = [_clean(x) if isinstance(x, dict) and "k" in x else x for x in v]
        else:
            out[key] = v
    return out


def _dotted(e):
    parts = []
    while isinstance(e, dict) and e.get("k") == "attr":
        parts.append(e["attr"])
        e = e["obj"]
    if isinstance(e, dict) and e.get("k") == "name":
        parts.append(e["id"])
        return ".".join(reversed(parts))
    return None


def _type_expr(dotted_name, line):
    parts = dotted_name.split(".")
    e = E("name", line, id=parts[0])
    for p in parts[1:]:
        e = E("attr", line, obj=e, attr=p)
    return e


def _strish(e):
    return (e["k"] == "lit" and e.get("t") == "str") or e["k"] == "str"


def _combine(op, l, r):
    line = l["line"]
    lc, rc = _clean(l), _clean(r)
    if op == "+" and (_strish(lc) or _strish(rc)):
        parts = []
        for side in (lc, rc):
            parts.extend(side["parts"] if side["k"] == "str" and side["op"] == "concat" else [side])
        return E("str", line, op="concat", parts=parts)
    if op in CMP:
        return E("cmp", line, ops=[CMP[op]], l=lc, rs=[rc])
    if op in ("&&", "||"):
        return E("boolop", line, op="and" if op == "&&" else "or", vals=[lc, rc])
    return E("bin", line, op=op, l=lc, r=rc)


def type_text(toks):
    """Normalised annotation for a parameter/declaration: `const std::string&` -> std.string, `char *` -> char*."""
    ptr = any(t.text in ("*", "[") for t in toks)
    words, cur = [], []
    for t in toks:
        if t.kind == "id" and t.text not in SPECIFIERS or t.text in ("signed", "unsigned", "long", "short"):
            cur.append(t.text)
        elif t.text == "::":
            continue
        elif t.text in ("<",):
            break
    core = [w for w in cur if w not in ("signed", "unsigned", "long", "short")] or (["int"] if cur else [])
    name = ".".join(core) if core and core[0] not in BUILTIN_TYPES else (core[-1] if core else "")
    _ = words
    return name + ("*" if ptr else "")


def parse_cpp(path: Path, rel: str) -> Module:
    text = path.read_text(encoding="utf-8", errors="replace")
    p = Parser(lex(text), rel).parse()
    return Module(path=rel, lang="cpp", module=p.module, imports={}, functions=p.functions, classes=p.classes,
                  body=p.body, routes=[], lines=text.split("\n"))
