"""Find template variables that are rendered without HTML escaping.

Used by the `@unescaped-template <callee>` sink: when a render call passes
untrusted data under a name that its template outputs raw, that is XSS even
though the template engine autoescapes everything else.

  Jinja2 (Flask/Django)  {{ x|safe }}, {% autoescape false %}...{% endautoescape %},
                         and every {{ x }} in a template Flask does not autoescape
                         (anything other than .html/.htm/.xml/.xhtml/.svg)
  EJS                    <%- x %>
  Pug / Jade             !{x}  and  tag!= x
  Handlebars / Mustache  {{{ x }}}  and  {{& x }}
"""
from __future__ import annotations

import os
import re
from pathlib import Path

TEMPLATE_EXT = {".html", ".htm", ".xml", ".xhtml", ".svg", ".jinja", ".jinja2", ".j2", ".txt", ".ejs", ".pug",
                ".jade", ".hbs", ".handlebars", ".mustache", ".tpl"}
JINJA_AUTOESCAPED = {".html", ".htm", ".xml", ".xhtml", ".svg"}
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "__pycache__", ".venv", "venv"}

IDENT = r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"
JINJA_SAFE = re.compile(r"\{\{-?\s*" + IDENT + r"[^}]*?\|\s*safe\b")
JINJA_VAR = re.compile(r"\{\{-?\s*" + IDENT)
JINJA_AUTOESC_OFF = re.compile(r"\{%-?\s*autoescape\s+false\s*-?%\}(.*?)\{%-?\s*endautoescape\s*-?%\}", re.S)
RAW = {
    ".ejs": [re.compile(r"<%-\s*" + IDENT)],
    ".pug": [re.compile(r"!\{\s*" + IDENT), re.compile(r"!=\s*" + IDENT)],
    ".jade": [re.compile(r"!\{\s*" + IDENT), re.compile(r"!=\s*" + IDENT)],
    ".hbs": [re.compile(r"\{\{\{\s*" + IDENT), re.compile(r"\{\{&\s*" + IDENT)],
    ".handlebars": [re.compile(r"\{\{\{\s*" + IDENT), re.compile(r"\{\{&\s*" + IDENT)],
    ".mustache": [re.compile(r"\{\{\{\s*" + IDENT), re.compile(r"\{\{&\s*" + IDENT)],
}
JS_VIEW_EXT = (".ejs", ".pug", ".jade", ".hbs", ".handlebars", ".mustache", ".html")


def _line(text, offset):
    return text.count("\n", 0, offset) + 1


class Templates:
    def __init__(self, root):
        self.root = Path(root) if root else None
        self._index = None
        self._cache = {}

    def _files(self):
        if self._index is None:
            self._index = []
            if self.root and self.root.is_dir():
                for dirpath, dirnames, filenames in os.walk(self.root):
                    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                    for n in filenames:
                        if Path(n).suffix.lower() in TEMPLATE_EXT:
                            self._index.append(Path(dirpath, n).relative_to(self.root).as_posix())
        return self._index

    def find(self, lang: str, name: str):
        name = name.lstrip("./")
        files = self._files()
        if lang == "python":
            hits = [f for f in files if f.endswith("templates/" + name) or f == name]
        else:
            stems = [name] if Path(name).suffix in JS_VIEW_EXT else [name + e for e in JS_VIEW_EXT]
            hits = [f for f in files for s in stems if f == s or f.endswith("/" + s)]
            hits.sort(key=lambda f: ("/views/" not in "/" + f, len(f)))
        return hits[0] if hits else None

    def unescaped(self, lang: str, name: str) -> dict:
        """{variable: (template path, line)} for variables output without escaping."""
        rel = self.find(lang, name)
        if rel is None:
            return {}
        if rel in self._cache:
            return self._cache[rel]
        text = (self.root / rel).read_text(encoding="utf-8", errors="replace")
        ext = Path(rel).suffix.lower()
        found = {}

        def add(var, off):
            found.setdefault(var, (rel, _line(text, off)))

        if ext in RAW:
            for rx in RAW[ext]:
                for m in rx.finditer(text):
                    add(m.group(1), m.start())
        else:  # Jinja2 / Django-style
            for m in JINJA_SAFE.finditer(text):
                add(m.group(1), m.start())
            for block in JINJA_AUTOESC_OFF.finditer(text):
                for m in JINJA_VAR.finditer(block.group(1)):
                    add(m.group(1), block.start(1) + m.start())
            if lang == "python" and ext not in JINJA_AUTOESCAPED:
                for m in JINJA_VAR.finditer(text):
                    add(m.group(1), m.start())
        self._cache[rel] = found
        return found
