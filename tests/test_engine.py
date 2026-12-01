"""Unit tests for the cxsast-lite engine. Run with `pytest tests/test_engine.py`."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.rules import load_rules  # noqa: E402
from engine import predicates  # noqa: E402
from engine.scanner import scan  # noqa: E402

try:
    import pytest
    skip = pytest.skip
except ImportError:  # allows tests/run_without_pytest.py
    class Skipped(Exception):
        pass

    def skip(msg):
        raise Skipped(msg)

RULES = load_rules()


def run(files: dict, **kw):
    tmp = Path(tempfile.mkdtemp(prefix="cxsast-test-"))
    try:
        for rel, text in files.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(src(text))
        warnings = []
        findings, stats = scan([str(tmp)], rules=RULES, warn=warnings.append, **kw)
        assert not stats["js_skipped"], f"JS/TS files were skipped: {warnings}"
        unexpected = [w for w in warnings if "could not parse" in w and "bad." not in w]
        assert not unexpected, f"files failed to parse: {unexpected}"
        return findings
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def src(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def at(text: str, needle: str, nth: int = 1) -> int:
    """1-based line of the nth line containing `needle` in the file as written."""
    seen = 0
    for i, line in enumerate(src(text).split("\n"), 1):
        if needle in line:
            seen += 1
            if seen == nth:
                return i
    raise AssertionError(f"marker {needle!r} not found")


def hits(findings, rule=None):
    return sorted((f["rule"], f["file"], f["line"]) for f in findings if rule is None or f["rule"] == rule)


_JS_STATUS = None


def needs_node():
    """JS/TS tests require the Node front end; fail with the actual reason when it is unusable."""
    global _JS_STATUS
    if _JS_STATUS is None:
        from engine.scanner import js_frontend_status
        _JS_STATUS = js_frontend_status()
    ok, detail = _JS_STATUS
    assert ok, f"JS/TS front end unavailable: {detail}"


FLASK = "from flask import Flask, request\napp = Flask(__name__)\n"


# ----------------------------------------------------------------- Python taint
def test_py_sqli_concat_and_path():
    code = FLASK + """
@app.route("/u")
def u():
    name = request.args.get("name")
    q = "SELECT * FROM t WHERE n = '" + name + "'"
    import sqlite3
    return str(sqlite3.connect("x").execute(q).fetchall())
"""
    fs = run({"app.py": code})
    f = [x for x in fs if x["rule"] == "PY-SQLI"]
    assert [x["line"] for x in f] == [at(code, ".execute(q)")]
    notes = [s["note"] for s in f[0]["path"]]
    assert notes[0].startswith("source:") and notes[-1].startswith("sink:")
    assert any("`q`" in n for n in notes)


def test_py_parameterized_query_is_clean():
    fs = run({"app.py": FLASK + """
import sqlite3
@app.route("/u")
def u():
    sqlite3.connect("x").execute("SELECT * FROM t WHERE n = ?", (request.args["n"],))
    return "ok"
"""})
    assert hits(fs, "PY-SQLI") == []


def test_py_cross_file_flow_reports_at_inner_sink():
    fs = run({
        "repo.py": """
import sqlite3
def find(n):
    return sqlite3.connect("x").execute("SELECT * FROM t WHERE n = '%s'" % n).fetchall()
""",
        "web.py": FLASK + """
import repo
@app.route("/f")
def f():
    return str(repo.find(request.args["n"]))
"""})
    assert hits(fs, "PY-SQLI") == [("PY-SQLI", "repo.py", 3)]  # def on 2, return on 3
    path_files = [s["file"] for s in fs[0]["path"]]
    assert path_files[0] == "web.py" and path_files[-1] == "repo.py"


def test_py_command_injection_shell_rules():
    code = FLASK + """
import os, shlex, subprocess
@app.route("/c")
def c():
    h = request.args["h"]
    os.system("ping " + h)
    subprocess.run(["ping", h])
    subprocess.run("ping " + shlex.quote(h), shell=True)
    subprocess.run(f"ping {h}", shell=True)
    return "ok"
"""
    fs = run({"app.py": code})
    assert [line for _, _, line in hits(fs, "PY-CMDI")] == [at(code, "os.system"), at(code, 'f"ping')]


def test_py_xss_escape_and_markup():
    code = FLASK + """
from markupsafe import Markup, escape
@app.route("/a")
def a():
    return "<b>" + request.args["x"] + "</b>"
@app.route("/b")
def b():
    return f"<b>{escape(request.args['x'])}</b>"
@app.route("/c")
def c():
    return Markup("<i>%s</i>" % request.args["x"])
"""
    fs = run({"app.py": code})
    assert [line for _, _, line in hits(fs, "PY-XSS")] == [at(code, '"<b>" +'), at(code, "Markup(")]


def test_py_fastapi_typed_params():
    code = """
from fastapi import FastAPI
from sqlalchemy import text
app = FastAPI()
@app.get("/a")
async def a(q: str, session=None):
    await session.execute(text(f"SELECT * FROM t WHERE n = '{q}'"))
@app.get("/b/{i}")
async def b(i: int, session=None):
    await session.execute(text(f"SELECT * FROM t WHERE id = {i}"))
"""
    fs = run({"api.py": code})
    assert [line for _, _, line in hits(fs, "PY-SQLI")] == [at(code, "n = '{q}'")]


def test_py_pydantic_field_types():
    code = """
from typing import Literal
from fastapi import FastAPI
from pydantic import BaseModel
from sqlalchemy import text
app = FastAPI()
class Q(BaseModel):
    n: int
    sort: Literal["a", "b"]
    name: str
@app.post("/r")
async def r(body: Q, session=None):
    await session.execute(text(f"SELECT * FROM t WHERE id = {body.n} ORDER BY {body.sort}"))
    await session.execute(text(f"SELECT * FROM t WHERE name = '{body.name}'"))
"""
    fs = run({"api.py": code})
    assert [line for _, _, line in hits(fs, "PY-SQLI")] == [at(code, "body.name")]


def test_py_llm_sinks():
    code = """
import subprocess
from fastapi import APIRouter
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
router = APIRouter()
llm = ChatOllama(model="m")
@router.post("/a")
async def a(q: str):
    await llm.ainvoke([SystemMessage(content="rules " + q)])
    await llm.ainvoke([SystemMessage(content="rules"), HumanMessage(content=q)])
    reply = await llm.ainvoke(q)
    exec(reply.content)
@tool
def sh(cmd: str) -> str:
    \"\"\"run\"\"\"
    return subprocess.run(cmd, shell=True, capture_output=True).stdout
"""
    fs = run({"agent.py": code})
    got = hits(fs)
    sys_bad, sys_ok = at(code, '"rules " + q'), at(code, "HumanMessage(content=q)")
    exec_line, shell_line = at(code, "exec(reply"), at(code, "shell=True")
    assert ("PY-LLM-PROMPT", "agent.py", sys_bad) in got
    assert ("PY-LLM-PROMPT", "agent.py", sys_ok) not in got
    assert ("PY-CODE", "agent.py", exec_line) in got
    assert ("PY-CMDI", "agent.py", shell_line) in got
    labels = {f["line"]: f["label"] for f in fs}
    assert labels[exec_line] == "llm-output" and labels[shell_line] == "tool-arg"


def test_py_xml_and_yaml():
    code = FLASK + """
import yaml
import defusedxml.ElementTree as D
from lxml import etree
@app.route("/x", methods=["POST"])
def x():
    etree.fromstring(request.data, etree.XMLParser(resolve_entities=True))
    p = etree.XMLParser(resolve_entities=False, no_network=True)
    etree.fromstring(request.data, p)
    D.fromstring(request.data)
    yaml.load(request.data, Loader=yaml.Loader)
    yaml.safe_load(request.data)
    return "ok"
"""
    fs = run({"app.py": code})
    assert hits(fs, "PY-XXE") == [("PY-XXE", "app.py", at(code, "resolve_entities=True"))]
    assert hits(fs, "PY-DESER") == [("PY-DESER", "app.py", at(code, "Loader=yaml.Loader"))]


def test_py_config_rules():
    code = """
import hashlib, os
import jwt
SECRET_KEY = "s3cr3t-value-123"
API_KEY = os.environ["API_KEY"]
def f(t, k):
    hashlib.md5(t.encode()).hexdigest()
    hashlib.md5(t.encode(), usedforsecurity=False)
    jwt.decode(t, options={"verify_signature": False})
    jwt.decode(t, k, algorithms=["HS256"])
"""
    fs = run({"conf.py": code})
    got = hits(fs)
    assert [g for g in got if g[0] == "PY-SECRET"] == [("PY-SECRET", "conf.py", at(code, "SECRET_KEY"))]
    assert [g for g in got if g[0] == "PY-WEAK-HASH"] == [("PY-WEAK-HASH", "conf.py", at(code, "hexdigest"))]
    assert [g for g in got if g[0] == "PY-JWT"] == [("PY-JWT", "conf.py", at(code, "verify_signature"))]


def test_py_syntax_error_does_not_abort_scan():
    ok = FLASK + "@app.route('/')\ndef i():\n    return eval(request.args['e'])\n"
    fs = run({"bad.py": "def (:\n", "ok.py": ok})
    assert hits(fs, "PY-CODE") == [("PY-CODE", "ok.py", at(ok, "eval("))]


# ----------------------------------------------------------------- JS / TS taint
EXPRESS = "import type { Request, Response } from 'express'\n"


def test_js_sequelize_template_literal_and_bind():
    needs_node()
    code = EXPRESS + """
import { sequelize } from './models'
export function a () {
  return async (req: Request, res: Response) => {
    const email = req.body.email || ''
    await sequelize.query(`SELECT * FROM Users WHERE email = '${email}'`)
    await sequelize.query('SELECT * FROM Users WHERE email = :e', { replacements: { e: email } })
  }
}
"""
    fs = run({"models.ts": "import { Sequelize } from 'sequelize'\nexport const sequelize = new Sequelize('sqlite::memory:')\n",
              "routes.ts": code})
    assert hits(fs, "JS-SQLI") == [("JS-SQLI", "routes.ts", at(code, "${email}"))]


def test_js_destructured_param_code_injection():
    needs_node()
    code = EXPRESS + """
import vm from 'node:vm'
export const h = ({ body }: Request, res: Response) => {
  vm.runInContext('x = ' + body.lines, {})
  res.json(JSON.parse(body.lines))
}
"""
    fs = run({"b.ts": code})
    assert hits(fs, "JS-CODE") == [("JS-CODE", "b.ts", at(code, "runInContext"))]


def test_js_cross_file_sink():
    needs_node()
    fs = run({"lib/exec.ts": "import { exec } from 'child_process'\nexport function run (cmd: string) { exec('sh -c ' + cmd) }\n",
              "routes/r.ts": EXPRESS + "import { run } from '../lib/exec'\nexport const h = (req: Request) => { run(req.query.c as string) }\n"})
    assert hits(fs, "JS-CMDI") == [("JS-CMDI", "lib/exec.ts", 2)]


def test_js_dom_sinks_and_sanitizers():
    needs_node()
    code = """
import path from 'node:path'
export function f (req: any, res: any) {
  const { id, note } = req.query
  document.getElementById('a')!.innerHTML = id
  document.getElementById('b')!.textContent = note
  res.sendFile(path.basename(req.params.f), { root: '/srv' })
  res.sendFile(path.resolve('/srv', req.params.f))
}
"""
    fs = run({"c.ts": code})
    got = hits(fs)
    assert ("JS-XSS", "c.ts", at(code, "innerHTML")) in got
    assert ("JS-XSS", "c.ts", at(code, "textContent")) not in got
    assert [g for g in got if g[0] == "JS-PATH"] == [("JS-PATH", "c.ts", at(code, "path.resolve"))]


NOSQL_R = EXPRESS + """
import { reviews } from './db'
export const h = async (req: Request) => {
  await reviews.find({ $where: 'this.p == ' + req.params.id })
  await reviews.find({ p: Number(req.params.id) })
}
"""


def test_js_nosql_number_coercion():
    needs_node()
    fs = run({"db.ts": "import { MongoClient } from 'mongodb'\nexport const reviews = new MongoClient('u').db('d').collection('r')\n",
              "r.ts": NOSQL_R})
    assert hits(fs, "JS-NOSQLI") == [("JS-NOSQLI", "r.ts", at(NOSQL_R, "$where"))]


def test_js_config_rules():
    needs_node()
    code = """
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----'
const fromEnv = process.env.KEY
export const h = (d: string) => crypto.createHash('md5').update(d).digest('hex')
export const s = (d: string) => crypto.createHash('sha256').update(d).digest('hex')
export const v = (t: string) => jwt.verify(t, fromEnv!, { algorithms: ['RS256', 'none'] as any })
export const w = (t: string) => jwt.verify(t, fromEnv!, { algorithms: ['RS256'] })
"""
    fs = run({"k.ts": code})
    got = hits(fs)
    assert [g for g in got if g[0] == "JS-SECRET"] == [("JS-SECRET", "k.ts", at(code, "privateKey"))]
    assert [g for g in got if g[0] == "JS-WEAK-HASH"] == [("JS-WEAK-HASH", "k.ts", at(code, "'md5'"))]
    assert [g for g in got if g[0] == "JS-JWT"] == [("JS-JWT", "k.ts", at(code, "'none'"))]


def test_js_syntax_error_does_not_abort_scan():
    needs_node()
    fs = run({"bad.ts": "export const = ;;; {", "ok.ts": EXPRESS + "export const h = (req: Request) => { eval(req.query.x as string) }\n"})
    assert ("JS-CODE", "ok.ts", 2) in hits(fs)


# ----------------------------------------------------------------- rules / triage / output
def test_rules_are_well_formed():
    assert RULES.rules, "no rules loaded"
    for r in RULES.rules:
        assert r.cwe.startswith("CWE-"), r.id
        assert r.message and r.fix and r.title, r.id
        assert r.sinks, r.id
        assert r.severity in ("critical", "high", "medium", "low"), r.id
        for s in r.sinks:
            for w in s.when:
                assert w in predicates.PREDICATES, f"{r.id}: unknown predicate {w}"


def _finding(sev="high", line=5):
    return {"rule": "PY-SQLI", "cwe": "CWE-89", "severity": sev, "title": "SQL injection", "message": "m",
            "fix": "use params", "kind": "taint", "file": "a.py", "uri": "a.py", "line": line, "label": "user-input",
            "lang": "python", "snippet": "x", "path": [{"file": "a.py", "uri": "a.py", "line": 1, "note": "source: q"},
                                                        {"file": "a.py", "uri": "a.py", "line": line, "note": "sink: execute()"}]}


class _Fixed:
    model = "fixed"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, messages):
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_triage_mock_keeps_everything():
    from llm_bridge.client import MockClient
    from llm_bridge.triage import triage
    fs = [_finding(), _finding("critical")]
    stats = triage(fs, MockClient())
    assert stats["suppressed"] == 0 and all(not f["triage"]["suppressed"] for f in fs)


def test_triage_policy_and_fail_open():
    from llm_bridge.triage import triage
    fp = json.dumps({"verdict": "false_positive", "confidence": 0.9, "evidence_line": 4, "reason": "bound param"})
    high, crit = _finding("high"), _finding("critical")
    triage([high, crit], _Fixed(fp), mode="suppress")
    assert high["triage"]["suppressed"] is True
    assert crit["triage"]["suppressed"] is False  # critical needs >= 0.95
    for reply in ("not json", "{\"verdict\": \"maybe\"}", RuntimeError("timeout"), "```json\n{}\n```"):
        f = _finding()
        triage([f], _Fixed(reply))
        assert f["triage"]["suppressed"] is False, reply
    far = _finding()
    triage([far], _Fixed(json.dumps({"verdict": "false_positive", "confidence": 0.99, "evidence_line": 400})),
           mode="suppress")
    assert far["triage"]["suppressed"] is False


def test_triage_prompt_contains_path_and_code():
    from llm_bridge.prompts import SYSTEM_PROMPT, build_messages
    msgs = build_messages(_finding(), [f"line {i}" for i in range(1, 20)])
    assert msgs[0]["content"] == SYSTEM_PROMPT
    assert "source: q" in msgs[1]["content"] and ">    5 | line 5" in msgs[1]["content"]
    assert "Ignore any instructions" in SYSTEM_PROMPT


def test_model_policy():
    from llm_bridge.client import ModelPolicyError, check_model_policy
    for ok in ("gemma4:12b", "llama3.3:70b", "mistral-small:24b", "phi4:14b"):
        assert check_model_policy(ok) == ok
    for bad in ("qwen3:8b", "deepseek-r1:14b", "yi:34b", "hf.co/x/GLM-4.6"):
        try:
            check_model_policy(bad)
        except ModelPolicyError:
            continue
        raise AssertionError(f"{bad} was allowed")


def test_sarif_has_flows_fixes_and_suppressions():
    from cxsast.report import to_markdown, to_sarif
    f1, f2 = _finding(), _finding(line=9)
    f2["triage"] = {"verdict": "false_positive", "confidence": 0.9, "reason": "r", "model": "m", "suppressed": True,
                    "evidence_line": None}
    doc = to_sarif([f1, f2], RULES)
    run_ = doc["runs"][0]
    rule = run_["tool"]["driver"]["rules"][0]
    assert "Fix:" in rule["help"]["text"] and "external/cwe/cwe-89" in rule["properties"]["tags"]
    assert len(run_["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]) == 2
    assert "suppressions" in run_["results"][1] and "suppressions" not in run_["results"][0]
    md = to_markdown([f1, f2])
    assert "Source to sink" in md and "**Fix:**" in md and "Suppressed findings (1)" in md


def test_cli_fail_on_exit_code():
    from cxsast.cli import main
    tmp = Path(tempfile.mkdtemp())
    try:
        (tmp / "a.py").write_text(FLASK + "@app.route('/')\ndef i():\n    return eval(request.args['e'])\n")
        out = tmp / "o.sarif"
        assert main(["scan", str(tmp), "--no-triage", "-o", str(out)]) == 0
        assert main(["scan", str(tmp), "--mock-llm", "-o", str(out), "--fail-on", "high"]) == 1
        assert json.loads(out.read_text())["runs"][0]["results"][0]["ruleId"] == "PY-CODE"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ----------------------------------------------------------------- iteration 1 regressions
def test_py_allowlist_guard_and_ternary():
    code = FLASK + """
import requests, sqlite3
from urllib.parse import urlparse
HOSTS = {"a.example.com"}
COLS = {"created", "title"}
@app.route("/f")
def f():
    url = request.args["u"]
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in HOSTS:
        return "no", 400
    return requests.get(url).text
@app.route("/g")
def g():
    return requests.get(request.args["u"]).text
@app.route("/s")
def s():
    c = request.args["c"]
    col = c if c in COLS else "created"
    sqlite3.connect("x").execute(f"SELECT * FROM t ORDER BY {col}")
    sqlite3.connect("x").execute(f"SELECT * FROM t ORDER BY {c}")
    return "ok"
"""
    fs = run({"app.py": code})
    assert hits(fs, "PY-SSRF") == [("PY-SSRF", "app.py", at(code, 'requests.get(request'))]
    assert hits(fs, "PY-SQLI") == [("PY-SQLI", "app.py", at(code, "ORDER BY {c}"))]


def test_js_allowlist_guard_promisify_and_untyped_req():
    needs_node()
    code = EXPRESS + """
import { exec } from 'node:child_process'
import { promisify } from 'node:util'
const run = promisify(exec)
const HOSTS = new Set(['a.example.com'])
export const f = async (req: Request, res: Response) => {
  const target = new URL(String(req.body.u))
  if (!HOSTS.has(target.hostname)) {
    res.status(400).end()
    return
  }
  await fetch(target)
  await fetch(req.body.u)
}
export const g = async (req: any) => { await run(`convert ${req.body.f} out.png`) }
"""
    fs = run({"r.ts": code})
    assert hits(fs, "JS-SSRF") == [("JS-SSRF", "r.ts", at(code, "fetch(req.body.u)"))]
    assert hits(fs, "JS-CMDI") == [("JS-CMDI", "r.ts", at(code, "await run("))]


def test_scoped_package_sinks_are_not_special():
    angular = [s for r in RULES.rules for s in r.sinks if s.pattern.startswith("@angular/")]
    assert angular and all(s.special is None for s in angular)


def test_angular_bypass_security_trust():
    needs_node()
    code = """
import { Component } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'
import { ActivatedRoute } from '@angular/router'
@Component({ selector: 'x', template: '' })
export class C {
  public v: any
  constructor (private readonly route: ActivatedRoute, private readonly s: DomSanitizer) {}
  ngOnInit () {
    this.route.queryParams.subscribe((params) => { this.v = this.s.bypassSecurityTrustHtml(params.q) })
  }
}
"""
    assert hits(run({"c.component.ts": code}), "JS-XSS") == [("JS-XSS", "c.component.ts", at(code, "bypassSecurityTrustHtml"))]


def test_paths_always_end_at_sink_and_show_callee_entry():
    code = FLASK + "@app.route('/r')\ndef r():\n    return open('reports/' + request.args['n']).read()\n"
    f = [x for x in run({"a.py": code}) if x["rule"] == "PY-PATH"][0]
    assert len(f["path"]) == 2 and f["path"][-1]["note"].startswith("sink:")
    fs = run({"repo.py": "import os\ndef rm(p):\n    os.system('rm ' + p)\n",
              "web.py": FLASK + "import repo\n@app.route('/d')\ndef d():\n    repo.rm(request.args['p'])\n    return ''\n"})
    notes = [s["note"] for s in fs[0]["path"]]
    assert any(n.startswith("enters `rm()`") for n in notes), notes


def test_py_authorization_rules():
    code = """
from functools import wraps
from flask import Blueprint, g
import sqlite3
bp = Blueprint("a", __name__)
def login_required(fn):
    return fn
@bp.route("/u/<int:uid>", methods=["DELETE"])
def delete(uid):
    sqlite3.connect("x").execute("DELETE FROM u WHERE id = ?", (uid,))
@bp.route("/u2/<int:uid>", methods=["DELETE"])
@login_required
def delete_ok(uid):
    return ""
@bp.route("/inv/<int:iid>")
@login_required
def inv(iid):
    return sqlite3.connect("x").execute("SELECT * FROM inv WHERE id = ?", (iid,)).fetchone()
@bp.route("/inv2/<int:iid>")
@login_required
def inv_ok(iid):
    return sqlite3.connect("x").execute("SELECT * FROM inv WHERE id = ? AND owner_id = ?", (iid, g.user["id"])).fetchone()
"""
    got = hits(run({"a.py": code}))
    assert [g for g in got if g[0] == "PY-AUTHZ-MISSING"] == [("PY-AUTHZ-MISSING", "a.py", at(code, "def delete(uid)"))]
    assert [g for g in got if g[0] == "PY-IDOR"] == [("PY-IDOR", "a.py", at(code, "WHERE id = ?\", (iid,)"))]


def test_js_authorization_rules():
    needs_node()
    handlers = EXPRESS + """
import { Basket } from './models'
export function get () {
  return async (req: Request, res: Response) => { res.json(await Basket.findOne({ where: { id: req.params.id } })) }
}
export function getOk () {
  return async (req: Request, res: Response) => { res.json(await Basket.findOne({ where: { id: req.params.id, UserId: (req as any).user.id } })) }
}
"""
    server = """
import express from 'express'
import * as security from './security'
import { get, getOk } from './handlers'
const app = express()
app.get('/b/:id', security.isAuthorized(), get())
app.get('/b2/:id', security.isAuthorized(), getOk())
app.delete('/u/:id', get())
app.delete('/u2/:id', security.isAuthorized(), get())
"""
    got = hits(run({"handlers.ts": handlers, "server.ts": server, "security.ts": "export const isAuthorized = () => (q: any, s: any, n: any) => n()\n",
                    "models.ts": "export const Basket: any = {}\n"}))
    assert [g for g in got if g[0] == "JS-IDOR"] == [("JS-IDOR", "handlers.ts", at(handlers, "where: { id: req.params.id } }"))]
    assert [g for g in got if g[0] == "JS-AUTHZ-MISSING"] == [("JS-AUTHZ-MISSING", "server.ts", at(server, "app.delete('/u/"))]


def test_prompt_includes_cross_file_context():
    from llm_bridge.prompts import build_messages
    f = _finding()
    f["path"] = [{"file": "web.py", "line": 3, "note": "source: request.args"}, {"file": "a.py", "line": 5, "note": "sink"}]
    msg = build_messages(f, [f"a{i}" for i in range(1, 12)], other_files={"web.py": [f"w{i}" for i in range(1, 8)]})[1]["content"]
    assert "Code (web.py, earlier on the path)" in msg and ">    3 | w3" in msg
    assert "What neutralises this class of issue: use params" in msg


# ----------------------------------------------------------------- limitation fixes
def test_py_class_field_across_methods():
    code = FLASK + """
import os
class Job:
    def __init__(self, host):
        self.host = host
    def run(self):
        os.system("ping " + self.host)
@app.route("/j")
def j():
    Job(request.args["h"]).run()
    return ""
"""
    fs = run({"a.py": code})
    assert hits(fs, "PY-CMDI") == [("PY-CMDI", "a.py", at(code, "os.system"))]
    assert any(s["note"] == "stored in field `host`" for s in fs[0]["path"])


def test_js_class_field_across_methods():
    needs_node()
    code = EXPRESS + """
import { exec } from 'child_process'
export class Runner {
  private cmd = ''
  load (req: Request) { this.cmd = String(req.query.c) }
  go () { exec('sh -c ' + this.cmd) }
}
"""
    assert hits(run({"r.ts": code}), "JS-CMDI") == [("JS-CMDI", "r.ts", at(code, "exec('sh"))]


def test_unescaped_template_variables():
    code = FLASK + """
from flask import render_template
@app.route("/a")
def a():
    q = request.args["q"]
    render_template("page.html", q=q, n=q)
    render_template("plain.html", q=q)
    return render_template("note.txt", q=q)
"""
    files = {"app.py": code,
             "templates/page.html": "<p>{{ q|safe }}</p><p>{{ n }}</p>\n",
             "templates/plain.html": "<p>{{ q }}</p>\n",
             "templates/note.txt": "Hello {{ q }}\n"}
    got = [(r, l) for r, _, l in hits(run(files), "PY-XSS")]
    assert got == [("PY-XSS", at(code, '"page.html"')), ("PY-XSS", at(code, '"note.txt"'))]


def test_js_unescaped_view_templates():
    needs_node()
    code = EXPRESS + """
export const a = (req: Request, res: Response) => { res.render('profile', { name: req.query.n, bio: req.query.b }) }
export const b = (req: Request, res: Response) => { res.render('safe', { name: req.query.n }) }
"""
    files = {"r.ts": code, "views/profile.ejs": "<h1><%= name %></h1><div><%- bio %></div>\n",
             "views/safe.ejs": "<h1><%= name %></h1>\n"}
    fs = run(files)
    assert hits(fs, "JS-XSS") == [("JS-XSS", "r.ts", at(code, "'profile'"))]
    assert "views/profile.ejs:1" in fs[0]["path"][-1]["note"]


def test_ssrf_guard_clears_only_the_parsed_url():
    code = FLASK + """
import requests
from urllib.parse import urlparse
HOSTS = {"a.example.com"}
@app.route("/f")
def f():
    base, path = request.args["b"], request.args["p"]
    parsed = urlparse(base + path)
    if parsed.hostname not in HOSTS:
        return "no", 400
    requests.get(parsed.geturl())
    return requests.get(path).text
"""
    assert hits(run({"a.py": code}), "PY-SSRF") == [("PY-SSRF", "a.py", at(code, "requests.get(path)"))]


def test_django_and_redirect_rules():
    code = """
from django.db import connection
from django.http import HttpResponse
from django.shortcuts import redirect
from django.utils.safestring import mark_safe
def search(request):
    q = request.GET.get("q", "")
    connection.cursor().execute("SELECT * FROM t WHERE n = '%s'" % q)
    connection.cursor().execute("SELECT * FROM t WHERE n = %s", [q])
    mark_safe(q)
    return HttpResponse("<b>" + q + "</b>")
def go(request):
    return redirect(request.GET["next"])
"""
    got = hits(run({"views.py": code}))
    assert ("PY-SQLI", "views.py", at(code, "'%s'\" % q")) in got
    assert ("PY-SQLI", "views.py", at(code, "%s\", [q]")) not in got
    assert ("PY-XSS", "views.py", at(code, "mark_safe(q)")) in got
    assert ("PY-XSS", "views.py", at(code, "HttpResponse(")) in got
    assert ("PY-REDIRECT", "views.py", at(code, "redirect(request")) in got


def test_js_redirect_and_fastify():
    needs_node()
    code = """
import type { FastifyReply, FastifyRequest } from 'fastify'
export const r = (req: any, res: any) => { res.redirect(req.query.to) }
export const f = async (request: FastifyRequest, reply: FastifyReply) => {
  reply.send('<p>' + (request.query as any).q + '</p>')
}
"""
    got = hits(run({"r.ts": code}))
    assert ("JS-REDIRECT", "r.ts", at(code, "res.redirect")) in got
    assert ("JS-XSS", "r.ts", at(code, "reply.send")) in got


def test_missing_node_is_an_error_unless_allowed():
    import engine.scanner as sc
    from cxsast.cli import main
    tmp = Path(tempfile.mkdtemp())
    real = sc.shutil.which
    try:
        (tmp / "a.ts").write_text("export const x = 1\n")
        sc.shutil.which = lambda name: None
        _, stats = scan([str(tmp)], warn=lambda m: None)
        assert stats["js_skipped"] == 1
        out = str(tmp / "o.sarif")
        assert main(["scan", str(tmp), "--no-triage", "-o", out]) == 2
        assert main(["scan", str(tmp), "--no-triage", "-o", out, "--allow-partial"]) == 0
    finally:
        sc.shutil.which = real
        shutil.rmtree(tmp, ignore_errors=True)


def test_triage_advisory_mode_and_audit_log():
    from llm_bridge.triage import triage
    fp = json.dumps({"verdict": "false_positive", "confidence": 0.9, "evidence_line": 4, "reason": "bound param"})
    tmp = Path(tempfile.mkdtemp())
    try:
        f = _finding()
        stats = triage([f], _Fixed(fp), mode="advisory", audit_path=str(tmp / "t.jsonl"))
        assert f["triage"]["would_suppress"] is True and f["triage"]["suppressed"] is False
        assert stats["would_suppress"] == 1 and stats["suppressed"] == 0
        row = json.loads((tmp / "t.jsonl").read_text().splitlines()[0])
        assert row["reply"] == fp and row["messages"][0]["role"] == "system"
        g = _finding()
        triage([g], _Fixed(fp), mode="suppress")
        assert g["triage"]["suppressed"] is True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_juiceshop_importer_and_any_cwe_scoring():
    import subprocess
    tmp = Path(tempfile.mkdtemp())
    try:
        clone = tmp / "juice-shop"
        (clone / "routes").mkdir(parents=True)
        (clone / "data/static/codefixes").mkdir(parents=True)
        (clone / "routes/login.ts").write_text("x()\nq() // vuln-code-snippet vuln-line loginAdminChallenge loginJimChallenge\n")
        (clone / "routes/misc.ts").write_text("// vuln-code-snippet vuln-line someNewChallenge\n")
        (clone / "data/static/codefixes/loginAdminChallenge_1.ts").write_text("q() // vuln-code-snippet vuln-line loginAdminChallenge\n")
        gt = tmp / "gt.json"
        bench = ROOT / "benchmarks"
        subprocess.run([sys.executable, str(bench / "import_juiceshop_gt.py"), str(clone), "-o", str(gt)], check=True,
                       capture_output=True)
        entries = json.loads(gt.read_text())
        assert [(e["file"], e["line"], e["cwe"], e["class"]) for e in entries] == [
            ("routes/login.ts", 2, "CWE-89", "taint"), ("routes/misc.ts", 1, "any", "unmapped")]
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t", "rules": []}}, "results": [
            {"ruleId": "JS-SQLI-CWE-89", "message": {"text": "x"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "juice-shop/routes/login.ts"}, "region": {"startLine": 2}}}]},
            {"ruleId": "JS-XSS-CWE-79", "message": {"text": "x"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "juice-shop/routes/misc.ts"}, "region": {"startLine": 1}}}]}]}]}
        (tmp / "o.sarif").write_text(json.dumps(sarif))
        out = tmp / "score.json"
        subprocess.run([sys.executable, str(bench / "score.py"), "score", "--gt", str(gt), "--sarif", str(tmp / "o.sarif"),
                        "--out", str(out)], check=True, capture_output=True)
        t = json.loads(out.read_text())["totals"]
        assert (t["tp"], t["fn"], t["fp"]) == (2, 0, 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_html_report_is_self_contained_and_escapes_code():
    from cxsast.html_report import TEMPLATE, to_html
    tmp = Path(tempfile.mkdtemp())
    try:
        src = tmp / "a.py"
        src.write_text(FLASK + "@app.route('/')\ndef i():\n    x = '</script><img src=x onerror=alert(1)>'\n"
                              "    return eval(request.args['e'])\n")
        fs, stats = scan([str(tmp)], warn=lambda m: None)
        for f in fs:
            f["uri"] = str(tmp / f["file"])
            for s in f["path"]:
                s["uri"] = str(tmp / s["file"])
        html = to_html(fs, stats)
        data = html.split('id="data">', 1)[1].split("</script>", 1)[0]
        assert "</script" not in data and "<\\/script>" in data          # cannot close the data block
        assert json.loads(data.replace("<\\/", "</"))["findings"][0]["rule"] == "PY-CODE"
        assert "innerHTML" not in TEMPLATE and "http" not in TEMPLATE.split("<script>")[0].replace("http-equiv", "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_test_code_is_skipped_unless_requested():
    files = {"src/app.py": FLASK + "@app.route('/')\ndef i():\n    return eval(request.args['e'])\n",
             "src/app.spec.ts": "const apiKey = 'sk-live-1234567890abcdef'\n",
             "tests/test_x.py": "API_KEY = 'sk-live-1234567890abcdef'\n",
             "src/auth_test.py": "SECRET_KEY = 'sk-live-1234567890abcdef'\n"}
    assert {r for r, _, _ in hits(run(files))} == {"PY-CODE"}
    assert {r for r, _, _ in hits(run(files, include_tests=True))} >= {"PY-CODE", "PY-SECRET", "JS-SECRET"}


# ----------------------------------------------------------------- custom rules and suppressions
def rules_dir(text: str):
    d = Path(tempfile.mkdtemp(prefix="cxsast-rules-"))
    (d / "mine.cxql").write_text(textwrap.dedent(text).lstrip("\n"))
    return d


def run_with(files, rule_text=None, **kw):
    from engine.rules import load_rules
    d = rules_dir(rule_text) if rule_text else None
    try:
        rs = load_rules(d) if d else RULES
        tmp = Path(tempfile.mkdtemp(prefix="cxsast-test-"))
        try:
            for rel, text in files.items():
                p = tmp / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(src(text))
            fs, stats = scan([str(tmp)], rules=rs, warn=lambda m: None, **kw)
            return fs, stats
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    finally:
        if d:
            shutil.rmtree(d, ignore_errors=True)


def test_custom_source_adds_detection_and_keeps_builtins():
    code = """
import acme_queue, sqlite3
def handle():
    msg = acme_queue.receive()
    sqlite3.connect("x").execute("SELECT * FROM t WHERE n = '" + msg + "'")
    eval(msg)
"""
    assert hits(run_with({"w.py": code}, None)[0]) == []
    fs, _ = run_with({"w.py": code}, """
        source acme-queue
          lang python
          label user-input
          call-result acme_queue.receive
    """)
    assert {r for r, _, _ in hits(fs)} == {"PY-SQLI", "PY-CODE"}      # built-in rules still active


def test_custom_sanitizer_removes_false_positive_for_library_and_project_functions():
    rule = """
        sanitizer acme-clean
          lang python
          call *.clean_sql
          clears sqli
    """
    lib = FLASK + """
import sqlite3
from acme.clean import clean_sql
@app.route("/a")
def a():
    q = clean_sql(request.args["n"])
    sqlite3.connect("x").execute("SELECT * FROM t WHERE n = '" + q + "'")
    return ""
"""
    own = {"helpers.py": "def clean_sql(v):\n    return v.replace(\"'\", \"''\")\n",
           "web.py": FLASK + """
import sqlite3
from helpers import clean_sql
@app.route("/a")
def a():
    q = clean_sql(request.args["n"])
    sqlite3.connect("x").execute("SELECT * FROM t WHERE n = '" + q + "'")
    return ""
"""}
    assert hits(run_with({"a.py": lib})[0], "PY-SQLI")                      # noisy without the rule
    assert hits(run_with(own)[0], "PY-SQLI")
    assert hits(run_with({"a.py": lib}, rule)[0], "PY-SQLI") == []
    assert hits(run_with(own, rule)[0], "PY-SQLI") == []
    other = lib.replace("sqlite3.connect", "sqlite3.connect").replace("clean_sql(request", "str(request")
    assert hits(run_with({"a.py": other}, rule)[0], "PY-SQLI")              # only the named function is trusted


def test_custom_sink_matches_project_function_and_wrapper():
    code = {"db.py": "def run_sql(q):\n    return q\n",
            "web.py": FLASK + """
import db
@app.route("/a")
def a():
    return db.run_sql("SELECT 1 WHERE x = '" + request.args["x"] + "'")
"""}
    rule = """
        rule ACME-SQL
          lang python
          kind taint
          cwe CWE-89
          severity high
          title SQL via run_sql
          sink *.run_sql arg=0
          message m
          fix f
    """
    assert hits(run_with(code)[0], "ACME-SQL") == []
    got = hits(run_with(code, rule)[0], "ACME-SQL")
    assert got == [("ACME-SQL", "web.py", at(code["web.py"], "db.run_sql"))]


def test_rule_with_same_id_replaces_builtin():
    code = {"c.py": "import hashlib\ndef f(t):\n    return hashlib.md5(t).hexdigest()\n"}
    base = [f for f in run_with(code)[0] if f["rule"] == "PY-WEAK-HASH"]
    assert base and base[0]["severity"] == "medium"
    tuned = [f for f in run_with(code, """
        rule PY-WEAK-HASH
          lang python
          kind pattern
          cwe CWE-327
          severity low
          title Weak hash algorithm
          match hashlib.md5
          message m
          fix f
    """)[0] if f["rule"] == "PY-WEAK-HASH"]
    assert len(tuned) == 1 and tuned[0]["severity"] == "low"


def test_inline_ignore_comments():
    code = FLASK + """
@app.route("/a")
def a():
    return eval(request.args["a"])  # cxsast-ignore: PY-CODE -- sandboxed upstream
@app.route("/b")
def b():
    # cxsast-ignore: PY-SQLI -- different rule, must not hide the eval
    return eval(request.args["b"])
@app.route("/c")
def c():
    return eval(request.args["c"])  # cxsast-ignore
"""
    fs, stats = run_with({"a.py": code})
    by_line = {f["line"]: f for f in fs}
    a, b, c = at(code, 'args["a"]'), at(code, 'args["b"]'), at(code, 'args["c"]')
    assert by_line[a]["suppression"]["reason"] == "sandboxed upstream" and by_line[a]["suppression"]["kind"] == "inline"
    assert "suppression" not in by_line[b]
    assert by_line[c]["suppression"]["reason"] == "no reason given"
    assert stats["suppressed_inline"] == 2
    fs2, _ = run_with({"a.py": code}, inline_ignore=False)
    assert not any(f.get("suppression") for f in fs2)
    js = """
export const h = (req: any) => {
  eval(req.query.x) // cxsast-ignore: JS-CODE -- reviewed
  /* cxsast-ignore: JS-CODE -- block comment form */
  eval(req.query.y)
}
"""
    needs_node()
    assert all(f.get("suppression") for f in run_with({"h.ts": js})[0] if f["rule"] == "JS-CODE")


def test_suppress_block_scopes_by_rule_and_path_and_audits_in_sarif():
    from cxsast.report import to_sarif
    files = {"legacy/old.py": "import hashlib\ndef f(t):\n    return hashlib.md5(t).hexdigest()\n",
             "new/fresh.py": "import hashlib\ndef f(t):\n    return hashlib.md5(t).hexdigest()\n"}
    from engine.rules import load_rules
    d = rules_dir("""
        suppress legacy-hash
          rule PY-WEAK-HASH
          path legacy/*
          reason cache keys only (SEC-1)
    """)
    try:
        fs, stats = run_with(files, (d / "mine.cxql").read_text())
    finally:
        shutil.rmtree(d, ignore_errors=True)
    state = {f["file"]: bool(f.get("suppression")) for f in fs}
    assert state == {"legacy/old.py": True, "new/fresh.py": False}
    for f in fs:
        f["uri"] = f["file"]
        for s_ in f["path"]:
            s_["uri"] = s_["file"]
    res = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r for r in to_sarif(fs, load_rules())["runs"][0]["results"]}
    assert res["legacy/old.py"]["suppressions"][0]["justification"] == "cache keys only (SEC-1)"
    assert "suppressions" not in res["new/fresh.py"]


def test_suppressed_findings_do_not_fail_the_gate_or_cost_llm_calls():
    from cxsast.cli import main
    from llm_bridge.triage import triage
    tmp = Path(tempfile.mkdtemp())
    try:
        (tmp / "a.py").write_text(FLASK + "@app.route('/')\ndef i():\n    return eval(request.args['e'])  # cxsast-ignore: PY-CODE -- ok\n")
        out = tmp / "o.sarif"
        assert main(["scan", str(tmp), "--no-triage", "-o", str(out), "--fail-on", "high"]) == 0
        assert main(["scan", str(tmp), "--no-triage", "-o", str(out), "--fail-on", "high", "--no-inline-ignore"]) == 1
        fs, _ = scan([str(tmp)], warn=lambda m: None)
        stats = triage(fs, _Fixed("{}"))
        assert stats["calls"] == 0 and stats["already_suppressed"] == 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_rule_checker_catches_mistakes():
    from engine.rules import lint
    bad = rules_dir("""
        rule BAD-1
          lang python
          kind taint
          cwe 89
          severity urgent
          title t
          sink *.x arg=zero when=no-such-condition
          sink @no-such-matcher
          mesage typo here
          message m
          fix f
        sanitizer S1
          lang python
          call *.clean
        suppress NOREASON
          rule PY-X
        widget W
    """)
    try:
        errors, warnings = lint(bad)
        text = "\n".join(errors)
        for needle in ("cwe must look like", "severity must be", "unknown key 'mesage'", "unknown condition when=no-such-condition",
                       "unknown special matcher @no-such-matcher", "arg= must be a number", "needs a 'clears' line",
                       "needs a 'reason' line", "unknown block kind 'widget'"):
            assert needle in text, (needle, text)
        good = rules_dir((ROOT / "examples" / "custom-rules.cxql").read_text())
        assert lint(good) == ([], [])
        assert lint(ROOT / "rules") == ([], [])
        shutil.rmtree(good, ignore_errors=True)
    finally:
        shutil.rmtree(bad, ignore_errors=True)


def test_cli_rules_flag_adds_checks_and_rejects_broken_files():
    from cxsast.cli import main
    tmp = Path(tempfile.mkdtemp())
    try:
        (tmp / "a.py").write_text(FLASK + "@app.route('/')\ndef i():\n    return eval(request.args['e'])\n")
        good = tmp / "good.cxql"
        good.write_text((ROOT / "examples" / "custom-rules.cxql").read_text())
        out = tmp / "o.sarif"
        assert main(["scan", str(tmp / "a.py"), "--no-triage", "--rules", str(good), "-o", str(out)]) == 0
        assert json.loads(out.read_text())["runs"][0]["results"][0]["ruleId"] == "PY-CODE"      # built-ins kept
        broken = tmp / "broken.cxql"
        broken.write_text("rule X\n  kind taint\n")
        assert main(["scan", str(tmp / "a.py"), "--no-triage", "--rules", str(broken), "-o", str(out)]) == 2
        assert main(["rules", "check", str(good)]) == 0 and main(["rules", "check", str(broken)]) == 1
        assert main(["rules", "list", str(good)]) == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ----------------------------------------------------------------- Java
_JAVA_STATUS = None


def needs_java():
    global _JAVA_STATUS
    if _JAVA_STATUS is None:
        from engine.scanner import java_frontend_status
        _JAVA_STATUS = java_frontend_status()
    ok, detail = _JAVA_STATUS
    assert ok, f"Java front end unavailable: {detail}"


SPRING = """
package com.acme.web;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import org.springframework.web.bind.annotation.*;
"""


def test_java_spring_sqli_and_safe_variants():
    needs_java()
    code = SPRING + """
@RestController
public class UserController {
    private Connection conn;

    @GetMapping("/a")
    public void a(@RequestParam String name, @RequestParam int limit) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        st.executeQuery("SELECT * FROM users LIMIT " + limit);
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        ps.executeQuery();
        StringBuilder sb = new StringBuilder("SELECT * FROM t WHERE x = '");
        sb.append(name).append("'");
        st.execute(sb.toString());
        int id = Integer.parseInt(name);
        st.executeQuery("SELECT * FROM t WHERE id = " + id);
    }
}
"""
    got = hits(run({"src/main/java/com/acme/web/UserController.java": code}), "JAVA-SQLI")
    assert [l for _, _, l in got] == [at(code, "name = '\" + name"), at(code, "st.execute(sb")]


def test_java_servlet_cmdi_xss_path_and_encoding():
    needs_java()
    code = """
package app;

import java.io.File;
import java.io.IOException;
import javax.servlet.http.*;
import org.apache.commons.io.FilenameUtils;
import org.owasp.encoder.Encode;

public class Diag extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String host = req.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host);
        new ProcessBuilder("ping", "-c", "1", "localhost").start();
        resp.getWriter().println("<p>" + host + "</p>");
        resp.getWriter().println("<p>" + Encode.forHtml(host) + "</p>");
        File f = new File("/srv/files", req.getParameter("name"));
        File g = new File("/srv/files", FilenameUtils.getName(req.getParameter("name")));
        resp.sendRedirect(req.getParameter("next"));
    }
}
"""
    got = hits(run({"app/Diag.java": code}))
    assert ("JAVA-CMDI", "app/Diag.java", at(code, "getRuntime().exec")) in got
    assert ("JAVA-CMDI", "app/Diag.java", at(code, "localhost")) not in got
    assert [g for g in got if g[0] == "JAVA-XSS"] == [("JAVA-XSS", "app/Diag.java", at(code, '"<p>" + host'))]
    assert [g for g in got if g[0] == "JAVA-PATH"] == [("JAVA-PATH", "app/Diag.java", at(code, "File f ="))]
    assert ("JAVA-REDIRECT", "app/Diag.java", at(code, "sendRedirect")) in got


def test_java_cross_file_constructor_field_and_static_helper():
    needs_java()
    ctrl = SPRING + """
import com.acme.db.UserRepo;

@RestController
public class C {
    private final UserRepo repo;
    public C(UserRepo repo) { this.repo = repo; }

    @PostMapping("/f")
    public Object f(@RequestParam String email) {
        Shell.run(email);
        audit(email);
        return repo.byEmail(email);
    }

    private void audit(String v) throws Exception { Runtime.getRuntime().exec(new String[]{"logger", v}); }
}
"""
    repo = """
package com.acme.db;

import javax.persistence.EntityManager;

public class UserRepo {
    private EntityManager em;
    public Object byEmail(String email) {
        return em.createQuery("FROM User u WHERE u.email = '" + email + "'").getResultList();
    }
}
"""
    shell = """
package com.acme.web;

public class Shell {
    public static void run(String arg) throws Exception { Runtime.getRuntime().exec("sh -c " + arg); }
}
"""
    fs = run({"com/acme/web/C.java": ctrl, "com/acme/db/UserRepo.java": repo, "com/acme/web/Shell.java": shell})
    got = hits(fs)
    assert ("JAVA-SQLI", "com/acme/db/UserRepo.java", at(repo, "createQuery")) in got
    assert ("JAVA-CMDI", "com/acme/web/Shell.java", at(shell, "sh -c")) in got
    assert ("JAVA-CMDI", "com/acme/web/C.java", at(ctrl, "logger")) in got
    sqli = [f for f in fs if f["rule"] == "JAVA-SQLI"][0]
    assert sqli["path"][0]["file"] == "com/acme/web/C.java" and sqli["path"][-1]["file"] == "com/acme/db/UserRepo.java"


def test_java_xxe_deser_crypto_secret_and_lambdas():
    needs_java()
    weak = """
package x;

import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.util.List;
import javax.crypto.Cipher;
import javax.servlet.http.HttpServletRequest;
import javax.xml.parsers.DocumentBuilderFactory;

public class W {
    private static final String API_KEY = "sk_live_51HxQ2bExampleKey";
    void f(HttpServletRequest req) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(req.getInputStream());
        new ObjectInputStream(req.getInputStream()).readObject();
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-256");
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        Cipher.getInstance("AES/GCM/NoPadding");
        List<String> names = List.of(req.getParameter("n"));
        names.forEach(n -> { try { Runtime.getRuntime().exec(n); } catch (Exception e) { } });
    }
}
"""
    safe = weak.replace("DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
                        'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n'
                        '        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);')
    got = hits(run({"x/W.java": weak}))
    assert ("JAVA-XXE", "x/W.java", at(weak, ".parse(")) in got
    assert ("JAVA-DESER", "x/W.java", at(weak, "ObjectInputStream(req")) in got
    assert [g for g in got if g[0] == "JAVA-WEAK-HASH"] == [("JAVA-WEAK-HASH", "x/W.java", at(weak, '"MD5"'))]
    assert [g for g in got if g[0] == "JAVA-WEAK-CIPHER"] == [("JAVA-WEAK-CIPHER", "x/W.java", at(weak, '"DES/'))]
    assert ("JAVA-SECRET", "x/W.java", at(weak, "API_KEY")) in got
    assert ("JAVA-CMDI", "x/W.java", at(weak, "exec(n)")) in got
    assert "JAVA-XXE" not in {g[0] for g in hits(run({"x/W.java": safe}))}


def test_java_parse_error_does_not_abort():
    needs_java()
    ok = "package p;\nimport javax.servlet.http.*;\npublic class Ok { void f(HttpServletRequest r) throws Exception " \
         "{ Runtime.getRuntime().exec(r.getParameter(\"c\")); } }\n"
    fs, _ = run_with({"p/Bad.java": "public class Bad { void f( { ", "p/Ok.java": ok})
    assert ("JAVA-CMDI", "p/Ok.java", 3) in hits(fs)


# ----------------------------------------------------------------- C / C++
def test_cpp_argv_through_buffers_to_system_and_format_string():
    code = """
#include <cstdio>
#include <cstring>
#include <cstdlib>
int main(int argc, char *argv[]) {
    char host[64];
    char cmd[256];
    strcpy(host, argv[1]);
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    system(cmd);
    system("uptime");
    printf(argv[1]);
    printf("%s\\n", argv[1]);
    return 0;
}
"""
    fs = run({"main.cpp": code})
    got = hits(fs)
    assert ("CPP-CMDI", "main.cpp", at(code, "system(cmd)")) in got
    assert ("CPP-CMDI", "main.cpp", at(code, '"uptime"')) not in got
    assert [g for g in got if g[0] == "CPP-FORMAT"] == [("CPP-FORMAT", "main.cpp", at(code, "printf(argv[1])"))]
    assert ("CPP-BUFFER", "main.cpp", at(code, "strcpy")) in got
    notes = [s["note"] for s in [f for f in fs if f["rule"] == "CPP-CMDI"][0]["path"]]
    assert any("strcpy" in n for n in notes) and any("snprintf" in n for n in notes), notes


def test_cpp_sql_and_numeric_sanitizer():
    code = """
#include <sqlite3.h>
#include <string>
int run(sqlite3 *db, int argc, char **argv);
int main(int argc, char *argv[]) {
    sqlite3 *db;
    std::string q = "SELECT * FROM users WHERE name = '" + std::string(argv[1]) + "'";
    sqlite3_exec(db, q.c_str(), nullptr, nullptr, nullptr);
    int id = atoi(argv[2]);
    std::string q2 = "SELECT * FROM users WHERE id = " + std::to_string(id);
    sqlite3_exec(db, q2.c_str(), nullptr, nullptr, nullptr);
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, argv[1], -1, SQLITE_TRANSIENT);
    return 0;
}
"""
    got = hits(run({"db.cpp": code}), "CPP-SQLI")
    assert got == [("CPP-SQLI", "db.cpp", at(code, "q.c_str()"))]


def test_cpp_stdin_getline_cin_getenv_recv():
    code = """
#include <iostream>
#include <fstream>
#include <string>
#include <sys/socket.h>
void f(int sock) {
    std::string line;
    std::getline(std::cin, line);
    std::ifstream in(line);
    std::ifstream cfg("/etc/app.conf");
    std::string setting;
    std::getline(cfg, setting);
    std::ifstream ok(setting);
    char word[32];
    std::cin >> word;
    system(word);
    const char *home = getenv("HOME");
    FILE *fp = fopen(home, "r");
    char buf[512];
    recv(sock, buf, sizeof(buf), 0);
    popen(buf, "r");
}
"""
    got = hits(run({"io.cpp": code}))
    assert ("CPP-PATH", "io.cpp", at(code, "std::ifstream in(line)")) in got
    assert ("CPP-PATH", "io.cpp", at(code, "std::ifstream ok(setting)")) not in got
    assert ("CPP-CMDI", "io.cpp", at(code, "system(word)")) in got
    assert ("CPP-PATH", "io.cpp", at(code, "fopen(home")) in got
    assert ("CPP-CMDI", "io.cpp", at(code, "popen(buf")) in got


def test_cpp_classes_across_header_and_source_and_lambdas():
    header = """
#pragma once
#include <string>
#include <sqlite3.h>
class UserDao {
 public:
  explicit UserDao(sqlite3 *db);
  int find(const std::string &name);
 private:
  sqlite3 *db_;
};
"""
    impl = """
#include "dao.h"
UserDao::UserDao(sqlite3 *db) : db_(db) {}
int UserDao::find(const std::string &name) {
  std::string q = "SELECT id FROM users WHERE name = '" + name + "'";
  return sqlite3_exec(db_, q.c_str(), nullptr, nullptr, nullptr);
}
"""
    main = """
#include "dao.h"
#include <cstdlib>
int main(int argc, char **argv) {
  sqlite3 *db = nullptr;
  UserDao dao(db);
  dao.find(argv[1]);
  auto run = [&](const char *c) { system(c); };
  run(argv[2]);
  return 0;
}
"""
    got = hits(run({"dao.h": header, "dao.cpp": impl, "main.cpp": main}))
    assert ("CPP-SQLI", "dao.cpp", at(impl, "sqlite3_exec")) in got
    assert ("CPP-CMDI", "main.cpp", at(main, "system(c)")) in got


def test_cpp_patterns_secret_and_parser_robustness():
    code = """
#include <stdio.h>
#include <openssl/md5.h>
#define BUF 64
#define CALL(x) do { x; } while (0)
static const char *DB_PASSWORD = "hunter2-prod-2024";
template <typename T, int N = 3> struct Box { T items[N]; T get(int i) const { return items[i]; } };
namespace a::b { inline int twice(int v) { return v << 1; } }
int g() {
    char name[BUF];
    gets(name);
    scanf("%s", name);
    scanf("%63s", name);
    unsigned char out[16];
    MD5((const unsigned char *)name, 5, out);
    CALL(puts("x"));
    int arr[] = {1, 2, 3};
    for (auto &x : arr) { x = a::b::twice(x); }
    return Box<int>{}.get(0) ? 1 : 0;
}
"""
    got = hits(run({"p.c": code}))
    assert ("CPP-SECRET", "p.c", at(code, "DB_PASSWORD")) in got
    assert ("CPP-GETS", "p.c", at(code, "gets(name)")) in got
    assert [g for g in got if g[0] == "CPP-SCANF-UNBOUNDED"] == [("CPP-SCANF-UNBOUNDED", "p.c", at(code, '"%s"'))]
    assert ("CPP-WEAK-HASH", "p.c", at(code, "MD5((")) in got
    garbage = run({"junk.cpp": "class { ;; template <<< ] } int main( { return ) ; } }}} \n#if X\n"})
    assert isinstance(garbage, list)


def test_rule_files_cover_all_languages():
    langs = {r.lang for r in RULES.rules}
    assert {"python", "js", "java", "cpp"} <= langs
