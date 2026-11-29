import ast
import ipaddress
import os
import shlex
import subprocess

from flask import Blueprint, abort, request

bp = Blueprint("tools", __name__)


@bp.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # GT:PY-CMDI-01|vuln|CWE-78|taint|string-concat
    return "ok"


@bp.route("/dns")
def dns():
    host = request.args["host"]
    out = subprocess.run(f"nslookup {host}", shell=True, capture_output=True, text=True)  # GT:PY-CMDI-02|vuln|CWE-78|taint|fstring
    return out.stdout


@bp.route("/calc", methods=["POST"])
def calc():
    expr = request.get_json()["expr"]
    return str(eval(expr))  # GT:PY-CODE-02|vuln|CWE-95|taint|


@bp.route("/ping2")
def ping_v2():
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        abort(400)
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)  # GT:PY-CMDI-S1|safe|CWE-78|argv-list-validated|
    return out.stdout


@bp.route("/archive")
def archive():
    name = request.args.get("name", "")
    command = "tar czf /tmp/out.tgz -- " + shlex.quote(name)
    subprocess.run(command, shell=True, check=False)  # GT:PY-CMDI-S2|safe|CWE-78|shlex-quote|string-concat
    return "ok"


@bp.route("/calc2", methods=["POST"])
def calc_v2():
    expr = request.get_json()["expr"]
    return str(ast.literal_eval(expr))  # GT:PY-CODE-S1|safe|CWE-95|literal-eval|
