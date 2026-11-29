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
    os.system("ping -c 1 " + host)
    return "ok"


@bp.route("/dns")
def dns():
    host = request.args["host"]
    out = subprocess.run(f"nslookup {host}", shell=True, capture_output=True, text=True)
    return out.stdout


@bp.route("/calc", methods=["POST"])
def calc():
    expr = request.get_json()["expr"]
    return str(eval(expr))


@bp.route("/ping2")
def ping_v2():
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        abort(400)
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return out.stdout


@bp.route("/archive")
def archive():
    name = request.args.get("name", "")
    command = "tar czf /tmp/out.tgz -- " + shlex.quote(name)
    subprocess.run(command, shell=True, check=False)
    return "ok"


@bp.route("/calc2", methods=["POST"])
def calc_v2():
    expr = request.get_json()["expr"]
    return str(ast.literal_eval(expr))
