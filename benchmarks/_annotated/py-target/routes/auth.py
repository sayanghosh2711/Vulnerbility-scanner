import hashlib

import jwt
from flask import Blueprint, abort, jsonify, request

import db

bp = Blueprint("auth", __name__)

JWT_KEY = "s3cr3t-signing-key"  # GT:PY-AUTH-02|vuln|CWE-798|config|


@bp.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()  # GT:PY-AUTH-03|vuln|CWE-327|config|
    conn = db.get_conn()
    query = "SELECT id FROM users WHERE username = '" + username + "' AND password = '" + digest + "'"
    row = conn.execute(query).fetchone()  # GT:PY-SQLI-01|vuln|CWE-89|taint|string-concat,intermediate-var
    if row is None:
        abort(401)
    return jsonify(token=jwt.encode({"sub": row["id"]}, JWT_KEY, algorithm="HS256"))


@bp.route("/whoami")
def whoami():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})  # GT:PY-AUTH-04|vuln|CWE-347|config|
    return jsonify(claims)


@bp.route("/session")
def session_info():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, JWT_KEY, algorithms=["HS256"])  # GT:PY-AUTH-S1|safe|CWE-347|verified-jwt|
    return jsonify(sub=claims["sub"])


@bp.route("/users/lookup")
def lookup():
    name = request.args.get("name", "")
    user = db.find_user(name)  # GTALT:PY-SQLI-03
    return jsonify(dict(user) if user else {})


@bp.route("/users/lookup2")
def lookup_v2():
    name = request.args.get("name", "")
    user = db.find_user_v2(name)
    return jsonify(dict(user) if user else {})
