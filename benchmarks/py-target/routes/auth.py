import hashlib

import jwt
from flask import Blueprint, abort, jsonify, request

import db

bp = Blueprint("auth", __name__)

JWT_KEY = "s3cr3t-signing-key"


@bp.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()
    conn = db.get_conn()
    query = "SELECT id FROM users WHERE username = '" + username + "' AND password = '" + digest + "'"
    row = conn.execute(query).fetchone()
    if row is None:
        abort(401)
    return jsonify(token=jwt.encode({"sub": row["id"]}, JWT_KEY, algorithm="HS256"))


@bp.route("/whoami")
def whoami():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return jsonify(claims)


@bp.route("/session")
def session_info():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, JWT_KEY, algorithms=["HS256"])
    return jsonify(sub=claims["sub"])


@bp.route("/users/lookup")
def lookup():
    name = request.args.get("name", "")
    user = db.find_user(name)
    return jsonify(dict(user) if user else {})


@bp.route("/users/lookup2")
def lookup_v2():
    name = request.args.get("name", "")
    user = db.find_user_v2(name)
    return jsonify(dict(user) if user else {})
