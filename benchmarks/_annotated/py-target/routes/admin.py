from functools import wraps

from flask import Blueprint, abort, g, jsonify

import db

bp = Blueprint("admin", __name__)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, "user", None) is None:
            abort(401)
        return fn(*args, **kwargs)

    return wrapper


@bp.route("/admin/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):  # GT:PY-AC-01|vuln|CWE-862|logic|
    conn = db.get_conn()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))  # GTALT:PY-AC-01
    conn.commit()
    return "", 204


@bp.route("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()  # GT:PY-AC-02|vuln|CWE-639|logic|
    return jsonify(dict(row) if row else {})


@bp.route("/invoices2/<int:invoice_id>")
@login_required
def invoice_v2(invoice_id):
    conn = db.get_conn()
    row = conn.execute(
        "SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, g.user["id"])  # GT:PY-AC-S1|safe|CWE-639|owner-check|
    ).fetchone()
    return jsonify(dict(row) if row else {})
