from flask import Blueprint, jsonify, render_template, render_template_string, request
from markupsafe import Markup, escape

import db

bp = Blueprint("posts", __name__)


@bp.route("/search")
def search():
    q = request.args.get("q", "")
    return "<h2>Results for " + q + "</h2>"  # GT:PY-XSS-01|vuln|CWE-79|taint|string-concat


@bp.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return render_template("greet.html", banner=Markup(f"<b>{name}</b>"))  # GT:PY-XSS-02|vuln|CWE-79|taint|fstring


@bp.route("/preview", methods=["POST"])
def preview():
    template = request.form["template"]
    return render_template_string(template)  # GT:PY-CODE-01|vuln|CWE-1336|taint|


@bp.route("/titles")
def titles():
    term = request.args.get("term", "")
    cur = db.get_conn().cursor()
    cur.execute("SELECT id, title FROM posts WHERE title LIKE '%{}%'".format(term))  # GT:PY-SQLI-02|vuln|CWE-89|taint|str-format
    return jsonify([dict(r) for r in cur.fetchall()])


@bp.route("/post/<int:post_id>")
def view(post_id):
    highlight = request.args.get("highlight", "")
    return render_template("post.html", post_id=post_id, highlight=highlight)  # GT:PY-XSS-S1|safe|CWE-79|autoescape-template|


@bp.route("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<p>Hello {escape(name)}</p>"  # GT:PY-XSS-S2|safe|CWE-79|explicit-escape|fstring


@bp.route("/api/echo")
def echo():
    message = request.args.get("m", "")
    return jsonify(message=message)  # GT:PY-XSS-S3|safe|CWE-79|json-response|


@bp.route("/posts")
def index():
    return jsonify([dict(r) for r in db.list_posts(request.args.get("sort", "created"))])
