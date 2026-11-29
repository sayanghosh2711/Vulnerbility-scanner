from flask import Blueprint, jsonify, render_template, render_template_string, request
from markupsafe import Markup, escape

import db

bp = Blueprint("posts", __name__)


@bp.route("/search")
def search():
    q = request.args.get("q", "")
    return "<h2>Results for " + q + "</h2>"


@bp.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return render_template("greet.html", banner=Markup(f"<b>{name}</b>"))


@bp.route("/preview", methods=["POST"])
def preview():
    template = request.form["template"]
    return render_template_string(template)


@bp.route("/titles")
def titles():
    term = request.args.get("term", "")
    cur = db.get_conn().cursor()
    cur.execute("SELECT id, title FROM posts WHERE title LIKE '%{}%'".format(term))
    return jsonify([dict(r) for r in cur.fetchall()])


@bp.route("/post/<int:post_id>")
def view(post_id):
    highlight = request.args.get("highlight", "")
    return render_template("post.html", post_id=post_id, highlight=highlight)


@bp.route("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<p>Hello {escape(name)}</p>"


@bp.route("/api/echo")
def echo():
    message = request.args.get("m", "")
    return jsonify(message=message)


@bp.route("/posts")
def index():
    return jsonify([dict(r) for r in db.list_posts(request.args.get("sort", "created"))])
