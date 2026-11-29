import base64
import os
import pickle

import yaml
from flask import Blueprint, jsonify, request, send_file, send_from_directory

bp = Blueprint("files", __name__)

UPLOAD_DIR = "/srv/app/uploads"


@bp.route("/download")
def download():
    name = request.args.get("file")
    path = os.path.join(UPLOAD_DIR, name)
    return send_file(path)


@bp.route("/read")
def read():
    with open("reports/" + request.args["name"]) as handle:
        return handle.read()


@bp.route("/download2")
def download_v2():
    name = request.args.get("file", "")
    return send_from_directory(UPLOAD_DIR, name)


@bp.route("/prefs")
def prefs():
    raw = request.cookies.get("prefs", "")
    data = pickle.loads(base64.b64decode(raw))
    return jsonify(data)


@bp.route("/config", methods=["POST"])
def config():
    settings = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify(settings)


@bp.route("/config2", methods=["POST"])
def config_v2():
    settings = yaml.safe_load(request.data)
    return jsonify(settings)
