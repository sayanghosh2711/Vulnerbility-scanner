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
    return send_file(path)  # GT:PY-PATH-01|vuln|CWE-22|taint|intermediate-var


@bp.route("/read")
def read():
    with open("reports/" + request.args["name"]) as handle:  # GT:PY-PATH-02|vuln|CWE-22|taint|string-concat
        return handle.read()


@bp.route("/download2")
def download_v2():
    name = request.args.get("file", "")
    return send_from_directory(UPLOAD_DIR, name)  # GT:PY-PATH-S1|safe|CWE-22|send-from-directory|


@bp.route("/prefs")
def prefs():
    raw = request.cookies.get("prefs", "")
    data = pickle.loads(base64.b64decode(raw))  # GT:PY-DESER-01|vuln|CWE-502|taint|
    return jsonify(data)


@bp.route("/config", methods=["POST"])
def config():
    settings = yaml.load(request.data, Loader=yaml.Loader)  # GT:PY-DESER-02|vuln|CWE-502|taint|
    return jsonify(settings)


@bp.route("/config2", methods=["POST"])
def config_v2():
    settings = yaml.safe_load(request.data)  # GT:PY-DESER-S1|safe|CWE-502|safe-load|
    return jsonify(settings)
