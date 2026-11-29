from urllib.parse import urlparse

import requests
from flask import Blueprint, abort, request

bp = Blueprint("fetch", __name__)

ALLOWED_HOSTS = {"images.example.com", "cdn.example.com"}


@bp.route("/fetch")
def fetch():
    url = request.args.get("url")
    resp = requests.get(url, timeout=5)  # GT:PY-SSRF-01|vuln|CWE-918|taint|
    return resp.text


@bp.route("/webhook/test", methods=["POST"])
def webhook_test():
    target = request.get_json()["callback"]
    host, path = target["host"], target["path"]
    resp = requests.post("http://%s/%s" % (host, path), json={"ok": True}, timeout=5)  # GT:PY-SSRF-02|vuln|CWE-918|taint|destructuring,percent-format
    return str(resp.status_code)


@bp.route("/avatar")
def avatar():
    url = request.args.get("url", "")
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        abort(400)
    resp = requests.get(url, timeout=5, allow_redirects=False)  # GT:PY-SSRF-S1|safe|CWE-918|host-allowlist|
    return resp.content
