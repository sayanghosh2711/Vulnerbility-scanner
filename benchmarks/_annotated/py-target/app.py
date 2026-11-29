from flask import Flask

from routes import admin, auth, fetch, files, posts, tools, xml_import


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "dev-secret-change-me"  # GT:PY-AUTH-01|vuln|CWE-798|config|
    for module in (admin, auth, fetch, files, posts, tools, xml_import):
        app.register_blueprint(module.bp)
    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=5000)
