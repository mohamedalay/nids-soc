"""Point d'entrée : fabrique d'application Flask (python app.py pour lancer)."""
import logging
import os
from logging.handlers import RotatingFileHandler
from types import SimpleNamespace

from flask import Flask, jsonify, render_template, request

from config import Config
from nids import __version__, auth, db
from nids.ml import ModelRegistry
from nids.monitor import MonitorService


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    _setup_logging(app)
    if app.config["SECRET_KEY_IS_EPHEMERAL"] and not (test_config or {}).get("TESTING"):
        app.logger.warning("SECRET_KEY absente du .env : clé temporaire utilisée (sessions perdues au redémarrage).")

    os.makedirs(app.config["MODEL_DIR"], exist_ok=True)
    conn = db.init_db(app.config["DATABASE_PATH"])
    if app.config["ADMIN_PASSWORD"] and not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        db.upsert_admin(conn, app.config["ADMIN_USERNAME"], app.config["ADMIN_PASSWORD"])
        app.logger.info("Compte administrateur '%s' créé depuis .env", app.config["ADMIN_USERNAME"])
    conn.close()

    registry = ModelRegistry(app.config["MODEL_DIR"])
    registry.reload()
    app.extensions["nids"] = SimpleNamespace(
        registry=registry, monitor=MonitorService(app.config["DATABASE_PATH"], registry), jobs={})

    app.teardown_appcontext(db.close_db)
    app.after_request(auth.security_headers)
    app.jinja_env.globals.update(csrf_token=auth.csrf_token, app_version=__version__)
    from nids.pages import PAGES
    app.context_processor(lambda: {"pages": PAGES})

    from nids.api import bp as api_bp
    from nids.pages import bp as pages_bp
    app.register_blueprint(auth.bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(404)
    def not_found(_e):
        if request.path.startswith("/api/"):
            return jsonify(error="Ressource introuvable"), 404
        return render_template("error.html", code=404, message="Page introuvable"), 404

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error="Fichier trop volumineux (10 Mo max)"), 413

    @app.errorhandler(500)
    def server_error(_e):
        if request.path.startswith("/api/"):
            return jsonify(error="Erreur interne du serveur"), 500
        return render_template("error.html", code=500, message="Erreur interne du serveur"), 500

    return app


def _setup_logging(app):
    os.makedirs(app.config["LOG_DIR"], exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    handler = RotatingFileHandler(os.path.join(app.config["LOG_DIR"], "nids.log"), maxBytes=2_000_000,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(fmt)
    root = logging.getLogger()
    root.setLevel(app.config["LOG_LEVEL"])
    if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
        root.addHandler(handler)
        console = logging.StreamHandler(); console.setFormatter(fmt); root.addHandler(console)


if __name__ == "__main__":
    application = create_app()
    application.run(host=application.config["HOST"], port=application.config["PORT"],
                    debug=application.config["DEBUG"], use_reloader=False, threaded=True)
