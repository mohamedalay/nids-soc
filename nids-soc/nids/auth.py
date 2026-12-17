"""Authentification administrateur : session, CSRF, limitation des tentatives, en-têtes de sécurité."""
import hmac
import logging
import secrets
import time
from functools import wraps

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

from .db import get_db, verify_user

log = logging.getLogger("nids.auth")
bp = Blueprint("auth", __name__)
_attempts = {}  # ip -> (nb_echecs, debut_blocage)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def _csrf_ok(value):
    return bool(value) and hmac.compare_digest(str(value), session.get("csrf", ""))


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify(error="Authentification requise"), 401
            return redirect(url_for("auth.login", next=request.path))
        return view(*a, **kw)
    return wrapped


def api_guard():
    """before_request de l'API : session obligatoire + CSRF sur les méthodes qui modifient."""
    if request.endpoint == "api.health":
        return None
    if not session.get("user"):
        return jsonify(error="Authentification requise"), 401
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and not _csrf_ok(request.headers.get("X-CSRF-Token")):
        return jsonify(error="Jeton CSRF invalide ou manquant"), 403
    return None


def _locked(ip):
    n, since = _attempts.get(ip, (0, 0))
    limit = current_app.config["LOGIN_MAX_ATTEMPTS"]
    if n >= limit and time.time() - since < current_app.config["LOGIN_LOCK_SECONDS"]:
        return int(current_app.config["LOGIN_LOCK_SECONDS"] - (time.time() - since))
    if n >= limit:
        _attempts.pop(ip, None)
    return 0


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("pages.dashboard"))
    error = None
    if request.method == "POST":
        ip = request.remote_addr or "?"
        wait = _locked(ip)
        if not _csrf_ok(request.form.get("csrf_token")):
            error = "Session expirée, rechargez la page."
        elif wait:
            error = f"Trop de tentatives. Réessayez dans {wait // 60 + 1} min."
        else:
            user = verify_user(get_db(), request.form.get("username", "").strip(), request.form.get("password", ""))
            if user:
                _attempts.pop(ip, None)
                session.clear()
                session.permanent = True
                session["user"], session["csrf"] = user["username"], secrets.token_hex(16)
                log.info("Connexion réussie : %s", user["username"])
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("pages.dashboard"))
            n, since = _attempts.get(ip, (0, time.time()))
            _attempts[ip] = (n + 1, time.time())
            log.warning("Échec de connexion pour %r depuis %s", request.form.get("username", "")[:40], ip)
            error = "Identifiant ou mot de passe incorrect."
    return render_template("login.html", error=error), (401 if error and request.method == "POST" else 200)


@bp.route("/logout", methods=["POST"])
def logout():
    if _csrf_ok(request.form.get("csrf_token")):
        session.clear()
    return redirect(url_for("auth.login"))


def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                            "script-src 'self'; frame-ancestors 'none'")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp
