"""Pages HTML (toutes protégées par la connexion administrateur)."""
from flask import Blueprint, render_template

from .auth import login_required

bp = Blueprint("pages", __name__)

PAGES = [  # (endpoint, url, titre, icône)
    ("dashboard", "/", "Dashboard", "home"),
    ("live", "/live", "Live Monitoring", "wifi"),
    ("traffic", "/traffic", "Traffic Analysis", "chart"),
    ("intrusion", "/intrusion", "Intrusion Detection", "shield"),
    ("alerts", "/alerts", "Alerts Management", "bell"),
    ("models", "/models", "Machine Learning", "brain"),
    ("performance", "/performance", "Model Performance", "trend"),
    ("history", "/history", "Detection History", "history"),
    ("settings", "/settings", "Settings", "gear"),
    ("about", "/about", "About", "info"),
]


def _make(endpoint, url, title):
    def view():
        return render_template(f"{endpoint}.html", active=endpoint, title=title, pages=PAGES)
    view.__name__ = endpoint
    return login_required(view)


for _ep, _url, _title, _icon in PAGES:
    bp.add_url_rule(_url, _ep, _make(_ep, _url, _title))
