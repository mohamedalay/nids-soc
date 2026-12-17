import re
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import create_app  # noqa: E402
from nids import auth, db  # noqa: E402
from nids.ml import train_all  # noqa: E402

PASSWORD = "TestPass!2026"


@pytest.fixture(scope="session")
def trained_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("models")
    train_all(d, db.DEFAULT_SETTINGS, n_flows=3000, seed=1)
    return d


@pytest.fixture
def app(tmp_path, trained_dir):
    shutil.copytree(trained_dir, tmp_path / "models")
    auth._attempts.clear()
    a = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "t.db"), "MODEL_DIR": str(tmp_path / "models"),
                    "LOG_DIR": str(tmp_path / "logs"), "ADMIN_PASSWORD": PASSWORD, "SECRET_KEY": "test-secret",
                    "SECRET_KEY_IS_EPHEMERAL": False})
    yield a
    a.extensions["nids"].monitor.stop()


@pytest.fixture
def anon(app):
    return app.test_client()


@pytest.fixture
def client(app):
    c = app.test_client()
    page = c.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = c.post("/login", data={"username": "admin", "password": PASSWORD, "csrf_token": token})
    assert r.status_code == 302
    body = c.get("/").get_data(as_text=True)
    c.csrf = re.search(r'data-csrf="([^"]+)"', body).group(1)
    c.post_json = lambda url, data=None: c.post(url, json=data or {}, headers={"X-CSRF-Token": c.csrf})
    return c
