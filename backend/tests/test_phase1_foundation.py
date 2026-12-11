import os
import sys
from pathlib import Path

# Ensure isolated test SQLite DB before importing app modules
TEST_DB_PATH = Path(__file__).resolve().parent / "test_phase1.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-phase1-unit-tests-only"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app.database.init_db import init_db
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.main import app
from app.core.config import settings


def setup_module(_module):
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    db = SessionLocal()
    try:
        Base.metadata.create_all(bind=engine)
        init_db(db)
    finally:
        db.close()


def teardown_module(_module):
    from app.database.session import engine

    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


def test_health_endpoint():
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert data["app_name"] == "Panoptes"
        assert data["database_connected"] is True
        assert "rule_based" in data["detectors_summary"]
        assert data["detectors_summary"]["bert_classifier"] in ("baseline_untrained", "available")


def test_auth_login_and_me():
    with TestClient(app) as client:
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "analyst", "password": "PanoptesAnalyst!2026"},
        )
        assert login_resp.status_code == 200
        token = login_resp.json()["access_token"]
        assert login_resp.json()["user"]["role"] == "analyst"

        me_resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        assert me_resp.json()["username"] == "analyst"


def test_register_new_user_viewer_role(monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_REGISTRATION_ENABLED", True)
    with TestClient(app) as client:
        reg_resp = client.post(
            "/api/v1/auth/register",
            json={
                "username": "researcher1",
                "email": "researcher1@example.com",
                "password": "StrongPassword!123",
                "full_name": "Researcher One",
            },
        )
        assert reg_resp.status_code == 201
        assert reg_resp.json()["role"] == "viewer"
