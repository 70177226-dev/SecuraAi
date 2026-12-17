"""Pytest fixtures providing an isolated test database and FastAPI TestClient."""

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

# Configure isolated test environment BEFORE importing app modules
_TEST_DB_DIR = tempfile.mkdtemp(prefix="secura_test_")
_TEST_DB_PATH = Path(_TEST_DB_DIR) / "test_secura.db"

os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH}"
os.environ["ML_MODEL_PATH"] = str(Path(_TEST_DB_DIR) / "test_isolation_forest.joblib")
os.environ["ADMIN_USERNAME"] = "testadmin"
os.environ["ADMIN_PASSWORD"] = "TestAdminPass123!"
os.environ["JWT_SECRET"] = "test-jwt-secret-key-for-automated-pytest-only-32chars"
os.environ["INGEST_API_KEY"] = "test-ingest-api-key-12345"
os.environ["SIM_AUTOSTART"] = "false"
os.environ["OPENAI_API_KEY"] = ""
os.environ["TELEGRAM_BOT_TOKEN"] = ""
os.environ["TELEGRAM_CHAT_ID"] = ""
os.environ["ULTRAMSG_INSTANCE_ID"] = ""
os.environ["ULTRAMSG_TOKEN"] = ""
os.environ["MY_WHATSAPP_TO"] = ""

import app.db as db_module  # noqa: E402
from app.alerts import reset_alert_cooldowns  # noqa: E402
from app.auth import hash_password, seed_admin_user  # noqa: E402
from app.chatbot import reset_chatbot_state  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402
from app.simulator import runner as sim_runner_module  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Create tables in temporary SQLite test database once per test session."""
    db_module.Base.metadata.create_all(bind=db_module.engine)
    yield
    db_module.engine.dispose()


@pytest.fixture()
def db_session():
    """Provide a clean database state for each test."""
    db_module.Base.metadata.drop_all(bind=db_module.engine)
    db_module.Base.metadata.create_all(bind=db_module.engine)
    session = db_module.SessionLocal()
    seed_admin_user(session)
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db_session):
    """FastAPI TestClient wired to the isolated test database."""
    reset_chatbot_state()
    reset_alert_cooldowns()
    sim_runner_module.simulator_runner.reset_stats()
    sim_runner_module.simulator_runner.set_event_hook(None)
    sim_runner_module.simulator_runner.set_detection_hook(None)
    with TestClient(app) as test_client:
        yield test_client
    reset_chatbot_state()
    sim_runner_module.simulator_runner.reset_stats()
    sim_runner_module.simulator_runner.set_event_hook(None)
    sim_runner_module.simulator_runner.set_detection_hook(None)


@pytest.fixture()
def admin_token(client) -> str:
    resp = client.post(
        "/auth/login",
        json={"username": "testadmin", "password": "TestAdminPass123!"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


@pytest.fixture()
def analyst_token(client, db_session) -> str:
    analyst = User(
        username="analyst1",
        password_hash=hash_password("AnalystPass123!"),
        role="analyst",
    )
    db_session.add(analyst)
    db_session.commit()
    resp = client.post(
        "/auth/login",
        json={"username": "analyst1", "password": "AnalystPass123!"},
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]
