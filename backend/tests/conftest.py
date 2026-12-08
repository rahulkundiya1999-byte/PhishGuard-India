import os
import sys
import tempfile
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

_tmp = tempfile.mkdtemp(prefix="phishguard-test-")
os.environ["PHISHGUARD_DB"] = os.path.join(_tmp, "test.sqlite3")
os.environ["PHISHGUARD_MODEL"] = os.path.join(_tmp, "no-model.joblib")
os.environ["PHISHGUARD_ENABLE_NETWORK_CHECKS"] = "false"
os.environ["PHISHGUARD_ANALYST_USERNAME"] = "analyst"
os.environ["PHISHGUARD_ANALYST_PASSWORD"] = "test-password"
os.environ["PHISHGUARD_SECRET_KEY"] = "test-secret"

FIXTURES = BACKEND / "tests" / "fixtures"


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def fixture_bytes():
    return lambda name: (FIXTURES / name).read_bytes()


@pytest.fixture
def analyst_headers(client):
    r = client.post("/api/auth/login", json={"username": "analyst", "password": "test-password"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
