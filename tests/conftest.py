"""
Pytest configuration and fixtures for OfferTrust tests.
"""

import os
import tempfile
import pytest
from fastapi.testclient import TestClient


# Use a temp DB for all tests
@pytest.fixture(scope="session", autouse=True)
def test_db(tmp_path_factory):
    """Set up a temporary test database."""
    db_file = tmp_path_factory.mktemp("db") / "test_offertrust.db"
    os.environ["DB_PATH"] = str(db_file)
    # Also set a temp upload dir
    upload_dir = tmp_path_factory.mktemp("uploads")
    os.environ["UPLOAD_DIR"] = str(upload_dir)
    yield db_file


@pytest.fixture(scope="session")
def app(test_db):
    """Create the FastAPI app after DB env is set."""
    from app.main import app as fastapi_app
    return fastapi_app


@pytest.fixture(scope="session")
def client(app):
    """Create a test client."""
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_cookies_per_test(client):
    """Ensure every test begins with a clean cookie jar."""
    client.cookies.clear()
    yield
    client.cookies.clear()


def login(client, email: str, password: str = "Demo@123") -> dict:
    """Helper to log in and return cookies."""
    # First get a CSRF token from the login page
    r = client.get("/auth/login")
    assert r.status_code == 200
    # Extract CSRF from form
    import re
    match = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    csrf = match.group(1) if match else ""

    r = client.post(
        "/auth/login",
        data={"email": email, "password": password, "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    return client.cookies
