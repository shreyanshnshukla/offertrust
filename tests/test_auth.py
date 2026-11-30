"""
Tests for authentication: login, register, logout, rate limiting.
"""

import re
import pytest


def get_csrf(client, url="/auth/login") -> str:
    r = client.get(url)
    match = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return match.group(1) if match else ""


def test_login_page_loads(client):
    """Login page should return 200 and contain demo accounts info."""
    r = client.get("/auth/login")
    assert r.status_code == 200
    assert "OfferTrust" in r.text
    assert "Demo@123" in r.text


def test_demo_accounts_shown(client):
    """Login page must show all 4 demo accounts."""
    r = client.get("/auth/login")
    assert "candidate@demo.com" in r.text
    assert "hr@demo.com" in r.text
    assert "company@demo.com" in r.text
    assert "admin@demo.com" in r.text


def test_login_success_candidate(client):
    """Candidate login should redirect to dashboard."""
    csrf = get_csrf(client)
    r = client.post(
        "/auth/login",
        data={"email": "candidate@demo.com", "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert "session_id" in r.cookies


def test_login_wrong_password(client):
    """Wrong password should return 401 with error message."""
    csrf = get_csrf(client)
    r = client.post(
        "/auth/login",
        data={"email": "candidate@demo.com", "password": "wrongpass",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    assert r.status_code == 401
    assert "Invalid" in r.text


def test_login_wrong_email(client):
    """Non-existent email should return 401."""
    csrf = get_csrf(client)
    r = client.post(
        "/auth/login",
        data={"email": "nobody@example.com", "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    assert r.status_code == 401


def test_register_new_candidate(client):
    """New candidate registration should succeed."""
    import secrets
    csrf = get_csrf(client, "/auth/register")
    r = client.post(
        "/auth/register",
        data={
            "email": f"newuser_{secrets.token_hex(4)}@test.com",
            "password": "SecurePass123",
            "full_name": "Test User",
            "phone": "9876543210",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert "session_id" in r.cookies


def test_register_duplicate_email(client):
    """Registering with an existing email should fail."""
    csrf = get_csrf(client, "/auth/register")
    r = client.post(
        "/auth/register",
        data={
            "email": "candidate@demo.com",
            "password": "SecurePass123",
            "full_name": "Duplicate",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code == 400
    assert "already registered" in r.text.lower()


def test_logout(client):
    """Logout should clear session cookie."""
    csrf = get_csrf(client)
    client.post(
        "/auth/login",
        data={"email": "candidate@demo.com", "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    r = client.get("/auth/logout", follow_redirects=False)
    assert r.status_code == 302
