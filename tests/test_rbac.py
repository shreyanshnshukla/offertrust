"""
Tests for RBAC — role-based access control enforcement.
"""

import re
import pytest


def get_csrf(client, url="/auth/login") -> str:
    r = client.get(url)
    match = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return match.group(1) if match else ""


def login_as(client, email: str):
    csrf = get_csrf(client)
    client.post(
        "/auth/login",
        data={"email": email, "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )


def test_candidate_cannot_access_admin(client):
    """Candidate should get 403 on admin routes."""
    login_as(client, "candidate@demo.com")
    r = client.get("/admin/dashboard", follow_redirects=False)
    assert r.status_code == 403


def test_candidate_cannot_access_hr(client):
    """Candidate should get 403 on HR routes."""
    login_as(client, "candidate@demo.com")
    r = client.get("/hr/dashboard", follow_redirects=False)
    assert r.status_code == 403


def test_hr_cannot_access_admin(client):
    """HR should get 403 on admin routes."""
    login_as(client, "hr@demo.com")
    r = client.get("/admin/dashboard", follow_redirects=False)
    assert r.status_code == 403


def test_hr_cannot_access_candidate_dashboard(client):
    """HR should get 403 on candidate routes."""
    login_as(client, "hr@demo.com")
    r = client.get("/candidate/dashboard", follow_redirects=False)
    assert r.status_code == 403


def test_admin_can_access_admin_dashboard(client):
    """Admin should access admin dashboard."""
    login_as(client, "admin@demo.com")
    r = client.get("/admin/dashboard", follow_redirects=False)
    assert r.status_code == 200


def test_unauthenticated_redirected_to_login(client):
    """Unauthenticated user should be redirected on protected routes."""
    # Clear cookies
    client.cookies.clear()
    r = client.get("/candidate/dashboard", follow_redirects=False)
    # Should redirect (302) or return 401/403
    assert r.status_code in (302, 401, 403)


def test_candidate_can_access_own_dashboard(client):
    """Candidate should see their own dashboard."""
    login_as(client, "candidate@demo.com")
    r = client.get("/candidate/dashboard", follow_redirects=False)
    assert r.status_code == 200
