"""
Tests for blacklist flow and appeal flow.
"""

import re
import pytest
from app.models.database import get_db


def get_csrf(client, url) -> str:
    r = client.get(url)
    match = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return match.group(1) if match else ""


def login_as(client, email: str):
    csrf = get_csrf(client, "/auth/login")
    client.post(
        "/auth/login",
        data={"email": email, "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )


def test_admin_can_view_reports(client):
    """Admin should be able to view fraud reports page."""
    login_as(client, "admin@demo.com")
    r = client.get("/admin/reports")
    assert r.status_code == 200


def test_admin_can_view_appeals(client):
    """Admin should be able to view appeals page."""
    login_as(client, "admin@demo.com")
    r = client.get("/admin/appeals")
    assert r.status_code == 200


def test_submit_fraud_report(client):
    """Authenticated user can submit a fraud report."""
    login_as(client, "candidate@demo.com")
    csrf = get_csrf(client, "/report")
    r = client.post(
        "/report",
        data={
            "target_type": "offer",
            "target_id": "1",
            "reason": "This offer letter appears to be forged.",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code == 302


def test_fraud_report_requires_auth(client):
    """Unauthenticated user cannot submit fraud report."""
    client.cookies.clear()
    r = client.post(
        "/report",
        data={
            "target_type": "candidate",
            "target_id": "1",
            "reason": "Test",
            "csrf_token": "fakecrsf",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 401, 403)


def test_blacklisted_user_cannot_login(client):
    """A blacklisted user should not be able to log in."""
    # Blacklist the candidate
    conn = get_db()
    try:
        conn.execute(
            "UPDATE users SET is_blacklisted=1, blacklist_reason='Test' WHERE email='candidate@demo.com'"
        )
        conn.commit()
    finally:
        conn.close()

    csrf = get_csrf(client, "/auth/login")
    r = client.post(
        "/auth/login",
        data={"email": "candidate@demo.com", "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )
    assert r.status_code == 403
    assert "blacklist" in r.text.lower()

    # Restore for other tests
    conn = get_db()
    try:
        conn.execute(
            "UPDATE users SET is_blacklisted=0, blacklist_reason=NULL WHERE email='candidate@demo.com'"
        )
        conn.commit()
    finally:
        conn.close()


def test_appeal_page_loads(client):
    """Appeal page should load for authenticated users."""
    login_as(client, "candidate@demo.com")
    r = client.get("/appeal")
    assert r.status_code == 200


def test_submit_appeal(client):
    """User with a resolved report can submit an appeal."""
    # Insert a resolved report against candidate
    conn = get_db()
    try:
        cur = conn.execute("SELECT id FROM users WHERE email='candidate@demo.com'")
        candidate = cur.fetchone()
        if candidate:
            conn.execute(
                """INSERT INTO fraud_reports (reporter_id, target_type, target_id, reason, status, admin_decision, admin_reason)
                   VALUES (?,?,?,?,?,?,?)""",
                (candidate["id"], "candidate", candidate["id"], "Test report", "resolved", "resolve", "Test reason"),
            )
            conn.commit()
    finally:
        conn.close()

    login_as(client, "candidate@demo.com")
    csrf = get_csrf(client, "/appeal")
    r = client.post(
        "/appeal",
        data={
            "report_id": "1",
            "appeal_text": "I appeal this decision as it is unfounded.",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 200)
