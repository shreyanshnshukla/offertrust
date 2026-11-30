"""
Tests for duplicate offer detection and offer submission.
"""

import io
import re
import pytest
from app.services.offers import compute_file_hash, compute_fingerprint, check_duplicate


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


def test_compute_file_hash():
    """SHA-256 hash of same content should be identical."""
    content = b"Hello OfferTrust"
    h1 = compute_file_hash(content)
    h2 = compute_file_hash(content)
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 hex


def test_compute_file_hash_different_content():
    """Different content should produce different hashes."""
    h1 = compute_file_hash(b"content1")
    h2 = compute_file_hash(b"content2")
    assert h1 != h2


def test_compute_fingerprint_normalization():
    """Fingerprint should normalize email, company, role."""
    fp1 = compute_fingerprint("Test@Example.COM", " TechCorp ", " SWE ", 1000000)
    fp2 = compute_fingerprint("test@example.com", "techcorp", "swe", 1000000)
    assert fp1 == fp2


def test_fingerprint_different_ctc():
    """Different CTC should produce different fingerprint."""
    fp1 = compute_fingerprint("test@example.com", "Corp", "Engineer", 1000000)
    fp2 = compute_fingerprint("test@example.com", "Corp", "Engineer", 2000000)
    assert fp1 != fp2


def test_no_duplicate_on_fresh_db():
    """check_duplicate should return None for a new, unique hash/fingerprint."""
    result = check_duplicate("uniquehash12345abc", "uniquefp12345abc")
    assert result is None


def test_upload_offer_page_loads(client):
    """Upload offer page should load for authenticated candidate."""
    login_as(client, "candidate@demo.com")
    r = client.get("/candidate/offers/upload")
    assert r.status_code == 200
    assert "Upload" in r.text


# Global dynamic company name so duplicate test tests the same one within the session
import secrets
_session_company = f"UniqueTestCorp_{secrets.token_hex(4)}"


def test_upload_offer_submission(client):
    """Submitting an offer form should create an offer and redirect."""
    login_as(client, "candidate@demo.com")
    r = client.get("/candidate/offers/upload")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)

    file_content = f"%PDF-1.4 fake pdf content {secrets.token_hex(4)}".encode()
    r = client.post(
        "/candidate/offers/upload",
        data={
            "company_name": _session_company,
            "role_title": "Test Engineer",
            "ctc_total": "900000",
            "ctc_fixed": "800000",
            "ctc_variable": "100000",
            "join_date": "2027-01-01",
            "csrf_token": csrf,
        },
        files={"offer_file": ("test_offer.pdf", file_content, "application/pdf")},
        follow_redirects=False,
    )
    # Should redirect to offer detail
    assert r.status_code == 302
    assert "/candidate/offers/" in r.headers.get("location", "")


def test_duplicate_fingerprint_rejected(client):
    """Submitting the exact same offer should fail with duplicate error."""
    login_as(client, "candidate@demo.com")
    r = client.get("/candidate/offers/upload")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)

    # Submit same offer again (same company/role/ctc as above)
    r = client.post(
        "/candidate/offers/upload",
        data={
            "company_name": _session_company,
            "role_title": "Test Engineer",
            "ctc_total": "900000",
            "ctc_fixed": "800000",
            "ctc_variable": "100000",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code == 400
    assert "Duplicate" in r.text or "duplicate" in r.text.lower()
