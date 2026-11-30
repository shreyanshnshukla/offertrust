"""
Tests for file upload validation.
"""

import io
import re
import pytest
from app.services.offers import validate_file


def test_validate_pdf_ok():
    """Valid PDF should pass validation."""
    content = b"%PDF-1.4 valid content " + b"x" * 100
    error = validate_file(content, "offer.pdf", "application/pdf")
    assert error is None


def test_validate_png_ok():
    """Valid PNG should pass validation."""
    content = b"\x89PNG" + b"x" * 100
    error = validate_file(content, "offer.png", "image/png")
    assert error is None


def test_validate_jpeg_ok():
    """Valid JPEG should pass validation."""
    content = b"\xff\xd8\xff" + b"x" * 100
    error = validate_file(content, "offer.jpg", "image/jpeg")
    assert error is None


def test_validate_file_too_large():
    """File exceeding 5MB should fail."""
    large_content = b"x" * (5 * 1024 * 1024 + 1)
    error = validate_file(large_content, "big.pdf", "application/pdf")
    assert error is not None
    assert "large" in error.lower()


def test_validate_invalid_extension():
    """Non-allowed extension should fail."""
    content = b"malicious content"
    error = validate_file(content, "malware.exe", "application/pdf")
    assert error is not None
    assert "type" in error.lower()


def test_validate_invalid_mime():
    """Non-allowed MIME type should fail."""
    content = b"some content"
    error = validate_file(content, "file.pdf", "text/html")
    assert error is not None
    assert "MIME" in error or "mime" in error.lower() or "type" in error.lower()


def test_validate_script_extension():
    """Script file extension should be rejected."""
    content = b"import os; os.system('rm -rf /')"
    error = validate_file(content, "evil.py", "application/octet-stream")
    assert error is not None


def test_upload_requires_auth(client):
    """Unauthenticated upload attempt should be redirected."""
    client.cookies.clear()
    r = client.post(
        "/candidate/offers/upload",
        data={"company_name": "TestCo", "role_title": "Dev",
              "ctc_total": "500000", "ctc_fixed": "500000",
              "csrf_token": "fake"},
        follow_redirects=False,
    )
    assert r.status_code in (302, 401, 403)


def test_upload_invalid_file_type(client):
    """Uploading an invalid file type should return 400."""
    # Login as candidate
    r = client.get("/auth/login")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
    client.post(
        "/auth/login",
        data={"email": "candidate@demo.com", "password": "Demo@123",
              "csrf_token": csrf, "next": "/dashboard"},
        follow_redirects=False,
    )

    r = client.get("/candidate/offers/upload")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)

    r = client.post(
        "/candidate/offers/upload",
        data={
            "company_name": "TestCo",
            "role_title": "Engineer",
            "ctc_total": "500000",
            "ctc_fixed": "500000",
            "ctc_variable": "0",
            "csrf_token": csrf,
        },
        files={"offer_file": ("bad.exe", b"bad content", "application/x-msdownload")},
        follow_redirects=False,
    )
    assert r.status_code == 400
