"""
Tests for consent filtering — HR can only see consented fields.
"""

import re
import pytest
from app.services.offers import (
    get_consented_offer_data, CONSENT_FIELDS,
    set_consents_for_offer, get_consents_for_offer, create_offer,
)
from app.services.auth import create_user
from app.models.database import get_db


def test_consented_fields_hidden_when_not_consented():
    """Fields not consented should return placeholder string."""
    offer = {
        "id": 999,
        "offer_id": "OT-TEST-001",
        "company_name": "TestCo",
        "role_title": "Engineer",
        "ctc_total": 1000000,
        "ctc_fixed": 800000,
        "ctc_variable": 200000,
        "status": "Offered",
        "join_date": "2027-01-01",
    }
    consents = {field: False for field in CONSENT_FIELDS}
    result = get_consented_offer_data(offer, consents)
    for field in CONSENT_FIELDS:
        assert result[field] == "— (not consented)"


def test_consented_fields_visible_when_consented():
    """Consented fields should return actual values."""
    offer = {
        "id": 999,
        "offer_id": "OT-TEST-001",
        "company_name": "TestCo",
        "role_title": "Engineer",
        "ctc_total": 1000000,
        "ctc_fixed": 800000,
        "ctc_variable": 200000,
        "status": "Offered",
        "join_date": "2027-01-01",
    }
    consents = {field: True for field in CONSENT_FIELDS}
    result = get_consented_offer_data(offer, consents)
    assert result["company_name"] == "TestCo"
    assert result["ctc_total"] == 1000000
    assert result["status"] == "Offered"


def test_partial_consent():
    """Only consented fields should be visible, others hidden."""
    offer = {
        "id": 999,
        "offer_id": "OT-TEST-002",
        "company_name": "PartialCo",
        "role_title": "Analyst",
        "ctc_total": 800000,
        "ctc_fixed": 700000,
        "ctc_variable": 100000,
        "status": "Accepted",
        "join_date": None,
    }
    consents = {field: False for field in CONSENT_FIELDS}
    consents["company_name"] = True
    consents["role_title"] = True
    result = get_consented_offer_data(offer, consents)
    assert result["company_name"] == "PartialCo"
    assert result["role_title"] == "Analyst"
    assert result["ctc_total"] == "— (not consented)"


def test_set_and_get_consents():
    """set_consents_for_offer then get_consents_for_offer should be consistent."""
    import secrets
    unique_email = f"consent_test_{secrets.token_hex(4)}@test.com"
    user_id = create_user(unique_email, "Password123", "Consent Test", "candidate")
    offer_id = create_offer(
        candidate_id=user_id,
        company_name=f"ConsentCo_{secrets.token_hex(4)}",
        role_title="Tester",
        ctc_total=600000,
        ctc_fixed=600000,
        ctc_variable=0,
    )
    # Set only company_name and role_title as consented
    set_consents_for_offer(offer_id, ["company_name", "role_title"])
    consents = get_consents_for_offer(offer_id)
    assert consents["company_name"] is True
    assert consents["role_title"] is True
    assert consents["ctc_total"] is False
