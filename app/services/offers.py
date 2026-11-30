"""
Offer verification service.
Handles file hashing, fingerprint generation, duplicate detection,
AI fraud check (Gemini or rule-based fallback), and offer CRUD.
"""

import hashlib
import json
import os
import re
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.models.database import get_db
from app.services.audit import log_action

def _get_default_upload_dir() -> Path:
    env_dir = os.getenv("UPLOAD_DIR")
    if env_dir:
        return Path(env_dir)
    if os.name != "nt" and os.path.exists("/tmp"):
        return Path("/tmp/uploads")
    return Path("uploads_store")

UPLOAD_DIR = _get_default_upload_dir()
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
ALLOWED_MIMES = {"application/pdf", "image/png", "image/jpeg"}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

CONSENT_FIELDS = ["company_name", "role_title", "ctc_total", "ctc_fixed", "ctc_variable", "status", "join_date"]


def generate_offer_id() -> str:
    """Generate a unique offer ID in format OT-YYYY-XXXXXX."""
    year = datetime.now(timezone.utc).year
    suffix = secrets.token_hex(3).upper()
    return f"OT-{year}-{suffix}"


def compute_file_hash(file_bytes: bytes) -> str:
    """Compute SHA-256 hash of file bytes."""
    return hashlib.sha256(file_bytes).hexdigest()


def compute_fingerprint(email: str, company: str, role: str, ctc: float) -> str:
    """Compute normalized fingerprint for duplicate detection."""
    normalized = f"{email.lower().strip()}|{company.lower().strip()}|{role.lower().strip()}|{int(ctc)}"
    return hashlib.sha256(normalized.encode()).hexdigest()


def check_duplicate(file_hash: str, fingerprint: str, exclude_id: int = None) -> Optional[dict]:
    """Return existing offer if duplicate hash or fingerprint found."""
    conn = get_db()
    try:
        query = "SELECT * FROM offers WHERE (file_hash=? OR fingerprint=?)"
        params = [file_hash, fingerprint]
        if exclude_id:
            query += " AND id != ?"
            params.append(exclude_id)
        row = conn.execute(query, params).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def save_upload(file_bytes: bytes, original_filename: str) -> str:
    """Save uploaded file with a random name and return the stored path."""
    ext = Path(original_filename).suffix.lower()
    random_name = f"{secrets.token_hex(16)}{ext}"
    dest = UPLOAD_DIR / random_name
    dest.write_bytes(file_bytes)
    return str(dest)


def validate_file(file_bytes: bytes, filename: str, content_type: str) -> Optional[str]:
    """Validate file size, extension, and MIME type. Return error string or None."""
    if len(file_bytes) > MAX_FILE_SIZE:
        return "File too large. Maximum size is 5 MB."
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return f"Invalid file type. Allowed: {', '.join(ALLOWED_EXTENSIONS)}"
    # Normalize content_type (strip parameters like charset)
    mime = content_type.split(";")[0].strip().lower()
    if mime not in ALLOWED_MIMES:
        return f"Invalid MIME type: {content_type}"
    return None


def rule_based_fraud_check(offer: dict, conn) -> dict:
    """
    Perform rule-based fraud analysis as fallback when no Gemini API key.
    Returns {risk_score, red_flags, extracted}.
    """
    red_flags = []
    risk_score = 0

    # Check org verification
    if offer.get("org_id"):
        org = conn.execute(
            "SELECT is_verified FROM organizations WHERE id=?", (offer["org_id"],)
        ).fetchone()
        if org and not org["is_verified"]:
            red_flags.append("Organization not verified by admin")
            risk_score += 25

    # CTC outlier check vs role average
    role = offer.get("role_title", "")
    ctc = offer.get("ctc_total", 0)
    rows = conn.execute(
        """SELECT AVG(ctc_total) as avg_ctc, COUNT(*) as cnt FROM offers
           WHERE role_title LIKE ? AND verification_status='Verified'""",
        (f"%{role[:20]}%",),
    ).fetchone()
    if rows and rows["cnt"] >= 3 and rows["avg_ctc"]:
        avg = rows["avg_ctc"]
        if ctc > avg * 2.5:
            red_flags.append(f"CTC ({ctc:,.0f}) is significantly above average ({avg:,.0f}) for this role")
            risk_score += 30
        elif ctc < avg * 0.3:
            red_flags.append(f"CTC ({ctc:,.0f}) is significantly below average ({avg:,.0f}) for this role")
            risk_score += 20

    # Duplicate hash check
    if offer.get("file_hash"):
        dup = conn.execute(
            "SELECT COUNT(*) as cnt FROM offers WHERE file_hash=? AND id!=?",
            (offer["file_hash"], offer.get("id", -1)),
        ).fetchone()
        if dup and dup["cnt"] > 0:
            red_flags.append("Duplicate file hash detected — same document submitted elsewhere")
            risk_score += 40

    # Missing fields
    if not offer.get("file_path"):
        red_flags.append("No offer letter document uploaded")
        risk_score += 15

    if not offer.get("join_date"):
        red_flags.append("No joining date specified")
        risk_score += 5

    risk_score = min(risk_score, 100)
    return {
        "risk_score": risk_score,
        "red_flags": red_flags,
        "extracted": {
            "company": offer.get("company_name", ""),
            "role": offer.get("role_title", ""),
            "ctc": offer.get("ctc_total", 0),
        },
    }


async def ai_fraud_check(offer: dict) -> dict:
    """
    Perform AI fraud check using Gemini API if key is available,
    otherwise fall back to rule-based analysis.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    conn = get_db()
    try:
        if not api_key:
            return rule_based_fraud_check(offer, conn)

        try:
            import google.generativeai as genai
            genai.configure(api_key=api_key)
            model = genai.GenerativeModel("gemini-1.5-flash")

            prompt = f"""You are an offer letter fraud detection expert.
Analyze this offer details and return ONLY valid JSON with this structure:
{{
  "risk_score": <0-100 integer>,
  "red_flags": ["flag1", "flag2"],
  "extracted": {{"company": "...", "role": "...", "ctc": <number>}}
}}

Offer details:
- Company: {offer.get('company_name', 'Unknown')}
- Role: {offer.get('role_title', 'Unknown')}
- CTC Total: {offer.get('ctc_total', 0)}
- CTC Fixed: {offer.get('ctc_fixed', 0)}
- CTC Variable: {offer.get('ctc_variable', 0)}
- Has document: {bool(offer.get('file_path'))}
- Org verified: {bool(offer.get('org_id'))}

Assess: unrealistic CTC for the role in India, suspicious company patterns, missing data.
Return only JSON, no markdown."""

            response = model.generate_content(prompt)
            text = response.text.strip()
            # Strip markdown code blocks if present
            text = re.sub(r"^```(?:json)?\s*", "", text)
            text = re.sub(r"\s*```$", "", text)
            result = json.loads(text)
            # Validate structure
            return {
                "risk_score": int(result.get("risk_score", 0)),
                "red_flags": result.get("red_flags", []),
                "extracted": result.get("extracted", {}),
            }
        except Exception:
            return rule_based_fraud_check(offer, conn)
    finally:
        conn.close()


def get_offer_by_id(offer_id: int) -> Optional[dict]:
    """Fetch offer by integer primary key."""
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM offers WHERE id=?", (offer_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_offers_for_candidate(candidate_id: int) -> list:
    """Return all offers for a candidate."""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT * FROM offers WHERE candidate_id=? ORDER BY created_at DESC",
            (candidate_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_consents_for_offer(offer_db_id: int) -> dict:
    """Return {field_name: consented} dict for an offer."""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT field_name, consented FROM offer_consents WHERE offer_id=?",
            (offer_db_id,),
        ).fetchall()
        result = {field: False for field in CONSENT_FIELDS}
        for r in rows:
            result[r["field_name"]] = bool(r["consented"])
        return result
    finally:
        conn.close()


def set_consents_for_offer(offer_db_id: int, consented_fields: list) -> None:
    """Update consent settings for an offer."""
    conn = get_db()
    try:
        for field in CONSENT_FIELDS:
            consented = field in consented_fields
            conn.execute(
                """INSERT INTO offer_consents (offer_id, field_name, consented)
                   VALUES (?,?,?)
                   ON CONFLICT(offer_id, field_name) DO UPDATE SET consented=?, updated_at=datetime('now')""",
                (offer_db_id, field, consented, consented),
            )
        conn.commit()
    finally:
        conn.close()


def create_offer(
    candidate_id: int,
    company_name: str,
    role_title: str,
    ctc_total: float,
    ctc_fixed: float,
    ctc_variable: float,
    org_id: Optional[int] = None,
    file_path: Optional[str] = None,
    file_hash: Optional[str] = None,
    fingerprint: Optional[str] = None,
    issued_by_hr: Optional[int] = None,
    join_date: Optional[str] = None,
) -> int:
    """Create a new offer and return its DB id."""
    offer_id_str = generate_offer_id()
    conn = get_db()
    try:
        cur = conn.execute(
            """INSERT INTO offers
               (offer_id, candidate_id, org_id, company_name, role_title,
                ctc_total, ctc_fixed, ctc_variable, file_path, file_hash,
                fingerprint, issued_by_hr, join_date)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                offer_id_str, candidate_id, org_id, company_name, role_title,
                ctc_total, ctc_fixed, ctc_variable, file_path, file_hash,
                fingerprint, issued_by_hr, join_date,
            ),
        )
        conn.commit()
        db_id = cur.lastrowid
        # Set default consents (all off)
        for field in CONSENT_FIELDS:
            conn.execute(
                "INSERT OR IGNORE INTO offer_consents (offer_id, field_name, consented) VALUES (?,?,0)",
                (db_id, field),
            )
        conn.commit()
        return db_id
    finally:
        conn.close()


def update_offer_verification(
    offer_db_id: int,
    verification_status: str,
    risk_score: Optional[int] = None,
    risk_flags: Optional[list] = None,
    ai_extracted: Optional[dict] = None,
    actor_id: Optional[int] = None,
    actor_email: Optional[str] = None,
) -> None:
    """Update verification status and fraud check results."""
    conn = get_db()
    try:
        conn.execute(
            """UPDATE offers SET verification_status=?, risk_score=?, risk_flags=?,
               ai_extracted=?, updated_at=datetime('now') WHERE id=?""",
            (
                verification_status,
                risk_score,
                json.dumps(risk_flags) if risk_flags else None,
                json.dumps(ai_extracted) if ai_extracted else None,
                offer_db_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    log_action(
        action=f"offer_verification:{verification_status}",
        actor_id=actor_id,
        actor_email=actor_email,
        entity_type="offer",
        entity_id=offer_db_id,
        detail=f"Status set to {verification_status}",
    )


def update_offer_status(offer_db_id: int, status: str, actor_id: int = None) -> None:
    """Update offer application status."""
    conn = get_db()
    try:
        conn.execute(
            "UPDATE offers SET status=?, updated_at=datetime('now') WHERE id=?",
            (status, offer_db_id),
        )
        conn.commit()
    finally:
        conn.close()
    log_action("offer_status_update", actor_id=actor_id, entity_type="offer", entity_id=offer_db_id, detail=status)


def get_consented_offer_data(offer: dict, consents: dict) -> dict:
    """Return only the consented fields of an offer for HR visibility."""
    result = {"offer_id": offer["offer_id"], "id": offer["id"]}
    for field in CONSENT_FIELDS:
        if consents.get(field):
            result[field] = offer.get(field)
        else:
            result[field] = "— (not consented)"
    return result
