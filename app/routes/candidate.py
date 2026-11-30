"""
Candidate portal routes.
"""

import os
from pathlib import Path
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from fastapi.templating import Jinja2Templates

from app.dependencies import require_role, get_template_context, verify_csrf
from app.services.offers import (
    validate_file, save_upload, compute_file_hash, compute_fingerprint,
    check_duplicate, create_offer, get_offers_for_candidate, get_offer_by_id,
    get_consents_for_offer, set_consents_for_offer, update_offer_status,
    update_offer_verification, ai_fraud_check, UPLOAD_DIR, CONSENT_FIELDS,
)
from app.services.notifications import get_notifications, mark_notifications_read
from app.services.audit import log_action
from app.models.database import get_db

router = APIRouter(prefix="/candidate", tags=["candidate"])
templates = Jinja2Templates(directory="app/templates")


@router.get("/dashboard", response_class=HTMLResponse)
async def candidate_dashboard(request: Request, user: dict = Depends(require_role("candidate"))):
    """Candidate home dashboard."""
    offers = get_offers_for_candidate(user["id"])
    unread_notifications = get_notifications(user["id"], unread_only=True)
    ctx = get_template_context(request, user=user, offers=offers, notifications=unread_notifications)
    return templates.TemplateResponse("candidate/dashboard.html", ctx)


@router.get("/offers/upload", response_class=HTMLResponse)
async def upload_offer_page(request: Request, user: dict = Depends(require_role("candidate"))):
    """Render offer upload form."""
    ctx = get_template_context(request, user=user)
    return templates.TemplateResponse("candidate/upload_offer.html", ctx)


@router.post("/offers/upload")
async def upload_offer_submit(
    request: Request,
    company_name: str = Form(...),
    role_title: str = Form(...),
    ctc_total: float = Form(...),
    ctc_fixed: float = Form(...),
    ctc_variable: float = Form(default=0),
    join_date: str = Form(default=""),
    csrf_token: str = Form(...),
    offer_file: UploadFile = File(None),
    user: dict = Depends(require_role("candidate")),
):
    """Handle offer letter upload."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        ctx = get_template_context(request, user=user, error="CSRF token invalid.")
        return templates.TemplateResponse("candidate/upload_offer.html", ctx, status_code=403)

    file_path = None
    file_hash = None

    if offer_file and offer_file.filename:
        file_bytes = await offer_file.read()
        error = validate_file(file_bytes, offer_file.filename, offer_file.content_type or "")
        if error:
            ctx = get_template_context(request, user=user, error=error)
            return templates.TemplateResponse("candidate/upload_offer.html", ctx, status_code=400)
        file_hash = compute_file_hash(file_bytes)
        file_path = save_upload(file_bytes, offer_file.filename)

    fingerprint = compute_fingerprint(user["email"], company_name, role_title, ctc_total)

    # Duplicate detection
    dup = check_duplicate(file_hash or "", fingerprint)
    if dup:
        ctx = get_template_context(request, user=user, error="Duplicate offer detected. This letter or offer combination already exists.")
        return templates.TemplateResponse("candidate/upload_offer.html", ctx, status_code=400)

    offer_db_id = create_offer(
        candidate_id=user["id"],
        company_name=company_name,
        role_title=role_title,
        ctc_total=ctc_total,
        ctc_fixed=ctc_fixed,
        ctc_variable=ctc_variable,
        file_path=file_path,
        file_hash=file_hash,
        fingerprint=fingerprint,
        join_date=join_date or None,
    )

    offer = get_offer_by_id(offer_db_id)
    # Run fraud check asynchronously
    fraud_result = await ai_fraud_check(offer)
    update_offer_verification(
        offer_db_id=offer_db_id,
        verification_status="Pending Verification",
        risk_score=fraud_result["risk_score"],
        risk_flags=fraud_result["red_flags"],
        ai_extracted=fraud_result["extracted"],
        actor_id=user["id"],
        actor_email=user["email"],
    )

    log_action("offer_upload", actor_id=user["id"], actor_email=user["email"], entity_type="offer", entity_id=offer_db_id)
    return RedirectResponse(f"/candidate/offers/{offer_db_id}", status_code=302)


@router.get("/offers/{offer_db_id}", response_class=HTMLResponse)
async def offer_detail(request: Request, offer_db_id: int, user: dict = Depends(require_role("candidate"))):
    """View a specific offer."""
    offer = get_offer_by_id(offer_db_id)
    if not offer or offer["candidate_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Offer not found")

    consents = get_consents_for_offer(offer_db_id)
    import json
    risk_flags = json.loads(offer["risk_flags"]) if offer.get("risk_flags") else []
    ai_extracted = json.loads(offer["ai_extracted"]) if offer.get("ai_extracted") else {}
    audit = __import__("app.services.audit", fromlist=["get_audit_log"]).get_audit_log(entity_type="offer", entity_id=offer_db_id)

    ctx = get_template_context(
        request, user=user, offer=offer, consents=consents,
        consent_fields=CONSENT_FIELDS, risk_flags=risk_flags,
        ai_extracted=ai_extracted, audit_log=audit,
    )
    return templates.TemplateResponse("candidate/offer_detail.html", ctx)


@router.post("/offers/{offer_db_id}/consent")
async def update_consent(
    request: Request,
    offer_db_id: int,
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("candidate")),
):
    """Update consent settings for an offer."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    offer = get_offer_by_id(offer_db_id)
    if not offer or offer["candidate_id"] != user["id"]:
        raise HTTPException(status_code=404)

    form_data = await request.form()
    consented_fields = [f for f in CONSENT_FIELDS if form_data.get(f) == "on"]
    set_consents_for_offer(offer_db_id, consented_fields)
    log_action("consent_update", actor_id=user["id"], entity_type="offer", entity_id=offer_db_id,
               detail=f"Consented fields: {consented_fields}")
    return RedirectResponse(f"/candidate/offers/{offer_db_id}?updated=1", status_code=302)


@router.post("/offers/{offer_db_id}/status")
async def update_candidate_offer_status(
    request: Request,
    offer_db_id: int,
    status: str = Form(...),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("candidate")),
):
    """Candidate updates their own offer application status."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    offer = get_offer_by_id(offer_db_id)
    if not offer or offer["candidate_id"] != user["id"]:
        raise HTTPException(status_code=404)

    valid_statuses = ["Offered", "Accepted", "Declined", "Withdrawn", "Joined"]
    if status not in valid_statuses:
        raise HTTPException(status_code=400, detail="Invalid status")

    update_offer_status(offer_db_id, status, actor_id=user["id"])
    return RedirectResponse(f"/candidate/offers/{offer_db_id}?updated=1", status_code=302)


@router.get("/notifications", response_class=HTMLResponse)
async def notifications_page(request: Request, user: dict = Depends(require_role("candidate"))):
    """View all notifications."""
    notifications = get_notifications(user["id"])
    mark_notifications_read(user["id"])
    ctx = get_template_context(request, user=user, notifications=notifications)
    return templates.TemplateResponse("candidate/notifications.html", ctx)


@router.get("/offers/{offer_db_id}/file")
async def serve_offer_file(request: Request, offer_db_id: int, user: dict = Depends(require_role("candidate", "hr", "company", "admin"))):
    """Serve the uploaded offer file — only to authorized users."""
    offer = get_offer_by_id(offer_db_id)
    if not offer:
        raise HTTPException(status_code=404)

    # Candidates can only see their own
    if user["role"] == "candidate" and offer["candidate_id"] != user["id"]:
        raise HTTPException(status_code=403)

    if not offer.get("file_path"):
        raise HTTPException(status_code=404, detail="No file attached")

    file_path = Path(offer["file_path"])
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="File not found")

    return FileResponse(str(file_path))
