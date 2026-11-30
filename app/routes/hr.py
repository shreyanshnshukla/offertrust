"""
HR portal routes.
"""

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.dependencies import require_role, get_template_context
from app.services.offers import (
    get_offer_by_id, update_offer_verification, update_offer_status,
    get_consents_for_offer, get_consented_offer_data, create_offer,
    compute_fingerprint, check_duplicate, generate_offer_id,
)
from app.services.notifications import send_notification
from app.services.audit import log_action
from app.models.database import get_db

router = APIRouter(prefix="/hr", tags=["hr"])
templates = Jinja2Templates(directory="app/templates")


def _require_verified_org(user: dict) -> None:
    """Raise 403 if the HR user's org is not verified."""
    if not user.get("org_id"):
        raise HTTPException(status_code=403, detail="You must belong to a verified organization.")
    conn = get_db()
    try:
        org = conn.execute(
            "SELECT is_verified FROM organizations WHERE id=?", (user["org_id"],)
        ).fetchone()
        if not org or not org["is_verified"]:
            raise HTTPException(status_code=403, detail="Your organization is pending admin verification.")
    finally:
        conn.close()


@router.get("/dashboard", response_class=HTMLResponse)
async def hr_dashboard(request: Request, user: dict = Depends(require_role("hr", "company"))):
    """HR/Company dashboard."""
    _require_verified_org(user)
    conn = get_db()
    try:
        # Offers pending verification for this org
        pending = conn.execute(
            """SELECT o.*, u.full_name as candidate_name, u.email as candidate_email
               FROM offers o JOIN users u ON u.id=o.candidate_id
               WHERE o.org_id=? AND o.verification_status='Pending Verification'
               ORDER BY o.created_at DESC""",
            (user["org_id"],),
        ).fetchall()
        pending = [dict(r) for r in pending]

        # Recently verified
        recent = conn.execute(
            """SELECT o.*, u.full_name as candidate_name
               FROM offers o JOIN users u ON u.id=o.candidate_id
               WHERE o.org_id=? AND o.verification_status IN ('Verified','Rejected')
               ORDER BY o.updated_at DESC LIMIT 10""",
            (user["org_id"],),
        ).fetchall()
        recent = [dict(r) for r in recent]
    finally:
        conn.close()

    ctx = get_template_context(request, user=user, pending=pending, recent=recent)
    return templates.TemplateResponse("hr/dashboard.html", ctx)


@router.get("/offers/{offer_db_id}/verify", response_class=HTMLResponse)
async def verify_offer_page(request: Request, offer_db_id: int, user: dict = Depends(require_role("hr", "company"))):
    """View and verify/reject an offer."""
    _require_verified_org(user)
    offer = get_offer_by_id(offer_db_id)
    if not offer:
        raise HTTPException(status_code=404)

    import json
    risk_flags = json.loads(offer["risk_flags"]) if offer.get("risk_flags") else []
    ai_extracted = json.loads(offer["ai_extracted"]) if offer.get("ai_extracted") else {}
    consents = get_consents_for_offer(offer_db_id)

    conn = get_db()
    try:
        candidate = conn.execute(
            "SELECT id, full_name, email FROM users WHERE id=?", (offer["candidate_id"],)
        ).fetchone()
    finally:
        conn.close()

    ctx = get_template_context(
        request, user=user, offer=offer, risk_flags=risk_flags,
        ai_extracted=ai_extracted, consents=consents,
        candidate=dict(candidate) if candidate else {},
    )
    return templates.TemplateResponse("hr/verify_offer.html", ctx)


@router.post("/offers/{offer_db_id}/verify")
async def verify_offer_submit(
    request: Request,
    offer_db_id: int,
    action: str = Form(...),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("hr", "company")),
):
    """Verify or reject an offer."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    _require_verified_org(user)
    offer = get_offer_by_id(offer_db_id)
    if not offer:
        raise HTTPException(status_code=404)

    new_status = "Verified" if action == "verify" else "Rejected"
    update_offer_verification(
        offer_db_id=offer_db_id,
        verification_status=new_status,
        actor_id=user["id"],
        actor_email=user["email"],
    )

    # Notify candidate
    msg = f"Your offer from {offer['company_name']} has been {new_status.lower()}."
    send_notification(offer["candidate_id"], msg)
    log_action(f"offer_{action}", actor_id=user["id"], actor_email=user["email"],
               entity_type="offer", entity_id=offer_db_id)

    return RedirectResponse("/hr/dashboard", status_code=302)


@router.get("/issue-offer", response_class=HTMLResponse)
async def issue_offer_page(request: Request, user: dict = Depends(require_role("hr", "company"))):
    """Issue a new official offer."""
    _require_verified_org(user)
    conn = get_db()
    try:
        # Get all candidates
        candidates = conn.execute(
            "SELECT id, full_name, email FROM users WHERE role='candidate' AND is_active=1"
        ).fetchall()
    finally:
        conn.close()
    ctx = get_template_context(request, user=user, candidates=[dict(c) for c in candidates])
    return templates.TemplateResponse("hr/issue_offer.html", ctx)


@router.post("/issue-offer")
async def issue_offer_submit(
    request: Request,
    candidate_id: int = Form(...),
    role_title: str = Form(...),
    ctc_total: float = Form(...),
    ctc_fixed: float = Form(...),
    ctc_variable: float = Form(default=0),
    join_date: str = Form(default=""),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("hr", "company")),
):
    """Create an official offer issued by HR."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    _require_verified_org(user)

    conn = get_db()
    try:
        org = conn.execute(
            "SELECT name FROM organizations WHERE id=?", (user["org_id"],)
        ).fetchone()
        candidate = conn.execute(
            "SELECT email FROM users WHERE id=?", (candidate_id,)
        ).fetchone()
    finally:
        conn.close()

    if not org or not candidate:
        raise HTTPException(status_code=400, detail="Invalid organization or candidate")

    fingerprint = compute_fingerprint(
        candidate["email"], org["name"], role_title, ctc_total
    )
    dup = check_duplicate("", fingerprint)
    if dup:
        raise HTTPException(status_code=400, detail="Duplicate offer detected for this candidate.")

    offer_db_id = create_offer(
        candidate_id=candidate_id,
        company_name=org["name"],
        role_title=role_title,
        ctc_total=ctc_total,
        ctc_fixed=ctc_fixed,
        ctc_variable=ctc_variable,
        org_id=user["org_id"],
        issued_by_hr=user["id"],
        join_date=join_date or None,
    )

    send_notification(candidate_id, f"You have received a new official offer from {org['name']} for {role_title}.")
    log_action("offer_issued", actor_id=user["id"], actor_email=user["email"],
               entity_type="offer", entity_id=offer_db_id)
    return RedirectResponse("/hr/dashboard", status_code=302)


@router.get("/search", response_class=HTMLResponse)
async def search_candidate(request: Request, q: str = None, user: dict = Depends(require_role("hr", "company"))):
    """Search if a candidate holds other offers (consented fields only)."""
    _require_verified_org(user)
    results = []
    if q:
        conn = get_db()
        try:
            candidates = conn.execute(
                "SELECT id, email, full_name FROM users WHERE role='candidate' AND email LIKE ?",
                (f"%{q}%",),
            ).fetchall()
            for c in candidates:
                offers = conn.execute(
                    "SELECT * FROM offers WHERE candidate_id=?", (c["id"],)
                ).fetchall()
                for o in offers:
                    o_dict = dict(o)
                    consents = get_consents_for_offer(o_dict["id"])
                    visible = get_consented_offer_data(o_dict, consents)
                    results.append({"candidate_email": c["email"], "offer": visible})
        finally:
            conn.close()

    ctx = get_template_context(request, user=user, results=results, query=q or "")
    return templates.TemplateResponse("hr/search.html", ctx)
