"""
Transparency dashboard and fraud reporting routes.
"""

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.dependencies import require_role, get_template_context, get_current_user
from app.services.audit import log_action
from app.models.database import get_db

router = APIRouter(tags=["public"])
templates = Jinja2Templates(directory="app/templates")


@router.get("/dashboard", response_class=HTMLResponse)
async def main_dashboard(request: Request):
    """Route to role-specific dashboard."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/auth/login", status_code=302)
    role = user["role"]
    if role == "candidate":
        return RedirectResponse("/candidate/dashboard", status_code=302)
    elif role in ("hr", "company"):
        return RedirectResponse("/hr/dashboard", status_code=302)
    elif role == "admin":
        return RedirectResponse("/admin/dashboard", status_code=302)
    return RedirectResponse("/auth/login", status_code=302)


@router.get("/transparency", response_class=HTMLResponse)
async def transparency_dashboard(request: Request):
    """Public transparency dashboard — anonymized compensation data."""
    user = get_current_user(request)
    conn = get_db()
    try:
        # Only show groups with >= 3 verified records
        rows = conn.execute(
            """SELECT company_name, role_title,
                      COUNT(*) as offer_count,
                      ROUND(AVG(ctc_total), 0) as avg_ctc,
                      ROUND(MIN(ctc_total), 0) as min_ctc,
                      ROUND(MAX(ctc_total), 0) as max_ctc
               FROM offers
               WHERE verification_status='Verified'
               GROUP BY company_name, role_title
               HAVING COUNT(*) >= 3
               ORDER BY avg_ctc DESC""",
        ).fetchall()
        data = [dict(r) for r in rows]
    finally:
        conn.close()

    ctx = get_template_context(request, user=user, data=data)
    return templates.TemplateResponse("transparency.html", ctx)


@router.get("/report", response_class=HTMLResponse)
async def report_page(request: Request, user: dict = Depends(require_role("candidate", "hr", "company", "admin"))):
    """Fraud report submission form."""
    ctx = get_template_context(request, user=user)
    return templates.TemplateResponse("report.html", ctx)


@router.post("/report")
async def report_submit(
    request: Request,
    target_type: str = Form(...),
    target_id: int = Form(...),
    reason: str = Form(...),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("candidate", "hr", "company", "admin")),
):
    """Submit a fraud report."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    if target_type not in ("candidate", "hr", "company", "offer"):
        raise HTTPException(status_code=400, detail="Invalid target type")
    if not reason.strip():
        raise HTTPException(status_code=400, detail="Reason required")

    conn = get_db()
    try:
        conn.execute(
            """INSERT INTO fraud_reports (reporter_id, target_type, target_id, reason)
               VALUES (?,?,?,?)""",
            (user["id"], target_type, target_id, reason),
        )
        conn.commit()
    finally:
        conn.close()

    log_action("fraud_report_submitted", actor_id=user["id"], actor_email=user["email"],
               detail=f"target_type={target_type}, target_id={target_id}")
    return RedirectResponse("/report?submitted=1", status_code=302)


@router.get("/appeal", response_class=HTMLResponse)
async def appeal_page(request: Request, user: dict = Depends(require_role("candidate", "hr", "company", "admin"))):
    """Appeal a blacklist decision."""
    conn = get_db()
    try:
        # Find reports against this user
        reports = conn.execute(
            "SELECT * FROM fraud_reports WHERE target_id=? AND status='resolved'",
            (user["id"],),
        ).fetchall()
        reports = [dict(r) for r in reports]
        # Existing appeals
        appeals = conn.execute(
            "SELECT * FROM appeals WHERE user_id=? ORDER BY created_at DESC",
            (user["id"],),
        ).fetchall()
        appeals = [dict(a) for a in appeals]
    finally:
        conn.close()

    ctx = get_template_context(request, user=user, reports=reports, appeals=appeals)
    return templates.TemplateResponse("appeal.html", ctx)


@router.post("/appeal")
async def appeal_submit(
    request: Request,
    report_id: int = Form(...),
    appeal_text: str = Form(...),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("candidate", "hr", "company", "admin")),
):
    """Submit an appeal."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="CSRF token invalid")

    if not appeal_text.strip():
        raise HTTPException(status_code=400, detail="Appeal text required")

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO appeals (user_id, report_id, appeal_text) VALUES (?,?,?)",
            (user["id"], report_id, appeal_text),
        )
        conn.commit()
    finally:
        conn.close()

    log_action("appeal_submitted", actor_id=user["id"], actor_email=user["email"],
               entity_type="appeal", detail=f"report_id={report_id}")
    return RedirectResponse("/appeal?submitted=1", status_code=302)
