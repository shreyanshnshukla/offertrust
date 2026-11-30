"""
Admin portal routes.
"""

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.dependencies import require_role, get_template_context
from app.services.audit import log_action, get_audit_log
from app.services.notifications import send_notification
from app.models.database import get_db

router = APIRouter(prefix="/admin", tags=["admin"])
templates = Jinja2Templates(directory="app/templates")


@router.get("/dashboard", response_class=HTMLResponse)
async def admin_dashboard(request: Request, user: dict = Depends(require_role("admin"))):
    """Admin dashboard overview."""
    conn = get_db()
    try:
        stats = {
            "total_users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "total_offers": conn.execute("SELECT COUNT(*) FROM offers").fetchone()[0],
            "pending_offers": conn.execute(
                "SELECT COUNT(*) FROM offers WHERE verification_status='Pending Verification'"
            ).fetchone()[0],
            "verified_offers": conn.execute(
                "SELECT COUNT(*) FROM offers WHERE verification_status='Verified'"
            ).fetchone()[0],
            "pending_orgs": conn.execute(
                "SELECT COUNT(*) FROM organizations WHERE is_verified=0"
            ).fetchone()[0],
            "pending_reports": conn.execute(
                "SELECT COUNT(*) FROM fraud_reports WHERE status='pending'"
            ).fetchone()[0],
        }
        recent_actions = get_audit_log(limit=20)
        pending_orgs = conn.execute(
            "SELECT * FROM organizations WHERE is_verified=0 ORDER BY created_at DESC"
        ).fetchall()
        pending_orgs = [dict(r) for r in pending_orgs]
    finally:
        conn.close()

    ctx = get_template_context(request, user=user, stats=stats,
                               recent_actions=recent_actions, pending_orgs=pending_orgs)
    return templates.TemplateResponse("admin/dashboard.html", ctx)


@router.post("/orgs/{org_id}/verify")
async def verify_org(
    request: Request,
    org_id: int,
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("admin")),
):
    """Approve an organization."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403)

    conn = get_db()
    try:
        conn.execute(
            "UPDATE organizations SET is_verified=1, verified_by=?, verified_at=datetime('now') WHERE id=?",
            (user["id"], org_id),
        )
        conn.commit()
        # Notify org members
        members = conn.execute(
            "SELECT id FROM users WHERE org_id=?", (org_id,)
        ).fetchall()
        for m in members:
            send_notification(m["id"], "Your organization has been verified by an admin.")
    finally:
        conn.close()

    log_action("org_verified", actor_id=user["id"], actor_email=user["email"],
               entity_type="organization", entity_id=org_id)
    return RedirectResponse("/admin/dashboard", status_code=302)


@router.get("/users", response_class=HTMLResponse)
async def list_users(request: Request, user: dict = Depends(require_role("admin"))):
    """List all users."""
    conn = get_db()
    try:
        users = conn.execute(
            "SELECT u.*, o.name as org_name FROM users u LEFT JOIN organizations o ON o.id=u.org_id ORDER BY u.created_at DESC"
        ).fetchall()
        users = [dict(u) for u in users]
    finally:
        conn.close()
    ctx = get_template_context(request, user=user, users=users)
    return templates.TemplateResponse("admin/users.html", ctx)


@router.get("/reports", response_class=HTMLResponse)
async def fraud_reports(request: Request, user: dict = Depends(require_role("admin"))):
    """View all fraud reports."""
    conn = get_db()
    try:
        reports = conn.execute(
            """SELECT fr.*, u.email as reporter_email
               FROM fraud_reports fr
               LEFT JOIN users u ON u.id=fr.reporter_id
               ORDER BY fr.created_at DESC""",
        ).fetchall()
        reports = [dict(r) for r in reports]
    finally:
        conn.close()
    ctx = get_template_context(request, user=user, reports=reports)
    return templates.TemplateResponse("admin/reports.html", ctx)


@router.post("/reports/{report_id}/resolve")
async def resolve_report(
    request: Request,
    report_id: int,
    action: str = Form(...),
    reason: str = Form(...),
    blacklist: str = Form(default="no"),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("admin")),
):
    """Resolve a fraud report with optional blacklisting."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403)

    if not reason.strip():
        raise HTTPException(status_code=400, detail="Reason is required")

    conn = get_db()
    try:
        report = conn.execute(
            "SELECT * FROM fraud_reports WHERE id=?", (report_id,)
        ).fetchone()
        if not report:
            raise HTTPException(status_code=404)

        new_status = "resolved" if action == "resolve" else "dismissed"
        conn.execute(
            """UPDATE fraud_reports
               SET status=?, admin_decision=?, admin_reason=?,
                   resolved_by=?, resolved_at=datetime('now')
               WHERE id=?""",
            (new_status, action, reason, user["id"], report_id),
        )

        if blacklist == "yes" and action == "resolve":
            conn.execute(
                "UPDATE users SET is_blacklisted=1, blacklist_reason=? WHERE id=?",
                (reason, report["target_id"]),
            )
            send_notification(report["target_id"], f"Your account has been blacklisted. Reason: {reason}")

        conn.commit()
    finally:
        conn.close()

    log_action(f"report_{action}", actor_id=user["id"], actor_email=user["email"],
               entity_type="fraud_report", entity_id=report_id, detail=reason)
    return RedirectResponse("/admin/reports", status_code=302)


@router.get("/appeals", response_class=HTMLResponse)
async def list_appeals(request: Request, user: dict = Depends(require_role("admin"))):
    """View all appeals."""
    conn = get_db()
    try:
        appeals = conn.execute(
            """SELECT a.*, u.email as appellant_email, u.full_name as appellant_name
               FROM appeals a JOIN users u ON u.id=a.user_id
               ORDER BY a.created_at DESC""",
        ).fetchall()
        appeals = [dict(a) for a in appeals]
    finally:
        conn.close()
    ctx = get_template_context(request, user=user, appeals=appeals)
    return templates.TemplateResponse("admin/appeals.html", ctx)


@router.post("/appeals/{appeal_id}/resolve")
async def resolve_appeal(
    request: Request,
    appeal_id: int,
    action: str = Form(...),
    response_text: str = Form(...),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role("admin")),
):
    """Resolve an appeal (accept/reject)."""
    from app.services.auth import validate_csrf_token
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403)

    conn = get_db()
    try:
        appeal = conn.execute("SELECT * FROM appeals WHERE id=?", (appeal_id,)).fetchone()
        if not appeal:
            raise HTTPException(status_code=404)

        conn.execute(
            """UPDATE appeals
               SET status=?, admin_response=?, resolved_by=?, resolved_at=datetime('now')
               WHERE id=?""",
            (action, response_text, user["id"], appeal_id),
        )

        # If appeal accepted, remove blacklist
        if action == "accepted":
            conn.execute(
                "UPDATE users SET is_blacklisted=0, blacklist_reason=NULL WHERE id=?",
                (appeal["user_id"],),
            )
            send_notification(appeal["user_id"], "Your appeal has been accepted. Your account has been reinstated.")
        else:
            send_notification(appeal["user_id"], f"Your appeal has been rejected. Reason: {response_text}")

        conn.commit()
    finally:
        conn.close()

    log_action(f"appeal_{action}", actor_id=user["id"], actor_email=user["email"],
               entity_type="appeal", entity_id=appeal_id)
    return RedirectResponse("/admin/appeals", status_code=302)


@router.get("/audit-log", response_class=HTMLResponse)
async def audit_log_page(request: Request, user: dict = Depends(require_role("admin"))):
    """View full audit log."""
    logs = get_audit_log(limit=200)
    ctx = get_template_context(request, user=user, logs=logs)
    return templates.TemplateResponse("admin/audit_log.html", ctx)
