"""
Authentication routes: login, logout, register.
"""

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from typing import Optional

from app.services.auth import (
    get_user_by_email, verify_password, create_session, delete_session,
    create_user, check_rate_limit, record_login_attempt, generate_csrf_token,
    validate_csrf_token,
)
from app.services.audit import log_action
from app.dependencies import get_current_user, get_template_context

router = APIRouter(prefix="/auth", tags=["auth"])
templates = Jinja2Templates(directory="app/templates")


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = None, next: str = "/"):
    """Render login page."""
    user = get_current_user(request)
    if user:
        return RedirectResponse("/dashboard", status_code=302)
    ctx = get_template_context(request, user=None, error=error, next=next)
    return templates.TemplateResponse("auth/login.html", ctx)


@router.post("/login")
async def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str = Form(default="/dashboard"),
    csrf_token: str = Form(...),
):
    """Handle login form submission."""
    # CSRF check — validate against either the session token or the anon token
    session_id = request.cookies.get("session_id", "")
    from app.models.database import get_db
    conn = get_db()
    try:
        # Accept token that matches any session (including anon)
        row = conn.execute("SELECT session_id FROM csrf_tokens WHERE token=?", (csrf_token,)).fetchone()
        if not row:
            ctx = get_template_context(request, user=None, error="Security token invalid. Please try again.")
            return templates.TemplateResponse("auth/login.html", ctx, status_code=403)
        conn.execute("DELETE FROM csrf_tokens WHERE token=?", (csrf_token,))
        conn.commit()
    finally:
        conn.close()

    ip = request.client.host if request.client else "unknown"

    # Rate limit check
    if check_rate_limit(ip, email):
        ctx = get_template_context(request, user=None, error="Too many failed attempts. Please wait 15 minutes.")
        return templates.TemplateResponse("auth/login.html", ctx, status_code=429)

    user = get_user_by_email(email)
    if not user or not verify_password(password, user["password"]):
        record_login_attempt(ip, email, success=False)
        log_action("login_failed", actor_email=email, ip_address=ip)
        ctx = get_template_context(request, user=None, error="Invalid email or password.")
        return templates.TemplateResponse("auth/login.html", ctx, status_code=401)

    if not user["is_active"]:
        ctx = get_template_context(request, user=None, error="Account is disabled.")
        return templates.TemplateResponse("auth/login.html", ctx, status_code=403)

    if user.get("is_blacklisted"):
        ctx = get_template_context(request, user=None, error="Account is blacklisted. Contact support.")
        return templates.TemplateResponse("auth/login.html", ctx, status_code=403)

    record_login_attempt(ip, email, success=True)
    new_session_id = create_session(user["id"])
    log_action("login_success", actor_id=user["id"], actor_email=email, ip_address=ip)

    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    redirect_url = next if next.startswith("/") else "/dashboard"
    response = RedirectResponse(redirect_url, status_code=302)
    response.set_cookie(
        key="session_id",
        value=new_session_id,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=86400,
    )
    return response


@router.get("/logout")
async def logout(request: Request):
    """Log out the current user."""
    session_id = request.cookies.get("session_id")
    if session_id:
        user = get_current_user(request)
        delete_session(session_id)
        if user:
            log_action("logout", actor_id=user["id"], actor_email=user["email"])
    response = RedirectResponse("/auth/login", status_code=302)
    response.delete_cookie("session_id")
    return response


@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    """Render registration page (candidates only)."""
    user = get_current_user(request)
    if user:
        return RedirectResponse("/dashboard", status_code=302)
    ctx = get_template_context(request, user=None)
    return templates.TemplateResponse("auth/register.html", ctx)


@router.post("/register")
async def register_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    full_name: str = Form(...),
    phone: str = Form(default=""),
    csrf_token: str = Form(...),
):
    """Handle candidate registration."""
    session_id = request.cookies.get("session_id", "")
    # CSRF check — accept anon tokens
    from app.models.database import get_db as _get_db
    _conn = _get_db()
    try:
        _row = _conn.execute("SELECT session_id FROM csrf_tokens WHERE token=?", (csrf_token,)).fetchone()
        if not _row:
            ctx = get_template_context(request, user=None, error="Security token invalid.")
            return templates.TemplateResponse("auth/register.html", ctx, status_code=403)
        _conn.execute("DELETE FROM csrf_tokens WHERE token=?", (csrf_token,))
        _conn.commit()
    finally:
        _conn.close()

    # Basic validation
    if len(password) < 8:
        ctx = get_template_context(request, user=None, error="Password must be at least 8 characters.")
        return templates.TemplateResponse("auth/register.html", ctx, status_code=400)

    existing = get_user_by_email(email)
    if existing:
        ctx = get_template_context(request, user=None, error="Email already registered.")
        return templates.TemplateResponse("auth/register.html", ctx, status_code=400)

    user_id = create_user(email=email, password=password, full_name=full_name, role="candidate", phone=phone)
    log_action("register", actor_id=user_id, actor_email=email)

    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    new_session_id = create_session(user_id)
    response = RedirectResponse("/dashboard", status_code=302)
    response.set_cookie(
        key="session_id",
        value=new_session_id,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=86400,
    )
    return response



