"""
Dependency helpers for FastAPI routes.
Provides current user injection, role guards, CSRF validation.
"""

from fastapi import Request, HTTPException, Form
from typing import Optional
from app.services.auth import get_session_user, validate_csrf_token, generate_csrf_token
from app.services.notifications import get_unread_count


def get_current_user(request: Request) -> Optional[dict]:
    """Extract the current user from the session cookie."""
    session_id = request.cookies.get("session_id")
    if not session_id:
        return None
    return get_session_user(session_id)


def require_auth(request: Request) -> dict:
    """Require authentication; raise 401 if not logged in."""
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=302, headers={"Location": "/auth/login"})
    return user


def require_role(*roles: str):
    """Return a dependency that requires the user to have one of the given roles."""
    def checker(request: Request) -> dict:
        user = get_current_user(request)
        if not user:
            raise HTTPException(status_code=302, headers={"Location": "/auth/login"})
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="Access denied")
        if user.get("is_blacklisted"):
            raise HTTPException(status_code=403, detail="Account blacklisted")
        return user
    return checker


def get_template_context(request: Request, user: Optional[dict] = None, **kwargs) -> dict:
    """Build common template context including CSRF token and notifications."""
    import secrets as _secrets
    session_id = request.cookies.get("session_id", "")
    if session_id:
        csrf_token = generate_csrf_token(session_id)
    else:
        # For unauthenticated pages (login, register), generate a one-time token
        # stored in a temporary session keyed by "_anon"
        csrf_token = _secrets.token_urlsafe(32)
        # Store with a synthetic session key
        from app.models.database import get_db
        conn = get_db()
        try:
            conn.execute(
                "INSERT OR IGNORE INTO csrf_tokens (token, session_id) VALUES (?,?)",
                (csrf_token, "_anon_" + csrf_token[:8]),
            )
            conn.commit()
        finally:
            conn.close()
    unread = 0
    if user:
        unread = get_unread_count(user["id"])
    return {
        "request": request,
        "user": user,
        "csrf_token": csrf_token,
        "unread_count": unread,
        **kwargs,
    }


def verify_csrf(request: Request, csrf_token: str = Form(...)) -> str:
    """Verify CSRF token from form submission."""
    session_id = request.cookies.get("session_id", "")
    if not validate_csrf_token(csrf_token, session_id):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    return csrf_token
