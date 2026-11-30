"""
Authentication and session management service.
Handles password hashing, session creation, CSRF tokens, and login rate limiting.
"""

import bcrypt
import secrets
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Optional
from app.models.database import get_db


SESSION_DURATION_HOURS = 24
MAX_LOGIN_ATTEMPTS = 5
RATE_LIMIT_WINDOW_MINUTES = 15


def hash_password(password: str) -> str:
    """Hash a password with bcrypt."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    """Verify a password against bcrypt hash."""
    return bcrypt.checkpw(password.encode(), hashed.encode())


def create_session(user_id: int) -> str:
    """Create a new session and return the session ID."""
    session_id = secrets.token_urlsafe(32)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=SESSION_DURATION_HOURS)
    ).isoformat()
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO sessions (id, user_id, expires_at) VALUES (?,?,?)",
            (session_id, user_id, expires_at),
        )
        conn.commit()
    finally:
        conn.close()
    return session_id


def get_session_user(session_id: str) -> Optional[dict]:
    """Return the user dict for a valid session, or None."""
    conn = get_db()
    try:
        now = datetime.now(timezone.utc).isoformat()
        row = conn.execute(
            """SELECT u.* FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.id=? AND s.expires_at > ? AND u.is_active=1""",
            (session_id, now),
        ).fetchone()
        if row:
            return dict(row)
        return None
    finally:
        conn.close()


def delete_session(session_id: str) -> None:
    """Delete a session (logout)."""
    conn = get_db()
    try:
        conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
        conn.commit()
    finally:
        conn.close()


def generate_csrf_token(session_id: str) -> str:
    """Generate and store a CSRF token for a session."""
    token = secrets.token_urlsafe(32)
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO csrf_tokens (token, session_id) VALUES (?,?)",
            (token, session_id),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def validate_csrf_token(token: str, session_id: str) -> bool:
    """Validate and consume a CSRF token."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT token FROM csrf_tokens WHERE token=? AND session_id=?",
            (token, session_id),
        ).fetchone()
        if row:
            conn.execute("DELETE FROM csrf_tokens WHERE token=?", (token,))
            conn.commit()
            return True
        return False
    finally:
        conn.close()


def check_rate_limit(ip: str, email: str) -> bool:
    """Return True if the IP/email is rate-limited (too many failed attempts)."""
    conn = get_db()
    try:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(minutes=RATE_LIMIT_WINDOW_MINUTES)
        ).isoformat()
        row = conn.execute(
            """SELECT COUNT(*) as cnt FROM login_attempts
               WHERE ip_address=? AND success=0 AND attempted_at > ?""",
            (ip, cutoff),
        ).fetchone()
        return row["cnt"] >= MAX_LOGIN_ATTEMPTS
    finally:
        conn.close()


def record_login_attempt(ip: str, email: str, success: bool) -> None:
    """Record a login attempt."""
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO login_attempts (ip_address, email, success) VALUES (?,?,?)",
            (ip, email, 1 if success else 0),
        )
        conn.commit()
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[dict]:
    """Fetch a user by email."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE email=?", (email,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> Optional[dict]:
    """Fetch a user by ID."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE id=?", (user_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_user(email: str, password: str, full_name: str, role: str, phone: str = None) -> int:
    """Create a new user and return their ID."""
    hashed = hash_password(password)
    conn = get_db()
    try:
        cur = conn.execute(
            """INSERT INTO users (email, password, full_name, role, phone)
               VALUES (?,?,?,?,?)""",
            (email, hashed, full_name, role, phone),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()
