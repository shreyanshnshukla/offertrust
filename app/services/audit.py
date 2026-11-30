"""
Audit logging service.
All actions are recorded in an append-only audit_log table.
"""

from typing import Optional
from app.models.database import get_db


def log_action(
    action: str,
    actor_id: Optional[int] = None,
    actor_email: Optional[str] = None,
    entity_type: Optional[str] = None,
    entity_id: Optional[int] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> None:
    """Append an entry to the audit log."""
    conn = get_db()
    try:
        conn.execute(
            """INSERT INTO audit_log
               (actor_id, actor_email, action, entity_type, entity_id, detail, ip_address)
               VALUES (?,?,?,?,?,?,?)""",
            (actor_id, actor_email, action, entity_type, entity_id, detail, ip_address),
        )
        conn.commit()
    finally:
        conn.close()


def get_audit_log(limit: int = 100, entity_type: str = None, entity_id: int = None) -> list:
    """Fetch recent audit log entries."""
    conn = get_db()
    try:
        if entity_type and entity_id:
            rows = conn.execute(
                """SELECT * FROM audit_log WHERE entity_type=? AND entity_id=?
                   ORDER BY created_at DESC LIMIT ?""",
                (entity_type, entity_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
