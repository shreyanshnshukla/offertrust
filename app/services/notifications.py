"""
Notification service for in-app notifications.
"""

from app.models.database import get_db


def send_notification(user_id: int, message: str) -> None:
    """Create a notification for a user."""
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO notifications (user_id, message) VALUES (?,?)",
            (user_id, message),
        )
        conn.commit()
    finally:
        conn.close()


def get_notifications(user_id: int, unread_only: bool = False) -> list:
    """Return notifications for a user."""
    conn = get_db()
    try:
        if unread_only:
            rows = conn.execute(
                "SELECT * FROM notifications WHERE user_id=? AND is_read=0 ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def mark_notifications_read(user_id: int) -> None:
    """Mark all notifications as read for a user."""
    conn = get_db()
    try:
        conn.execute(
            "UPDATE notifications SET is_read=1 WHERE user_id=?", (user_id,)
        )
        conn.commit()
    finally:
        conn.close()


def get_unread_count(user_id: int) -> int:
    """Return count of unread notifications."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT COUNT(*) as cnt FROM notifications WHERE user_id=? AND is_read=0",
            (user_id,),
        ).fetchone()
        return row["cnt"] if row else 0
    finally:
        conn.close()
