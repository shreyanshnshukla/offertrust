"""
OfferTrust - Database schema and initialization.
Handles SQLite connection, table creation, and demo data seeding.
"""

import sqlite3
import os
import hashlib
import secrets
from datetime import datetime, timezone
from pathlib import Path


def _get_default_db_path() -> str:
    """Return default DB path, using /tmp in Linux container/Cloud Run environments."""
    env_path = os.getenv("DB_PATH")
    if env_path:
        return env_path
    if os.name != "nt" and os.path.exists("/tmp"):
        return "/tmp/offertrust.db"
    return "offertrust.db"


def get_db() -> sqlite3.Connection:
    """Return a SQLite connection with row_factory set."""
    db_path = _get_default_db_path()
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    """Create all tables and seed demo data."""
    conn = get_db()
    cur = conn.cursor()

    # Users table
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        email       TEXT    UNIQUE NOT NULL,
        password    TEXT    NOT NULL,
        full_name   TEXT    NOT NULL,
        role        TEXT    NOT NULL CHECK(role IN ('candidate','hr','company','admin')),
        phone       TEXT,
        org_id      INTEGER,
        is_active   INTEGER NOT NULL DEFAULT 1,
        is_blacklisted INTEGER NOT NULL DEFAULT 0,
        blacklist_reason TEXT,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY(org_id) REFERENCES organizations(id)
    );

    CREATE TABLE IF NOT EXISTS organizations (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT    NOT NULL,
        domain      TEXT    NOT NULL,
        is_verified INTEGER NOT NULL DEFAULT 0,
        verified_at TEXT,
        verified_by INTEGER,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS offers (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        offer_id        TEXT    UNIQUE NOT NULL,
        candidate_id    INTEGER NOT NULL,
        org_id          INTEGER,
        company_name    TEXT    NOT NULL,
        role_title      TEXT    NOT NULL,
        ctc_total       REAL    NOT NULL,
        ctc_fixed       REAL    NOT NULL,
        ctc_variable    REAL    NOT NULL DEFAULT 0,
        status          TEXT    NOT NULL DEFAULT 'Offered'
                        CHECK(status IN ('Offered','Accepted','Declined','Withdrawn','Joined')),
        verification_status TEXT NOT NULL DEFAULT 'Pending Verification'
                        CHECK(verification_status IN (
                            'Pending Verification','Verified','Rejected','Expired'
                        )),
        file_path       TEXT,
        file_hash       TEXT,
        fingerprint     TEXT,
        risk_score      INTEGER,
        risk_flags      TEXT,
        ai_extracted    TEXT,
        issued_by_hr    INTEGER,
        join_date       TEXT,
        created_at      TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at      TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY(candidate_id) REFERENCES users(id),
        FOREIGN KEY(org_id) REFERENCES organizations(id),
        FOREIGN KEY(issued_by_hr) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS offer_consents (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        offer_id    INTEGER NOT NULL,
        field_name  TEXT    NOT NULL,
        consented   INTEGER NOT NULL DEFAULT 0,
        updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        UNIQUE(offer_id, field_name),
        FOREIGN KEY(offer_id) REFERENCES offers(id)
    );

    CREATE TABLE IF NOT EXISTS notifications (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER NOT NULL,
        message     TEXT    NOT NULL,
        is_read     INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS audit_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_id    INTEGER,
        actor_email TEXT,
        action      TEXT    NOT NULL,
        entity_type TEXT,
        entity_id   INTEGER,
        detail      TEXT,
        ip_address  TEXT,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS fraud_reports (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        reporter_id     INTEGER NOT NULL,
        target_type     TEXT    NOT NULL CHECK(target_type IN ('candidate','hr','company','offer')),
        target_id       INTEGER NOT NULL,
        reason          TEXT    NOT NULL,
        status          TEXT    NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending','investigating','resolved','dismissed')),
        admin_decision  TEXT,
        admin_reason    TEXT,
        resolved_by     INTEGER,
        resolved_at     TEXT,
        created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY(reporter_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS appeals (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id         INTEGER NOT NULL,
        report_id       INTEGER NOT NULL,
        appeal_text     TEXT    NOT NULL,
        status          TEXT    NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending','accepted','rejected')),
        admin_response  TEXT,
        resolved_by     INTEGER,
        resolved_at     TEXT,
        created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(report_id) REFERENCES fraud_reports(id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
        id          TEXT    PRIMARY KEY,
        user_id     INTEGER NOT NULL,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        expires_at  TEXT    NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS csrf_tokens (
        token       TEXT    PRIMARY KEY,
        session_id  TEXT    NOT NULL,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS login_attempts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address  TEXT    NOT NULL,
        email       TEXT,
        success     INTEGER NOT NULL DEFAULT 0,
        attempted_at TEXT   NOT NULL DEFAULT (datetime('now'))
    );
    """)

    conn.commit()
    _seed_demo_data(conn)
    conn.close()


def _seed_demo_data(conn: sqlite3.Connection) -> None:
    """Seed demo organizations and users if they don't exist."""
    import bcrypt

    cur = conn.cursor()

    # Seed organizations
    orgs = [
        ("TechCorp India", "techcorp.in", 1),
        ("GlobalSoft", "globalsoft.com", 1),
        ("StartupXYZ", "startupxyz.io", 0),
    ]
    for name, domain, verified in orgs:
        cur.execute(
            "INSERT OR IGNORE INTO organizations (name, domain, is_verified) VALUES (?,?,?)",
            (name, domain, verified),
        )

    conn.commit()

    # Seed demo users
    password = "Demo@123"
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    users = [
        ("candidate@demo.com", hashed, "Demo Candidate", "candidate", None),
        ("hr@demo.com", hashed, "Demo HR", "hr", 1),
        ("company@demo.com", hashed, "Demo Company", "company", 1),
        ("admin@demo.com", hashed, "Demo Admin", "admin", None),
    ]
    for email, pw, name, role, org_id in users:
        cur.execute(
            """INSERT OR IGNORE INTO users (email, password, full_name, role, org_id)
               VALUES (?,?,?,?,?)""",
            (email, pw, name, role, org_id),
        )

    conn.commit()

    # Get candidate id
    cur.execute("SELECT id FROM users WHERE email='candidate@demo.com'")
    row = cur.fetchone()
    if not row:
        return
    candidate_id = row["id"]

    # Seed demo offers
    cur.execute("SELECT COUNT(*) as cnt FROM offers WHERE candidate_id=?", (candidate_id,))
    if cur.fetchone()["cnt"] > 0:
        return

    demo_offers = [
        {
            "offer_id": "OT-2026-DEMO01",
            "company": "TechCorp India",
            "role": "Software Engineer",
            "ctc": 1200000,
            "fixed": 960000,
            "variable": 240000,
            "status": "Offered",
            "vstatus": "Verified",
            "org_id": 1,
        },
        {
            "offer_id": "OT-2026-DEMO02",
            "company": "GlobalSoft",
            "role": "Data Analyst",
            "ctc": 800000,
            "fixed": 700000,
            "variable": 100000,
            "status": "Accepted",
            "vstatus": "Verified",
            "org_id": 2,
        },
    ]

    for o in demo_offers:
        cur.execute(
            """INSERT OR IGNORE INTO offers
               (offer_id, candidate_id, org_id, company_name, role_title,
                ctc_total, ctc_fixed, ctc_variable, status, verification_status)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                o["offer_id"], candidate_id, o["org_id"], o["company"],
                o["role"], o["ctc"], o["fixed"], o["variable"],
                o["status"], o["vstatus"],
            ),
        )
        # Seed default consents
        cur.execute("SELECT id FROM offers WHERE offer_id=?", (o["offer_id"],))
        offer_row = cur.fetchone()
        if offer_row:
            for field in ["company_name", "role_title", "ctc_total", "status"]:
                cur.execute(
                    """INSERT OR IGNORE INTO offer_consents (offer_id, field_name, consented)
                       VALUES (?,?,1)""",
                    (offer_row["id"], field),
                )

    conn.commit()
