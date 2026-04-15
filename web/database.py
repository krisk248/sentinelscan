import json
import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime

from config import Config

logger = logging.getLogger(__name__)

DB_PATH = Config.DATABASE_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scan_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    target_url TEXT NOT NULL,
    swagger_url TEXT,
    auth_type TEXT NOT NULL DEFAULT 'none',
    auth_credentials TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    scan_type TEXT NOT NULL DEFAULT 'baseline',
    scan_strength TEXT NOT NULL DEFAULT 'Medium',
    scan_profile TEXT NOT NULL DEFAULT 'standard',
    status TEXT NOT NULL DEFAULT 'pending',
    started_at TEXT,
    completed_at TEXT,
    total_alerts INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    zap_scan_id TEXT,
    spider_results TEXT,
    error_message TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (target_id) REFERENCES scan_targets(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    alert_name TEXT,
    risk_level TEXT,
    confidence TEXT,
    url TEXT,
    parameter TEXT,
    description TEXT,
    solution TEXT,
    reference TEXT,
    cweid TEXT,
    wascid TEXT,
    evidence TEXT,
    status TEXT NOT NULL DEFAULT 'Unsolved',
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL DEFAULT (datetime('now')),
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);
"""

DEFAULT_SETTINGS = {
    "app_name": Config.APP_NAME,
    "company_name": Config.COMPANY_NAME,
    "team_name": Config.TEAM_NAME,
    "approved_by": Config.APPROVED_BY,
    "zap_api_url": Config.ZAP_BASE_URL,
    "zap_api_key": Config.ZAP_API_KEY,
    "default_scan_policy": "Default Policy",
    "default_scan_strength": "Medium",
    "items_per_page": str(Config.ITEMS_PER_PAGE),
    "session_timeout": str(Config.SESSION_TIMEOUT),
    "disclaimer_text": (
        "DISCLAIMER: This security assessment was performed using OWASP ZAP "
        "(Zed Attack Proxy), an automated dynamic application security testing tool. "
        "This scan represents an automated assessment and should not be considered a "
        "substitute for a comprehensive, certified manual Vulnerability Assessment and "
        "Penetration Testing (VAPT) engagement conducted by qualified security "
        "professionals. The findings in this report are based on automated detection "
        "capabilities and may include false positives or miss vulnerabilities that "
        "require manual analysis to identify. This report is intended for internal use "
        "only and should be used as a preliminary security indicator to support your "
        "organization's broader security assessment strategy. For a certified VAPT "
        "assessment, please engage a qualified third-party security firm."
    ),
    "report_footer": "Confidential — For Internal Use Only",
}


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    logger.info("Initializing database at %s", DB_PATH)
    with get_db() as db:
        db.executescript(SCHEMA)
        for key, value in DEFAULT_SETTINGS.items():
            db.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        # Migration: add scan_profile column if missing (for existing databases)
        cursor = db.execute("PRAGMA table_info(scans)")
        columns = [row["name"] for row in cursor.fetchall()]
        if "scan_profile" not in columns:
            logger.info("Migrating scans table: adding scan_profile column")
            db.execute(
                "ALTER TABLE scans ADD COLUMN scan_profile TEXT NOT NULL DEFAULT 'standard'"
            )
        # Migration: add status column to scan_results if missing
        cursor = db.execute("PRAGMA table_info(scan_results)")
        columns = [row["name"] for row in cursor.fetchall()]
        if "status" not in columns:
            logger.info("Migrating scan_results table: adding status column")
            db.execute(
                "ALTER TABLE scan_results ADD COLUMN status TEXT NOT NULL DEFAULT 'Unsolved'"
            )
    logger.info("Database initialized successfully")


def get_setting(key, default=None):
    with get_db() as db:
        row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def get_all_settings():
    with get_db() as db:
        rows = db.execute("SELECT key, value FROM settings").fetchall()
        return {row["key"]: row["value"] for row in rows}


def update_setting(key, value):
    with get_db() as db:
        db.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def create_project(name, description=""):
    with get_db() as db:
        cursor = db.execute(
            "INSERT INTO projects (project_name, description) VALUES (?, ?)",
            (name, description),
        )
        return cursor.lastrowid


def get_projects():
    with get_db() as db:
        return db.execute(
            """
            SELECT p.*,
                   COUNT(DISTINCT st.id) AS target_count,
                   COUNT(DISTINCT s.id) AS scan_count,
                   MAX(s.completed_at) AS last_scan_date
            FROM projects p
            LEFT JOIN scan_targets st ON st.project_id = p.id
            LEFT JOIN scans s ON s.project_id = p.id
            GROUP BY p.id
            ORDER BY p.updated_at DESC
            """
        ).fetchall()


def get_project(project_id):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM projects WHERE id = ?", (project_id,)
        ).fetchone()


def update_project(project_id, name, description):
    with get_db() as db:
        db.execute(
            "UPDATE projects SET project_name=?, description=?, updated_at=datetime('now') WHERE id=?",
            (name, description, project_id),
        )


def delete_project(project_id):
    with get_db() as db:
        db.execute("DELETE FROM projects WHERE id = ?", (project_id,))


def create_target(project_id, target_url, swagger_url, auth_type, auth_credentials):
    creds_json = json.dumps(auth_credentials) if auth_credentials else None
    with get_db() as db:
        cursor = db.execute(
            "INSERT INTO scan_targets (project_id, target_url, swagger_url, auth_type, auth_credentials) "
            "VALUES (?, ?, ?, ?, ?)",
            (project_id, target_url, swagger_url or None, auth_type, creds_json),
        )
        return cursor.lastrowid


def get_targets_for_project(project_id):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM scan_targets WHERE project_id = ? ORDER BY created_at DESC",
            (project_id,),
        ).fetchall()


def get_target(target_id):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM scan_targets WHERE id = ?", (target_id,)
        ).fetchone()


def update_target(target_id, target_url, swagger_url, auth_type, auth_credentials):
    creds_json = json.dumps(auth_credentials) if auth_credentials else None
    with get_db() as db:
        db.execute(
            "UPDATE scan_targets SET target_url=?, swagger_url=?, auth_type=?, auth_credentials=? WHERE id=?",
            (target_url, swagger_url or None, auth_type, creds_json, target_id),
        )


def delete_target(target_id):
    with get_db() as db:
        db.execute("DELETE FROM scan_targets WHERE id = ?", (target_id,))


def create_scan(project_id, target_id, scan_type, scan_strength="Medium",
                scan_profile="standard"):
    now = datetime.utcnow().isoformat()
    with get_db() as db:
        cursor = db.execute(
            "INSERT INTO scans (project_id, target_id, scan_type, scan_strength, scan_profile, status, started_at) "
            "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
            (project_id, target_id, scan_type, scan_strength, scan_profile, now),
        )
        return cursor.lastrowid


def update_scan_status(scan_id, status, error_message=None):
    with get_db() as db:
        if status in ("completed", "failed"):
            db.execute(
                "UPDATE scans SET status=?, completed_at=datetime('now'), error_message=? WHERE id=?",
                (status, error_message, scan_id),
            )
        else:
            db.execute(
                "UPDATE scans SET status=?, error_message=? WHERE id=?",
                (status, error_message, scan_id),
            )


def update_scan_results(scan_id, total, high, medium, low, info):
    with get_db() as db:
        db.execute(
            "UPDATE scans SET total_alerts=?, high_count=?, medium_count=?, low_count=?, info_count=? WHERE id=?",
            (total, high, medium, low, info, scan_id),
        )


def update_scan_spider_results(scan_id, spider_results):
    with get_db() as db:
        db.execute(
            "UPDATE scans SET spider_results=? WHERE id=?",
            (json.dumps(spider_results), scan_id),
        )


def update_scan_zap_id(scan_id, zap_scan_id):
    with get_db() as db:
        db.execute(
            "UPDATE scans SET zap_scan_id=? WHERE id=?",
            (zap_scan_id, scan_id),
        )


def get_scan(scan_id):
    with get_db() as db:
        return db.execute(
            """
            SELECT s.*, p.project_name, st.target_url, st.swagger_url
            FROM scans s
            JOIN projects p ON p.id = s.project_id
            JOIN scan_targets st ON st.id = s.target_id
            WHERE s.id = ?
            """,
            (scan_id,),
        ).fetchone()


def get_scans(project_id=None, limit=None):
    query = """
        SELECT s.*, p.project_name, st.target_url
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        JOIN scan_targets st ON st.id = s.target_id
    """
    params = []
    if project_id:
        query += " WHERE s.project_id = ?"
        params.append(project_id)
    query += " ORDER BY s.started_at DESC"
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    with get_db() as db:
        return db.execute(query, params).fetchall()


def get_running_scans():
    with get_db() as db:
        return db.execute(
            "SELECT * FROM scans WHERE status IN ('pending', 'running')"
        ).fetchall()


def insert_scan_results(scan_id, alerts):
    with get_db() as db:
        for alert in alerts:
            db.execute(
                """
                INSERT INTO scan_results
                (scan_id, alert_name, risk_level, confidence, url, parameter,
                 description, solution, reference, cweid, wascid, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    alert.get("alert", alert.get("name", "")),
                    alert.get("risk", ""),
                    alert.get("confidence", ""),
                    alert.get("url", ""),
                    alert.get("param", ""),
                    alert.get("description", ""),
                    alert.get("solution", ""),
                    alert.get("reference", ""),
                    alert.get("cweid", ""),
                    alert.get("wascid", ""),
                    alert.get("evidence", ""),
                ),
            )


def get_scan_results(scan_id):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY "
            "CASE risk_level WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 "
            "WHEN 'Low' THEN 2 ELSE 3 END, alert_name",
            (scan_id,),
        ).fetchall()


def get_dashboard_stats():
    with get_db() as db:
        total_projects = db.execute("SELECT COUNT(*) as c FROM projects").fetchone()["c"]
        total_scans = db.execute("SELECT COUNT(*) as c FROM scans").fetchone()["c"]
        active_scans = db.execute(
            "SELECT COUNT(*) as c FROM scans WHERE status IN ('pending', 'running')"
        ).fetchone()["c"]
        last_scan = db.execute(
            "SELECT MAX(completed_at) as d FROM scans WHERE status='completed'"
        ).fetchone()["d"]
        vuln_summary = db.execute(
            "SELECT COALESCE(SUM(high_count),0) as high, "
            "COALESCE(SUM(medium_count),0) as medium, "
            "COALESCE(SUM(low_count),0) as low, "
            "COALESCE(SUM(info_count),0) as info "
            "FROM scans WHERE status='completed'"
        ).fetchone()
        return {
            "total_projects": total_projects,
            "total_scans": total_scans,
            "active_scans": active_scans,
            "last_scan_date": last_scan,
            "high": vuln_summary["high"],
            "medium": vuln_summary["medium"],
            "low": vuln_summary["low"],
            "info": vuln_summary["info"],
        }


def get_analytics_data(project_id=None, date_from=None, date_to=None):
    with get_db() as db:
        conditions = ["s.status = 'completed'"]
        params = []
        if project_id:
            conditions.append("s.project_id = ?")
            params.append(project_id)
        if date_from:
            conditions.append("s.completed_at >= ?")
            params.append(date_from)
        if date_to:
            conditions.append("s.completed_at <= ?")
            params.append(date_to)
        where = " AND ".join(conditions)

        trends = db.execute(
            f"""
            SELECT DATE(s.completed_at) as scan_date,
                   SUM(s.high_count) as high,
                   SUM(s.medium_count) as medium,
                   SUM(s.low_count) as low,
                   SUM(s.info_count) as info
            FROM scans s WHERE {where}
            GROUP BY DATE(s.completed_at)
            ORDER BY scan_date
            """,
            params,
        ).fetchall()

        top_vulns = db.execute(
            f"""
            SELECT sr.alert_name, COUNT(*) as count, sr.risk_level
            FROM scan_results sr
            JOIN scans s ON s.id = sr.scan_id
            WHERE {where}
            GROUP BY sr.alert_name
            ORDER BY count DESC
            LIMIT 10
            """,
            params,
        ).fetchall()

        return {
            "trends": [dict(r) for r in trends],
            "top_vulns": [dict(r) for r in top_vulns],
        }


def insert_scan_log(scan_id, level, message):
    with get_db() as db:
        db.execute(
            "INSERT INTO scan_logs (scan_id, level, message) VALUES (?, ?, ?)",
            (scan_id, level, message),
        )


def get_scan_logs(scan_id, limit=None):
    query = "SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY id ASC"
    params = [scan_id]
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    with get_db() as db:
        return db.execute(query, params).fetchall()


def get_recent_scan_logs(scan_id, limit=20):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
            (scan_id, limit),
        ).fetchall()


def update_finding_status(finding_id, status):
    """Update the resolution status of a scan finding."""
    valid_statuses = ("Unsolved", "Solved", "Accepted Risk", "Under Review", "Help Wanted")
    if status not in valid_statuses:
        raise ValueError(f"Invalid status: {status}")
    with get_db() as db:
        db.execute(
            "UPDATE scan_results SET status = ? WHERE id = ?",
            (status, finding_id),
        )


def get_resolution_stats(scan_id):
    """Get resolution statistics broken down by severity and status."""
    with get_db() as db:
        rows = db.execute(
            """
            SELECT risk_level, status, COUNT(*) as count
            FROM scan_results
            WHERE scan_id = ?
            GROUP BY risk_level, status
            ORDER BY
                CASE risk_level WHEN 'High' THEN 0 WHEN 'Medium' THEN 1
                WHEN 'Low' THEN 2 ELSE 3 END,
                status
            """,
            (scan_id,),
        ).fetchall()

        stats = {}
        for row in rows:
            level = row["risk_level"]
            if level not in stats:
                stats[level] = {"Solved": 0, "Unsolved": 0, "Accepted Risk": 0,
                                "Under Review": 0, "Help Wanted": 0, "total": 0}
            stats[level][row["status"]] = row["count"]
            stats[level]["total"] += row["count"]

        return stats


def bulk_update_finding_status(scan_id, alert_name, status):
    """Update status for all findings with the same alert name in a scan."""
    valid_statuses = ("Unsolved", "Solved", "Accepted Risk", "Under Review", "Help Wanted")
    if status not in valid_statuses:
        raise ValueError(f"Invalid status: {status}")
    with get_db() as db:
        db.execute(
            "UPDATE scan_results SET status = ? WHERE scan_id = ? AND alert_name = ?",
            (status, scan_id, alert_name),
        )


def get_db_size():
    import os
    try:
        return os.path.getsize(DB_PATH)
    except OSError:
        return 0
