"""Normalized SQLite persistence layer for posture scan results."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

DEFAULT_DB_PATH = str(Path(__file__).resolve().parent.parent / "posture_scans.db")

_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    hostname TEXT NOT NULL,
    domain TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    posture_score INTEGER NOT NULL,
    exposure_risk_score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    total_deductions INTEGER NOT NULL,
    findings_count INTEGER NOT NULL,
    http_tls_json TEXT NOT NULL,
    passive_checks_json TEXT NOT NULL,
    errors_json TEXT NOT NULL,
    cdn_waf_detected INTEGER NOT NULL DEFAULT 0,
    cve_lookup_status TEXT,
    cve_results_json TEXT,
    takeover_check_status TEXT,
    takeover_results_json TEXT,
    email_auth_status TEXT,
    email_auth_json TEXT,
    caa_status TEXT,
    caa_results_json TEXT,
    hsts_preload_status TEXT,
    hsts_preload_json TEXT,
    advisor_status TEXT,
    advisor_results_json TEXT,
    breach_leak_status TEXT,
    breach_leak_json TEXT,
    origin_discovery_status TEXT,
    origin_discovery_json TEXT,
    header_grade_json TEXT
);

CREATE TABLE IF NOT EXISTS whois_records (
    scan_id INTEGER PRIMARY KEY,
    registrar TEXT,
    creation_date TEXT,
    expiration_date TEXT,
    days_until_expiration INTEGER,
    domain_age_days INTEGER,
    nameservers_json TEXT NOT NULL,
    dnssec_status TEXT NOT NULL,
    error TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    record_type TEXT NOT NULL,
    value TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    subdomain TEXT NOT NULL,
    source TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS open_ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    service TEXT NOT NULL,
    state TEXT NOT NULL,
    banner TEXT NOT NULL,
    is_sensitive INTEGER NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    version TEXT,
    evidence TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    points_deducted INTEGER NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cve_cache (
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    version TEXT NOT NULL,
    cves_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (vendor, product, version)
);

CREATE TABLE IF NOT EXISTS breach_cache (
    apex_domain TEXT NOT NULL,
    source TEXT NOT NULL,
    data_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (apex_domain, source)
);

CREATE TABLE IF NOT EXISTS origin_cache (
    apex_domain TEXT NOT NULL,
    source TEXT NOT NULL,
    data_json TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (apex_domain, source)
);
"""


def _connect(db_path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DEFAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


# Columns added after the original `scans` table was shipped. CREATE TABLE IF NOT EXISTS
# only affects brand-new databases, so an existing posture_scans.db needs these added via
# ALTER TABLE or every save_scan()/get_scan() call against it will break (missing column).
_SCANS_TABLE_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("cdn_waf_detected", "INTEGER NOT NULL DEFAULT 0"),
    ("cve_lookup_status", "TEXT"),
    ("cve_results_json", "TEXT"),
    ("takeover_check_status", "TEXT"),
    ("takeover_results_json", "TEXT"),
    ("email_auth_status", "TEXT"),
    ("email_auth_json", "TEXT"),
    ("caa_status", "TEXT"),
    ("caa_results_json", "TEXT"),
    ("hsts_preload_status", "TEXT"),
    ("hsts_preload_json", "TEXT"),
    ("advisor_status", "TEXT"),
    ("advisor_results_json", "TEXT"),
    ("breach_leak_status", "TEXT"),
    ("breach_leak_json", "TEXT"),
    ("origin_discovery_status", "TEXT"),
    ("origin_discovery_json", "TEXT"),
    ("header_grade_json", "TEXT"),
)


def _migrate_schema(conn: sqlite3.Connection) -> None:
    existing_columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
    for column_name, column_def in _SCANS_TABLE_MIGRATIONS:
        if column_name not in existing_columns:
            conn.execute(f"ALTER TABLE scans ADD COLUMN {column_name} {column_def}")


def init_db(db_path: str | None = None) -> None:
    """Create normalized SQLite tables if they do not exist, and migrate older ones in place."""
    with _connect(db_path) as conn:
        conn.executescript(_SCHEMA_SQL)
        _migrate_schema(conn)


def save_scan(scan_result: dict[str, Any], db_path: str | None = None) -> int:
    """Persist a complete scan report into normalized SQLite tables and return its scan ID."""
    init_db(db_path)

    http_tls_stored = {
        k: v for k, v in (scan_result.get("http_tls") or {}).items() if k != "html_snippet"
    }
    score_info = scan_result.get("score") or {}
    whois_info = scan_result.get("whois") or {}
    dns_info = scan_result.get("dns") or {}
    records = dns_info.get("records") or {}
    subdomains = dns_info.get("subdomains") or []
    open_ports = scan_result.get("open_ports") or []
    tech_stack = scan_result.get("tech_stack") or []
    findings = score_info.get("findings") or []

    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                target, hostname, domain, scanned_at,
                posture_score, exposure_risk_score, grade, risk_level,
                total_deductions, findings_count,
                http_tls_json, passive_checks_json, errors_json,
                cdn_waf_detected, cve_lookup_status, cve_results_json,
                takeover_check_status, takeover_results_json,
                email_auth_status, email_auth_json,
                caa_status, caa_results_json,
                hsts_preload_status, hsts_preload_json,
                advisor_status, advisor_results_json,
                breach_leak_status, breach_leak_json,
                origin_discovery_status, origin_discovery_json,
                header_grade_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_result["target"],
                scan_result["hostname"],
                scan_result["domain"],
                scan_result["scanned_at"],
                int(score_info.get("posture_score", 0)),
                int(score_info.get("exposure_risk_score", 100)),
                str(score_info.get("grade", "F")),
                str(score_info.get("risk_level", "Critical")),
                int(score_info.get("total_deductions", 0)),
                int(score_info.get("findings_count", len(findings))),
                json.dumps(http_tls_stored),
                json.dumps(scan_result.get("passive_checks") or {}),
                json.dumps(scan_result.get("errors") or []),
                int(bool(score_info.get("cdn_waf_detected", False))),
                scan_result.get("cve_lookup_status"),
                json.dumps(scan_result.get("cve_results") or {}),
                scan_result.get("takeover_check_status"),
                json.dumps(scan_result.get("takeover_results") or {}),
                scan_result.get("email_auth_status"),
                json.dumps(scan_result.get("email_auth") or {}),
                scan_result.get("caa_status"),
                json.dumps(scan_result.get("caa_results") or {}),
                scan_result.get("hsts_preload_status"),
                json.dumps(scan_result.get("hsts_preload") or {}),
                scan_result.get("advisor_status"),
                json.dumps(scan_result.get("advisor_results") or {}),
                scan_result.get("breach_leak_status"),
                json.dumps(scan_result.get("breach_leak") or scan_result.get("breach_leak_results") or {}),
                scan_result.get("origin_discovery_status"),
                json.dumps(scan_result.get("origin_discovery") or {}),
                json.dumps(scan_result.get("header_grade") or {}),
            ),
        )
        scan_id = int(cur.lastrowid)

        conn.execute(
            """
            INSERT INTO whois_records (
                scan_id, registrar, creation_date, expiration_date,
                days_until_expiration, domain_age_days, nameservers_json,
                dnssec_status, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                whois_info.get("registrar"),
                whois_info.get("creation_date"),
                whois_info.get("expiration_date"),
                whois_info.get("days_until_expiration"),
                whois_info.get("domain_age_days"),
                json.dumps(whois_info.get("nameservers") or []),
                str(whois_info.get("dnssec_status") or "unknown"),
                whois_info.get("error"),
            ),
        )

        dns_rows = [
            (scan_id, str(rtype), str(val))
            for rtype, values in records.items()
            for val in (values or [])
        ]
        if dns_rows:
            conn.executemany(
                "INSERT INTO dns_records (scan_id, record_type, value) VALUES (?, ?, ?)",
                dns_rows,
            )

        if subdomains:
            conn.executemany(
                "INSERT INTO subdomains (scan_id, subdomain, source) VALUES (?, ?, ?)",
                [(scan_id, str(sub), "crt.sh") for sub in subdomains],
            )

        if open_ports:
            conn.executemany(
                """
                INSERT INTO open_ports (scan_id, port, service, state, banner, is_sensitive)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        int(p["port"]),
                        str(p.get("service") or ""),
                        str(p.get("state") or "open"),
                        str(p.get("banner") or ""),
                        1 if p.get("is_sensitive") else 0,
                    )
                    for p in open_ports
                ],
            )

        if tech_stack:
            conn.executemany(
                """
                INSERT INTO technologies (scan_id, name, category, version, evidence)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        str(t["name"]),
                        str(t["category"]),
                        t.get("version"),
                        str(t.get("evidence") or ""),
                    )
                    for t in tech_stack
                ],
            )

        if findings:
            conn.executemany(
                """
                INSERT INTO findings (
                    scan_id, rule_id, category, severity, points_deducted,
                    title, evidence, remediation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        str(f["rule_id"]),
                        str(f["category"]),
                        str(f["severity"]),
                        int(f["points_deducted"]),
                        str(f["title"]),
                        str(f["evidence"]),
                        str(f["remediation"]),
                    )
                    for f in findings
                ],
            )

    return scan_id


def get_scan(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Reconstruct a full scan report by ID from normalized SQLite tables."""
    init_db(db_path)
    with _connect(db_path) as conn:
        scan_row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            return None

        whois_row = conn.execute("SELECT * FROM whois_records WHERE scan_id = ?", (scan_id,)).fetchone()
        dns_rows = conn.execute(
            "SELECT record_type, value FROM dns_records WHERE scan_id = ? ORDER BY record_type, value",
            (scan_id,),
        ).fetchall()
        sub_rows = conn.execute(
            "SELECT subdomain FROM subdomains WHERE scan_id = ? ORDER BY subdomain",
            (scan_id,),
        ).fetchall()
        port_rows = conn.execute(
            "SELECT port, service, state, banner, is_sensitive FROM open_ports WHERE scan_id = ? ORDER BY port",
            (scan_id,),
        ).fetchall()
        tech_rows = conn.execute(
            "SELECT name, category, version, evidence FROM technologies WHERE scan_id = ? ORDER BY category, name",
            (scan_id,),
        ).fetchall()
        finding_rows = conn.execute(
            """
            SELECT rule_id, category, severity, points_deducted, title, evidence, remediation
            FROM findings WHERE scan_id = ? ORDER BY id
            """,
            (scan_id,),
        ).fetchall()

    records: dict[str, list[str]] = {rtype: [] for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME")}
    for row in dns_rows:
        records.setdefault(row["record_type"], []).append(row["value"])

    subdomains = [row["subdomain"] for row in sub_rows]
    open_ports = [
        {
            "port": row["port"],
            "service": row["service"],
            "state": row["state"],
            "banner": row["banner"],
            "is_sensitive": bool(row["is_sensitive"]),
        }
        for row in port_rows
    ]
    tech_stack = [
        {
            "name": row["name"],
            "category": row["category"],
            "version": row["version"],
            "evidence": row["evidence"],
        }
        for row in tech_rows
    ]
    findings = [dict(row) for row in finding_rows]

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    whois_dict: dict[str, Any] = {}
    if whois_row is not None:
        whois_dict = {
            "registrar": whois_row["registrar"],
            "creation_date": whois_row["creation_date"],
            "expiration_date": whois_row["expiration_date"],
            "days_until_expiration": whois_row["days_until_expiration"],
            "domain_age_days": whois_row["domain_age_days"],
            "nameservers": json.loads(whois_row["nameservers_json"]),
            "dnssec_status": whois_row["dnssec_status"],
            "error": whois_row["error"],
        }

    return {
        "scan_id": scan_row["id"],
        "target": scan_row["target"],
        "hostname": scan_row["hostname"],
        "domain": scan_row["domain"],
        "scanned_at": scan_row["scanned_at"],
        "http_tls": json.loads(scan_row["http_tls_json"]),
        "passive_checks": json.loads(scan_row["passive_checks_json"]),
        "errors": json.loads(scan_row["errors_json"]),
        "whois": whois_dict,
        "dns": {
            "records": records,
            "subdomains": subdomains,
        },
        "open_ports": open_ports,
        "tech_stack": tech_stack,
        "cve_lookup_status": scan_row["cve_lookup_status"],
        "cve_results": json.loads(scan_row["cve_results_json"]) if scan_row["cve_results_json"] else {},
        "takeover_check_status": scan_row["takeover_check_status"],
        "takeover_results": json.loads(scan_row["takeover_results_json"]) if scan_row["takeover_results_json"] else {},
        "email_auth_status": scan_row["email_auth_status"],
        "email_auth": json.loads(scan_row["email_auth_json"]) if scan_row["email_auth_json"] else {},
        "caa_status": scan_row["caa_status"],
        "caa_results": json.loads(scan_row["caa_results_json"]) if scan_row["caa_results_json"] else {},
        "hsts_preload_status": scan_row["hsts_preload_status"],
        "hsts_preload": json.loads(scan_row["hsts_preload_json"]) if scan_row["hsts_preload_json"] else {},
        "advisor_status": scan_row["advisor_status"],
        "advisor_results": json.loads(scan_row["advisor_results_json"]) if scan_row["advisor_results_json"] else {},
        "breach_leak_status": scan_row["breach_leak_status"],
        "breach_leak": json.loads(scan_row["breach_leak_json"]) if scan_row["breach_leak_json"] else {},
        "origin_discovery_status": scan_row["origin_discovery_status"],
        "origin_discovery": json.loads(scan_row["origin_discovery_json"]) if scan_row["origin_discovery_json"] else {},
        "header_grade": json.loads(scan_row["header_grade_json"]) if scan_row["header_grade_json"] else {},
        "score": {
            "posture_score": scan_row["posture_score"],
            "exposure_risk_score": scan_row["exposure_risk_score"],
            "grade": scan_row["grade"],
            "risk_level": scan_row["risk_level"],
            "total_deductions": scan_row["total_deductions"],
            "findings_count": scan_row["findings_count"],
            "severity_counts": severity_counts,
            "cdn_waf_detected": bool(scan_row["cdn_waf_detected"]),
            "findings": findings,
        },
    }


def list_scans(limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    """Return scan history summaries ordered from newest to oldest."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                s.id AS scan_id,
                s.target,
                s.hostname,
                s.domain,
                s.scanned_at,
                s.posture_score,
                s.exposure_risk_score,
                s.grade,
                s.risk_level,
                s.findings_count,
                (SELECT COUNT(*) FROM subdomains sub WHERE sub.scan_id = s.id) AS subdomains_count,
                (SELECT COUNT(*) FROM open_ports op WHERE op.scan_id = s.id) AS open_ports_count,
                (SELECT COUNT(*) FROM technologies tech WHERE tech.scan_id = s.id) AS tech_count
            FROM scans s
            ORDER BY s.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def delete_scan(scan_id: int, db_path: str | None = None) -> bool:
    """Delete a scan and its cascaded child records."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def get_cached_cves(
    vendor: str,
    product: str,
    version: str,
    ttl_days: int = 7,
    db_path: str | None = None,
) -> list[dict[str, Any]] | None:
    """Return cached matched CVEs for ``(vendor, product, version)`` if within ``ttl_days``."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT cves_json, fetched_at
            FROM cve_cache
            WHERE vendor = ? AND product = ? AND version = ?
            """,
            (vendor, product, version),
        ).fetchone()

    if row is None:
        return None

    try:
        fetched_dt = datetime.fromisoformat(str(row["fetched_at"]))
        if fetched_dt.tzinfo is None:
            fetched_dt = fetched_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched_dt > timedelta(days=ttl_days):
            return None
        parsed = json.loads(row["cves_json"])
        if isinstance(parsed, list):
            return parsed
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    return None


def set_cached_cves(
    vendor: str,
    product: str,
    version: str,
    cves: list[dict[str, Any]],
    db_path: str | None = None,
) -> None:
    """Persist matched CVEs for ``(vendor, product, version)`` with the current UTC timestamp."""
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(cves)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO cve_cache (vendor, product, version, cves_json, fetched_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (vendor, product, version, payload, now_iso),
        )


def get_cached_breach_source(
    apex_domain: str,
    source: str,
    ttl_hours: float,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Return cached breach/leak source payload for ``(apex_domain, source)`` within ``ttl_hours``."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT data_json, fetched_at
            FROM breach_cache
            WHERE apex_domain = ? AND source = ?
            """,
            (apex_domain, source),
        ).fetchone()

    if row is None:
        return None

    try:
        fetched_dt = datetime.fromisoformat(str(row["fetched_at"]))
        if fetched_dt.tzinfo is None:
            fetched_dt = fetched_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched_dt > timedelta(hours=ttl_hours):
            return None
        parsed = json.loads(row["data_json"])
        if isinstance(parsed, dict):
            return parsed
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    return None


def set_cached_breach_source(
    apex_domain: str,
    source: str,
    data: dict[str, Any],
    db_path: str | None = None,
) -> None:
    """Persist a breach/leak source payload for ``(apex_domain, source)`` with current UTC timestamp."""
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(data)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO breach_cache (apex_domain, source, data_json, fetched_at)
            VALUES (?, ?, ?, ?)
            """,
            (apex_domain, source, payload, now_iso),
        )


def get_cached_origin_source(
    apex_domain: str,
    source: str,
    ttl_hours: float,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Return cached origin discovery payload for ``(apex_domain, source)`` within ``ttl_hours``."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT data_json, fetched_at
            FROM origin_cache
            WHERE apex_domain = ? AND source = ?
            """,
            (apex_domain, source),
        ).fetchone()

    if row is None:
        return None

    try:
        fetched_dt = datetime.fromisoformat(str(row["fetched_at"]))
        if fetched_dt.tzinfo is None:
            fetched_dt = fetched_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched_dt > timedelta(hours=ttl_hours):
            return None
        parsed = json.loads(row["data_json"])
        if isinstance(parsed, dict):
            return parsed
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    return None


def set_cached_origin_source(
    apex_domain: str,
    source: str,
    data: dict[str, Any],
    db_path: str | None = None,
) -> None:
    """Persist an origin discovery payload for ``(apex_domain, source)`` with current UTC timestamp."""
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(data)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO origin_cache (apex_domain, source, data_json, fetched_at)
            VALUES (?, ?, ?, ?)
            """,
            (apex_domain, source, payload, now_iso),
        )
