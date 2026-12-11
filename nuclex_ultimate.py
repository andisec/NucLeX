#!/usr/bin/env python3
"""NucLeX v0.5 Ultimate data, finding lifecycle, asset scope, and plan storage.

This module does not scan. Nuclei CLI remains NucLeX's only scanning engine.
"""
from __future__ import annotations

import csv
import hashlib
import html
import ipaddress
import json
import re
import shutil
import sqlite3
from datetime import date, datetime, timedelta
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from nuclex_analytics import SEVERITY_ORDER, finding_fingerprint

FINDING_STATUSES = ("Open", "Triaged", "Accepted Risk", "Fixed", "False Positive")
FINDING_PRIORITIES = ("P1", "P2", "P3", "P4")
ASSET_SCOPE_STATUSES = ("Unknown", "In Scope", "Out of Scope")
SCOPE_TYPES = ("Domain", "Hostname", "CIDR")


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _safe_json(value, fallback):
    try:
        return json.loads(value) if isinstance(value, str) else fallback
    except (TypeError, json.JSONDecodeError):
        return fallback


def _csv_safe(value) -> str:
    text = str(value if value is not None else "")
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def normalize_host(value: str) -> str:
    """Return a canonical host/IP from a URL or host-like value."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname or ""
    except ValueError:
        host = ""
    if not host:
        host = raw.strip("[]")
        if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
            host = host.rsplit(":", 1)[0]
    host = host.rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def _valid_domain(value: str) -> bool:
    host = normalize_host(value)
    if not host or len(host) > 253 or "*" in host or any(ch.isspace() for ch in host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return False
    labels = host.split(".")
    return all(label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-") for label in labels)


class NucLeXStore:
    """SQLite persistence for scan snapshots, triage, assets, scope, and scan plans."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=15000")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self):
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source_path TEXT NOT NULL DEFAULT '',
                    source_name TEXT NOT NULL DEFAULT '',
                    run_label TEXT NOT NULL DEFAULT 'Imported report',
                    note TEXT NOT NULL DEFAULT '',
                    total_findings INTEGER NOT NULL DEFAULT 0,
                    severity_counts TEXT NOT NULL DEFAULT '{}',
                    content_hash TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_created ON scan_snapshots(created_at);

                CREATE TABLE IF NOT EXISTS findings (
                    fingerprint TEXT PRIMARY KEY,
                    template_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT 'unknown',
                    protocol TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    matched_at TEXT NOT NULL DEFAULT '',
                    matcher TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    description TEXT NOT NULL DEFAULT '',
                    reference_json TEXT NOT NULL DEFAULT '[]',
                    extracted_json TEXT NOT NULL DEFAULT '[]',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'Open',
                    priority TEXT NOT NULL DEFAULT 'P3',
                    assignee TEXT NOT NULL DEFAULT '',
                    due_date TEXT NOT NULL DEFAULT '',
                    labels TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
                CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host);
                CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON findings(last_seen);

                CREATE TABLE IF NOT EXISTS snapshot_findings (
                    snapshot_id INTEGER NOT NULL REFERENCES scan_snapshots(id) ON DELETE CASCADE,
                    fingerprint TEXT NOT NULL REFERENCES findings(fingerprint) ON DELETE CASCADE,
                    PRIMARY KEY(snapshot_id, fingerprint)
                );

                CREATE TABLE IF NOT EXISTS finding_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL REFERENCES findings(fingerprint) ON DELETE CASCADE,
                    event_at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    old_value TEXT NOT NULL DEFAULT '',
                    new_value TEXT NOT NULL DEFAULT '',
                    details TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_finding_events_fp ON finding_events(fingerprint, event_at);

                CREATE TABLE IF NOT EXISTS assets (
                    asset_key TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    owner TEXT NOT NULL DEFAULT '',
                    environment TEXT NOT NULL DEFAULT 'Unknown',
                    scope_status TEXT NOT NULL DEFAULT 'Unknown',
                    notes TEXT NOT NULL DEFAULT '',
                    added_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scope_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    value TEXT NOT NULL UNIQUE,
                    entry_type TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_plans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    target_mode TEXT NOT NULL,
                    target_value TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'Profile default',
                    rate_limit INTEGER NOT NULL DEFAULT 5,
                    concurrency INTEGER NOT NULL DEFAULT 5,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def record_snapshot(self, findings: list[dict], source_path: str = "", run_label: str = "Imported report", note: str = "") -> int:
        now = _now()
        cleaned = []
        seen = set()
        for item in findings:
            if not isinstance(item, dict):
                continue
            fp = finding_fingerprint(item)
            if not fp.strip("|"):
                raw = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
                fp = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
            if fp in seen:
                continue
            seen.add(fp)
            cleaned.append((fp, item))
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for _, item in cleaned:
            sev = str(item.get("severity") or "unknown").lower()
            counts[sev if sev in counts else "unknown"] += 1
        digest = hashlib.sha256("\n".join(fp for fp, _ in cleaned).encode("utf-8")).hexdigest()
        source = str(Path(source_path).expanduser()) if source_path else ""
        source_name = Path(source).name if source else run_label

        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scan_snapshots(created_at, source_path, source_name, run_label, note, total_findings, severity_counts, content_hash) VALUES(?,?,?,?,?,?,?,?)",
                (now, source, source_name, run_label, note, len(cleaned), json.dumps(counts), digest),
            )
            snapshot_id = int(cursor.lastrowid)
            for fp, item in cleaned:
                severity = str(item.get("severity") or "unknown").lower()
                if severity not in counts:
                    severity = "unknown"
                tags = item.get("tags") if isinstance(item.get("tags"), list) else []
                refs = item.get("reference") if isinstance(item.get("reference"), list) else []
                extracted = item.get("extracted") if isinstance(item.get("extracted"), list) else []
                host_raw = str(item.get("host") or item.get("matched_at") or "")
                host = normalize_host(host_raw)
                existing = conn.execute("SELECT first_seen FROM findings WHERE fingerprint=?", (fp,)).fetchone()
                first_seen = existing["first_seen"] if existing else str(item.get("timestamp") or now)
                conn.execute(
                    """INSERT INTO findings(
                        fingerprint, template_id, name, severity, protocol, host, matched_at, matcher,
                        tags_json, description, reference_json, extracted_json, first_seen, last_seen, occurrence_count
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        template_id=excluded.template_id, name=excluded.name, severity=excluded.severity,
                        protocol=excluded.protocol, host=excluded.host, matched_at=excluded.matched_at,
                        matcher=excluded.matcher, tags_json=excluded.tags_json, description=excluded.description,
                        reference_json=excluded.reference_json, extracted_json=excluded.extracted_json,
                        last_seen=excluded.last_seen, occurrence_count=findings.occurrence_count+1""",
                    (
                        fp, str(item.get("template_id", "")), str(item.get("name", "")), severity,
                        str(item.get("protocol", "")), host, str(item.get("matched_at", "")),
                        str(item.get("matcher", "")), json.dumps(tags, ensure_ascii=False),
                        str(item.get("description", "")), json.dumps(refs, ensure_ascii=False),
                        json.dumps(extracted, ensure_ascii=False), first_seen, now,
                    ),
                )
                conn.execute("INSERT OR IGNORE INTO snapshot_findings(snapshot_id, fingerprint) VALUES(?,?)", (snapshot_id, fp))
                if host:
                    conn.execute(
                        """INSERT INTO assets(asset_key, host, added_at, updated_at, last_seen)
                        VALUES(?,?,?,?,?) ON CONFLICT(asset_key) DO UPDATE SET
                        host=excluded.host, updated_at=excluded.updated_at, last_seen=excluded.last_seen""",
                        (host, host, now, now, now),
                    )
            return snapshot_id

    @staticmethod
    def _finding_row(row: sqlite3.Row | None):
        if row is None:
            return None
        item = dict(row)
        item["tags"] = _safe_json(item.pop("tags_json", "[]"), [])
        item["reference"] = _safe_json(item.pop("reference_json", "[]"), [])
        item["extracted"] = _safe_json(item.pop("extracted_json", "[]"), [])
        return item

    def list_findings(self, search: str = "", severity: str = "All", status: str = "All", limit: int = 10000) -> list[dict]:
        clauses, values = [], []
        if severity and severity != "All":
            clauses.append("severity=?"); values.append(severity.lower())
        if status and status != "All":
            clauses.append("status=?"); values.append(status)
        if search.strip():
            needle = f"%{search.strip()}%"
            clauses.append("(template_id LIKE ? OR name LIKE ? OR host LIKE ? OR matched_at LIKE ? OR tags_json LIKE ? OR assignee LIKE ?)")
            values.extend([needle] * 6)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM findings{where} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, last_seen DESC LIMIT ?", (*values, max(1, min(int(limit), 100000)))).fetchall()
        return [self._finding_row(row) for row in rows]

    def get_finding(self, fingerprint: str):
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
        return self._finding_row(row)

    def update_finding(self, fingerprint: str, *, status: str | None = None, priority: str | None = None,
                       assignee: str | None = None, due_date: str | None = None, labels: str | None = None,
                       notes: str | None = None, remediation: str | None = None) -> dict:
        updates = {}
        if status is not None:
            if status not in FINDING_STATUSES: raise ValueError("Status temuan tidak valid.")
            updates["status"] = status
        if priority is not None:
            if priority not in FINDING_PRIORITIES: raise ValueError("Priority harus P1, P2, P3, atau P4.")
            updates["priority"] = priority
        for key, value in (("assignee", assignee), ("due_date", due_date), ("labels", labels), ("notes", notes), ("remediation", remediation)):
            if value is not None:
                text = str(value).strip()
                if key in {"notes", "remediation"} and len(text) > 20000: raise ValueError(f"{key} melebihi 20.000 karakter.")
                if key in {"assignee", "due_date", "labels"} and len(text) > 500: raise ValueError(f"{key} terlalu panjang.")
                if key == "due_date" and text:
                    try: date.fromisoformat(text)
                    except ValueError as exc: raise ValueError("Due date harus berformat YYYY-MM-DD.") from exc
                updates[key] = text
        if not updates:
            current = self.get_finding(fingerprint)
            if current is None: raise KeyError("Finding tidak ditemukan.")
            return current
        now = _now()
        with self._connect() as conn:
            current = conn.execute("SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
            if current is None: raise KeyError("Finding tidak ditemukan.")
            assignments = ",".join(f"{key}=?" for key in updates)
            conn.execute(f"UPDATE findings SET {assignments} WHERE fingerprint=?", (*updates.values(), fingerprint))
            for key, value in updates.items():
                old = str(current[key] or "")
                if old != value:
                    action = "status_changed" if key == "status" else f"{key}_updated"
                    conn.execute(
                        "INSERT INTO finding_events(fingerprint,event_at,action,old_value,new_value,details) VALUES(?,?,?,?,?,?)",
                        (fingerprint, now, action, old, value, "Updated in NucLeX Triage"),
                    )
            row = conn.execute("SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
        return self._finding_row(row)

    def add_finding_event(self, fingerprint: str, action: str, details: str = ""):
        if len(details) > 5000: raise ValueError("Catatan event terlalu panjang.")
        with self._connect() as conn:
            exists = conn.execute("SELECT 1 FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
            if not exists: raise KeyError("Finding tidak ditemukan.")
            conn.execute("INSERT INTO finding_events(fingerprint,event_at,action,details) VALUES(?,?,?,?)", (fingerprint, _now(), action[:100], details))

    def finding_events(self, fingerprint: str, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM finding_events WHERE fingerprint=? ORDER BY id DESC LIMIT ?", (fingerprint, max(1, min(limit, 500)))).fetchall()
        return [dict(row) for row in rows]

    def list_scans(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scan_snapshots ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),)).fetchall()
        result = []
        for row in rows:
            item = dict(row); item["severity_counts"] = _safe_json(item.get("severity_counts"), {})
            result.append(item)
        return result

    def portfolio_stats(self) -> dict:
        with self._connect() as conn:
            findings = conn.execute("SELECT COUNT(*) total, SUM(CASE WHEN status='Open' THEN 1 ELSE 0 END) open_count, SUM(CASE WHEN status='Triaged' THEN 1 ELSE 0 END) triaged, SUM(CASE WHEN status='Accepted Risk' THEN 1 ELSE 0 END) accepted, SUM(CASE WHEN status='Fixed' THEN 1 ELSE 0 END) fixed, SUM(CASE WHEN status='False Positive' THEN 1 ELSE 0 END) false_positive, SUM(CASE WHEN severity IN ('critical','high') AND status IN ('Open','Triaged') THEN 1 ELSE 0 END) urgent, SUM(CASE WHEN due_date<>'' AND due_date<date('now','localtime') AND status NOT IN ('Fixed','False Positive') THEN 1 ELSE 0 END) overdue FROM findings").fetchone()
            assets = conn.execute("SELECT COUNT(*) total, SUM(CASE WHEN scope_status='In Scope' THEN 1 ELSE 0 END) in_scope, SUM(CASE WHEN scope_status='Out of Scope' THEN 1 ELSE 0 END) out_scope FROM assets").fetchone()
            scans = conn.execute("SELECT COUNT(*) total FROM scan_snapshots").fetchone()["total"]
        return {
            **{key: int(findings[key] or 0) for key in findings.keys()},
            "assets": int(assets["total"] or 0), "assets_in_scope": int(assets["in_scope"] or 0),
            "assets_out_scope": int(assets["out_scope"] or 0), "scans": int(scans or 0),
        }

    def trend(self, days: int = 30) -> list[dict]:
        days = max(7, min(int(days), 365))
        start = (date.today() - timedelta(days=days - 1)).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT s.* FROM scan_snapshots s JOIN (
                    SELECT substr(created_at,1,10) day, MAX(id) id FROM scan_snapshots
                    WHERE substr(created_at,1,10)>=? GROUP BY substr(created_at,1,10)
                ) x ON s.id=x.id ORDER BY s.created_at""", (start,)
            ).fetchall()
        by_day = {}
        for row in rows:
            item = dict(row); item["severity_counts"] = _safe_json(item.get("severity_counts"), {})
            by_day[item["created_at"][:10]] = item
        output = []
        for offset in range(days):
            day = (date.fromisoformat(start) + timedelta(days=offset)).isoformat()
            item = by_day.get(day)
            counts = item.get("severity_counts", {}) if item else {}
            output.append({"date": day, "total": int(item.get("total_findings", 0)) if item else 0,
                           **{sev: int(counts.get(sev, 0)) for sev in SEVERITY_ORDER},
                           "snapshot_id": item.get("id") if item else None})
        return output

    def export_triage_csv(self, path: str | Path):
        rows = self.list_findings(limit=100000)
        fields = ["severity", "status", "priority", "template_id", "name", "host", "matched_at", "assignee", "due_date", "labels", "first_seen", "last_seen", "occurrence_count", "notes", "remediation"]
        with Path(path).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for item in rows:
                writer.writerow({key: _csv_safe(item.get(key, "")) for key in fields})

    def export_executive_html(self, path: str | Path):
        stats = self.portfolio_stats(); scans = self.list_scans(20); trend = self.trend(30)
        findings = self.list_findings(limit=500)
        rows = []
        for item in findings:
            rows.append("<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in (
                item.get("severity"), item.get("status"), item.get("priority"), item.get("template_id"),
                item.get("name"), item.get("host"), item.get("assignee"), item.get("last_seen"))) + "</tr>")
        stat_cards = "".join(f"<section><b>{stats[key]}</b><span>{html.escape(label)}</span></section>" for key, label in (
            ("total", "Tracked findings"), ("open_count", "Open"), ("urgent", "Open High/Critical"),
            ("fixed", "Fixed"), ("assets", "Assets"), ("scans", "Report snapshots")))
        trend_rows = "".join(f"<tr><td>{html.escape(row['date'])}</td><td>{row['total']}</td><td>{row['critical']}</td><td>{row['high']}</td><td>{row['medium']}</td></tr>" for row in trend if row["snapshot_id"])
        scan_rows = "".join(f"<tr><td>{html.escape(row['created_at'])}</td><td>{html.escape(row['run_label'])}</td><td>{row['total_findings']}</td><td>{html.escape(row['source_name'])}</td></tr>" for row in scans)
        document = f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>NucLeX Executive Security Report</title><style>
        body{{font:14px Arial,sans-serif;margin:32px;color:#152238;background:#f5f7fb}}h1{{margin-bottom:4px}}.muted{{color:#64748b}}.cards{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:22px 0}}section{{background:white;border:1px solid #dbe2ea;border-radius:10px;padding:16px}}section b{{display:block;font-size:27px}}section span{{color:#64748b;font-size:12px}}table{{border-collapse:collapse;width:100%;background:white;margin:10px 0 24px}}td,th{{padding:8px;border-bottom:1px solid #e2e8f0;text-align:left;font-size:12px;overflow-wrap:anywhere}}th{{background:#eaf0f7}}@media print{{body{{margin:12mm;background:white}}}}</style></head><body>
        <h1>NucLeX Executive Security Report</h1><div class='muted'>Generated {_now()} · Local report inventory</div><div class='cards'>{stat_cards}</div>
        <h2>Scan trend · latest daily snapshot</h2><table><tr><th>Date</th><th>Total</th><th>Critical</th><th>High</th><th>Medium</th></tr>{trend_rows}</table>
        <h2>Recent report snapshots</h2><table><tr><th>Created</th><th>Label</th><th>Findings</th><th>Source</th></tr>{scan_rows}</table>
        <h2>Tracked findings · latest 500</h2><table><tr><th>Severity</th><th>Status</th><th>Priority</th><th>Template</th><th>Name</th><th>Host</th><th>Assignee</th><th>Last seen</th></tr>{''.join(rows)}</table>
        <p class='muted'>Generated from locally imported Nuclei finding metadata. Findings are scanner output and have not been independently verified. Raw request/response and credentials are not included.</p></body></html>"""
        Path(path).write_text(document, encoding="utf-8")

    def backup(self, destination: str | Path):
        dest = Path(destination).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as source:
            target = sqlite3.connect(dest)
            try:
                source.backup(target)
            finally:
                target.close()
        return dest

    def restore_backup(self, source_path: str | Path):
        source_file = Path(source_path).expanduser()
        if not source_file.is_file():
            raise FileNotFoundError("File backup database tidak ditemukan.")
        if source_file.resolve() == self.path.resolve():
            raise ValueError("Pilih file backup yang berbeda dari database aktif.")
        source = sqlite3.connect(source_file)
        target = sqlite3.connect(self.path)
        try:
            integrity = source.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise ValueError("Backup database gagal pemeriksaan integritas SQLite.")
            tables = {row[0] for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required = {"scan_snapshots", "findings", "snapshot_findings", "finding_events", "assets", "scope_entries", "scan_plans"}
            if not required.issubset(tables):
                raise ValueError("File tidak dikenali sebagai database NucLeX Ultimate yang lengkap.")
            source.backup(target)
            target.commit()
        finally:
            source.close()
            target.close()
        return self.path

    def list_assets(self, search: str = "") -> list[dict]:
        with self._connect() as conn:
            if search.strip():
                needle = f"%{search.strip()}%"
                rows = conn.execute("SELECT * FROM assets WHERE host LIKE ? OR owner LIKE ? OR environment LIKE ? ORDER BY last_seen DESC", (needle, needle, needle)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM assets ORDER BY last_seen DESC").fetchall()
        return [dict(row) for row in rows]

    def upsert_asset(self, host: str, owner: str = "", environment: str = "Unknown", scope_status: str = "Unknown", notes: str = ""):
        key = normalize_host(host)
        if not key or not (_valid_domain(key) or self._is_ip(key)):
            raise ValueError("Host aset harus berupa hostname atau IP yang valid (tanpa wildcard).")
        if scope_status not in ASSET_SCOPE_STATUSES:
            raise ValueError("Scope status aset tidak valid.")
        if len(notes) > 10000 or len(owner) > 200 or len(environment) > 100:
            raise ValueError("Metadata aset melebihi batas panjang.")
        now = _now()
        with self._connect() as conn:
            conn.execute("""INSERT INTO assets(asset_key,host,owner,environment,scope_status,notes,added_at,updated_at,last_seen)
                VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_key) DO UPDATE SET host=excluded.host,owner=excluded.owner,
                environment=excluded.environment,scope_status=excluded.scope_status,notes=excluded.notes,updated_at=excluded.updated_at""",
                (key, key, owner.strip(), environment.strip() or "Unknown", scope_status, notes, now, now, now))
        return key

    @staticmethod
    def _is_ip(value: str) -> bool:
        try: ipaddress.ip_address(value); return True
        except ValueError: return False

    def delete_asset(self, host: str):
        with self._connect() as conn:
            conn.execute("DELETE FROM assets WHERE asset_key=?", (normalize_host(host),))

    def add_scope_entry(self, value: str, entry_type: str, description: str = "") -> int:
        raw = value.strip()
        if entry_type not in SCOPE_TYPES:
            raise ValueError("Jenis scope tidak valid.")
        if not raw or len(raw) > 253 or any(ch.isspace() for ch in raw) or "*" in raw or "/" in raw and entry_type != "CIDR":
            raise ValueError("Scope entry kosong atau formatnya tidak valid.")
        if entry_type == "CIDR":
            try: canonical = str(ipaddress.ip_network(raw, strict=False))
            except ValueError as exc: raise ValueError("CIDR tidak valid.") from exc
        else:
            canonical = normalize_host(raw)
            if not _valid_domain(canonical) and not self._is_ip(canonical):
                raise ValueError("Masukkan domain/hostname valid tanpa wildcard.")
            if entry_type == "Domain" and self._is_ip(canonical):
                raise ValueError("Untuk alamat IP gunakan jenis Hostname atau CIDR.")
        if len(description) > 1000: raise ValueError("Deskripsi scope terlalu panjang.")
        with self._connect() as conn:
            try:
                cursor = conn.execute("INSERT INTO scope_entries(value,entry_type,description,enabled,created_at) VALUES(?,?,?,1,?)", (canonical, entry_type, description.strip(), _now()))
            except sqlite3.IntegrityError as exc:
                raise ValueError("Scope entry sudah terdaftar.") from exc
            return int(cursor.lastrowid)

    def list_scope_entries(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scope_entries ORDER BY entry_type,value").fetchall()
        return [dict(row) for row in rows]

    def delete_scope_entry(self, entry_id: int):
        with self._connect() as conn:
            conn.execute("DELETE FROM scope_entries WHERE id=?", (int(entry_id),))

    def target_in_scope(self, target: str) -> bool:
        host = normalize_host(target)
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        for entry in self.list_scope_entries():
            if not entry["enabled"]: continue
            value, kind = entry["value"], entry["entry_type"]
            if kind == "CIDR":
                if address is not None:
                    try:
                        if address in ipaddress.ip_network(value, strict=False): return True
                    except ValueError:
                        pass
            elif kind == "Hostname" and host == value:
                return True
            elif kind == "Domain" and (host == value or host.endswith("." + value)):
                return True
        return False

    def validate_scope(self, targets: Iterable[str]) -> tuple[list[str], list[str]]:
        allowed, denied = [], []
        for target in targets:
            (allowed if self.target_in_scope(target) else denied).append(str(target))
        return allowed, denied

    def save_plan(self, name: str, target_mode: str, target_value: str, profile: str,
                  severity: str = "Profile default", rate_limit: int = 5, concurrency: int = 5, note: str = "") -> int:
        name = name.strip(); target_value = target_value.strip()
        if not name or len(name) > 100: raise ValueError("Nama plan wajib diisi (maksimal 100 karakter).")
        if target_mode not in ("Single URL / Host", "Target List File"): raise ValueError("Target mode plan tidak didukung.")
        if not target_value or len(target_value) > 4096: raise ValueError("Target plan wajib diisi.")
        rate_limit = int(rate_limit); concurrency = int(concurrency)
        if not (1 <= rate_limit <= 100000) or not (1 <= concurrency <= 10000): raise ValueError("Rate limit atau concurrency di luar batas.")
        if len(note) > 2000: raise ValueError("Catatan plan terlalu panjang.")
        now = _now()
        with self._connect() as conn:
            conn.execute("""INSERT INTO scan_plans(name,target_mode,target_value,profile,severity,rate_limit,concurrency,note,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET target_mode=excluded.target_mode,target_value=excluded.target_value,
                profile=excluded.profile,severity=excluded.severity,rate_limit=excluded.rate_limit,concurrency=excluded.concurrency,note=excluded.note,updated_at=excluded.updated_at""",
                (name, target_mode, target_value, profile, severity, rate_limit, concurrency, note, now, now))
            row = conn.execute("SELECT id FROM scan_plans WHERE name=?", (name,)).fetchone()
        return int(row["id"])

    def list_plans(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM scan_plans ORDER BY name").fetchall()
        return [dict(row) for row in rows]

    def get_plan(self, plan_id: int):
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scan_plans WHERE id=?", (int(plan_id),)).fetchone()
        return dict(row) if row else None

    def delete_plan(self, plan_id: int):
        with self._connect() as conn:
            conn.execute("DELETE FROM scan_plans WHERE id=?", (int(plan_id),))
