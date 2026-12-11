#!/usr/bin/env python3
"""Offline report analytics for NucLeX. This module does not execute scans."""
from __future__ import annotations

import csv
import html
import json
import re
from datetime import datetime
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
SEVERITY_COLORS = {
    "critical": "#ef4444", "high": "#f97316", "medium": "#eab308",
    "low": "#3b82f6", "info": "#22c55e", "unknown": "#94a3b8",
}
EXPORT_FIELDS = [
    "severity", "template_id", "name", "protocol", "host", "matched_at",
    "matcher", "timestamp", "tags", "description", "extracted", "reference",
]


def normalize_finding(raw: dict) -> dict:
    """Normalize Nuclei JSON or SARIF-like finding metadata to a safe schema."""
    if not isinstance(raw, dict):
        raw = {}
    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    template_id = str(
        raw.get("template-id") or raw.get("templateID") or raw.get("templateId")
        or raw.get("ruleId") or raw.get("id") or "unknown"
    )
    matched = str(raw.get("matched-at") or raw.get("matched_at") or raw.get("url") or raw.get("uri") or "")
    host = str(raw.get("host") or raw.get("ip") or matched or "")
    severity = str(info.get("severity") or raw.get("severity") or "unknown").lower()
    if severity not in SEVERITY_ORDER:
        severity = {"error": "high", "warning": "medium", "note": "info", "none": "unknown"}.get(severity, "unknown")
    tags = info.get("tags") or raw.get("tags") or []
    if isinstance(tags, str):
        tags = [part.strip() for part in tags.split(",") if part.strip()]
    if not isinstance(tags, (list, tuple)):
        tags = []
    extracted = raw.get("extracted-results") or raw.get("extractedResults") or []
    if isinstance(extracted, str):
        extracted = [extracted]
    if not isinstance(extracted, (list, tuple)):
        extracted = []
    message = raw.get("message") if isinstance(raw.get("message"), dict) else {}
    name = str(info.get("name") or raw.get("name") or message.get("text") or template_id)
    description = str(info.get("description") or raw.get("description") or "")
    reference = info.get("reference") or raw.get("reference") or []
    if isinstance(reference, str):
        reference = [reference]
    if not isinstance(reference, (list, tuple)):
        reference = []
    return {
        "template_id": template_id,
        "name": name,
        "severity": severity,
        "protocol": str(raw.get("type") or raw.get("protocol") or ""),
        "host": host,
        "matched_at": matched,
        "matcher": str(raw.get("matcher-name") or raw.get("matcher_name") or raw.get("matcher") or ""),
        "timestamp": str(raw.get("timestamp") or raw.get("event-time") or raw.get("time") or ""),
        "tags": [str(item) for item in tags],
        "description": description,
        "reference": [str(item) for item in reference],
        "extracted": [str(item) for item in extracted],
    }


def finding_fingerprint(item: dict) -> str:
    parts = [str(item.get(key, "")).strip().lower() for key in ("template_id", "matched_at", "host", "matcher")]
    if not any(parts):
        parts = [str(item.get("name", "")).strip().lower(), str(item.get("severity", "")).strip().lower()]
    return "|".join(parts)


def _sarif_findings(data: dict) -> list[dict]:
    findings: list[dict] = []
    runs = data.get("runs", []) if isinstance(data.get("runs"), list) else []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool", {}) if isinstance(run.get("tool"), dict) else {}
        driver = tool.get("driver", {}) if isinstance(tool.get("driver"), dict) else {}
        rules = {}
        for rule in driver.get("rules", []) if isinstance(driver.get("rules"), list) else []:
            if isinstance(rule, dict):
                rules[str(rule.get("id", ""))] = rule
        for result in run.get("results", []) if isinstance(run.get("results"), list) else []:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId", "unknown"))
            rule = rules.get(rule_id, {})
            message = result.get("message", {}) if isinstance(result.get("message"), dict) else {}
            locations = result.get("locations", [])
            uri = ""
            if locations and isinstance(locations[0], dict):
                physical = locations[0].get("physicalLocation", {})
                artifact = physical.get("artifactLocation", {}) if isinstance(physical, dict) else {}
                uri = str(artifact.get("uri", "")) if isinstance(artifact, dict) else ""
            props = result.get("properties", {}) if isinstance(result.get("properties"), dict) else {}
            findings.append(normalize_finding({
                "ruleId": rule_id,
                "name": message.get("text") or rule.get("name") or rule_id,
                "severity": props.get("severity") or result.get("level", "none"),
                "matched-at": uri,
                "host": uri,
                "message": message,
            }))
    return findings


def read_findings_file(path: str | Path) -> list[dict]:
    """Read Nuclei JSONL/JSON, SARIF, or best-effort plain-text output (max 100 MB)."""
    source = Path(path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"File laporan tidak ditemukan: {source}")
    if source.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("File terlalu besar untuk dianalisis (maksimum 100 MB).")
    suffix = source.suffix.lower()
    findings: list[dict] = []
    if suffix in {".jsonl", ".ndjson"}:
        with source.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, line in enumerate(handle, 1):
                if line_no > 1_000_000:
                    raise ValueError("Jumlah baris melebihi batas 1.000.000.")
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict) and ("template-id" in value or "templateID" in value or "templateId" in value):
                    findings.append(normalize_finding(value))
    elif suffix in {".json", ".sarif"}:
        value = json.loads(source.read_text(encoding="utf-8", errors="replace"))
        if isinstance(value, list):
            findings = [normalize_finding(item) for item in value if isinstance(item, dict)]
        elif isinstance(value, dict) and isinstance(value.get("runs"), list):
            findings = _sarif_findings(value)
        elif isinstance(value, dict):
            rows = value.get("results") or value.get("findings") or value.get("items")
            if isinstance(rows, list):
                findings = [normalize_finding(item) for item in rows if isinstance(item, dict)]
            elif any(key in value for key in ("template-id", "templateID", "templateId", "ruleId")):
                findings = [normalize_finding(value)]
    elif suffix in {".txt", ".log"}:
        pattern = re.compile(r"\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[(critical|high|medium|low|info|unknown)\]\s+(.+)", re.I)
        for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
            match = pattern.search(line)
            if match:
                findings.append(normalize_finding({
                    "template-id": match.group(1), "type": match.group(2),
                    "severity": match.group(3), "matched-at": match.group(4).strip(),
                }))
    else:
        raise ValueError("Format belum didukung. Gunakan JSONL, JSON, SARIF, atau TXT.")
    unique: dict[str, dict] = {}
    for item in findings:
        unique.setdefault(finding_fingerprint(item), item)
    return list(unique.values())


def compare_finding_sets(old_items: list[dict], new_items: list[dict]) -> dict:
    old_map = {finding_fingerprint(item): item for item in old_items}
    new_map = {finding_fingerprint(item): item for item in new_items}
    return {
        "new": [new_map[key] for key in new_map.keys() - old_map.keys()],
        "resolved": [old_map[key] for key in old_map.keys() - new_map.keys()],
        "unchanged": [new_map[key] for key in new_map.keys() & old_map.keys()],
    }


def _safe_csv_cell(value) -> str:
    if isinstance(value, (list, tuple)):
        value = "; ".join(str(item) for item in value)
    text = str(value if value is not None else "")
    # Prevent spreadsheet formula execution when analysts open untrusted scan data.
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def write_findings_csv(path: Path, findings: list[dict]) -> None:
    fieldnames = (["change"] if any("change" in item for item in findings) else []) + EXPORT_FIELDS
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for item in findings:
            row = {key: _safe_csv_cell(item.get(key, "")) for key in fieldnames}
            writer.writerow(row)


def export_findings(path: Path, findings: list[dict], fmt: str) -> None:
    """Export normalized metadata only; never export raw requests/responses."""
    safe_rows = [{key: item.get(key, [] if key in {"tags", "extracted", "reference"} else "") for key in EXPORT_FIELDS} for item in findings]
    if fmt == "JSON findings":
        path.write_text(json.dumps({"generated_at": datetime.now().isoformat(timespec="seconds"), "count": len(safe_rows), "findings": safe_rows}, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "CSV findings":
        write_findings_csv(path, safe_rows)
    else:
        counts = {severity: sum(1 for item in safe_rows if item.get("severity") == severity) for severity in SEVERITY_ORDER}
        rows = []
        for item in safe_rows:
            cells = [item.get("severity", ""), item.get("template_id", ""), item.get("name", ""), item.get("host", ""), item.get("matched_at", "")]
            rows.append("<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells) + "</tr>")
        cards = "".join(f"<div class='stat'><b>{counts[severity]}</b><span>{html.escape(severity.upper())}</span></div>" for severity in SEVERITY_ORDER)
        css = "body{font-family:Arial,sans-serif;margin:32px;color:#172033;background:#f5f7fb}h1{margin-bottom:4px}.muted{color:#64748b}.stats{display:grid;grid-template-columns:repeat(6,minmax(90px,1fr));gap:10px;margin:24px 0}.stat{background:white;border:1px solid #dbe2ea;border-radius:10px;padding:14px}.stat b{display:block;font-size:25px}.stat span{font-size:11px;color:#64748b}table{border-collapse:collapse;width:100%;background:white}th,td{padding:9px;border-bottom:1px solid #e2e8f0;text-align:left;font-size:12px;overflow-wrap:anywhere}th{background:#eaf0f7}@media print{body{background:white;margin:12mm}.stats{grid-template-columns:repeat(6,1fr)}}"
        generated = html.escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        document = (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>NucLeX Findings Report</title><style>" + css + "</style></head><body>"
            "<h1>NucLeX Findings Report</h1><div class='muted'>Generated " + generated + f" · {len(safe_rows)} unique findings</div>"
            "<section class='stats'>" + cards + "</section><h2>Findings</h2>"
            "<table><thead><tr><th>Severity</th><th>Template ID</th><th>Name</th><th>Host</th><th>Matched At</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table><p class='muted'>Normalized finding metadata only. Raw HTTP request/response and credential values are excluded.</p></body></html>"
        )
        path.write_text(document, encoding="utf-8")
