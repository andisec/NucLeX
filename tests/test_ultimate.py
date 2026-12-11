import csv
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nuclex_ultimate import NucLeXStore, normalize_host


class UltimateStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = NucLeXStore(self.root / "ultimate.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def finding(template="sample-template", host="app.example.test", severity="high", matched=None):
        return {
            "template_id": template,
            "name": f"Finding {template}",
            "severity": severity,
            "protocol": "http",
            "host": host,
            "matched_at": matched or f"https://{host}/test",
            "matcher": "word-match",
            "tags": ["misconfig", "test"],
            "description": "Test finding",
            "reference": ["https://docs.example.test"],
            "extracted": [],
            "timestamp": "",
        }

    def test_normalize_host(self):
        self.assertEqual(normalize_host("https://WWW.Example.Test:443/path"), "www.example.test")
        self.assertEqual(normalize_host("192.0.2.10:8080"), "192.0.2.10")
        self.assertEqual(normalize_host("[2001:db8::1]:8443"), "2001:db8::1")

    def test_snapshot_ingest_deduplicates_and_tracks_assets(self):
        fid = self.store.record_snapshot([self.finding(), self.finding()], "/tmp/report.jsonl", "Scan — Quick")
        self.assertGreater(fid, 0)
        rows = self.store.list_findings()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["occurrence_count"], 1)
        self.assertEqual(rows[0]["status"], "Open")
        assets = self.store.list_assets()
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["host"], "app.example.test")

    def test_repeated_snapshot_preserves_triage_and_increments_occurrence(self):
        finding = self.finding()
        self.store.record_snapshot([finding], "one.jsonl", "Scan One")
        fp = self.store.list_findings()[0]["fingerprint"]
        self.store.update_finding(fp, status="Triaged", priority="P1", assignee="analyst", notes="Investigating")
        self.store.record_snapshot([finding], "two.jsonl", "Scan Two")
        saved = self.store.get_finding(fp)
        self.assertEqual(saved["status"], "Triaged")
        self.assertEqual(saved["priority"], "P1")
        self.assertEqual(saved["assignee"], "analyst")
        self.assertEqual(saved["notes"], "Investigating")
        self.assertEqual(saved["occurrence_count"], 2)
        self.assertGreaterEqual(len(self.store.finding_events(fp)), 3)

    def test_update_validation(self):
        self.store.record_snapshot([self.finding()])
        fp = self.store.list_findings()[0]["fingerprint"]
        with self.assertRaises(ValueError):
            self.store.update_finding(fp, status="Maybe")
        with self.assertRaises(ValueError):
            self.store.update_finding(fp, priority="P9")
        with self.assertRaises(ValueError):
            self.store.update_finding(fp, due_date="tomorrow")

    def test_search_filters(self):
        self.store.record_snapshot([self.finding("one", severity="high"), self.finding("two", severity="low", host="other.example.test")])
        self.assertEqual(len(self.store.list_findings(severity="high")), 1)
        self.assertEqual(len(self.store.list_findings(search="other.example")), 1)
        self.assertEqual(len(self.store.list_findings(status="Open")), 2)

    def test_scope_domain_hostname_and_cidr(self):
        self.store.add_scope_entry("example.test", "Domain", "main domain")
        self.store.add_scope_entry("api.other.test", "Hostname")
        self.store.add_scope_entry("192.0.2.0/24", "CIDR")
        self.assertTrue(self.store.target_in_scope("https://www.example.test/path"))
        self.assertTrue(self.store.target_in_scope("api.other.test:443"))
        self.assertTrue(self.store.target_in_scope("192.0.2.77"))
        self.assertFalse(self.store.target_in_scope("notexample.test"))
        self.assertFalse(self.store.target_in_scope("198.51.100.5"))
        allowed, denied = self.store.validate_scope(["a.example.test", "outside.test"])
        self.assertEqual(allowed, ["a.example.test"])
        self.assertEqual(denied, ["outside.test"])

    def test_scope_validation_rejects_wildcards_and_duplicates(self):
        with self.assertRaises(ValueError):
            self.store.add_scope_entry("*.example.test", "Domain")
        self.store.add_scope_entry("example.test", "Domain")
        with self.assertRaises(ValueError):
            self.store.add_scope_entry("example.test", "Domain")

    def test_asset_upsert_and_delete(self):
        key = self.store.upsert_asset("https://api.example.test:443/a", "team", "staging", "In Scope", "owned system")
        asset = self.store.list_assets()[0]
        self.assertEqual(key, "api.example.test")
        self.assertEqual(asset["owner"], "team")
        self.store.delete_asset(key)
        self.assertEqual(self.store.list_assets(), [])

    def test_scan_plan_save_update_load_delete(self):
        plan_id = self.store.save_plan("Daily Web", "Single URL / Host", "https://app.example.test", "Quick Scan", "high,critical", 3, 4, "approved test")
        self.assertGreater(plan_id, 0)
        self.assertEqual(len(self.store.list_plans()), 1)
        self.store.save_plan("Daily Web", "Single URL / Host", "https://app.example.test", "CVE Templates", "critical", 2, 2, "updated")
        plan = self.store.get_plan(plan_id)
        self.assertEqual(plan["profile"], "CVE Templates")
        self.store.delete_plan(plan_id)
        self.assertEqual(self.store.list_plans(), [])

    def test_portfolio_stats_and_trend(self):
        self.store.record_snapshot([self.finding("critical", severity="critical"), self.finding("low", severity="low", host="low.example.test")], "report.jsonl")
        fp = self.store.list_findings(severity="critical")[0]["fingerprint"]
        self.store.update_finding(fp, status="Fixed")
        stats = self.store.portfolio_stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["fixed"], 1)
        self.assertEqual(stats["assets"], 2)
        self.assertEqual(stats["scans"], 1)
        trend = self.store.trend(7)
        self.assertEqual(len(trend), 7)
        self.assertEqual(sum(1 for row in trend if row["snapshot_id"]), 1)

    def test_export_csv_neutralizes_formula(self):
        self.store.record_snapshot([self.finding(host="=HYPERLINK('bad')")])
        path = self.root / "triage.csv"
        self.store.export_triage_csv(path)
        text = path.read_text(encoding="utf-8")
        self.assertIn("'=hyperlink", text.casefold())

    def test_executive_html_escapes_untrusted_fields(self):
        item = self.finding(host="<script>alert(1)</script>")
        item["name"] = "<script>bad</script>"
        self.store.record_snapshot([item], "report.jsonl")
        path = self.root / "executive.html"
        self.store.export_executive_html(path)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("<script>bad</script>", text)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", text)

    def test_sqlite_backup_is_readable(self):
        self.store.record_snapshot([self.finding()])
        path = self.root / "backup.sqlite3"
        self.store.backup(path)
        with sqlite3.connect(path) as conn:
            count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        self.assertEqual(count, 1)

    def test_restore_backup_replaces_destination_database(self):
        self.store.record_snapshot([self.finding("from-backup")])
        backup = self.root / "backup.sqlite3"
        self.store.backup(backup)
        destination = NucLeXStore(self.root / "restored.sqlite3")
        destination.record_snapshot([self.finding("temporary")])
        destination.restore_backup(backup)
        rows = destination.list_findings()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["template_id"], "from-backup")

    def test_restore_rejects_unrelated_sqlite_database(self):
        bad = self.root / "not-nuclex.sqlite3"
        with sqlite3.connect(bad) as conn:
            conn.execute("CREATE TABLE unrelated(id INTEGER)")
        with self.assertRaises(ValueError):
            self.store.restore_backup(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
