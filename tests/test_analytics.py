import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nuclex_analytics import (
    compare_finding_sets, export_findings, normalize_finding,
    read_findings_file, write_findings_csv,
)


class AnalyticsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_normalize_nuclei_json(self):
        item = normalize_finding({
            "template-id": "test-exposure", "type": "http", "host": "example.test",
            "matched-at": "https://example.test/.env",
            "info": {"name": "Exposed Env", "severity": "high", "tags": ["exposure", "config"]},
        })
        self.assertEqual(item["template_id"], "test-exposure")
        self.assertEqual(item["severity"], "high")
        self.assertEqual(item["name"], "Exposed Env")
        self.assertIn("exposure", item["tags"])

    def test_read_jsonl_and_deduplicate(self):
        path = self.root / "findings.jsonl"
        record = {"template-id": "sample", "type": "http", "host": "example.test", "matched-at": "https://example.test/a", "info": {"name": "Sample", "severity": "medium"}}
        path.write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n", encoding="utf-8")
        findings = read_findings_file(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")

    def test_read_sarif(self):
        path = self.root / "report.sarif"
        data = {"runs": [{"tool": {"driver": {"rules": [{"id": "r1", "name": "Rule one"}]}}, "results": [{"ruleId": "r1", "level": "warning", "message": {"text": "Check"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://example.test"}}}]}]}]}
        path.write_text(json.dumps(data), encoding="utf-8")
        findings = read_findings_file(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["template_id"], "r1")
        self.assertEqual(findings[0]["severity"], "medium")

    def test_read_text_best_effort(self):
        path = self.root / "result.txt"
        path.write_text("[sample-id] [http] [critical] https://example.test/path\nnoise\n", encoding="utf-8")
        findings = read_findings_file(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_compare_new_resolved_unchanged(self):
        baseline = [
            normalize_finding({"template-id": "same", "host": "a.test", "matched-at": "https://a.test"}),
            normalize_finding({"template-id": "gone", "host": "b.test", "matched-at": "https://b.test"}),
        ]
        current = [
            normalize_finding({"template-id": "same", "host": "a.test", "matched-at": "https://a.test"}),
            normalize_finding({"template-id": "new", "host": "c.test", "matched-at": "https://c.test"}),
        ]
        diff = compare_finding_sets(baseline, current)
        self.assertEqual(len(diff["new"]), 1)
        self.assertEqual(len(diff["resolved"]), 1)
        self.assertEqual(len(diff["unchanged"]), 1)

    def test_html_export_escapes_untrusted_fields(self):
        path = self.root / "report.html"
        item = normalize_finding({"template-id": "x", "matched-at": "https://x.test", "host": "<script>alert(1)</script>", "info": {"name": "<script>bad</script>", "severity": "low"}})
        export_findings(path, [item], "HTML report")
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("<script>bad</script>", text)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", text)

    def test_csv_export(self):
        path = self.root / "report.csv"
        item = normalize_finding({"template-id": "x", "host": "x.test", "matched-at": "https://x.test", "info": {"severity": "info", "tags": ["one", "two"]}})
        write_findings_csv(path, [item])
        self.assertIn("template_id", path.read_text(encoding="utf-8"))
        self.assertIn("one; two", path.read_text(encoding="utf-8"))

    def test_csv_export_neutralizes_formula_cells(self):
        path = self.root / "formula.csv"
        item = normalize_finding({"template-id": "formula", "host": "=HYPERLINK('http://bad')", "matched-at": "https://safe.test"})
        write_findings_csv(path, [item])
        self.assertIn("'=HYPERLINK", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
