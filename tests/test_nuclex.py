import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nuclex import NucLeXApp, parse_help_flags


class NucLeXParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.help_text = (ROOT / "docs" / "nuclei-help-reference.txt").read_text(encoding="utf-8")
        cls.flags = parse_help_flags(cls.help_text)

    def test_reference_flag_catalog_count(self):
        self.assertEqual(len(self.flags), 197)

    def test_alias_count_from_reference(self):
        aliases = {alias for flag in self.flags for alias in flag.aliases}
        self.assertEqual(len(aliases), 356)

    def test_aliases_are_extracted(self):
        lookup = {flag.primary: flag for flag in self.flags}
        self.assertIn("-target", lookup)
        self.assertIn("-u", lookup["-target"].aliases)
        self.assertEqual(lookup["-target"].argument, "string[]")

    def test_value_types_are_detected(self):
        lookup = {flag.primary: flag for flag in self.flags}
        self.assertEqual(lookup["-rate-limit"].argument, "int")
        self.assertEqual(lookup["-max-time"].argument, "value")
        self.assertFalse(lookup["-version"].takes_value)

    def test_category_is_kept(self):
        lookup = {flag.primary: flag for flag in self.flags}
        self.assertEqual(lookup["-uncover"].category, "UNCOVER")
        self.assertEqual(lookup["-pdf-export"].category, "OUTPUT")

    def test_host_validation(self):
        self.assertTrue(NucLeXApp._validate_host("https://example.com"))
        self.assertTrue(NucLeXApp._validate_host("192.0.2.10"))
        self.assertTrue(NucLeXApp._validate_host("https://example.com:8443/path"))
        self.assertFalse(NucLeXApp._validate_host("-bad.example"))
        self.assertFalse(NucLeXApp._validate_host("https://bad host"))
        self.assertFalse(NucLeXApp._validate_host("ftp://example.com"))

    def test_sensitive_command_values_are_redacted(self):
        args = [
            "/usr/bin/nuclei", "-interactsh-token", "token-value",
            "-header", "Authorization: Bearer secret",
            "-proxy", "http://user:password@127.0.0.1:8080",
            "-secret-file", "/home/user/private.yaml",
        ]
        rendered = NucLeXApp._command_for_display(args)
        for secret in ("token-value", "Bearer secret", "user:password", "/home/user/private.yaml"):
            self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_dast_server_bind_loopback_detection(self):
        self.assertTrue(NucLeXApp._is_loopback_bind("127.0.0.1:9055"))
        self.assertTrue(NucLeXApp._is_loopback_bind("localhost:9055"))
        self.assertTrue(NucLeXApp._is_loopback_bind("[::1]:9055"))
        self.assertFalse(NucLeXApp._is_loopback_bind("0.0.0.0:9055"))
        self.assertFalse(NucLeXApp._is_loopback_bind("192.0.2.10:9055"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
