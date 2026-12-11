import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import security_guard as sg


class ScopeTests(unittest.TestCase):
    def test_origin_normalizes_default_ports(self):
        self.assertEqual(sg.origin_of("https://EXAMPLE.com:443/a"), "https://example.com")
        self.assertEqual(sg.origin_of("http://localhost:8000"), "http://localhost:8000")

    def test_target_requires_exact_origin(self):
        allowed = {"https://example.com"}
        self.assertEqual(sg.validate_target("https://example.com/path?q=1", allowed), "https://example.com/path?q=1")
        with self.assertRaises(sg.GuardError):
            sg.validate_target("https://example.com.evil.test/", allowed)

    def test_rejects_credentials_and_non_http(self):
        with self.assertRaises(sg.GuardError):
            sg.origin_of("https://user:password@example.com/")
        with self.assertRaises(sg.GuardError):
            sg.origin_of("file:///etc/passwd")

    def test_scope_entries_must_be_origins(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "scope.json"
            p.write_text(json.dumps({"authorized_origins": ["https://example.com/path"]}))
            with self.assertRaises(sg.GuardError):
                sg.load_scope(p)


class DataLeakTests(unittest.TestCase):
    def test_detects_credential_but_does_not_store_value(self):
        exposed = "password = 'super-secret-value-123'"
        findings = sg.data_leak_checks(exposed)
        self.assertTrue(any("hard-coded credential" in f["title"].lower() for f in findings))
        self.assertNotIn("super-secret-value-123", json.dumps(findings))

    def test_ignores_common_placeholder(self):
        self.assertEqual(sg.data_leak_checks("api_key=your_api_key"), [])

    def test_detects_private_key_marker_without_key_material(self):
        findings = sg.data_leak_checks("-----BEGIN PRIVATE KEY-----\\nPRIVATE-DATA-HERE")
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertNotIn("PRIVATE-DATA-HERE", json.dumps(findings))


class SqlSignalTests(unittest.TestCase):
    def test_quote_probe_detects_new_database_error(self):
        seen = []
        def fake_fetch(url):
            seen.append(url)
            return 200, {}, "You have an error in your SQL syntax", url
        with patch.object(sg, "fetch", side_effect=fake_fetch), patch.object(sg.time, "sleep"):
            findings = sg.sqli_checks("https://example.com/search?q=blue", "normal page")
        self.assertEqual(len(seen), 1)
        self.assertIn("q=blue%27", seen[0])
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("Possible SQL error", findings[0]["title"])

    def test_no_query_params_skips_probe(self):
        findings = sg.sqli_checks("https://example.com/", "page")
        self.assertIn("skipped", findings[0]["title"].lower())


class InteractiveMenuTests(unittest.TestCase):
    def test_no_command_opens_menu_and_zero_exits(self):
        with patch("builtins.input", side_effect=["0"]), patch.object(sg, "clear_screen") as clear:
            with contextlib.redirect_stdout(io.StringIO()):
                result = sg.main([])
        self.assertEqual(result, 0)
        self.assertEqual(clear.call_count, 2)  # before menu, then after selecting Exit

    def test_scope_wizard_saves_only_after_permission_acknowledgement(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "scope.json"
            with patch("builtins.input", side_effect=["https://example.org, http://localhost:8000", "yes"]):
                with contextlib.redirect_stdout(io.StringIO()):
                    allowed = sg.configure_scope_interactive(path)
            self.assertEqual(allowed, {"https://example.org", "http://localhost:8000"})
            self.assertEqual(sg.load_scope(path), allowed)

    def test_scope_wizard_rejects_paths(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "scope.json"
            with patch("builtins.input", side_effect=["https://example.org/admin"]):
                with self.assertRaises(sg.GuardError):
                    sg.configure_scope_interactive(path)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
