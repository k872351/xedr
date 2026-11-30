"""SEC-05: report path / id safety acceptance."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import paths


class PathsSecurityTests(unittest.TestCase):
    def test_safe_report_id_rejects_traversal(self):
        for bad in (
            "../etc/passwd",
            "..\\windows\\system32",
            "a/b",
            "a\\b",
            "x:y",
            "has*star",
            "has?q",
            "",
            ".",
            "..",
            "a" * 241,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    paths.safe_report_id(bad)

    def test_safe_report_id_accepts_plain_basename(self):
        rid = paths.safe_report_id("host-20260101T000000Z.json")
        self.assertTrue(rid)
        self.assertNotIn("/", rid)
        self.assertNotIn("\\", rid)

    def test_safe_rmtree_refuses_outside_reports_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "reports"
            root.mkdir()
            outside = Path(td) / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("x", encoding="utf-8")
            with patch.object(paths.config, "REPORTS_DIR", root):
                self.assertFalse(paths.safe_rmtree(outside))
                self.assertTrue((outside / "secret.txt").exists())
                inside = root / "demo-report"
                inside.mkdir()
                (inside / "f.json").write_text("{}", encoding="utf-8")
                self.assertTrue(paths.safe_rmtree(inside))
                self.assertFalse(inside.exists())
                self.assertFalse(paths.safe_rmtree(root))


if __name__ == "__main__":
    unittest.main()
