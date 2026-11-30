"""WEB-01 / SEC-02：heavy park 仅用 gzip JSON；遗留 pickle 仅安全迁移读。"""
from __future__ import annotations

import gzip
import json
import pickle
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import db_store_heavy as heavy


class HeavyParkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

        def report_dir(rid, create=False):
            d = self.root / rid
            if create:
                d.mkdir(parents=True, exist_ok=True)
            return d

        self.patcher = patch.object(heavy.P, "report_dir", side_effect=report_dir)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_park_and_load_json_gz(self):
        report = {"file_scans": [{"path": "C:\\a.exe"}], "event_logs": [{"id": 1}]}
        out = heavy.park_heavy_arrays("r1", report)
        self.assertEqual(out["files"], 1)
        self.assertEqual(report["file_scans"], [])
        path = self.root / "r1" / heavy._PARK_FILES
        self.assertTrue(path.is_file())
        with gzip.open(path, "rb") as fh:
            self.assertEqual(json.loads(fh.read().decode("utf-8"))[0]["path"], "C:\\a.exe")
        restored = {}
        heavy.load_parked_heavy("r1", restored)
        self.assertEqual(len(restored["file_scans"]), 1)

    def test_refuse_malicious_pickle(self):
        d = self.root / "r2"
        d.mkdir()
        bad = d / heavy._LEGACY_FILES

        class Boom:
            def __reduce__(self):
                import os
                return (os.system, ("echo pwned",))

        with open(bad, "wb") as fh:
            pickle.dump(Boom(), fh)
        restored = {}
        heavy.load_parked_heavy("r2", restored)
        self.assertFalse(restored.get("file_scans"))
        self.assertFalse(bad.exists())

    def test_safe_legacy_pickle_migrates(self):
        d = self.root / "r3"
        d.mkdir()
        legacy = d / heavy._LEGACY_FILES
        with open(legacy, "wb") as fh:
            pickle.dump([{"path": "C:\\legacy.exe"}], fh)
        restored = {}
        heavy.load_parked_heavy("r3", restored)
        self.assertEqual(restored["file_scans"][0]["path"], "C:\\legacy.exe")
        self.assertFalse(legacy.is_file())
        migrated = d / heavy._PARK_FILES
        self.assertTrue(migrated.is_file())

    def test_refuse_legacy_pickle_non_list(self):
        d = self.root / "r4"
        d.mkdir()
        legacy = d / heavy._LEGACY_FILES
        with open(legacy, "wb") as fh:
            pickle.dump({"not": "a list"}, fh)
        restored = {}
        heavy.load_parked_heavy("r4", restored)
        self.assertFalse(restored.get("file_scans"))
        self.assertFalse(legacy.is_file())

    def test_refuse_json_gz_non_list(self):
        d = self.root / "r5"
        d.mkdir()
        path = d / heavy._PARK_FILES
        with gzip.open(path, "wb") as fh:
            fh.write(json.dumps({"not": "a list"}).encode("utf-8"))
        restored = {}
        heavy.load_parked_heavy("r5", restored)
        self.assertFalse(restored.get("file_scans"))
        self.assertTrue(path.is_file())

    def test_json_gz_wins_over_legacy_pkl(self):
        d = self.root / "r6"
        d.mkdir()
        with gzip.open(d / heavy._PARK_FILES, "wb") as fh:
            fh.write(json.dumps([{"path": "from-json"}]).encode("utf-8"))
        with open(d / heavy._LEGACY_FILES, "wb") as fh:
            pickle.dump([{"path": "from-pkl"}], fh)
        restored = {}
        heavy.load_parked_heavy("r6", restored)
        self.assertEqual(restored["file_scans"][0]["path"], "from-json")
        self.assertTrue((d / heavy._LEGACY_FILES).is_file())


if __name__ == "__main__":
    unittest.main()
