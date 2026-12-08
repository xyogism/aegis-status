"""Smoke test: the collector must always return a well-formed snapshot, even on a bare machine."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Smoke(unittest.TestCase):
    def test_json_snapshot(self):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "aegis_collector.py")],
                             capture_output=True, text=True, timeout=120, check=True).stdout
        snap = json.loads(out)
        self.assertEqual(snap["schema"], 1)
        self.assertIn(snap["overall"], {"ok", "info", "off", "warn", "bad"})
        titles = [s["title"] for s in snap["sections"]]
        self.assertIn("System", titles)
        for sec in snap["sections"]:
            for row in sec["rows"]:
                self.assertIn(row["status"], {"ok", "info", "off", "warn", "bad"})

    def test_config_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"title": "TEST BOX", "containers": [["Demo", "demo-container"]]}, f)
        env = dict(os.environ, AEGIS_STATUS_CONFIG=f.name)
        out = subprocess.run([sys.executable, os.path.join(ROOT, "aegis_collector.py")],
                             capture_output=True, text=True, timeout=120, check=True, env=env).stdout
        os.unlink(f.name)
        self.assertEqual(json.loads(out)["title"], "TEST BOX")


if __name__ == "__main__":
    unittest.main()
