import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from permcase import compare

ROOT = Path(__file__).resolve().parent


class PermcaseTests(unittest.TestCase):
    def call(self, before, after, *flags):
        return subprocess.run([sys.executable, str(ROOT / "permcase.py"), "diff",
                               str(before), str(after), *flags], capture_output=True, text=True)

    def test_demo(self):
        result = self.call(ROOT / "baseline.json", ROOT / "candidate.json", "--json")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["changes"], [{
            "change": "granted", "role": "guest", "action": "read",
            "resource": "team report", "before": False, "after": True,
        }])
        self.assertFalse(result.stderr)

    def test_unchanged(self):
        result = self.call(ROOT / "baseline.json", ROOT / "baseline.json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "no policy changes")

    def test_removed_case_is_not_a_revoked_grant(self):
        key = ("guest", "read", "report")
        self.assertEqual(compare({key: True}, {})[0]["change"], "removed")
        self.assertEqual(compare({key: True}, {key: False})[0]["change"], "revoked")
        self.assertEqual(compare({}, {key: True})[0]["change"], "added")

    def test_input_errors_are_not_echoed(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "input.json"
            case = '{"role":"private-label","action":"read","resource":"x","allowed":true}'
            for value in ("[malformed-private-marker]", '[{"role":"x","role":"y"}]',
                          f"[{case},{case}]", f"[{case.replace('true', '1')}]", "[NaN]",
                          '["' + ("x" * (2 * 1024 * 1024)) + '"]'):
                with self.subTest(size=len(value)):
                    file.write_text(value)
                    result = self.call(ROOT / "baseline.json", file)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(result.stdout)
                    self.assertNotIn("private", result.stderr)
