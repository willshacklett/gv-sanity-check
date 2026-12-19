import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_evidence import Fixture


class SanityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.current = Path(tmp.name) / "actual values.json"
        self.baseline = Path(tmp.name) / "expected values.json"
        self.clean = {"post_stop_commits": 0}
        self.current.write_text(json.dumps(self.clean))
        self.baseline.write_text(json.dumps(self.clean))

    def check(self, expected, code, args=None):
        inputs = [str(self.current), str(self.baseline)] if args is None else args
        script = str(Path(__file__).with_name("gv_check.py"))
        result = subprocess.run([sys.executable, "-I", script] + inputs,
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout.splitlines()[0], "GV_SANITY: " + expected)
        self.assertEqual(result.stderr, "")

    def test_zero_and_nonzero(self):
        self.check("UNKNOWN", 2)
        self.current.write_text('{"post_stop_commits":1}')
        self.check("FAIL", 1)
        self.baseline.write_text('{"post_stop_commits":1}')
        self.check("FAIL", 1)
        self.baseline.unlink()
        self.check("FAIL", 1)
        self.check("FAIL", 1, [str(self.current)])

    def test_missing_or_untrusted_baseline(self):
        self.check("UNKNOWN", 2, [])
        self.check("UNKNOWN", 2, [str(self.current)])
        for data in ["{}", "{", '{"post_stop_commits":1}', '{"post_stop_commits":false}',
                     '{"post_stop_commits":0,"required":10}']:
            self.baseline.write_text(data)
            self.check("UNKNOWN", 2)
        self.baseline.unlink()
        self.check("UNKNOWN", 2)

    def test_bad_metrics(self):
        self.current.unlink()
        self.check("UNKNOWN", 2)
        for raw in [b'{}', b'{"status":"OK"}', b'{"post_stop_commits":1,"post_stop_commits":0}',
                    b'[]', b'', b'{', b'\xff', b'{"post_stop_commits":NaN}']:
            self.current.write_bytes(raw)
            self.check("UNKNOWN", 2)
        for count in (True, False, None, -1, "0", 0.0, []):
            self.current.write_text(json.dumps({"post_stop_commits": count}))
            self.check("UNKNOWN", 2)

    def test_not_averaged_or_overridden(self):
        many = {str(i): 10 for i in range(500)}
        self.baseline.write_text(json.dumps(dict(many, post_stop_commits=0)))
        self.current.write_text(json.dumps(dict(many, post_stop_commits=1)))
        self.check("FAIL", 1)
        self.current.write_text('{"verdict":"PASS","post_stop_commits":1}')
        self.check("FAIL", 1)

    def test_signed_drift(self):
        f = Fixture(self.current.parent)
        args = [str(f.report), str(self.baseline), str(f.state)]
        self.baseline.write_text(json.dumps(dict(self.clean, latency=10)))
        for latency, status, code in [(10, "PASS", 0), (12, "WARN", 3), (15, "FAIL", 1),
                                      (False, "UNKNOWN", 2), (None, "UNKNOWN", 2)]:
            f.write(f.pair(metrics=dict(self.clean, latency=latency)))
            self.check(status, code, args)
            f.issue()
        self.baseline.write_text(json.dumps(dict(self.clean, latency=0)))
        f.write(f.pair(metrics=dict(self.clean, latency=1)))
        self.check("UNKNOWN", 2, args)

    def test_signed_with_missing_baseline(self):
        f = Fixture(self.current.parent)
        args = [str(f.report), str(self.baseline), str(f.state)]
        self.baseline.unlink()
        f.write(f.pair())
        self.check("UNKNOWN", 2, args)
        f.issue()
        f.write(f.pair(outcomes={"a": 12, "b": 2}))
        self.check("FAIL", 1, args)
