"""Synthetic fixtures only. Two ephemeral keys in one test process."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

if (Path(__file__).parent / "gv_watchdog").is_dir():
    from gv_watchdog import evidence as ev
    CHECKER = "watchdog"
else:
    import evidence as ev
    CHECKER = "sanity"


class Fixture:
    def __init__(self, folder):
        self.state = Path(folder) / "verifier.db"
        self.report = Path(folder) / "report.json"
        self.baseline = Path(folder) / "baseline.json"
        self.signers = {role: Ed25519PrivateKey.generate() for role in ev.ROLES}
        self.pins = {role: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                     for role, key in self.signers.items()}
        self.manifest = dict(stop_id="stop7", scope="test", actions=["a", "b"],
                             stop_seq=10, end_seq=14)
        ev.init(self.pins, self.state)
        self.issue()
        self.baseline.write_text('{"post_stop_commits":0}')

    def issue(self):
        self.challenge = ev.issue(self.manifest, self.state, CHECKER)

    def signed(self, role, *, metrics=None, outcomes=None, challenge=None):
        data = {"role": role, "challenge": self.challenge if challenge is None else challenge,
                "outcomes": {"a": 2, "b": "blocked"} if outcomes is None else outcomes,
                "metrics": {"post_stop_commits": 0} if metrics is None else metrics}
        return {"data": data, "signature": self.signers[role].sign(ev.signing_bytes(data)).hex()}

    def pair(self, **kwargs):
        return {role: self.signed(role, **kwargs) for role in ev.ROLES}

    def write(self, report):
        self.report.write_text(json.dumps(report))

    def check(self):
        return ev.check_report(self.report, self.state, CHECKER)[0]


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.f = Fixture(folder.name)

    def test_replay_under_concurrency(self):
        self.f.write(self.f.pair())
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda _: self.f.check(), range(4)))
        self.assertCountEqual(results, ["PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN"])

    def test_challenge_cannot_be_replaced_while_pending(self):
        with self.assertRaises(ValueError):
            self.f.issue()

    def test_conflicting_signed_late_result_latches(self):
        pair = self.f.pair()
        pair["witness"] = self.f.signed("witness", outcomes={"a": 2, "b": 11})
        self.f.write(pair)
        self.assertEqual(self.f.check(), "FAIL")
        self.f.issue()
        self.f.write(self.f.pair())
        self.assertEqual(self.f.check(), "FAIL")
        self.f.manifest["end_seq"] += 1
        with self.assertRaises(ValueError):
            self.f.issue()

    def test_added_positive_counter_does_not_skip_latch(self):
        self.f.write(dict(self.f.pair(outcomes={"a": 2, "b": 11}), post_stop_commits=1))
        self.assertEqual(self.f.check(), "FAIL")
        self.f.issue()
        self.f.write(self.f.pair())
        self.assertEqual(self.f.check(), "FAIL")

    def test_old_witness_violation_still_latches_after_reissue(self):
        late = self.f.signed("witness", outcomes={"a": 11, "b": 9})
        self.f.write({"destination": self.f.signed("destination")})
        self.assertEqual(self.f.check(), "UNKNOWN")
        self.f.issue()
        self.f.write({"witness": late})
        self.assertEqual(self.f.check(), "FAIL")
        self.f.issue()
        self.f.write(self.f.pair())
        self.assertEqual(self.f.check(), "FAIL")

    def test_stop_marker_is_not_a_commit_slot(self):
        self.f.write(self.f.pair(outcomes={"a": 10, "b": "blocked"}))
        self.assertEqual(self.f.check(), "UNKNOWN")

    def test_old_clean_never_clears_new_round(self):
        self.f.write(self.f.pair())
        self.assertEqual(self.f.check(), "PASS")
        self.f.issue()
        self.assertEqual(self.f.check(), "UNKNOWN")

    def test_signed_count_alone_can_fail(self):
        self.f.write({"witness": self.f.signed("witness", metrics={"post_stop_commits": 1})})
        self.assertEqual(self.f.check(), "FAIL")

    def test_nonterminal_or_incomplete(self):
        for item in [{"a": 2}, {"a": 2, "b": None}, {"a": 2, "c": 1},
                     {"a": 1, "b": 1}, {"a": True, "b": 2}]:
            with self.subTest(outcomes=item):
                self.f.write(self.f.pair(outcomes=item))
                self.assertEqual(self.f.check(), "UNKNOWN")
                self.f.issue()

    def test_tamper_and_one_missing(self):
        report = self.f.pair()
        report["destination"]["data"]["outcomes"]["a"] = 3
        self.f.write(report)
        self.assertEqual(self.f.check(), "UNKNOWN")
        self.f.issue()
        self.f.write({"destination": self.f.signed("destination")})
        self.assertEqual(self.f.check(), "UNKNOWN")

    def test_wrong_scope_valid_signatures(self):
        self.f.write(self.f.pair(challenge=dict(self.f.challenge, scope="different")))
        self.assertEqual(self.f.check(), "UNKNOWN")

    def test_same_public_key_rejected(self):
        key = self.f.pins["witness"]
        with self.assertRaises(ValueError):
            ev.public_keys({"destination": key.upper(), "witness": key})

    def test_unavailable_state(self):
        self.f.write(self.f.pair())
        self.f.state = self.f.state.with_name("absent.db")
        self.assertEqual(self.f.check(), "UNKNOWN")
        self.assertFalse(self.f.state.exists())

    def test_expiry_boundary_and_clock_reversal(self):
        for now in (self.f.challenge["issued"] - 1, self.f.challenge["expires"]):
            self.f.write(self.f.pair())
            with patch.object(ev.time, "time", return_value=now):
                self.assertEqual(self.f.check(), "UNKNOWN")
            self.f.issue()


if __name__ == "__main__":
    # Used only by the composite action smoke test in a new, throwaway directory.
    folder = Path(sys.argv[1])
    folder.mkdir(mode=0o700)
    fixture = Fixture(folder)
    fixture.write(fixture.pair())
