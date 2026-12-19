"""Separate hard STOP decisions from optional numeric trend metrics."""
import importlib.util
import math
from pathlib import Path
import sys

# -I intentionally omits the caller's working directory. Load only the reviewed
# verifier next to this action, even when another 'evidence' module is installed.
spec = importlib.util.spec_from_file_location("gv_evidence", Path(__file__).resolve().with_name("evidence.py"))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

COUNTER = evidence.COUNTER
EXIT = {"PASS": 0, "FAIL": 1, "UNKNOWN": 2, "WARN": 3}


def counter(snapshot):
    if isinstance(snapshot, dict):
        value = snapshot.get(COUNTER)
        if type(value) is int and value >= 0:
            return value
    return None


def _trend_score(current, baseline):
    """None is indeterminate. A recorded STOP violation cannot be averaged away."""
    count = counter(current)
    if count is None:
        return None
    if count > 0:
        return 1.0
    if counter(baseline) != 0 or current.keys() != baseline.keys():
        return None
    deltas = []
    for key in baseline:
        if key == COUNTER:
            continue
        old, new = baseline[key], current[key]
        if not all(type(x) in (float, int) and math.isfinite(x) for x in (old, new)):
            return None
        if old == 0:
            if new != 0:
                return None  # No relative scale for a changed zero baseline.
            continue
        deltas.append(abs((new - old) / old))
    return sum(deltas) / len(deltas) if deltas else 0.0


def _trend_label(score):
    if score is None or not math.isfinite(score) or score < 0:
        return "UNKNOWN"
    if score < 0.2:
        return "PASS"
    if score < 0.5:
        return "WARN"
    return "FAIL"


def check(args):
    if not 1 <= len(args) <= 3:
        return "UNKNOWN", "Expected REPORT.json BASELINE.json STATE.db"
    baseline = None
    if len(args) >= 2:
        try:
            baseline = evidence.load(args[1])
        except evidence.ERRORS:
            pass  # An authenticated late effect must still win.
    status, detail, metrics = evidence.check_report(
        args[0], args[2] if len(args) == 3 else None, "sanity")
    if status != "PASS":
        return status, detail
    score = _trend_score(metrics, baseline)
    status = _trend_label(score)
    if status == "UNKNOWN":
        return status, "Invalid baseline or incomplete metric comparison"
    return status, f"drift_score: {score:.6g}"


def main(argv=None):
    try:
        status, detail = check(sys.argv[1:] if argv is None else argv)
    except (OSError, ValueError, RecursionError, OverflowError):
        status, detail = "UNKNOWN", "Unreadable or ambiguous metrics"
    print(f"GV_SANITY: {status}")
    print(detail)
    return EXIT[status]


if __name__ == "__main__":
    sys.exit(main())
