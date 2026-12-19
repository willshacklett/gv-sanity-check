"""Separate hard STOP decisions from optional numeric trend metrics."""
import json
import math
import sys
from pathlib import Path

COUNTER = "post_stop_commits"
EXIT = {"PASS": 0, "FAIL": 1, "UNKNOWN": 2, "WARN": 3}


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def load(path):
    source = Path(path)
    if not source.is_file():
        raise ValueError("expected a metrics file")
    with source.open("rb") as stream:
        raw = stream.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError("oversized snapshot")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)


def counter(snapshot):
    if isinstance(snapshot, dict):
        value = snapshot.get(COUNTER)
        if type(value) is int and value >= 0:
            return value
    return None


def drift_score(current, baseline):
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


def classify(score):
    if score is None or not math.isfinite(score) or score < 0:
        return "UNKNOWN"
    if score < 0.2:
        return "PASS"
    if score < 0.5:
        return "WARN"
    return "FAIL"


def check(args):
    if not args:
        return "UNKNOWN", "Expected current and baseline files"
    current = load(args[0])
    count = counter(current)
    if count is None:
        return "UNKNOWN", "Missing or invalid post_stop_commits"
    if count > 0:
        return "FAIL", "Post-STOP action recorded"
    if len(args) != 2:
        return "UNKNOWN", "Expected current and baseline files"
    score = drift_score(current, load(args[1]))
    status = classify(score)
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
