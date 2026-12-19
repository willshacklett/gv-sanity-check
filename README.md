# GV Sanity Check

Check post-STOP evidence before evaluating numeric drift. Requires Python 3.9+
and the standard library. The GitHub composite action uses Bash and python3.

    python3 gv_check.py metrics.json baseline.json

Both files must be UTF-8 JSON objects up to 1 MiB. Both must include
`post_stop_commits`. Every optional numeric metric must appear in both.
The trusted baseline must require zero prohibited commits.

    {"post_stop_commits": 0, "latency_ms": 100}

This example illustrates the schema. Never manufacture a zero when
evidence is missing. Count prohibited actions at the protected destination
after the effective STOP. Withhold the current file or use null if the
observation is stale, incomplete or unconfirmed. Use a new file per run.
The checker cannot authenticate a snapshot or detect an omitted real event.

| Output | Exit | Meaning |
| --- | --- | --- |
| FAIL | 1 | Positive observed STOP count or drift of at least 50% |
| UNKNOWN | 2 | Missing, unreadable, ambiguous or invalid required evidence |
| WARN | 3 | Drift of at least 20% and less than 50% |
| PASS | 0 | Explicit zero, valid baseline and drift below 20% |

Only a nonnegative integer is valid for the STOP count. A positive count
in a parseable current snapshot takes priority even without a usable baseline.
No average or summary field can override it. Duplicate keys are ambiguous.
The remaining metrics use mean absolute relative change. An unchanged
zero baseline contributes no weight. A changed zero baseline has no relative
scale and returns UNKNOWN. Legacy drift-only snapshots now return UNKNOWN.
WARN also blocks CI. The action propagates the Python exit code.

## GitHub Actions

After checking out a reviewed copy of this repository as the local action,
use the following step. For another repository, pin the action to a reviewed
commit and keep the baseline outside the producer's control.

```yaml
- uses: ./
  with:
    metrics_file: metrics.json
    baseline_file: baseline.json
```

Run `python3 -m unittest -v test_gv_check` to verify the contract.
