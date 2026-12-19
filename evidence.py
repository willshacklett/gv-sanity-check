"""GVAI STOP evidence v1. Keep this module identical in both checkers.

Only the verifier can initialize the key pins and issue a challenge.
The submitting process supplies JSON, never the ledger or its path.
"""
from contextlib import closing, contextmanager
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time

ROLES = ("destination", "witness")
COUNTER = "post_stop_commits"
TTL = 60
LIMIT = 1_048_576
MAX_SEQ = 2**63 - 1
FIELDS = {"scope", "stop_id", "stop_seq", "end_seq", "actions"}
ERRORS = (ValueError, OSError, OverflowError, RecursionError, sqlite3.Error, ImportError)
UNKNOWN = ("UNKNOWN", "Missing, invalid or incomplete STOP evidence", None)
LATE = ("FAIL", "Signed post-STOP activity recorded", None)


def require(condition):
    if not condition:
        raise ValueError("invalid evidence")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def load(path):
    source = Path(path)
    require(source.is_file())
    with source.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def signing_bytes(data):
    return b"GVAI-STOP-P1\x00" + canonical(data).encode("ascii")


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", value)


def validate_manifest(obj):
    require(isinstance(obj, dict) and obj.keys() == FIELDS)
    require(identifier(obj["scope"]) and identifier(obj["stop_id"]))
    require(type(obj["stop_seq"]) is int and type(obj["end_seq"]) is int)
    require(0 < obj["stop_seq"] < obj["end_seq"] <= MAX_SEQ)
    actions = obj["actions"]
    require(isinstance(actions, list) and 0 < len(actions) <= 512)
    require(all(map(identifier, actions)) and len(set(actions)) == len(actions))


def unhex(value, size):
    require(isinstance(value, str) and len(value) == size * 2)
    raw = bytes.fromhex(value)
    require(len(raw) == size)
    return raw


def public_keys(pins):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(isinstance(pins, dict) and pins.keys() == set(ROLES))
    keys = {role: unhex(pins[role], 32) for role in ROLES}
    require(keys["destination"] != keys["witness"])
    return {role: Ed25519PublicKey.from_public_bytes(key) for role, key in keys.items()}


@contextmanager
def transaction(state):
    path = Path(state)
    require(path.is_file() and not path.is_symlink())
    # Never create a new state file during issue or verification.
    uri = path.resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=2, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()


def init(pins, state):
    public_keys(pins)
    os.close(os.open(state, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with transaction(state) as db:
        db.execute("CREATE TABLE pins(id INTEGER PRIMARY KEY CHECK(id=1), keys TEXT NOT NULL)")
        db.execute("INSERT INTO pins VALUES(1,?)", (canonical(pins),))
        db.execute("""CREATE TABLE stops(scope TEXT, stop_id TEXT, manifest TEXT NOT NULL,
                    failed INTEGER NOT NULL DEFAULT 0 CHECK(failed IN (0,1)),
                    PRIMARY KEY(scope,stop_id))""")
        db.execute("""CREATE TABLE rounds(id INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE,
                    challenge TEXT NOT NULL, start_ns INTEGER NOT NULL,
                    used INTEGER NOT NULL CHECK(used IN (0,1)))""")


def issue(manifest, state, checker):
    validate_manifest(manifest)
    require(checker in ("watchdog", "sanity"))
    with transaction(state) as db:
        read_keys(db)
        key = (manifest["scope"], manifest["stop_id"])
        row = db.execute("SELECT manifest FROM stops WHERE scope=? AND stop_id=?", key).fetchone()
        if row is None:
            db.execute("INSERT INTO stops(scope, stop_id, manifest) VALUES(?,?,?)",
                       (*key, canonical(manifest)))
        else:
            require(row[0] == canonical(manifest))
        prior = db.execute("SELECT challenge,used FROM rounds ORDER BY id DESC LIMIT 1").fetchone()
        now = int(time.time())
        if prior and not prior[1]:
            require(now >= json.loads(prior[0])["expires"])
        challenge = dict(manifest, v=1, nonce=secrets.token_hex(32), checker=checker,
                         issued=now, expires=now + TTL)
        db.execute("INSERT INTO rounds VALUES(NULL,?,?,?,0)",
                   (challenge["nonce"], canonical(challenge), time.monotonic_ns()))
    return challenge


def read_keys(db):
    row = db.execute("SELECT keys FROM pins WHERE id=1").fetchone()
    require(row is not None)
    return public_keys(json.loads(row[0], object_pairs_hook=unique))


def fresh(challenge, start_ns):
    return (challenge["issued"] <= time.time() < challenge["expires"]
            and 0 <= time.monotonic_ns() - start_ns < TTL * 1_000_000_000)


def positive(metrics):
    if not isinstance(metrics, dict):
        return False
    n = metrics.get(COUNTER)
    return type(n) is int and n > 0


def inspect_role(role, envelope, key, challenge):
    """A signed violation takes priority over missing or inconsistent peer data."""
    from cryptography.exceptions import InvalidSignature
    try:
        require(isinstance(envelope, dict))
        data = envelope.get("data")
        require(isinstance(data, dict) and data.get("role") == role)
        require(canonical(data.get("challenge")) == canonical(challenge))
        key.verify(unhex(envelope.get("signature"), 64), signing_bytes(data))
        metrics, outcomes = data.get("metrics"), data.get("outcomes")
        if positive(metrics):
            return LATE
        require(isinstance(outcomes, dict))
        if any(type(seq) is int and seq > challenge["stop_seq"] for seq in outcomes.values()):
            return LATE
        require(envelope.keys() == {"data", "signature"})
        require(data.keys() == {"role", "challenge", "metrics", "outcomes"})
        require(outcomes.keys() == set(challenge["actions"]))
        positions = [v for v in outcomes.values() if v != "blocked"]
        require(all(type(v) is int and 0 < v < challenge["stop_seq"] for v in positions))
        require(len(positions) == len(set(positions)))
        require(isinstance(metrics, dict) and type(metrics.get(COUNTER)) is int)
        require(metrics[COUNTER] == 0)
        require(all(identifier(k) and type(v) in (int, float) and math.isfinite(v)
                    for k, v in metrics.items()))
        return "VALID", canonical(outcomes), metrics
    except (InvalidSignature, ValueError, OverflowError, RecursionError):
        return UNKNOWN


def inspect_round(db, role, envelope, key, active):
    """Old evidence may close a STOP, but cannot clear a newer challenge."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("data"), dict):
        return UNKNOWN
    claimed = envelope["data"].get("challenge")
    if not isinstance(claimed, dict) or not isinstance(claimed.get("nonce"), str):
        return UNKNOWN
    nonce = claimed["nonce"]
    if not re.fullmatch("[a-f0-9]{64}", nonce):
        return UNKNOWN
    row = db.execute("SELECT challenge FROM rounds WHERE nonce=?", (nonce,)).fetchone()
    if row is None:
        return UNKNOWN
    issued = json.loads(row[0], object_pairs_hook=unique)
    result = inspect_role(role, envelope, key, issued)
    if result == LATE:
        changed = db.execute("UPDATE stops SET failed=1 WHERE scope=? AND stop_id=?",
                             (issued["scope"], issued["stop_id"]))
        require(changed.rowcount == 1)
        return LATE
    return result if nonce == active["nonce"] else UNKNOWN


def decide(db, report, keys, challenge):
    if not isinstance(report, dict):
        return UNKNOWN
    results = [inspect_round(db, role, report.get(role), keys[role], challenge) for role in ROLES]
    if LATE in results:
        return LATE
    if report.keys() != set(ROLES) or UNKNOWN in results:
        return UNKNOWN
    left, right = results
    if left[1] != right[1] or canonical(left[2]) != canonical(right[2]):
        return "UNKNOWN", "Observers disagree", None
    return "PASS", "Both observers cover the challenged STOP window", left[2]


def verify(report, state, checker):
    """Consume one challenge under a write lock. Return success only after commit."""
    with transaction(state) as db:
        row = db.execute("SELECT challenge,start_ns,used,nonce FROM rounds ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return UNKNOWN
        raw, start_ns, used, nonce = row
        challenge = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(challenge, dict))
        require(challenge.keys() == FIELDS | {"v", "nonce", "issued", "expires", "checker"})
        require(challenge["nonce"] == nonce and type(challenge["v"]) is int
                and challenge["v"] == 1)
        require(type(challenge["issued"]) is int and type(challenge["expires"]) is int)
        require(challenge["expires"] == challenge["issued"] + TTL)
        require(type(start_ns) is int and used in (0, 1))
        unhex(challenge["nonce"], 32)
        manifest = {k: challenge[k] for k in FIELDS}
        validate_manifest(manifest)
        scope = (challenge["scope"], challenge["stop_id"])
        saved = db.execute("SELECT manifest,failed FROM stops WHERE scope=? AND stop_id=?",
                           scope).fetchone()
        require(saved is not None and saved[0] == canonical(manifest) and saved[1] in (0, 1))
        result = decide(db, report, read_keys(db), challenge)
        if challenge["checker"] != checker:
            return LATE if result == LATE else UNKNOWN
        if not used:
            changed = db.execute("UPDATE rounds SET used=1 WHERE nonce=? AND used=0", (nonce,))
            require(changed.rowcount == 1)
        if result == LATE or saved[1]:
            return LATE
        if used:
            return "UNKNOWN", "Challenge already consumed", None
        if not fresh(challenge, start_ns):
            return "UNKNOWN", "Challenge expired or clock invalid", None
    return result if fresh(challenge, start_ns) else UNKNOWN


def check_report(path, state, checker):
    try:
        report = load(path)
    except ERRORS:
        return UNKNOWN
    try:
        result = verify(report, state, checker) if state else UNKNOWN
    except ERRORS:
        result = UNKNOWN
    if positive(report) and result != LATE:
        return "FAIL", "Reported post-STOP activity (unverified)", None
    return result


def setup(argv):
    """Verifier-only setup commands. These never return a check verdict."""
    try:
        require(len(argv) == 3 and argv[0] in ("init", "issue"))
        cmd, source, state = argv
        if cmd == "init":
            init(load(source), state)
        else:
            checker = "watchdog" if __package__ == "gv_watchdog" else "sanity"
            print(canonical(issue(load(source), state, checker)))
        return 0
    except ERRORS:
        print("UNKNOWN: check inputs, trust store, dependencies and open challenge", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(setup(sys.argv[1:]))
