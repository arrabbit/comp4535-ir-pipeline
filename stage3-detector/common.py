"""Shared pieces for Stage 3: Paul's field names, repo paths, event loading
and ground-truth files.

Why this file exists: several scripts read the same events and write the
same ground-truth CSVs. Keeping that in one place means:
  - Every other Stage 3 file reads event fields through get(ev, name),
    never ev["..."]. A missing field is then simply None instead of a crash,
    and if Paul's aggregator renames a field, the fix is one line in FIELD.
  - Events are always loaded in the same order (see load_events), which the
    session rules depend on.
"""

import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# The repo root is the folder above stage3-detector/, worked out from this
# file's own location, so every script runs from any current directory.
# Example: .../comp4535-ir-pipeline/data/events.jsonl
REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"

# Our name for each event field -> Paul's name for it in events.jsonl.
# If Stage 2 renames a field, change the right-hand side here and nowhere else.
FIELD = {
    "event_id": "event_id",
    "source": "source",
    "ts": "ts",
    "ts_epoch": "ts_epoch",
    "src_ip": "src_ip",
    "method": "method",
    "path": "path",
    "raw_query": "raw_query",
    "decoded_query": "decoded_query",
    "status": "status",
    "session_id": "session_id",
    "user": "user",
    "sql": "sql",
    "rows_returned": "rows_returned",
    "file_served": "file_served",
    "error": "error",
    "bytes_sent": "bytes_sent",
    "user_agent": "user_agent",
}

# Paul's regex guesses. Never used by the rules or the LLM prompt; listed
# only so they can be written as empty placeholders and stripped by other code.
GUESS_FIELDS = {
    "was_encoded": "was_encoded",
    "has_payload": "has_payload",
    "payload_hint": "payload_hint",
    "extracted_payload": "extracted_payload",
}


def get(ev, name, default=None):
    """Read one event field by our name; a missing or null field gives `default`.

    Example: get(ev, "user") -> "s.moon", or None on an nginx line (which
    has no user). get({}, "path", "") -> "" instead of raising an error.
    """
    v = ev.get(FIELD.get(name, name))
    return default if v is None else v


def _sort_ts(ev):
    """Sort key: the event's time in seconds. An event with a missing or
    unreadable time sorts to the end instead of crashing the sort."""
    try:
        return float(get(ev, "ts_epoch"))
    except (TypeError, ValueError):
        return float("inf")


def load_events(path):
    """Read an events file (one JSON object per line) and return the events
    in the order the detectors must process them.

    What it does:
      - Stops with exit code 2, naming the line, if the file is missing or a
        line isn't a valid JSON object.
      - Sorts by time. Within the same second, the app line comes before
        the nginx line; otherwise the file order is kept. Event IDs are left
        unchanged.
    Why the app-first order: the session rules learn "this IP logged in as
    this user" from the app line of a login. If they saw the nginx line of
    the user's next request first, a legitimate re-login from a new IP would
    look like a hijack. Paul's example events put nginx lines first, so we re-sort.
    Example: two lines at 21:17:55 - nginx POST /login, then app POST
             /login - come back as app, then nginx.
    """
    path = Path(path)
    if not path.exists():
        print(f"ERROR: {path} not found", file=sys.stderr)
        sys.exit(2)
    events = []
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"ERROR: {path} line {n} is not valid JSON: {e}", file=sys.stderr)
                sys.exit(2)
            if not isinstance(ev, dict):
                print(f"ERROR: {path} line {n} is not a JSON object", file=sys.stderr)
                sys.exit(2)
            events.append(ev)
    if not events:
        print(f"ERROR: {path} has no events", file=sys.stderr)
        sys.exit(2)
    events.sort(key=lambda ev: (_sort_ts(ev), get(ev, "source") != "app"))
    return events


# Columns of every ground-truth CSV (Anna's file and ours). One row is one
# "run": a stretch of time during which one IP was either attacking or
# browsing normally.
# Example row: r03,2026-11-05T18:02:10Z,2026-11-05T18:04:55Z,attack,sqli,
#              10.0.0.5,/search,users table (12 rows)
GT_HEADER = ["run_id", "start_utc", "end_utc", "label", "attack_type",
             "src_ip", "target_path", "data_exposed"]


def utc_now():
    """Current time in UTC, in the ground-truth format: 2026-12-01T21:17:55Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def next_run_number(path, prefix):
    """The next free run number for a prefix in a ground-truth CSV.

    Why: running a traffic script twice must not reuse run IDs.
    Example: the file already holds n01, n02, n03 -> returns 4, so the next
    rows become n04, n05, ... A missing file -> 1.
    """
    path = Path(path)
    if not path.exists():
        return 1
    pat = re.compile(rf"^{re.escape(prefix)}(\d+)$")
    highest = 0
    # utf-8-sig: tolerate the byte-order mark Excel adds when saving a CSV.
    with path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            m = pat.match((row.get("run_id") or "").strip())
            if m:
                highest = max(highest, int(m.group(1)))
    return highest + 1


def append_ground_truth(path, prefix, rows):
    """Add rows to a ground-truth CSV and give each one the next run ID.

    rows: dicts keyed by the GT_HEADER columns (without run_id); missing
    columns are written blank. The header is written if the file is new.
    Returns the run IDs assigned.
    Example: append_ground_truth("data/normal_runs.csv", "n",
             [{"label": "normal", "src_ip": "10.0.0.101", ...}]) -> ["n04"]
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    n = next_run_number(path, prefix)
    new_file = not path.exists() or path.stat().st_size == 0
    ids = []
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=GT_HEADER)
        if new_file:
            w.writeheader()
        for row in rows:
            run_id = f"{prefix}{n:02d}"
            n += 1
            ids.append(run_id)
            w.writerow({**{k: "" for k in GT_HEADER}, **row, "run_id": run_id})
    return ids
