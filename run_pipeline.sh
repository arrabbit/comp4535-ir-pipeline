#!/usr/bin/env bash
set -euo pipefail
# Runs all four stages (owner: Paul)
#
#   ./run_pipeline.sh                 hybrid detection (needs Ollama running)
#   ./run_pipeline.sh --mode rules    rules only, no Ollama
#
# Any arguments are passed on to stage3-detector/detect.py.
# Optional environment variables:
#   LOG_DIR   folder with app.log and nginx_access.log (default: Anna's capture)
#   CC        C compiler to use (default: the first of cc, gcc, clang)

cd "$(dirname "${BASH_SOURCE[0]}")"

LOG_DIR="${LOG_DIR:-data/raw_logs/capture1}"
EVENTS=data/events.jsonl
DETECTIONS=data/detections.jsonl
TRUTH=data/ground_truth.csv
REPORT_DIR=data/stage4_output
AGGREGATOR=stage2-aggregator/log_aggregator

die() { echo "ERROR: $*" >&2; exit 1; }

# --- Check the tools first, so nothing is overwritten if one is missing.
if [ -z "${CC:-}" ]; then
  for c in cc gcc clang; do
    if command -v "$c" >/dev/null 2>&1; then CC="$c"; break; fi
  done
fi
[ -n "${CC:-}" ] || die "no C compiler found. Install gcc or clang, or set CC."

# Run each candidate: on Windows, python3 can be a Store shortcut that does nothing.
PYTHON=
for p in python3 python; do
  if "$p" -c 'import sys, requests; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
    PYTHON="$p"; break
  fi
done
[ -n "$PYTHON" ] || die "need Python 3.10+ with requests. Run: pip install -r stage3-detector/requirements.txt"

echo "== Stage 1: logs from $LOG_DIR"
# The attacks were done by hand in Burp Suite, so this uses the recorded logs.
# To record new ones, see stage1-container/README.md.
for f in app.log nginx_access.log; do
  [ -s "$LOG_DIR/$f" ] || die "$LOG_DIR/$f is missing or empty"
done

echo "== Stage 2: aggregate logs into $EVENTS"
# Same build as the Makefile, without needing make (Git Bash doesn't have it).
# $CC is unquoted so it can hold a command with arguments.
$CC -std=c11 -Wall -Wextra -O2 stage2-aggregator/src/*.c -o "$AGGREGATOR"
"./$AGGREGATOR" --app "$LOG_DIR/app.log" --nginx "$LOG_DIR/nginx_access.log" --out "$EVENTS"

echo "== Stage 3: detect attacks, write $DETECTIONS"
"$PYTHON" stage3-detector/detect.py "$@" -i "$EVENTS" -o "$DETECTIONS"

echo "== Stage 4: incident report and metrics in $REPORT_DIR"
"$PYTHON" stage4-report/stage4.py --detections "$DETECTIONS" --truth "$TRUTH" --out "$REPORT_DIR"

echo "Done. Report: $REPORT_DIR/incident_report.md"
