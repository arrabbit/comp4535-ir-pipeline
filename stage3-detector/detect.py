"""Stage 3 detector: reads events.jsonl, decides for every event whether it
is normal or suspicious, and writes detections.jsonl for Stage 4.

Three ways to decide (--mode):
  rules   only the rules in rules.py. Fast (about 0.1 ms per event), never
          calls the model.
  llm     the language model judges every event on its own.
  hybrid  (default) the rules go first and a rule hit is final. If no rule
          fires, the model is asked, but only about events that carry
          something the sender typed (see needs_llm); plain page views are
          called normal without asking. The model can never overrule a rule
          hit, so an attacker can't talk it out of an alarm.
          With --no-defences, the model decides every event that carries
          input, rule hits included (the weak baseline, to measure what the
          defences are worth). --llm-scope all asks the model about every
          event without a rule hit (detector name "hybrid-all:<model>").

Every output line is the input event, unchanged, plus the verdict fields
(final_label, final_attack_type, final_reason, request_id, ...).

Run from the repo root:
    python stage3-detector/detect.py
"""

import sys

sys.dont_write_bytecode = True  # no __pycache__ next to the scripts

import argparse
import hashlib
import json
import math
import os
import time
from collections import Counter
from pathlib import Path

import requests

from common import DATA_DIR, get, load_events
from llm import LLMClassifier, has_model, list_models, model_memory
from rules import ALL_RULES, RULE_DESC, RULE_TYPE, RuleEngine, explain

MODES = ("rules", "llm", "hybrid")
SCOPES = ("input", "all")
# The model used unless --model or $DETECTOR_MODEL says otherwise.
DEFAULT_MODEL = os.environ.get("DETECTOR_MODEL") or "llama3.1:8b"

# Used by needs_llm: the app's own pages, how every real browser's user agent
# starts, and the longest plain user agent we treat as ordinary.
APP_ROUTES = {"/", "/search", "/download", "/login", "/profile", "/logout"}
BROWSER_UA_PREFIX = "Mozilla/5.0 ("
MAX_PLAIN_UA = 200


def needs_llm(ev):
    """In hybrid mode: should the model be asked about this event?

    True if the event carries something the sender typed:
      - a query string                     /search?q=haruka
      - a page that isn't one of the app's  /admin, /favicon.ico
      - a method other than GET or POST     PUT /
      - an unusual user agent: not a normal browser string, or over 200
        characters                          sqlmap/1.8
    False for plain page views, logins and logouts, e.g. GET /profile.
    Missing fields count as unusual (True), so doubt sends the event to the
    model.
    Why: most traffic contains nothing an attacker typed. On Anna's capture
    the filter kept 82 of 126 events away from the model, which saves time
    and avoids false alarms on harmless pages.
    Known limitation: an injected user agent that starts like a browser
    string and stays under 200 characters is not sent to the model; only
    the rules see it.
    """
    if get(ev, "decoded_query"):
        return True
    if get(ev, "path") not in APP_ROUTES:
        return True
    if get(ev, "method") not in ("GET", "POST"):
        return True
    ua = get(ev, "user_agent")
    if ua and (not str(ua).startswith(BROWSER_UA_PREFIX) or len(str(ua)) > MAX_PLAIN_UA):
        return True
    return False


def request_key(ev):
    """A 12-character fingerprint of one request, built from what its nginx
    line and app line have in common: time (second), IP, method, path and
    query. Example: "4936d0f016de"."""
    parts = [get(ev, "ts_epoch"), get(ev, "src_ip"), get(ev, "method"),
             get(ev, "path"), get(ev, "raw_query", "")]
    return hashlib.sha1("|".join("" if p is None else str(p) for p in parts)
                        .encode("utf-8")).hexdigest()[:12]


class Detector:
    """Turns events into detection records, in one mode, and keeps the
    counts for the summary (events, model calls, errors, tokens, events
    skipped by the input filter).

    Example:
        d = Detector("hybrid", RuleEngine(), LLMClassifier("llama3.1:8b"))
        d.detect(event) -> the event plus final_label, final_reason, ...
    The detector's name ("rules", "hybrid:llama3.1:8b", ...) goes into every
    record so results can be told apart.
    """

    def __init__(self, mode, rules, llm=None, defended=True, llm_scope="input"):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        if llm_scope not in SCOPES:
            raise ValueError(f"unknown llm_scope {llm_scope!r}")
        if mode != "rules" and llm is None:
            raise ValueError(f"mode {mode!r} needs an LLM classifier")
        self.mode = mode
        self.rules = rules
        self.llm = llm if mode != "rules" else None
        self.defended = defended
        self.llm_scope = llm_scope  # only used by hybrid
        model = self.llm.model if self.llm else None
        if mode == "rules":
            self.name = "rules"
        elif mode == "hybrid" and llm_scope == "all":
            self.name = f"hybrid-all:{model}"
        else:
            self.name = f"{mode}:{model}"
        if mode != "rules" and not defended:
            self.name += ":undefended"
        # Counters for the summary.
        self.events = 0
        self.llm_calls = 0
        self.llm_errors = 0
        self.prompt_tokens = 0
        self.output_tokens = 0
        self.llm_skipped = 0  # hybrid events the needs_llm filter kept from the LLM
        self._seen_keys = Counter()  # (request_key, source) -> lines seen so far

    def request_id(self, ev):
        """The request_id output field: the same value on the nginx line and
        the app line of one request, so Stage 4 can merge them and count
        requests instead of lines.

        If the identical request is sent twice in the same second, the nth
        nginx line pairs with the nth app line and the second pair gets the
        suffix -2 (then -3, ...).
        Example: "4936d0f016de" and, for the repeat, "4936d0f016de-2".
        """
        key = request_key(ev)
        self._seen_keys[(key, get(ev, "source"))] += 1
        n = self._seen_keys[(key, get(ev, "source"))]
        return key if n == 1 else f"{key}-{n}"

    def detect(self, ev):
        """Decide one event; return the event plus every Stage 3 output field.

        Example (hybrid, the app line of Anna's r02 probe q=x'):
          rule_hits ["SQLI_QUOTE_PROBE", "SQLI_DB_ERROR"], llm_label None
          (the rules decided, so the model wasn't asked), final_label
          "suspicious", final_attack_type "sqli", final_reason built from
          the rule descriptions.
        latency_ms times the whole decision, model call included.
        """
        t0 = time.perf_counter()
        hits, rule_type = ([], None)
        if self.mode in ("rules", "hybrid"):
            hits, rule_type = self.rules.check(ev)

        # Who decides:
        #   llm                 -> the LLM, every event
        #   hybrid, defended    -> a rule hit decides; otherwise the LLM if the
        #                          event is in scope, else normal (no LLM call)
        #   hybrid, undefended  -> the LLM decides every in-scope event, rule
        #                          hits included; the rules decide the rest
        skipped = False
        if self.mode == "llm":
            call_llm = True
        elif self.mode == "hybrid":
            in_scope = self.llm_scope == "all" or needs_llm(ev)
            if self.defended:
                call_llm = not hits and in_scope
                skipped = not hits and not in_scope
            else:
                call_llm = in_scope
                skipped = not in_scope
        else:
            call_llm = False
        v = self.llm.classify(ev) if call_llm else None

        if v is not None:  # whenever the LLM is called, its verdict is final
            label, atype = v["label"], v["attack_type"]
            reason = f"LLM ({self.llm.model}): {v['reason']}" if label == "suspicious" else None
        else:
            # Rules decide. In defended hybrid a rule match always stands.
            label = "suspicious" if hits else "normal"
            atype = rule_type
            reason = explain(hits) if hits else None
        if label != "suspicious":
            atype = reason = None

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)

        self.events += 1
        self.llm_skipped += skipped
        if v is not None:
            self.llm_calls += 1
            self.llm_errors += bool(v["error"])
            self.prompt_tokens += v["prompt_tokens"] or 0
            self.output_tokens += v["output_tokens"] or 0

        rec = dict(ev)  # every input field, unchanged
        rec.update({
            "request_id": self.request_id(ev),
            "rule_hits": hits,
            "llm_label": v["label"] if v else None,
            "llm_attack_type": v["attack_type"] if v else None,
            "llm_reason": v["reason"] if v else None,
            "final_label": label,
            "final_attack_type": atype,
            "final_reason": reason,
            "latency_ms": latency_ms,
            "detector": self.name,
            "llm_model": self.llm.model if v else None,
            "llm_error": v["error"] if v else None,
            "llm_prompt_tokens": v["prompt_tokens"] if v else None,
            "llm_output_tokens": v["output_tokens"] if v else None,
        })
        return rec


def percentile(values, p):
    """The p-th percentile of a list of numbers (p95 latency in the summary).
    Uses the same method as numpy's default, without adding numpy.
    Example: percentile([1, 2, ..., 10], 95) -> 9.55"""
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    lo, hi = math.floor(k), math.ceil(k)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def run(detector, events, out_path=None, progress=False):
    """Run a detector over all events, in order, and collect the summary.

    Writes one JSON line per event to out_path if given. Returns
    (records, stats). stats holds the counts and timings shown in the
    summary: suspicious events by type, runtime, mean/p95/max ms per event,
    model calls and their share, errors, events skipped by the input filter,
    tokens and model memory.
    """
    records = []
    out = None
    if out_path:
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        out = open(out_path, "w", encoding="utf-8", newline="\n")
    t0 = time.perf_counter()
    try:
        for i, ev in enumerate(events, 1):
            rec = detector.detect(ev)
            records.append(rec)
            if out:
                out.write(json.dumps(rec, ensure_ascii=True) + "\n")
            if progress and detector.llm and i % 25 == 0:
                print(f"  {i}/{len(events)} events...", file=sys.stderr, flush=True)
    finally:
        if out:
            out.close()
    runtime = time.perf_counter() - t0

    lat = [r["latency_ms"] for r in records]
    sus = [r for r in records if r["final_label"] == "suspicious"]
    mb, vram = model_memory(detector.llm.model, detector.llm.host) if detector.llm else (None, None)
    stats = {
        "detector": detector.name,
        "events": len(records),
        "suspicious": len(sus),
        "suspicious_by_type": dict(Counter(r["final_attack_type"] for r in sus)),
        "runtime_s": round(runtime, 3),
        "mean_ms": round(sum(lat) / len(lat), 3) if lat else None,
        "p95_ms": round(percentile(lat, 95), 3) if lat else None,
        "max_ms": round(max(lat), 3) if lat else None,
        "latencies_ms": lat,
        "llm_calls": detector.llm_calls,
        "llm_call_share": round(detector.llm_calls / len(records), 4) if records else 0,
        "llm_errors": detector.llm_errors,
        "llm_skipped_by_filter": detector.llm_skipped,
        "prompt_tokens": detector.prompt_tokens,
        "output_tokens": detector.output_tokens,
        "model_mb": mb,
        "model_vram_mb": vram,
    }
    return records, stats


def summary_text(stats):
    """The summary printed at the end of a run, e.g.
    Events: 126 (suspicious 32: session 8, sqli 14, traversal 10)
    LLM calls: 16 (12.7% of events), errors 0, skipped by input filter 82"""
    by_type = ", ".join(f"{t} {n}" for t, n in sorted(stats["suspicious_by_type"].items())) or "none"
    lines = [
        f"Detector:   {stats['detector']}",
        f"Events:     {stats['events']}  (suspicious {stats['suspicious']}: {by_type})",
        f"Runtime:    {stats['runtime_s']:.2f} s  (mean {stats['mean_ms']} ms, "
        f"p95 {stats['p95_ms']} ms, max {stats['max_ms']} ms per event)",
    ]
    if stats["detector"] != "rules":
        lines += [
            f"LLM calls:  {stats['llm_calls']} ({stats['llm_call_share']:.1%} of events), "
            f"errors {stats['llm_errors']}, skipped by input filter {stats['llm_skipped_by_filter']}",
            f"Tokens:     {stats['prompt_tokens']} in / {stats['output_tokens']} out",
            f"Model:      {stats['model_mb']} MB ({stats['model_vram_mb']} MB in VRAM)",
        ]
    return "\n".join(lines)


def check_ollama(model, host=None):
    """Before a long run, make sure the model can actually be used.
    Stops with exit code 2 and a one-line fix if Ollama isn't running
    ("Start Ollama, or use --mode rules") or the model isn't downloaded
    ("Run: ollama pull llama3.1:8b")."""
    try:
        names = list_models(host)
    except (requests.RequestException, ValueError):
        print("ERROR: cannot reach Ollama. Start Ollama, or use --mode rules.", file=sys.stderr)
        sys.exit(2)
    if not has_model(model, names):
        print(f"ERROR: model {model!r} is not pulled. Run: ollama pull {model}", file=sys.stderr)
        sys.exit(2)


def main():
    """Command line. Example:
    python stage3-detector/detect.py --mode hybrid -i data/events.jsonl -o data/detections.jsonl
    Main flags: --mode, --model, -i/-o, --no-defences, --llm-scope,
    --disable-rule, --stats FILE, --quiet, --list-rules."""
    ap = argparse.ArgumentParser(description="Stage 3 detection: events.jsonl -> detections.jsonl")
    ap.add_argument("--mode", choices=MODES, default="hybrid")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("-i", "--input", default=str(DATA_DIR / "events.jsonl"))
    ap.add_argument("-o", "--output", default=str(DATA_DIR / "detections.jsonl"))
    ap.add_argument("--no-defences", action="store_true",
                    help="undefended prompt; in hybrid the LLM decides every in-scope event")
    ap.add_argument("--llm-scope", choices=SCOPES, default="input",
                    help="hybrid only: send just events with user input (default) or all events")
    ap.add_argument("--disable-rule", nargs="+", default=[], metavar="NAME")
    ap.add_argument("--stats", metavar="FILE", help="also write the summary as JSON")
    ap.add_argument("--quiet", action="store_true", help="no progress or summary output")
    ap.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    args = ap.parse_args()

    if args.list_rules:
        for name in ALL_RULES:
            print(f"{name:<26} {RULE_TYPE[name]:<10} {RULE_DESC[name]}")
        return

    try:
        rules = RuleEngine(disabled=args.disable_rule)
    except ValueError as e:
        print(f"ERROR: {e}. See --list-rules.", file=sys.stderr)
        sys.exit(2)

    events = load_events(args.input)  # exits 2 on a missing file or bad JSON

    llm = None
    if args.mode != "rules":
        check_ollama(args.model)
        llm = LLMClassifier(args.model, defended=not args.no_defences)
        llm.warm_up()  # model loading isn't counted in the timings

    detector = Detector(args.mode, rules, llm, defended=not args.no_defences,
                        llm_scope=args.llm_scope)
    _records, stats = run(detector, events, args.output, progress=not args.quiet)

    stats["input"], stats["output"] = str(args.input), str(args.output)
    if args.stats:
        Path(args.stats).parent.mkdir(parents=True, exist_ok=True)
        Path(args.stats).write_text(json.dumps(stats, indent=2), encoding="utf-8")
    if not args.quiet:
        print(summary_text(stats), file=sys.stderr)
        print(f"Wrote {stats['events']} detections to {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
