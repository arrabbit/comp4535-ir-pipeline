"""Generate realistic, repeatable NORMAL traffic against the Stage 1 app.

Why: to measure false alarms, the detectors need plenty of ordinary staff
activity whose labels we know for certain.

Each simulated staff member runs at the same time as the others, in its own
thread, with:
  - their own IP (sent in the X-Forwarded-For header, which nginx logs)
  - their own browser user agent
  - their own cookie jar, so they keep their session after logging in
  - their own random-number generator seeded from --seed, so the same seed
    replays exactly the same requests
A session: home page, login page, log in (about 1 in 10 first mistype the
password), 5-10 random searches, document downloads and profile views, and
usually a logout. Every session uses a different username, because the
app's session ID is MD5(username): two sessions as the same user from two
IPs would look like a hijack.
After all sessions finish, one "normal" row per session is added to the
ground-truth CSV.

Run from the repo root:
    python stage3-detector/normal_traffic.py --sessions 3 --speed 4
"""

import sys

sys.dont_write_bytecode = True  # no __pycache__ next to the scripts

import argparse
import random
import threading
import time

import requests

from common import DATA_DIR, append_ground_truth, utc_now

# The 20 staff accounts in the app (password = username + "123").
USERS = [
    "s.moon", "t.mask", "s.mercury", "s.mars", "s.jupiter", "s.venus",
    "s.chibimoon", "s.uranus", "s.neptune", "s.pluto", "s.saturn", "c.luna",
    "c.artemis", "c.diana", "s.fighter", "s.maker", "s.healer", "q.beryl",
    "g.jadeite", "g.kunzite",
]

# The two documents the app lists for download.
FILES = ["sailor_uniform_policy.txt", "kitty_feeding_schedule.txt"]

# Staff names and departments from seed.py, plus two harmless apostrophe
# names. The apostrophes break the vulnerable SQL and cause a DB error:
# an expected, realistic false-alarm test.
SEARCHES = [
    "usagi", "tsukino", "Ami Mizuno", "Rei Hino", "luna", "kou", "moon",
    "haruka", "Outer Senshi", "Sailor Support", "s.mars", "o'brien", "d'arcy",
]

# Real browser user agents (Chrome, Safari, Firefox, Linux Chrome, Edge).
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]

# What a logged-in user does, and how often: a search is 4 times as likely
# as viewing the document list.
ACTIONS = ["search", "file_list", "download", "profile"]
ACTION_WEIGHTS = [4, 1, 2, 2]

# Stops the threads' progress messages from being printed on top of each other.
print_lock = threading.Lock()


def log(msg):
    """Print one progress line safely from any thread."""
    with print_lock:
        print(msg, flush=True)


def build_plan(i, seed, speed, first_ip):
    """Decide, before sending anything, every request session i will make.

    Returns the user, IP, user agent and a list of steps
    (pause before it, method, path, query parameters, form data). Pauses are
    2-8 seconds divided by `speed`.
    Why plan first: the plan depends only on the seed, so --dry-run prints
    exactly what a real run sends, and the same seed always replays the same
    traffic.
    Example: session 0 with seed 1 is t.mask from 10.0.0.101:
             GET /, GET /login, POST /login, GET /search?q=kou, ...
    """
    rng = random.Random(seed * 100 + i)
    user = USERS[(seed + i) % len(USERS)]  # distinct for i < 20
    steps = []

    def add(method, path, params=None, data=None):
        """Append one step; the first step has no pause before it."""
        pause = 0.0 if not steps else rng.uniform(2, 8) / speed
        steps.append((pause, method, path, params, data))

    add("GET", "/")
    add("GET", "/login")
    if rng.random() < 0.10:
        add("POST", "/login", data={"username": user, "password": user + "123x"})
    add("POST", "/login", data={"username": user, "password": user + "123"})

    for _ in range(rng.randint(5, 10)):
        action = rng.choices(ACTIONS, weights=ACTION_WEIGHTS)[0]
        if action == "search":
            add("GET", "/search", params={"q": rng.choice(SEARCHES)})
        elif action == "file_list":
            add("GET", "/download")
        elif action == "download":
            add("GET", "/download", params={"file": rng.choice(FILES)})
        else:
            add("GET", "/profile")

    if rng.random() < 0.80:
        add("GET", "/logout")

    return {
        "index": i,
        "user": user,
        "ip": f"10.0.0.{first_ip + i}",
        # Rotate so neighbouring sessions always have different browsers.
        "user_agent": USER_AGENTS[(seed + i) % len(USER_AGENTS)],
        "steps": steps,
    }


def describe(step):
    """One planned step as a line for --dry-run, e.g.
    "  + 4.60s  GET  /search?q=kou"."""
    pause, method, path, params, data = step
    extra = ""
    if params:
        extra = "?" + "&".join(f"{k}={v}" for k, v in params.items())
    if data:
        extra += f"  form(username={data['username']}, password={data['password']})"
    return f"  +{pause:5.2f}s  {method:4} {path}{extra}"


class SessionRunner(threading.Thread):
    """Plays one session's plan against the app, in its own thread.

    Records the session's start and end time (they become the ground-truth
    row), how many requests were sent and their HTTP status codes. If the
    very first request can't connect, the app is down: it sets `unreachable`
    and stops.
    """

    def __init__(self, plan, base_url):
        super().__init__(daemon=True)
        self.plan = plan
        self.base_url = base_url.rstrip("/")
        self.start_utc = None
        self.end_utc = None
        self.requests_sent = 0
        self.statuses = {}
        self.error = None
        self.unreachable = False

    def run(self):
        """Send each planned request with its pause, then wait 1 s so the
        recorded end time covers the last request's log lines."""
        p = self.plan
        s = requests.Session()
        s.headers.update({"X-Forwarded-For": p["ip"], "User-Agent": p["user_agent"]})
        self.start_utc = utc_now()
        log(f"[session {p['index'] + 1}] start {p['user']} from {p['ip']}")
        try:
            for pause, method, path, params, data in p["steps"]:
                if pause:
                    time.sleep(pause)
                r = s.request(method, self.base_url + path, params=params,
                              data=data, timeout=30)
                self.requests_sent += 1
                # 4xx/5xx are normal outcomes for a browsing user; just count them.
                self.statuses[r.status_code] = self.statuses.get(r.status_code, 0) + 1
        except requests.ConnectionError as e:
            # Refused on the very first request means the app isn't up at all.
            self.unreachable = self.requests_sent == 0
            self.error = f"{type(e).__name__}: {e}"
            if self.unreachable:
                self.end_utc = utc_now()
                return
        except requests.RequestException as e:
            self.error = f"{type(e).__name__}: {e}"
        time.sleep(1)
        self.end_utc = utc_now()
        status = "error: " + self.error if self.error else "done"
        log(f"[session {p['index'] + 1}] {status} - {self.requests_sent} requests, "
            f"statuses {dict(sorted(self.statuses.items()))}")


def main():
    """Command line. Example:
    python stage3-detector/normal_traffic.py --sessions 3 --speed 4
    --dry-run prints the plan without sending; --gt-out chooses where the
    "normal" rows go (default data/normal_runs.csv, kept separate from
    Anna's data/ground_truth.csv; run IDs continue from those already in
    it)."""
    ap = argparse.ArgumentParser(description="Generate replayable normal traffic.")
    ap.add_argument("--base-url", default="http://127.0.0.1:8080")
    ap.add_argument("--sessions", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--speed", type=float, default=1.0,
                    help="speed-up factor for pauses (4 = four times faster)")
    ap.add_argument("--first-ip", type=int, default=101)
    ap.add_argument("--run-prefix", default="n")
    ap.add_argument("--gt-out", default=str(DATA_DIR / "normal_runs.csv"))
    ap.add_argument("--dry-run", action="store_true",
                    help="print each user's planned requests without sending")
    args = ap.parse_args()

    if not 1 <= args.sessions <= len(USERS):
        ap.error(f"--sessions must be between 1 and {len(USERS)} "
                 f"(each session needs its own username)")
    if args.speed <= 0:
        ap.error("--speed must be positive")
    if not (1 <= args.first_ip and args.first_ip + args.sessions - 1 <= 254):
        ap.error("IPs must stay within 10.0.0.1-254")

    plans = [build_plan(i, args.seed, args.speed, args.first_ip)
             for i in range(args.sessions)]

    if args.dry_run:
        for p in plans:
            print(f"Session {p['index'] + 1}: {p['user']} from {p['ip']}")
            print(f"  UA: {p['user_agent']}")
            for step in p["steps"]:
                print(describe(step))
        print(f"Dry run: {sum(len(p['steps']) for p in plans)} requests planned, none sent.")
        return

    runners = [SessionRunner(p, args.base_url) for p in plans]
    t0 = time.time()
    for r in runners:
        r.start()
    for r in runners:
        r.join()

    if any(r.unreachable for r in runners):
        # No ground truth is written for a run that never reached the app.
        print(f"ERROR: cannot reach {args.base_url}. Is the app running? "
              f"`docker compose up` in stage1-container", file=sys.stderr)
        sys.exit(2)

    # Run IDs continue from whatever is already in the file (n04... on a rerun).
    run_ids = append_ground_truth(args.gt_out, args.run_prefix, [
        {"start_utc": r.start_utc, "end_utc": r.end_utc, "label": "normal",
         "src_ip": r.plan["ip"]} for r in runners])

    total = sum(r.requests_sent for r in runners)
    failed = [r for r in runners if r.error]
    print(f"\nSummary: {len(runners)} sessions, {total} requests in "
          f"{time.time() - t0:.1f} s, {len(failed)} session(s) with errors.")
    for run_id, r in zip(run_ids, runners):
        p = r.plan
        print(f"  {run_id}  {p['ip']:<12} {p['user']:<12} "
              f"{r.start_utc} -> {r.end_utc}  {r.requests_sent} requests")
    print(f"Ground truth appended to {args.gt_out}")


if __name__ == "__main__":
    main()
