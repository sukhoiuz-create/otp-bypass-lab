#!/usr/bin/env python3
"""
analyze_logs.py - detect OTP brute-force attacks from demostore logs
====================================================================

Reads the structured log written by the demostore app and flags OTP
brute-force attempts. It is the "blue team" side of the otp-bypass-lab
project: the same brute force we launched in the attack step leaves a loud
footprint here, and this script finds it automatically.

Detection signals used:
  1. Burst of OTP_FAIL from one IP inside a short time window (sliding window).
  2. Sequential "tried=" codes (000001, 000002, ...) -> a machine, not a human.
  3. An OTP_SUCCESS right after a burst -> the account was actually breached.

Log line format (one event per line):
  2026-12-18 20:55:30 | WARNING | OTP_FAIL | ip=10.10.10.20 | user=alice | tried=100920

Example:
  python3 analyze_logs.py --log ../logs/demostore.log --window 60 --threshold 10
"""

import argparse
import os
from collections import defaultdict, deque
from datetime import datetime

# ANSI colors for a readable report (fall back to plain text if not a TTY).
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"


def parse_line(line):
    """Turn one log line into a dict, or return None if it doesn't fit.

    Returns e.g.:
      {"time": datetime(...), "level": "WARNING", "event": "OTP_FAIL",
       "ip": "10.10.10.20", "user": "alice", "tried": "100920"}
    """
    parts = [p.strip() for p in line.strip().split("|")]
    if len(parts) < 3:
        return None
    try:
        ts = datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None

    event = {"time": ts, "level": parts[1], "event": parts[2]}
    # Remaining parts are key=value fields.
    for field in parts[3:]:
        if "=" in field:
            key, _, value = field.partition("=")
            event[key.strip()] = value.strip()
    return event


def load_events(path):
    """Read and parse every usable line from the log file."""
    if not os.path.exists(path):
        raise SystemExit(f"[!] Log file not found: {path}")
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parsed = parse_line(line)
            if parsed:
                events.append(parsed)
    return events


def max_in_window(times, window_seconds):
    """Given sorted event times, return the most that fall in any time window
    of `window_seconds`, plus the start/end of that busiest window."""
    times = sorted(times)
    best = 0
    best_span = (None, None)
    left = 0
    dq = deque()
    for t in times:
        dq.append(t)
        # Drop events older than `window_seconds` from the left edge.
        while (t - dq[0]).total_seconds() > window_seconds:
            dq.popleft()
        if len(dq) > best:
            best = len(dq)
            best_span = (dq[0], t)
    return best, best_span


def range_coverage(tried_codes):
    """Return how densely the guesses fill a contiguous numeric range.

    A brute-force script walks a whole block of codes (100001, 100002, ...),
    so the distinct codes nearly fill the span between the smallest and
    largest guess -> coverage close to 1.0 (100%). A human enters only a few
    scattered codes, so coverage is tiny. This works even when the attack is
    multi-threaded and the codes arrive out of order in the log.
    """
    nums = set()
    for code in tried_codes:
        if code is not None and code.isdigit():
            nums.add(int(code))
    if len(nums) < 3:
        return 0.0
    span = max(nums) - min(nums) + 1
    return len(nums) / span


def analyze(events, window, threshold):
    """Group events per IP and decide whether each IP looks like an attacker."""
    fails = defaultdict(list)       # ip -> [(datetime, tried_code), ...]
    success = defaultdict(list)     # ip -> [datetime, ...]
    users = defaultdict(set)        # ip -> {usernames}
    blocked = defaultdict(int)      # ip -> count of lock/rate-limit responses
    alerts = defaultdict(int)       # ip -> count of app's own BRUTE_FORCE_ALERTs

    for e in events:
        ip = e.get("ip", "unknown")
        ev = e["event"]
        if ev == "OTP_FAIL":
            fails[ip].append((e["time"], e.get("tried")))
            users[ip].add(e.get("user", "?"))
        elif ev == "OTP_SUCCESS":
            success[ip].append(e["time"])
            users[ip].add(e.get("user", "?"))
        elif ev in ("OTP_LOCKED", "OTP_RATELIMIT", "LOGIN_BLOCKED_LOCKED", "OTP_EXPIRED"):
            # These only appear in the SECURE app: the defense pushing back.
            blocked[ip] += 1
            users[ip].add(e.get("user", "?"))
        elif ev == "BRUTE_FORCE_ALERT":
            alerts[ip] += 1
            users[ip].add(e.get("user", "?"))

    findings = []
    all_ips = set(fails) | set(blocked) | set(alerts) | set(success)
    for ip in all_ips:
        records = fails.get(ip, [])
        times = [t for t, _ in records]
        burst, span = max_in_window(times, window)
        # Measure code coverage only within the busiest window, so unrelated
        # earlier guesses from the same IP don't distort the range.
        if span[0] is not None:
            window_codes = [code for t, code in records if span[0] <= t <= span[1]]
        else:
            window_codes = []
        coverage = range_coverage(window_codes)

        # An IP is an attacker if EITHER the raw burst is big (vulnerable app),
        # OR the secure app already pushed back (alert / lock / rate limit).
        defended = alerts[ip] > 0 or blocked[ip] >= 3
        is_attack = burst >= threshold or defended
        breached = bool(success[ip]) and is_attack

        findings.append({
            "ip": ip,
            "total_fails": len(records),
            "burst": burst,
            "window": window,
            "span": span,
            "coverage": coverage,
            "users": users[ip],
            "is_attack": is_attack,
            "breached": breached,
            "defended": defended,
            "blocked": blocked[ip],
            "alerts": alerts[ip],
            "success_times": success[ip],
        })
    # Most suspicious first: breaches, then alerts, then biggest burst.
    findings.sort(key=lambda f: (f["breached"], f["alerts"], f["burst"]), reverse=True)
    return findings


def hms(dt):
    return dt.strftime("%H:%M:%S") if dt else "?"


def report(findings, window, threshold, use_color):
    def c(color, text):
        return f"{color}{text}{RESET}" if use_color else text

    print("=" * 64)
    print(c(BOLD, " OTP brute-force detector  -  demostore log analysis"))
    print(f" Rule: {threshold}+ failed OTP from one IP within {window}s = attack")
    print("=" * 64)

    attacks = [f for f in findings if f["is_attack"]]
    if not attacks:
        print(c(GREEN, "[OK] No brute-force pattern detected."))
        print(f"     Inspected {len(findings)} source IP(s).")
        return

    for f in findings:
        if not f["is_attack"]:
            continue
        if f["breached"]:
            verdict = c(RED, "ACCOUNT BREACHED")
        elif f["defended"]:
            verdict = c(GREEN, "BRUTE-FORCE BLOCKED BY DEFENSES")
        else:
            verdict = c(YELLOW, "BRUTE-FORCE ATTEMPT")
        print()
        print(c(BOLD, f" [!] {verdict}"))
        print(f"     Source IP     : {f['ip']}")
        print(f"     Target user   : {', '.join(sorted(f['users']))}")
        print(f"     Failed OTPs   : {f['total_fails']} total, "
              f"{f['burst']} within {window}s window")
        print(f"     Attack window : {hms(f['span'][0])} -> {hms(f['span'][1])}")
        if f["coverage"]:
            print(f"     Automation    : {f['coverage']*100:.0f}% range coverage "
                  f"(a contiguous block of codes was swept -> scripted)")
        if f["blocked"] or f["alerts"]:
            print(f"     Defense log   : {f['alerts']} alert(s), "
                  f"{f['blocked']} lock/rate-limit response(s)")
        if f["breached"]:
            print(c(RED, f"     OUTCOME       : OTP guessed! Login succeeded at "
                        f"{hms(f['success_times'][-1])}"))
        elif f["defended"]:
            print(c(GREEN, "     OUTCOME       : stopped by the app — no breach"))
        else:
            print(f"     Outcome       : no successful OTP (attack failed)")

    print()
    print("=" * 64)
    print(c(BOLD, f" Summary: {len(attacks)} attacking IP(s), "
                  f"{sum(1 for f in attacks if f['breached'])} breach(es)."))
    print("=" * 64)


def main():
    parser = argparse.ArgumentParser(description="Detect OTP brute-force in demostore logs")
    default_log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "logs", "demostore.log")
    parser.add_argument("--log", default=default_log, help="Path to demostore.log")
    parser.add_argument("--window", type=int, default=60,
                        help="Time window in seconds (default 60)")
    parser.add_argument("--threshold", type=int, default=10,
                        help="Failed OTPs in the window that count as an attack (default 10)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = parser.parse_args()

    events = load_events(args.log)
    findings = analyze(events, args.window, args.threshold)
    use_color = (not args.no_color) and os.isatty(1)
    report(findings, args.window, args.threshold, use_color)

    # Exit code 1 if any attack was found -> handy for automation/alerting.
    raise SystemExit(1 if any(f["is_attack"] for f in findings) else 0)


if __name__ == "__main__":
    main()
