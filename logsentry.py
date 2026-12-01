#!/usr/bin/env python3
"""LogSentry: parse authentication logs and detect repeated failed logins.

Week 1 reads and summarizes the log. Week 2 adds a sliding time window:
it flags an IP with too many failures in a short period (brute force) and
an IP that fails against many different usernames (password spraying).

This is a learning project. It only reads local text files; it does not
connect to, scan, or attack any system.
"""

import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# Detection settings: change these in one place.
# ---------------------------------------------------------------------------
FAILURE_THRESHOLD = 5        # failures needed to flag one IP in a burst
WINDOW_MINUTES = 2           # sliding window length
SPRAY_USER_THRESHOLD = 4     # distinct usernames needed to flag spraying
TOP_IPS = 5                  # how many IPs to show in the count table

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# One compiled pattern is reused for every line. Named groups let us pull
# fields out by name instead of remembering numeric indexes.
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r" \| user=(?P<user>[A-Za-z0-9_.-]+)"
    r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    r" \| status=(?P<status>SUCCESS|FAILED)$"
)


def parse_line(line):
    """Return a dict of fields plus a datetime, or None if the line is bad."""
    match = LOG_PATTERN.match(line)
    if match is None:
        return None

    record = match.groupdict()
    try:
        record["dt"] = datetime.strptime(record["timestamp"], TIMESTAMP_FORMAT)
    except ValueError:
        # The regex matched, but the date/time itself is impossible.
        return None
    return record


def failed_by_ip(entries):
    """Return a Counter of failed logins per IP."""
    return Counter(
        entry["ip"] for entry in entries if entry["status"] == "FAILED"
    )


def top_failed_ips(entries, limit=TOP_IPS):
    """Return the most-failed IPs as (ip, count), sorted deterministically."""
    counts = failed_by_ip(entries)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return ordered[:limit]


def detect_bursts(entries, threshold=FAILURE_THRESHOLD, window=None):
    """Flag IPs with >= threshold failures inside a sliding time window.

    For each IP, the events are sorted by time and every possible window is
    checked. The densest window is returned as one alert per IP.
    """
    if window is None:
        window = timedelta(minutes=WINDOW_MINUTES)

    failures = defaultdict(list)
    for entry in entries:
        if entry["status"] == "FAILED":
            failures[entry["ip"]].append(entry)

    alerts = []
    for ip, events in failures.items():
        events.sort(key=lambda entry: entry["dt"])
        best = None

        for start_index, start in enumerate(events):
            end_index = start_index
            while (
                end_index + 1 < len(events)
                and events[end_index + 1]["dt"] - start["dt"] <= window
            ):
                end_index += 1

            count = end_index - start_index + 1
            if best is None or count > best["count"]:
                best = {
                    "ip": ip,
                    "count": count,
                    "start": start["dt"],
                    "end": events[end_index]["dt"],
                    "usernames": {
                        event["user"]
                        for event in events[start_index : end_index + 1]
                    },
                }

        if best is not None and best["count"] >= threshold:
            alerts.append(best)

    alerts.sort(key=lambda alert: (-alert["count"], alert["ip"]))
    return alerts


def detect_password_spray(entries, user_threshold=SPRAY_USER_THRESHOLD, window=None):
    """Flag one IP that fails against many distinct usernames in a window."""
    if window is None:
        window = timedelta(minutes=WINDOW_MINUTES)

    failures = defaultdict(list)
    for entry in entries:
        if entry["status"] == "FAILED":
            failures[entry["ip"]].append(entry)

    alerts = []
    for ip, events in failures.items():
        events.sort(key=lambda entry: entry["dt"])
        best = None

        for start_index, start in enumerate(events):
            end_index = start_index
            while (
                end_index + 1 < len(events)
                and events[end_index + 1]["dt"] - start["dt"] <= window
            ):
                end_index += 1

            window_events = events[start_index : end_index + 1]
            usernames = {event["user"] for event in window_events}
            if best is None or len(usernames) > best["user_count"]:
                best = {
                    "ip": ip,
                    "user_count": len(usernames),
                    "count": len(window_events),
                    "start": start["dt"],
                    "end": events[end_index]["dt"],
                    "usernames": usernames,
                }

        if best is not None and best["user_count"] >= user_threshold:
            alerts.append(best)

    alerts.sort(key=lambda alert: (-alert["user_count"], alert["ip"]))
    return alerts


def format_window(window):
    """Format a timedelta for humans, e.g. '2 minutes' or '90 seconds'."""
    seconds = int(window.total_seconds())
    if seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    return f"{seconds} seconds"


def print_summary(entries, malformed, total):
    """Print counts and the top IPs by total failed logins."""
    successes = sum(1 for entry in entries if entry["status"] == "SUCCESS")
    failures = len(entries) - successes

    print()
    print("Summary")
    print("-------")
    print(f"Total lines read    : {total}")
    print(f"Valid entries       : {len(entries)}")
    print(f"Malformed (skipped) : {malformed}")
    print(f"Successful logins   : {successes}")
    print(f"Failed logins       : {failures}")

    header = f"Failed logins by IP (top {TOP_IPS})"
    print()
    print(header)
    print("-" * len(header))
    top = top_failed_ips(entries)
    if top:
        for ip, count in top:
            print(f"{ip:<15} {count}")
    else:
        print("No failed logins.")


def print_detections(entries, threshold, window, spray_threshold):
    """Print burst alerts, non-alerts, and password-spray alerts."""
    bursts = detect_bursts(entries, threshold, window)

    header = f"Burst detection ({threshold}+ failures within {format_window(window)})"
    print()
    print(header)
    print("-" * len(header))
    if bursts:
        for alert in bursts:
            print(
                f"[ALERT] {alert['ip']}: {alert['count']} failures "
                f"between {alert['start']} and {alert['end']}"
            )
    else:
        print("No bursts detected.")

    # Show the opposite case on purpose: enough total failures, but spread
    # too far apart to be a burst.
    burst_ips = {alert["ip"] for alert in bursts}
    for ip, count in sorted(
        failed_by_ip(entries).items(), key=lambda item: (-item[1], item[0])
    ):
        if count >= threshold and ip not in burst_ips:
            print(
                f"[OK]    {ip}: {count} total failures, but none within "
                f"{format_window(window)}"
            )

    sprays = detect_password_spray(entries, spray_threshold, window)
    header = (
        f"Password-spray detection ({spray_threshold}+ usernames within "
        f"{format_window(window)})"
    )
    print()
    print(header)
    print("-" * len(header))
    if sprays:
        for alert in sprays:
            users = ", ".join(sorted(alert["usernames"]))
            print(
                f"[ALERT] {alert['ip']}: {alert['user_count']} usernames "
                f"across {alert['count']} failures between "
                f"{alert['start']} and {alert['end']}"
            )
            print(f"        users: {users}")
    else:
        print("No password spraying detected.")


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Parse an authentication log, summarize it, and flag repeated "
            "failed logins within a sliding time window."
        )
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        default=None,
        help="path to the authentication log (default: sample_auth.log next to this script)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress per-line output and print only the summary and alerts",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=FAILURE_THRESHOLD,
        help=f"failures needed to flag a burst (default: {FAILURE_THRESHOLD})",
    )
    parser.add_argument(
        "-w",
        "--window-minutes",
        type=float,
        default=WINDOW_MINUTES,
        help=f"sliding window length in minutes (default: {WINDOW_MINUTES})",
    )
    parser.add_argument(
        "-s",
        "--spray-threshold",
        type=int,
        default=SPRAY_USER_THRESHOLD,
        help=(
            "distinct usernames needed to flag password spraying "
            f"(default: {SPRAY_USER_THRESHOLD})"
        ),
    )
    args = parser.parse_args()

    path = (
        Path(args.logfile)
        if args.logfile is not None
        else Path(__file__).resolve().with_name("sample_auth.log")
    )
    try:
        handle = path.open("r", encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        print(f"error: cannot open {path}: {exc}", file=sys.stderr)
        return 1

    window = timedelta(minutes=args.window_minutes)
    entries = []
    malformed = 0
    total = 0

    print("LogSentry - authentication log parser")
    print("======================================")
    print(f"Reading: {path}")
    if not args.quiet:
        print()

    with handle:
        for line_number, raw_line in enumerate(handle, start=1):
            total += 1
            line = raw_line.rstrip("\r\n")
            record = parse_line(line)

            if record is None:
                malformed += 1
                if not args.quiet:
                    print(f"[SKIP] line {line_number}: {line}")
                continue

            entries.append(record)
            if not args.quiet:
                print(
                    f"[OK]   {record['timestamp']} | "
                    f"{record['user']:<8} | {record['ip']:<15} | {record['status']}"
                )

    print_summary(entries, malformed, total)
    print_detections(entries, args.threshold, window, args.spray_threshold)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
