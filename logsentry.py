#!/usr/bin/env python3
"""LogSentry: parse an authentication log and summarize login activity.

This is a learning project. It only reads a local text file; it does not
connect to, scan, or attack any system.
"""

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

# One compiled pattern is reused for every line. Named groups let us pull
# fields out by name instead of remembering numeric indexes.
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
    r" \| user=(?P<user>[A-Za-z0-9_.-]+)"
    r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
    r" \| status=(?P<status>SUCCESS|FAILED)$"
)


def parse_line(line):
    """Return a dict of fields if the line matches, otherwise None."""
    match = LOG_PATTERN.match(line)
    if match is None:
        return None
    return match.groupdict()


def print_summary(entries, malformed, total, threshold):
    """Print totals plus any IPs with at least `threshold` failed logins."""
    successes = sum(1 for entry in entries if entry["status"] == "SUCCESS")
    failures = len(entries) - successes

    failed_by_ip = Counter(
        entry["ip"] for entry in entries if entry["status"] == "FAILED"
    )

    print()
    print("Summary")
    print("-------")
    print(f"Total lines read    : {total}")
    print(f"Valid entries       : {len(entries)}")
    print(f"Malformed (skipped) : {malformed}")
    print(f"Successful logins   : {successes}")
    print(f"Failed logins       : {failures}")

    suspicious = sorted(
        ((ip, count) for ip, count in failed_by_ip.items() if count >= threshold),
        key=lambda item: (-item[1], item[0]),
    )
    if suspicious:
        print()
        print(f"Suspicious IPs ({threshold}+ failed logins)")
        print("-----------------------------------")
        for ip, count in suspicious:
            print(f"{ip:<15} {count} failed attempt(s)")
    else:
        print()
        print(f"No IP reached {threshold} failed logins.")


def main():
    parser = argparse.ArgumentParser(
        description="Parse an authentication log and summarize successful and failed logins."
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
        help="suppress per-line output and print only the summary",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="failed-login count that marks an IP as suspicious (default: 5)",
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

    print_summary(entries, malformed, total, args.threshold)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
