# LogSentry: Brute-force Login Detector

Week 1 project for the SkillMe remote cybersecurity internship.

**Repository:** https://github.com/DOUGLASOFNIGERIA/logsentry

`logsentry.py` reads an authentication log line by line, extracts the
timestamp, username, IP address, and status with a regular expression,
stores every valid line as a dictionary, and prints a summary. Malformed
lines are counted and skipped instead of crashing the parser.

## Legal and ethical note

**Scanning or attacking systems you do not own or have written permission to test is illegal.**
This project uses only generated sample logs. It analyses
only `sample_auth.log`, a synthetic log file created for this exercise. It
makes no network connections, does not scan anything, and does not test any
real system.

## Features

- Reads the log with `with open(...)`, so the file closes automatically.
- Extracts `timestamp`, `user`, `ip`, and `status` using a regex with named groups.
- Stores every parsed line as a dictionary in a list.
- Prints each parsed line, then a summary: total lines, valid entries,
  malformed lines, successful logins, and failed logins.
- Counts and skips malformed lines without crashing.
- Flags IPs with 5 or more failed logins (the brute-force detection part).
- Accepts the log file path as a command-line argument with `argparse`
  (the optional stretch goal).
- Uses only the Python standard library.

## Project structure

```
LogSentry/
├── sample_auth.log    # synthetic log: 64 valid lines + 4 malformed lines
├── logsentry.py       # parser and summary
├── demo_output.txt    # saved output from a real run
├── screenshots/       # demo images for the LinkedIn post
├── README.md
├── LINKEDIN_POST.md   # posting checklist
├── linkedin_caption.txt
├── linkedin_share_url.txt
└── .gitignore
```

## Log format

Each valid line follows this format:

```
YYYY-MM-DD HH:MM:SS | user=NAME | ip=192.168.1.X | status=SUCCESS|FAILED
```

Example:

```
2026-11-30 08:01:05 | user=alice | ip=192.168.1.10 | status=SUCCESS
2026-11-30 09:05:01 | user=alice | ip=192.168.1.66 | status=FAILED
```

The sample file also contains four deliberately malformed lines (empty
username, wrong separator, a plain warning message, and an invalid IP) to
prove the parser skips bad input instead of crashing.

## Usage

Requires Python 3.8+ and no external packages.

```bash
# Parse the default sample_auth.log
python logsentry.py

# Parse a specific file
python logsentry.py path/to/auth.log

# Only show the summary
python logsentry.py --quiet

# Change the suspicious-IP threshold
python logsentry.py --threshold 3

# Show all options
python logsentry.py --help
```

## Example output

```
LogSentry - authentication log parser
======================================
Reading: sample_auth.log

[OK]   2026-11-30 08:01:05 | alice    | 192.168.1.10    | SUCCESS
[OK]   2026-11-30 08:03:12 | bob      | 192.168.1.11    | SUCCESS
[SKIP] line 11: 2026-11-30 08:19:00 | user= | ip=192.168.1.20 | status=FAILED
...

Summary
-------
Total lines read    : 68
Valid entries       : 64
Malformed (skipped) : 4
Successful logins   : 37
Failed logins       : 27

Suspicious IPs (5+ failed logins)
-----------------------------------
192.168.1.66    7 failed attempt(s)
192.168.1.13    5 failed attempt(s)
```

The full saved run is in `demo_output.txt`.

## Manual count verification

The summary was checked independently with PowerShell, using a separate
regex filter over the raw file:

```powershell
$lines = Get-Content sample_auth.log
$valid = $lines | Where-Object {
    $_ -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \| user=\S+ \| ip=\d{1,3}(\.\d{1,3}){3} \| status=(SUCCESS|FAILED)$'
}
$valid.Count
($valid | Where-Object { $_ -match 'status=SUCCESS$' }).Count
($valid | Where-Object { $_ -match 'status=FAILED$' }).Count
```

| Check | Count |
|---|---|
| Total physical lines | 68 |
| Valid entries | 64 |
| Malformed (skipped) | 4 |
| Successful logins | 37 |
| Failed logins | 27 |

`64 valid + 4 malformed = 68 total`, and `37 success + 27 failed = 64 valid`.

A naive `split("|")` count reports 29 `FAILED` strings because two malformed
lines also end in `status=FAILED`. The anchored regex rejects those lines,
which is why the correct failed count is 27.

## How the regex works

```python
r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
r" \| user=(?P<user>[A-Za-z0-9_.-]+)"
r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
r" \| status=(?P<status>SUCCESS|FAILED)$"
```

- `(?P<name>...)` is a named group, so `match.groupdict()` returns a
  dictionary with `timestamp`, `user`, `ip`, and `status` keys.
- `^` and `$` anchor the pattern to the whole line, so a line with the wrong
  separator or a missing field is rejected.
- `[A-Za-z0-9_.-]+` accepts normal usernames but rejects an empty one.
- `\d{1,3}(?:\.\d{1,3}){3}` matches an IPv4-looking address.
- `SUCCESS|FAILED` keeps the status field to the two known values.

## What I learned

- Why authentication logs matter to defenders and how failed-login patterns
  can reveal brute-force attempts.
- Reading files safely with `with open(...) as f`.
- Extracting structured fields from text with regular expressions and named
  groups.
- Storing parsed records as dictionaries and summarizing them with
  `collections.Counter`.
- Writing parsers defensively: count and skip malformed input instead of
  crashing.
- The legal boundary: only analyse logs from systems you own or have written
  permission to test.

## Stretch goal

Completed: `argparse` accepts an optional `logfile` path, plus `--quiet` and
`--threshold` options.

## Submission checklist

- [x] `sample_auth.log` has 68 lines (64 valid + 4 malformed).
- [x] `logsentry.py` extracts timestamp, user, IP, and status.
- [x] Parsed lines are stored as dictionaries in a list.
- [x] Summary prints totals and matches an independent manual count.
- [x] Malformed lines are counted and skipped without crashing.
- [x] README contains the legal and ethical note.
- [x] Stretch goal: `argparse` support.
- [x] Local Git repository initialized and committed on `main`.
- [x] Pushed to GitHub: https://github.com/DOUGLASOFNIGERIA/logsentry
- [x] Demo screenshots generated in `screenshots/`.
- [ ] Post the demo on LinkedIn and submit the post link (see
      `LINKEDIN_POST.md`).
