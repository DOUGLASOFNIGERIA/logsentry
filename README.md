# LogSentry: Brute-force Login Detector

Cybersecurity internship project for SkillMe, built over four weeks.

**Repository:** https://github.com/DOUGLASOFNIGERIA/logsentry
**Week 1 snapshot:** https://github.com/DOUGLASOFNIGERIA/logsentry/tree/week1

LogSentry reads authentication logs, extracts fields with a regular
expression, and detects repeated failed logins. Week 1 built the parser and
summary. Week 2 adds datetime conversion, top-5 IP counts, a sliding
two-minute window, and password-spray detection.

## Legal and ethical note

**Scanning or attacking systems you do not own or have written permission to test is illegal.**
This project uses only generated sample logs. It analyses only
`sample_auth.log`, a synthetic log file created for this exercise. It makes
no network connections, does not scan anything, and does not test any real
system.

## Week 2: Detecting Repeated Failed Logins (current)

- Converts every timestamp to a `datetime` object.
- Counts failed logins per IP and prints the top 5.
- Flags an IP with **5 or more failures within 2 minutes**.
- Flags an IP that fails against **4 or more distinct usernames within
  2 minutes** (password spraying, the stretch goal).
- Keeps the threshold, window, spray threshold, and top count in constants
  at the top of `logsentry.py`.
- Includes 13 pytest tests for positive, negative, boundary, and
  configuration cases.

What the sample log demonstrates:

| IP | Pattern | Result |
|---|---|---|
| `192.168.1.66` | 7 failures in 48 seconds | **flagged** as a burst |
| `192.168.1.77` | 6 failures in 60 seconds across 5 usernames | **flagged** as a burst and password spraying |
| `192.168.1.88` | 5 failures spread over 60 minutes | **not flagged** (outside the window) |
| `192.168.1.13` | 5 total failures, but never 5 within 2 minutes | **not flagged** |

## Features

- Reads the log with `with open(...)`, so the file closes automatically.
- Extracts `timestamp`, `user`, `ip`, and `status` using a regex with named
  groups, then parses the timestamp with `datetime.strptime`.
- Stores every parsed line as a dictionary in a list.
- Prints each parsed line, then a summary: total lines, valid entries,
  malformed lines, successful logins, and failed logins.
- Counts and skips malformed lines without crashing.
- Prints the top 5 IPs by failed-login count.
- Detects bursts with a sliding time window and flags the densest window
  per IP.
- Detects password spraying by counting distinct usernames per IP inside
  the same window.
- Explains total failures that were *not* flagged because they were spread
  too far apart.
- Accepts the log path and detection settings on the command line with
  `argparse`.
- Uses only the Python standard library at runtime (pytest for tests).

## Project structure

```
LogSentry/
├── logsentry.py                  # parser, summary, burst + spray detection
├── sample_auth.log               # 79 lines: 75 valid + 4 malformed
├── demo_output.txt               # saved Week 2 run
├── tests/
│   └── test_logsentry.py         # 13 pytest tests
├── pytest.ini
├── requirements-dev.txt
├── screenshots/
│   ├── week1/
│   │   ├── 01-code.png
│   │   ├── 02-parsing.png
│   │   └── 03-summary.png
│   └── week2/
│       ├── 01-config.png
│       ├── 02-detection.png
│       └── 03-tests.png
├── README.md
├── LINKEDIN_POST.md              # Week 1 checklist
├── LINKEDIN_POST_WEEK2.md        # Week 2 checklist
├── linkedin_caption.txt          # Week 1
├── linkedin_caption_week2.txt    # Week 2
├── linkedin_share_url.txt        # Week 1
├── linkedin_share_url_week2.txt  # Week 2
└── .gitignore
```

Screenshots are grouped by internship week: `screenshots/week1/`,
`screenshots/week2/`, and so on for later weeks.

## Log format

Each valid line follows this format:

```
YYYY-MM-DD HH:MM:SS | user=NAME | ip=192.168.1.X | status=SUCCESS|FAILED
```

Example:

```
2026-11-30 08:01:05 | user=alice | ip=192.168.1.10 | status=SUCCESS
2026-11-30 09:20:03 | user=alice | ip=192.168.1.77 | status=FAILED
```

The file has 79 physical lines: 75 valid entries and 4 deliberately
malformed lines (empty username, wrong separator, a plain warning message,
and an invalid IP). Week 1's baseline was 68 lines; Week 2 added a burst
from `192.168.1.77` and five failures from `192.168.1.88` spread over an
hour.

## Usage

Requires Python 3.8+ and no runtime dependencies.

```bash
# Parse the default sample_auth.log
python logsentry.py

# Only show the summary and alerts
python logsentry.py --quiet

# Change the burst threshold and window
python logsentry.py --threshold 3 --window-minutes 5

# Change the password-spray threshold
python logsentry.py --spray-threshold 3

# Show all options
python logsentry.py --help
```

## Example output

```
LogSentry - authentication log parser
======================================
Reading: sample_auth.log

Summary
-------
Total lines read    : 79
Valid entries       : 75
Malformed (skipped) : 4
Successful logins   : 37
Failed logins       : 38

Failed logins by IP (top 5)
---------------------------
192.168.1.66    7
192.168.1.77    6
192.168.1.13    5
192.168.1.88    5
192.168.1.12    3

Burst detection (5+ failures within 2 minutes)
----------------------------------------------
[ALERT] 192.168.1.66: 7 failures between 2026-11-30 09:05:01 and 2026-11-30 09:05:49
[ALERT] 192.168.1.77: 6 failures between 2026-11-30 09:20:03 and 2026-11-30 09:21:03
[OK]    192.168.1.13: 5 total failures, but none within 2 minutes
[OK]    192.168.1.88: 5 total failures, but none within 2 minutes

Password-spray detection (4+ usernames within 2 minutes)
--------------------------------------------------------
[ALERT] 192.168.1.77: 5 usernames across 6 failures between 2026-11-30 09:20:03 and 2026-11-30 09:21:03
        users: alice, bob, carol, dave, erin
```

The full run, including every parsed line, is in `demo_output.txt`.

## Tests

Install the test dependency and run pytest from the repository root:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

Expected result:

```
13 passed
```

The tests cover:

- parsing fields and converting timestamps to `datetime`;
- rejecting impossible timestamps and malformed lines;
- 5 failures inside 2 minutes being flagged;
- 5 failures spread over an hour **not** being flagged;
- successful logins and different IPs not being counted together;
- configurable threshold and window values;
- the inclusive window boundary;
- password spraying across many usernames;
- repeated failures against one username not being labelled spraying;
- top-5 ordering and limits.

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
| Total physical lines | 79 |
| Valid entries | 75 |
| Malformed (skipped) | 4 |
| Successful logins | 37 |
| Failed logins | 38 |

`75 valid + 4 malformed = 79 total`, and `37 success + 38 failed = 75 valid`.

Week 1's baseline was 68 lines with 64 valid, 37 successful, and 27 failed.
The `week1` Git tag preserves that exact state.

A naive `split("|")` count reports 40 `FAILED` strings because two malformed
lines also end in `status=FAILED`. The anchored regex rejects those lines,
which is why the correct failed count is 38.

## How the detection works

1. `parse_line()` turns the timestamp string into a `datetime` with
   `datetime.strptime`.
2. `detect_bursts()` groups failed entries by IP and sorts each group by
   time.
3. For every event, it extends a window while
   `next_time - start_time <= timedelta(minutes=2)`.
4. If the largest window for an IP contains at least 5 failures, the IP is
   flagged and the alert shows the window's start and end.
5. `192.168.1.88` has 5 failures, but they are 15 minutes apart, so no
   two-minute window contains more than one. It is not flagged.
6. `detect_password_spray()` repeats the window scan but counts distinct
   usernames. `192.168.1.77` fails against 5 usernames in 60 seconds, so it
   is flagged; `192.168.1.66` fails 7 times against only `alice`, so it is
   a burst but not spraying.

## How the regex works

```python
r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
r" \| user=(?P<user>[A-Za-z0-9_.-]+)"
r" \| ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
r" \| status=(?P<status>SUCCESS|FAILED)$"
```

- `(?P<name>...)` is a named group, so `match.groupdict()` returns a
  dictionary with `timestamp`, `user`, `ip`, and `status` keys.
- `^` and `$` anchor the pattern to the whole line, so a line with the
  wrong separator or a missing field is rejected.
- `[A-Za-z0-9_.-]+` accepts normal usernames but rejects an empty one.
- `\d{1,3}(?:\.\d{1,3}){3}` matches an IPv4-looking address.
- `SUCCESS|FAILED` keeps the status field to the two known values.

## Detection settings

All of these are constants at the top of `logsentry.py`:

```python
FAILURE_THRESHOLD = 5        # failures needed to flag one IP in a burst
WINDOW_MINUTES = 2           # sliding window length
SPRAY_USER_THRESHOLD = 4     # distinct usernames needed to flag spraying
TOP_IPS = 5                  # how many IPs to show in the count table
```

The same values can be overridden from the command line with
`--threshold`, `--window-minutes`, and `--spray-threshold`.

## What I learned

- Why authentication logs matter to defenders and how failed-login patterns
  reveal brute-force attempts.
- Reading files safely with `with open(...) as f`.
- Extracting structured fields from text with regular expressions and named
  groups.
- Converting timestamps with `datetime` and comparing them with
  `timedelta`.
- Counting with `collections.Counter` and grouping with
  `collections.defaultdict`.
- Implementing a sliding time window and choosing a threshold that avoids
  false positives.
- Detecting password spraying by counting distinct usernames.
- Writing positive and negative pytest cases, including the case that must
  *not* be flagged.
- The legal boundary: only analyse logs from systems you own or have written
  permission to test.

## Stretch goals

- Week 1: completed — `argparse` accepts an optional log path plus
  `--quiet` and `--threshold`.
- Week 2: completed — password-spray detection with a configurable
  distinct-username threshold.

## Submission checklist

- [x] Week 1 parser, summary, malformed-line handling, and README note.
- [x] Burst of failed logins added to `sample_auth.log`.
- [x] Timestamps converted to `datetime`.
- [x] Failed logins counted per IP with the top 5 printed.
- [x] 5+ failures within 2 minutes flagged.
- [x] 5 failures spread over an hour not flagged (test and sample log).
- [x] Threshold and window configurable in one place.
- [x] 13 pytest tests pass.
- [x] Stretch goal: password-spray detection.
- [x] Week 2 screenshots generated in `screenshots/week2/`.
- [x] Pushed to GitHub: https://github.com/DOUGLASOFNIGERIA/logsentry
- [ ] Post Week 2 on LinkedIn and submit the post link (see
      `LINKEDIN_POST_WEEK2.md`).
