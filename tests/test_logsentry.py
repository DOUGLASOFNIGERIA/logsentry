"""Tests for LogSentry Week 2 detection logic."""

from datetime import datetime, timedelta

from logsentry import (
    detect_bursts,
    detect_password_spray,
    parse_line,
    top_failed_ips,
)

BASE = datetime(2026, 11, 30, 9, 0, 0)


def make_entry(minutes=0, seconds=0, user="alice", ip="192.168.1.10", status="FAILED"):
    """Build one parsed log entry at a known offset from BASE."""
    dt = BASE + timedelta(minutes=minutes, seconds=seconds)
    return {
        "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S"),
        "user": user,
        "ip": ip,
        "status": status,
        "dt": dt,
    }


def test_parse_line_extracts_fields_and_datetime():
    record = parse_line(
        "2026-11-30 09:05:01 | user=alice | ip=192.168.1.66 | status=FAILED"
    )

    assert record is not None
    assert record["timestamp"] == "2026-11-30 09:05:01"
    assert record["user"] == "alice"
    assert record["ip"] == "192.168.1.66"
    assert record["status"] == "FAILED"
    assert record["dt"] == datetime(2026, 11, 30, 9, 5, 1)


def test_parse_line_rejects_impossible_timestamp():
    assert (
        parse_line(
            "2026-13-40 09:05:01 | user=alice | ip=192.168.1.66 | status=FAILED"
        )
        is None
    )


def test_parse_line_rejects_malformed_line():
    assert parse_line("WARNING: log rotation completed") is None


def test_burst_flags_five_failures_in_two_minutes():
    events = [make_entry(seconds=i * 20) for i in range(5)]

    alerts = detect_bursts(events)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.10"
    assert alerts[0]["count"] == 5


def test_burst_does_not_flag_five_failures_over_one_hour():
    events = [make_entry(minutes=i * 15) for i in range(5)]

    assert detect_bursts(events) == []


def test_burst_ignores_successful_logins():
    events = [make_entry(seconds=i * 20, status="SUCCESS") for i in range(5)]

    assert detect_bursts(events) == []


def test_burst_does_not_mix_different_ips():
    events = [
        make_entry(seconds=i * 20, ip=f"192.168.1.{10 + i}")
        for i in range(5)
    ]

    assert detect_bursts(events) == []


def test_burst_threshold_and_window_are_configurable():
    events = [make_entry(minutes=i) for i in range(5)]

    assert detect_bursts(events, threshold=5, window=timedelta(minutes=2)) == []
    assert len(detect_bursts(events, threshold=5, window=timedelta(minutes=5))) == 1
    assert len(detect_bursts(events, threshold=3, window=timedelta(minutes=2))) == 1


def test_burst_window_boundary_is_inclusive():
    events = [
        make_entry(seconds=0),
        make_entry(seconds=30),
        make_entry(seconds=60),
        make_entry(seconds=90),
        make_entry(seconds=120),
    ]

    assert len(detect_bursts(events, threshold=5, window=timedelta(minutes=2))) == 1


def test_spray_flags_many_usernames_from_one_ip():
    users = ["alice", "bob", "carol", "dave", "erin"]
    events = [
        make_entry(seconds=index * 10, user=user)
        for index, user in enumerate(users)
    ]

    alerts = detect_password_spray(
        events, user_threshold=4, window=timedelta(minutes=2)
    )

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.10"
    assert alerts[0]["user_count"] == 5
    assert alerts[0]["usernames"] == set(users)


def test_spray_does_not_flag_repeated_same_user():
    events = [make_entry(seconds=i * 10, user="alice") for i in range(6)]

    assert (
        detect_password_spray(events, user_threshold=4, window=timedelta(minutes=2))
        == []
    )


def test_spray_respects_the_time_window():
    users = ["alice", "bob", "carol", "dave"]
    events = [
        make_entry(minutes=index * 15, user=user)
        for index, user in enumerate(users)
    ]

    assert (
        detect_password_spray(events, user_threshold=4, window=timedelta(minutes=2))
        == []
    )


def test_top_failed_ips_orders_and_limits():
    events = [
        make_entry(ip="192.168.1.10"),
        make_entry(ip="192.168.1.20"),
        make_entry(ip="192.168.1.20"),
        make_entry(ip="192.168.1.30"),
        make_entry(ip="192.168.1.30"),
        make_entry(ip="192.168.1.30"),
        make_entry(ip="192.168.1.40", status="SUCCESS"),
    ]

    assert top_failed_ips(events, limit=2) == [
        ("192.168.1.30", 3),
        ("192.168.1.20", 2),
    ]
