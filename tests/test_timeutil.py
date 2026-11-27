"""Calendar maths across DST changes and half-hour offsets (zoneinfo zones)."""
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from dnscore import timeutil
from dnscore.repositories import querylog, stats

NEW_YORK = ZoneInfo("America/New_York")  # DST 2026: starts Mar 8, ends Nov 1
KOLKATA = ZoneInfo("Asia/Kolkata")  # UTC+05:30


def at(tz, *parts) -> int:
    return int(datetime(*parts, tzinfo=tz).timestamp())


def allowed(ts):
    return (ts, "192.168.56.101", "example.com", "A", "allowed", "NOERROR", 1, 1.0, None, None, None, None)


def test_local_midnight_on_dst_days():
    assert timeutil.local_midnight(at(NEW_YORK, 2026, 3, 8, 12), NEW_YORK) == at(NEW_YORK, 2026, 3, 8)
    assert timeutil.local_midnight(at(NEW_YORK, 2026, 11, 1, 23), NEW_YORK) == at(NEW_YORK, 2026, 11, 1)


def test_day_starts_have_23_and_25_hour_days():
    spring = timeutil.day_starts(at(NEW_YORK, 2026, 3, 9, 10), 3, NEW_YORK)
    assert [b - a for a, b in zip(spring, spring[1:])] == [86_400, 82_800, 86_400]
    autumn = timeutil.day_starts(at(NEW_YORK, 2026, 11, 2, 10), 3, NEW_YORK)
    assert [b - a for a, b in zip(autumn, autumn[1:])] == [86_400, 90_000, 86_400]


def test_hour_start_respects_half_hour_offsets():
    start = timeutil.hour_start(at(KOLKATA, 2026, 10, 21, 14, 45), KOLKATA)
    assert start == at(KOLKATA, 2026, 10, 21, 14)
    assert start % 3600 == 1800


def test_get_zone():
    assert timeutil.get_zone(None) is None
    assert timeutil.get_zone("Asia/Dhaka") is not None
    with pytest.raises(ValueError):
        timeutil.get_zone("Mars/Olympus_Mons")


def test_7d_buckets_follow_calendar_days_across_dst(conn):
    querylog.insert_rows(conn, [allowed(at(NEW_YORK, 2026, 3, 8, 23, 30)), allowed(at(NEW_YORK, 2026, 3, 9, 0, 30))])
    data = stats.timeseries(conn, at(NEW_YORK, 2026, 3, 9, 10), "7d", tz=NEW_YORK)
    assert data["labels"][-2:] == ["Sun 08", "Mon 09"]
    assert data["allowed"][-2:] == [1, 1]


def test_24h_buckets_are_local_hours(conn):
    now = at(KOLKATA, 2026, 10, 21, 14, 45)
    querylog.insert_rows(conn, [allowed(at(KOLKATA, 2026, 10, 21, 14, 5)), allowed(at(KOLKATA, 2026, 10, 21, 13, 55))])
    data = stats.timeseries(conn, now, "24h", tz=KOLKATA)
    assert data["labels"][-2:] == ["13:00", "14:00"]
    assert data["allowed"][-2:] == [1, 1]


def test_summary_yesterday_is_the_real_previous_day(conn):
    now = at(NEW_YORK, 2026, 3, 9, 10)  # Mar 8 was only 23 hours long
    querylog.insert_rows(conn, [allowed(at(NEW_YORK, 2026, 3, 7, 23, 30))])
    assert stats.summary(conn, now, tz=NEW_YORK)["queries_yesterday"] == 0
    querylog.insert_rows(conn, [allowed(at(NEW_YORK, 2026, 3, 8, 0, 30))])
    assert stats.summary(conn, now, tz=NEW_YORK)["queries_yesterday"] == 1
