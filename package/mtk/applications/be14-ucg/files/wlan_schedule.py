"""Weekly UniFi WLAN windows in site-local minutes, starting on Monday."""
import os
import re
import time
from pathlib import Path

from wlan_policy import flag, number

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
LONG_DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
DAY, WEEK = 1440, 10080


def day_index(day):
    if day in DAYS:
        return DAYS.index(day)
    if day in LONG_DAYS:
        return LONG_DAYS.index(day)
    raise ValueError("invalid WLAN schedule day")


def minute(stamp, end=False):
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{4}", stamp):
        raise ValueError("invalid WLAN schedule time")
    if end and stamp in ("2359", "2400"):
        return DAY
    return number(stamp[:2], 0, 23) * 60 + number(stamp[2:], 0, 59)


def normalize(row):
    """Return blackout intervals. An explicitly empty/incomplete policy stays restricted."""
    if flag(row.get("schedule_enabled", row.get("wlan_schedule_enabled", False))) == "0":
        return []
    spans = []

    def add(start, length):
        stop = start + length
        spans.append([start, min(stop, WEEK)])
        if stop > WEEK:
            spans.append([0, stop - WEEK])

    duration = row.get("schedule_with_duration")
    if duration:
        if not isinstance(duration, list) or len(duration) > 128:
            raise ValueError("invalid schedule entries")
        for entry in duration:
            if not isinstance(entry, dict):
                raise ValueError("invalid schedule entry")
            days = entry.get("start_days_of_week")
            if not isinstance(days, list) or not 1 <= len(days) <= 7:
                raise ValueError("missing schedule days")
            start = number(entry.get("start_hour", 0), 0, 23) * 60 + number(entry.get("start_minute", 0), 0, 59)
            length = number(entry.get("duration_minutes"), 1, WEEK)
            for day in days:
                add(day_index(day) * DAY + start, length)
        blackout = True
    else:
        entries = row.get("schedule")
        if not isinstance(entries, list) or not 1 <= len(entries) <= 256:
            raise ValueError("missing schedule intervals")
        blackout = flag(row.get("schedule_reversed", False)) == "1"
        for value in entries:
            match = isinstance(value, str) and re.fullmatch(r"([a-z]+)(?:-([a-z]+))?\|([0-9]{4})-([0-9]{4})", value)
            if not match:
                raise ValueError("invalid schedule interval")
            day, last, start, end = match.groups()
            first = day_index(day)
            count = (day_index(last or day) - first) % 7 + 1
            start, end = minute(start), minute(end, end=True)
            if start == end:
                raise ValueError("empty schedule interval")
            for offset in range(count):
                add((first + offset) % 7 * DAY + start, (end - start) if end > start else DAY + end - start)
    merged = []
    for start, stop in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], stop)
        else:
            merged.append([start, stop])
    if blackout:
        return merged
    return [[a, b] for a, b in zip([0] + [e for _, e in merged], [s for s, _ in merged] + [WEEK]) if a < b]


def current_minute():
    if not Path("/var/run/be14-ucg-clock").exists():
        return None
    clock = time.localtime()
    if clock.tm_year < 2020:
        return None
    return clock.tm_wday * DAY + clock.tm_hour * 60 + clock.tm_min


def blocked(windows, now):
    return bool(windows) and (now is None or any(start <= now < stop for start, stop in windows))


def site_minute(zone):
    # The inform process is single-threaded. Restore its system timezone immediately.
    if not isinstance(zone, str) or len(zone) > 160 or not re.fullmatch(r"[A-Za-z0-9+:/,._<>-]+", zone):
        return None
    if zone in ("Asia/Shanghai", "Asia/Chongqing", "Asia/Hong_Kong", "Asia/Taipei") and not (Path("/usr/share/zoneinfo") / zone).is_file():
        zone = "CST-8"
    if "/" in zone and "," not in zone:
        if ".." in zone or zone.startswith(("/", ":")) or not (Path("/usr/share/zoneinfo") / zone).is_file():
            return None
    elif not re.fullmatch(r"(?:[A-Za-z]{3,}|<[A-Za-z0-9+-]+>)[+-]?[0-9]{1,2}(?::[0-5][0-9])?"
                          r"(?:[A-Za-z]{3,}(?:[+-]?[0-9]{1,2})?(?:,[MJ0-9.,/+-]+)?)?|UTC|GMT", zone):
        return None
    previous = os.environ.get("TZ")
    try:
        os.environ["TZ"] = zone
        time.tzset()
        return current_minute()
    finally:
        if previous is None:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = previous
        time.tzset()
