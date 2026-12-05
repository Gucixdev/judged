"""The reporting clocks of an incident: from the moment you became aware, the latest time of every step the catalog (`clock` lines)
gives a number. A step without a number is printed as "no set time", never with invented hours."""
import re
from datetime import datetime, timedelta, timezone

from . import obligations
from .contracts import add_months


def moment(text: str, now: datetime) -> tuple:
    """(aware time in UTC, the zone to print in; None = local) from `2026-12-05 14:00` or the same with an offset."""
    if not re.match(r"\d{4}-\d\d-\d\d[ T]\d\d", text):
        raise ValueError(f"{text!r}: give date and time, e.g. \"2026-12-05 14:00\" (add +01:00 or Z for another zone)")
    t = datetime.fromisoformat(text)
    utc = t.astimezone(timezone.utc)                                  # without an offset: local time
    if utc > now:
        raise ValueError(f"{text!r} is in the future: the clocks start when you became aware")
    return utc, t.tzinfo


def later(start: datetime, within: str, zone) -> datetime:
    """Hours and days are elapsed time; a month is the same clock time on the same day a month on (or its last day)."""
    n, unit = int(within[:-1]), within[-1]
    if unit != "m":
        return start + timedelta(hours=n * (24 if unit == "d" else 1))
    wall = start.astimezone(zone).replace(tzinfo=None)
    wall = datetime.combine(add_months(wall.date(), n), wall.time())
    return (wall.replace(tzinfo=zone) if zone else wall.astimezone()).astimezone(timezone.utc)


def _lines(clocks: list, aware: datetime, zone, now: datetime) -> list:
    out, limits = [], {}
    for c in clocks:
        if "within" not in c:
            out.append(f"  no set time             {c['what']}")
            continue
        n, unit = c["within"][:-1], {"h": "h", "d": "days", "m": "month"}[c["within"][-1]]
        at = limits[c["step"]] = later(limits[c["after"]] if "after" in c else aware, c["within"], zone)
        how = f"{n} {unit} after the {c['after']} step (this date if that one is sent at its limit)" if "after" in c else f"{n} {unit}"
        gone = "PASSED  " if at < now else ""
        out.append(f"  {at.astimezone(zone):%Y-%m-%d %H:%M %z}  {gone}{how}: {c['what']}")
    return out


def report(text: str, regions: list, cat: dict, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    aware, zone = moment(text, now)
    out = [f"Aware at {aware.astimezone(zone):%Y-%m-%d %H:%M %z}. Latest times; every step is also due without undue delay.",
           "Which of these apply to you, and any national rule on top, is a person's call."]
    for d in obligations.for_regions(regions, cat["duties"]):
        clocks = [c for c in cat["clocks"] if c["duty"] == d["id"]]
        if clocks:
            flag = "[UNREVIEWED] " if obligations.unreviewed(d, now.date()) else ""
            out.append("\n" + "\n".join([f"{flag}{d['framework']}: {d['title']}", *_lines(clocks, aware, zone, now), f"  verify: {d['verify']}"]))
    if len(out) == 2:
        out.append(f"\nno duty with a clock for the regions {', '.join(regions)}")
    return "\n".join(out)
