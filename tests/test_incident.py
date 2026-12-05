"""`judged incident start TIME`: the reporting clocks, with the numbers read in GDPR Art. 33, NIS2 Art. 23, Regulation 2025/301
Art. 5 (DORA) and CRA Art. 14 on 2026-12-05."""
import re
from datetime import datetime, timezone

import pytest
from test_cli import World

from judged import conf, incident

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def clocks(text, regions=("EU",)):
    return incident.report(text, list(regions), conf.catalog(), NOW)


def block(out, framework):
    return next(b for b in out.split("\n\n") if b.splitlines()[0].split(": ")[0].endswith(framework))


def times(out, framework):
    return re.findall(r"^  (\d{4}-\d\d-\d\d \d\d:\d\d \+\d{4})", block(out, framework), re.M)


def test_the_gdpr_clock_is_72_hours_and_telling_people_gets_no_number():
    out = clocks("2026-12-04T14:00+01:00")
    assert times(out, "GDPR") == ["2026-12-07 14:00 +0100"]
    people = next(line for line in block(out, "GDPR").splitlines() if "Art. 34" in line)
    assert people.startswith("  no set time") and "without undue delay" in people and not re.search(r"\d{4}-|\d+ ?h\b", people)


def test_nis2_runs_24_h_72_h_and_a_month_after_the_notification():
    assert times(clocks("2026-01-28T10:00Z"), "NIS2") == ["2026-01-29 10:00 +0000", "2026-01-31 10:00 +0000", "2026-02-28 10:00 +0000"]


def test_dora_chains_each_step_to_the_one_before():
    out = clocks("2026-11-30T08:00Z")
    assert times(out, "DORA") == ["2026-12-01 08:00 +0000", "2026-12-04 08:00 +0000", "2027-01-04 08:00 +0000"]
    assert "4 h after you classify" in block(out, "DORA") and "is sent at its limit" in block(out, "DORA")


def test_a_limit_gone_by_is_said():
    out = clocks("2026-12-01T08:00Z")
    assert "PASSED" in block(out, "NIS2").splitlines()[1]
    assert "PASSED" not in clocks("2026-12-05T11:00Z")


def test_regions_of_the_company_choose_the_duties():
    assert "NIS2" not in clocks("2026-12-05T11:00Z", ("UK",)) and "GDPR" in clocks("2026-12-05T11:00Z", ("UK",))
    assert "no duty with a clock" in clocks("2026-12-05T11:00Z", ("XX",))


def test_hours_are_real_hours_across_a_clock_change(tmp_path):
    w = World(tmp_path)
    w.env["TZ"] = "Europe/Warsaw"
    r = w.run("incident", "start", "2026-10-24 12:00")
    assert r.returncode == 0, r.stderr
    assert "2026-10-27 11:00 +0100  " in r.stdout                                  # 72 h, one of them lived twice


@pytest.mark.parametrize("text, said", [("2026-12-05", "time"), ("yesterday", "yesterday"), ("2030-01-01T10:00Z", "future")])
def test_a_time_that_cannot_start_a_clock(text, said):
    with pytest.raises(ValueError, match=said):
        clocks(text)


def test_the_command_says_what_is_missing(tmp_path):
    w = World(tmp_path)
    for args in (("incident",), ("incident", "start"), ("incident", "start", "soon"), ("check", "start", "2026-12-01 10:00")):
        r = w.run(*args)
        assert r.returncode == 2 and "Traceback" not in r.stderr, (args, r.stderr)


def test_every_clock_belongs_to_a_duty_and_follows_an_earlier_step():
    cat = conf.catalog()
    ids, seen = {d["id"] for d in cat["duties"]}, set()
    for c in cat["clocks"]:
        assert c["duty"] in ids and c["what"] and (c.get("after") is None or (c["duty"], c["after"]) in seen), c
        seen.add((c["duty"], c["step"]))
    assert {d["id"] for d in cat["duties"] if d["kind"] == "event"} == {c["duty"] for c in cat["clocks"]}


@pytest.mark.parametrize("line", ["clock d s within=3w what=x", "clock d s after=a what=x", "clock d s within=24h"])
def test_a_clock_line_that_makes_no_sense(line):
    with pytest.raises(conf.ConfError, match="clock"):
        conf.parse(line + "\n")
