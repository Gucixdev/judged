"""When a finding was first seen, and how many days it has been open."""
import json
from datetime import date, timedelta

from test_cli import World

from judged import age, report
from judged.statement import Result

D = date(2026, 3, 1)


def r(i, status, lost=False):
    return Result(i, i, status, "because", lost=lost)


def test_fail_and_warn_are_dated_the_first_time_they_are_seen():
    since = age.since([r("a", "fail"), r("b", "warn"), r("c", "pass"), r("d", "unknown"), r("e", "na")], {}, D)
    assert since == {"a": "2026-03-01", "b": "2026-03-01"}


def test_the_date_stays_until_the_finding_passes():
    old = {"a": "2026-01-01", "b": "2026-01-01", "c": "2026-01-01"}
    assert age.since([r("a", "warn"), r("b", "pass"), r("c", "na")], old, D) == {"a": "2026-01-01"}


def test_not_knowing_is_not_fixing():
    old = {"a": "2026-01-01", "gone": "2026-01-01"}
    assert age.since([r("a", "unknown")], old, D) == {"a": "2026-01-01"}                    # "gone" is no longer reported
    assert age.since([r("area.x", "unknown", lost=True)], old, D) == old                    # a crashed area says nothing about its results


def test_the_report_says_how_long():
    text = report.build([r("a", "fail"), r("b", "warn")], today=D, since={"a": "2026-02-14", "b": "2026-03-01"})
    assert "- **a**: because (open 15 days)" in text and "- **b**: because\n" in text


def test_audit_remembers_between_runs(tmp_path):
    w = World(tmp_path)
    w.write("review backups last=2020-01-01 months=12 owner=ann maps=gdpr:art32\n")
    first = w.run("audit", "--report")
    book = w.state / "judged" / "findings.json"
    seen = json.loads(book.read_text())
    assert seen and set(seen.values()) == {date.today().isoformat()}, first.stdout + first.stderr
    book.write_text(json.dumps({i: (date.today() - timedelta(days=9)).isoformat() for i in seen}))
    w.run("audit", "--report")
    assert "(open 9 days)" in (w.state / "judged" / "reports" / "raport.md").read_text()


def test_a_damaged_book_is_said_and_started_again(tmp_path):
    w = World(tmp_path)
    (w.state / "judged").mkdir(parents=True)
    (w.state / "judged" / "findings.json").write_text("[not json")
    out = w.run("audit")
    assert out.returncode in (0, 1) and "findings.json" in out.stderr and json.loads((w.state / "judged" / "findings.json").read_text()) is not None
