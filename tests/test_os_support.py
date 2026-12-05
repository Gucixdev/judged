"""Is the operating system still supported: endoflife.date list + os-release."""
import json
from datetime import date

import pytest

from judged import feeds
from judged.areas import Ctx, os_support
from judged.feeds import endoflife

TODAY = date(2026, 12, 5)


def raw(*products):
    return json.dumps({"result": list(products)}).encode()


def product(name, *releases, category="os"):
    return {"name": name, "category": category, "releases": [{"name": n, "eolFrom": f, "isEol": x, "eoesFrom": e} for n, f, x, e in releases]}


DATA = endoflife.parse(raw(
    product("debian", ("13", "2030-06-30", False, "2035-06-30"), ("11", "2026-08-31", True, "2031-06-30")),
    product("ubuntu", ("24.04", "2029-05-31", False, None), ("25.10", "2026-07-01", True, None)),
    product("rhel", ("9", "2032-05-31", False, None)),
    product("alpine-linux", ("3.20", "2027-01-10", False, None)),
    product("centos", ("8", "2021-12-31", True, None)),
    product("centos-stream", ("9", "2027-05-31", False, None)),
    product("fedora", ("45", None, False, None), ("30", None, True, None)),
    product("python", ("3.13", "2029-10-31", False, None), category="lang")))


def one(os_release, data=DATA, today=TODAY):
    [r] = os_support.evaluate(os_release, data, today)
    return r


def test_most_releases_have_no_extended_support_field():                       # 996 of 1206 operating system releases on 2026-12-05
    got = endoflife.parse(raw({"name": "alpine-linux", "category": "os", "releases": [{"name": "3.22", "eolFrom": "2027-05-01", "isEol": False}]}))
    assert got == {"alpine-linux": {"3.22": ["2027-05-01", False, None]}}


def test_only_operating_systems_are_kept():
    assert "python" not in DATA and DATA["debian"]["13"] == ["2030-06-30", False, "2035-06-30"]


@pytest.mark.parametrize("junk", [b"{}", b"[]", b'{"result": []}', b'{"result": ["x"]}', b'{"result": [{"name": "debian", "category": "os"}]}',
                                  raw(product("debian", ("13", "soon", False, None))), raw(product("python", category="lang"))])
def test_a_list_of_the_wrong_shape_is_refused(junk, tmp_path):
    data, state, _ = feeds.load(endoflife, tmp_path, TODAY, fetch=lambda u: junk)
    assert (data, state) == (None, "none")


@pytest.mark.parametrize("text, status, says", [
    ('ID=debian\nVERSION_ID="13"\n', "pass", "until 2030-06-30"),
    ('ID=ubuntu\nVERSION_ID="24.04"\n', "pass", "ubuntu 24.04"),
    ('ID="rhel"\nVERSION_ID="9.4"\n', "pass", "rhel 9"),                          # the list speaks of the major release
    ('ID=alpine\nVERSION_ID=3.20.3\n', "warn", "ends 2027-01-10"),                 # 36 days left
    ('ID=ubuntu\nVERSION_ID="25.10"\n', "fail", "ended 2026-07-01"),
    ('ID=debian\nVERSION_ID="11"\n', "fail", "extended support is offered until 2031-06-30"),
    ('ID="centos"\nNAME="CentOS Linux"\nVERSION_ID="8"\n', "fail", "centos 8"),
    ('ID="centos"\nNAME="CentOS Stream"\nVERSION_ID="9"\n', "pass", "centos-stream 9"),
    ('ID=fedora\nVERSION_ID=45\n', "pass", "no end date announced"),
    ('ID=fedora\nVERSION_ID=30\n', "fail", "ended"),
    ('ID=debian\n', "unknown", "no VERSION_ID"),
    ('ID=ubuntu\nVERSION_ID="24.10"\n', "unknown", "not in the list"),             # never falls back to some other 24.x
    ('ID=debian\nVERSION_ID="13.2"\n', "unknown", "not in the list"),             # only the products listed by major are cut
    ('ID=pop\nID_LIKE="ubuntu debian"\nVERSION_ID="22.04"\n', "unknown", "pop"),
])
def test_support_dates(text, status, says):
    r = one(text)
    assert (r.status, says in r.evidence) == (status, True), r.evidence
    assert r.maps["ce"] == ["upd-supported"]


@pytest.mark.parametrize("day, status", [(date(2030, 4, 1), "warn"), (date(2030, 3, 31), "pass"), (date(2030, 6, 29), "warn"), (date(2030, 6, 30), "fail")])
def test_the_edges(day, status):
    assert one('ID=debian\nVERSION_ID="13"\n', today=day).status == status


@pytest.mark.parametrize("text", ["ID=arch\nBUILD_ID=rolling\n", "ID=cachyos\nID_LIKE=arch\nBUILD_ID=rolling\n", 'ID="void"\n', 'ID="opensuse-tumbleweed"\nVERSION_ID="20261201"\n'])
def test_a_rolling_release_has_no_end_date_and_speaks_for_no_control(text):
    r = one(text, data=None)
    assert (r.status, r.maps) == ("na", {}) and "rolling" in r.evidence


def test_extended_support_is_mentioned_only_while_it_runs():
    text = 'ID=debian\nVERSION_ID="11"\n'
    assert "extended" in one(text, today=date(2031, 6, 29)).evidence and "extended" not in one(text, today=date(2031, 6, 30)).evidence


def test_no_list_is_unknown_and_so_is_no_os_release():
    assert one('ID=debian\nVERSION_ID="13"\n', data=None).status == "unknown"
    assert one(None).status == "unknown"


def test_the_area_follows_the_feed(tmp_path, monkeypatch):
    f = tmp_path / "os-release"
    f.write_text('ID=debian\nVERSION_ID="13"\n')
    monkeypatch.setattr(os_support, "PATHS", (str(tmp_path / "absent"), str(f)))
    ctx = Ctx(TODAY, tmp_path)
    assert os_support.run({}, ctx) == []                                                   # feeds off, or the list skipped: nothing to say
    ctx.shared["feeds"] = {"endoflife": DATA}
    assert [r.status for r in os_support.run({}, ctx)] == ["pass"]
    ctx.shared["feeds"] = {"endoflife": None}
    assert [r.status for r in os_support.run({}, ctx)] == ["unknown"]
    monkeypatch.setattr(os_support, "PATHS", (str(tmp_path / "absent"),))
    assert [r.status for r in os_support.run({}, ctx)] == ["unknown"]
