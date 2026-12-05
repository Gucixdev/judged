"""The SPDX licence list: which ids neither OSI approves nor the FSF calls free. The family table stays ours, the list has none."""
import json
from datetime import date

import pytest

from judged import deps, feeds, licences
from judged.feeds import spdx


def lic(i, osi=False, fsf=None):
    return {"licenseId": i, "name": i, "isOsiApproved": osi, **({} if fsf is None else {"isFsfLibre": fsf})}


RAW = json.dumps({"licenseListVersion": "9", "licenses": [lic("MIT", True, True), lic("CC-BY-3.0"), lic("CC-BY-4.0", fsf=True), lic("MIT-Wu")]}).encode()
LISTED = spdx.parse(RAW)


def test_parse():
    assert LISTED == {"mit": True, "cc-by-3.0": False, "cc-by-4.0": True, "mit-wu": False}


@pytest.mark.parametrize("junk", [b"<html>moved</html>", b"{}", b"[]", b'{"licenses": []}', b'{"licenses": [{"name": "x"}]}', b'{"licenses": [3]}', b'{"licenses": 3}'])
def test_a_download_of_the_wrong_shape_is_refused(junk, tmp_path):
    assert feeds.load(spdx, tmp_path, date(2026, 12, 5), fetch=lambda u: junk)[:2] == (None, "none")


@pytest.mark.parametrize("text, found", [
    ("MIT", None), ("CC-BY-4.0", None), ("CC-BY-3.0", "CC-BY-3.0"), ("cc-by-3.0+", "cc-by-3.0+"),
    ("MIT OR CC-BY-3.0", None), ("MIT AND CC-BY-3.0", "CC-BY-3.0"), ("(MIT OR CC-BY-3.0) AND MIT-Wu", "MIT-Wu"),
    ("MIT License", None), ("SomethingElse-1.0", None), ("", None)])
def test_only_an_id_that_binds_you_and_nobody_approved_is_named(text, found):
    assert licences.unapproved(text, LISTED) == found


@pytest.mark.parametrize("text", ["FSL-1.1-MIT", "Functional Source License, Version 1.1, MIT Future License", "BSD-3-Clause-No-Military-License",
                                  "BSD-3-Clause-No-Nuclear-License-2014"])
def test_a_licence_that_limits_use_is_not_permissive_for_naming_mit_or_bsd(text):
    assert licences.classify(text)[0] == "restricted"


def test_look_alikes_keep_their_class():
    assert licences.classify("BSD-3-Clause-No-Nuclear-Warranty")[0] == "permissive"      # a warranty disclaimer limits nothing
    assert licences.classify("D-FSL-1.0")[0] == "unknown"                                # not the Functional Source License
    assert licences.classify("BSD-Protection")[0] == "unknown"                           # protects against more than BSD does


def _deps(tmp_path, licence, listed):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/a": {"version": "1.0.0", "resolved": "https://r/a.tgz"}}}))
    out = deps.project(str(tmp_path), [], post=lambda u, b: {"results": [{}]}, get=lambda u: {"licenses": [licence]}, spdx=listed)
    [r] = [r for r in out if r.id.endswith(".licences")]
    return r


def test_a_dependency_under_an_unapproved_licence_is_for_a_person_to_read(tmp_path):
    r = _deps(tmp_path, "CC-BY-3.0", LISTED)
    assert r.status == "warn" and "neither OSI approved nor FSF free: a (CC-BY-3.0)" in r.evidence
    assert _deps(tmp_path, "MIT", LISTED).status == "pass"
    assert _deps(tmp_path, "CC-BY-3.0", None).status == "pass"                            # without the list nothing is claimed


def test_an_installed_package_under_an_unapproved_licence_too(tmp_path):
    info = tmp_path / "a-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.4\nName: a\nVersion: 1.0\nLicense-Expression: CC-BY-3.0\n")
    r = licences.env_check(str(tmp_path), [], [], LISTED)
    assert r.status == "warn" and "neither OSI approved nor FSF free: a (CC-BY-3.0)" in r.evidence
    assert licences.env_check(str(tmp_path), [], ["a"], LISTED).status == "pass"          # a person already approved it
    assert licences.env_check(str(tmp_path), [], []).status == "pass"


def test_a_dependency_a_person_approved_is_not_listed_again(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/a": {"version": "1.0.0", "resolved": "https://r/a.tgz"}}}))
    cfg = {"licences": {"reviewed_packages": ["A"]}, "deps": {"projects": [str(tmp_path)]}}
    from judged.areas import software

    class Ctx:
        today, shared = date(2026, 12, 5), {"feeds": {"spdx": LISTED}}

    real = deps.project
    offline = lambda *a, **k: real(*a, post=lambda u, b: {"results": [{}]}, get=lambda u: {"licenses": ["CC-BY-3.0"]}, **k)
    import unittest.mock
    with unittest.mock.patch.object(deps, "project", offline):
        [r] = [r for r in software.run(cfg, Ctx()) if r.id.endswith(".licences")]
    assert r.status == "pass", r.evidence
