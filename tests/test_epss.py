"""EPSS: how likely a CVE is exploited in the next 30 days, shown next to CVSS."""
import gzip
import json
from datetime import date

import pytest

from judged import deps, feeds
from judged.feeds import epss

TODAY = date(2026, 12, 5)
HEAD = "#model_version:v2026.06.15,score_date:2026-12-05T12:00:22Z\ncve,epss,percentile\n"
RAW = gzip.compress((HEAD + "CVE-1999-0001,0.04753,0.92136\nCVE-2021-44228,0.94358,0.99950\n").encode())


def test_parse():
    assert epss.parse(RAW) == {"CVE-1999-0001": 0.04753, "CVE-2021-44228": 0.94358}


@pytest.mark.parametrize("junk", [b"<html>moved</html>", gzip.compress(b"<html>moved</html>"), RAW[:30], RAW[:10] + b"\xff" * 20, gzip.compress(HEAD.encode()),
                                  gzip.compress((HEAD + "CVE-1,much,1\n").encode()), gzip.compress((HEAD + "CVE-1\n").encode()),
                                  gzip.compress((HEAD + "CVE-1,1.5,1\n").encode()), gzip.compress(b"cve,score\nCVE-1,0.5\n")])
def test_a_download_of_the_wrong_shape_is_refused(junk, tmp_path):
    assert feeds.load(epss, tmp_path, TODAY, fetch=lambda u: junk)[:2] == (None, "none")


def test_a_list_that_unpacks_too_large_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(epss, "MAX_TEXT", 40)
    assert feeds.load(epss, tmp_path, TODAY, fetch=lambda u: RAW)[:2] == (None, "none")


def project(tmp_path, scores):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {f"node_modules/{n}": {"version": "1.0.0", "resolved": "https://r/a.tgz"} for n in "ab"}}))
    post = lambda url, body: {"results": [{"vulns": [{"id": f"GHSA-{q['package']['name']}"}]} for q in body["queries"]]}

    def get(url):
        if "GHSA-" in url:
            name = url.rsplit("-", 1)[1]
            return {"id": f"GHSA-{name}", "aliases": [f"CVE-2026-{name}"], "database_specific": {"severity": "HIGH"}}
        return {"licenses": ["MIT"]}

    [r] = [r for r in deps.project(str(tmp_path), [], post=post, get=get, today=TODAY, epss=scores) if r.id.endswith(".vulns")]
    return r


def test_the_score_stands_next_to_the_severity_and_the_likelier_one_comes_first(tmp_path):
    r = project(tmp_path, {"CVE-2026-a": 0.002, "CVE-2026-b": 0.943})
    assert r.status == "fail" and "EPSS 0.94" in r.evidence and "EPSS 0.00" in r.evidence
    assert r.evidence.index("b 1.0.0") < r.evidence.index("a 1.0.0")


def test_without_a_list_or_a_score_nothing_is_said(tmp_path):
    assert "EPSS" not in project(tmp_path, None).evidence and "EPSS" not in project(tmp_path, {}).evidence
