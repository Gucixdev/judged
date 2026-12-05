"""A check names a control only when its result bears on it, and every control it names is in the catalog."""
import importlib
import pkgutil
from datetime import date, datetime, timezone

import judged
from judged import conf, contracts, controls, host, links, net, pageassets, secrets, web
from judged.areas import feeds_area

FRAMEWORKS = conf.catalog()["frameworks"]


def _modules():
    return [importlib.import_module(m.name) for m in pkgutil.walk_packages(judged.__path__, "judged.") if not m.name.endswith("__main__")]


def test_every_control_named_in_code_is_in_the_catalog():
    """A map to an id the catalog lacks is dropped from the report without a word."""
    unknown = sorted({f"{m.__name__}.{name} -> {fw}:{cid}" for m in _modules() for name, v in vars(m).items() if name.startswith("M_")
                      for fw, ids in v.items() for cid in ids if cid not in FRAMEWORKS.get(fw, {}).get("controls", {})})
    assert unknown == []


def _legal(r) -> set:
    return {f"{fw}:{c}" for fw in ("gdpr", "iso27001") for c in r.maps.get(fw, [])}


def test_image_formats_are_evidence_for_nothing():
    page = b'<html><img src="/a.png"><img src="/b.gif"></html>'

    def get(h, scheme, path, method):
        if path == "/":
            return 200, {"content-type": "text/html"}, "", page
        return 200, {"content-type": "image/gif" if path.endswith("gif") else "image/png"}, "", b"GIF89a"

    out = pageassets.check("example.org", get)
    assert out and all(r.maps == {} for r in out)


def test_security_txt_is_evidence_for_nothing():
    def get(h, scheme, path, method):
        if scheme == "http":
            return 301, {"location": "https://example.org/"}, "", b""
        return (200, {}, "", b"") if path == "/" else (404, {}, "", b"")

    by = {r.id: r for r in web.site("example.org", get)}
    assert by["web.example.org.securitytxt"].maps == {}
    assert by["web.example.org.headers"].maps                        # the headers still count


def test_certificate_lifetime_is_not_cryptography_evidence():
    cert = {"notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Jan  1 00:00:00 2027 GMT", "issuer": ()}
    out = {r.id: r for r in net.evaluate_tls("h", {"cert": cert, "version": "TLSv1.3"}, "x", "y", datetime(2026, 6, 1, tzinfo=timezone.utc))}
    assert out["tls.h.acme"].status == "warn" and out["tls.h.acme"].maps == {}
    assert "gdpr:art32" in _legal(out["tls.h.version"])


def test_disk_encryption_is_cryptography(monkeypatch):
    monkeypatch.setattr(host, "run", lambda *a, **k: (None, ""))
    assert {"iso27001:A.8.24", "gdpr:art32"} <= _legal(host.disk_encryption())


def test_only_a_processing_agreement_speaks_for_art28():
    def maps(typ):
        e = {"kind": "contract", "name": "x", "type": typ, "expires": date(2030, 1, 1)}
        return contracts._one(e, date(2026, 1, 1), 30).maps

    assert maps("dpa")["gdpr"] == ["art28"]
    assert "gdpr" not in maps("contract") and "gdpr" not in maps("supplier")
    assert maps("supplier")["iso27001"] == ["A.5.19", "A.5.20"]


def test_a_broken_symlink_is_not_a_security_finding(tmp_path):
    (tmp_path / "gone").symlink_to(tmp_path / "nothing")
    by = {r.id: r for r in links.links_check({"paths": [str(tmp_path)]})}
    assert by["links.broken"].status == "warn" and by["links.broken"].maps == {}
    assert by["links.temp_target"].maps == controls.M_CONFIG and by["links.hardlinks"].maps == controls.M_CONFIG


def test_a_fresh_public_list_proves_nothing_about_your_machines(monkeypatch, tmp_path):
    monkeypatch.setattr(feeds_area.feeds, "load", lambda *a: ({}, "fresh", "fetched today"))

    class Ctx:
        state, today, shared = tmp_path, date(2026, 1, 1), {}

    monkeypatch.setattr(feeds_area, "_watched", lambda cfg: [])
    out = feeds_area.run({"feeds": {"enabled": True}}, Ctx())
    assert out and all(r.id.startswith("feeds.") and r.maps == {} for r in out)


def test_an_address_in_a_file_is_personal_data_not_authentication_information(tmp_path):
    import subprocess
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.txt").write_text("write to jan.kowalski" + "@" + "firma.pl\n")
    out = {r.id.rsplit(".", 1)[-1]: r for r in secrets.repo_check(str(tmp_path))}
    assert _legal(out["emails"]) == {"gdpr:art32", "gdpr:art5-1f"}
    assert "iso27001:A.5.17" in _legal(out["gitignore"])
