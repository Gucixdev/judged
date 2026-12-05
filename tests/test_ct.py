"""Certificate Transparency: certificates logged for your domains, new names in them, and CAs you do not use."""
import json
from datetime import date

import pytest

from judged import feeds, statement
from judged.areas import Ctx, ct_area

TODAY = date(2026, 12, 5)


def row(serial, issuer, names):
    return {"issuer_name": issuer, "serial_number": serial, "name_value": names, "common_name": names.split("\n")[0], "not_before": "2026-11-01T00:00:00",
            "not_after": "2027-01-30T00:00:00", "id": 1}


LE, EVIL = "C=US, O=Let's Encrypt, CN=R10", "C=XX, O=Nobody You Know, CN=X"
ROWS = [row("0a", LE, "example.org\nwww.example.org"), row("0a", LE, "example.org\nwww.example.org")]       # precertificate and certificate


def world(monkeypatch, tmp_path, rows, issuers=("Let's Encrypt",), domains=("example.org",), day=TODAY):
    asked = []

    def fetch(url):
        asked.append(url)
        if isinstance(rows, Exception):
            raise rows
        return rows if isinstance(rows, bytes) else json.dumps(rows).encode()

    monkeypatch.setattr(feeds, "fetch_bytes", fetch)
    cfg = {"ct": {"domains": list(domains), "issuers": list(issuers)}, "feeds": {"online": True}}
    return cfg, Ctx(day, tmp_path), asked


def test_certificates_from_your_ca_pass_and_are_counted_once(monkeypatch, tmp_path):
    cfg, ctx, asked = world(monkeypatch, tmp_path, ROWS)
    [r] = ct_area.run(cfg, ctx)
    assert r.id == "ct.example.org" and r.status == "pass" and "1 unexpired" in r.evidence and "2 name(s)" in r.evidence
    assert asked == ["https://crt.sh/?q=example.org&output=json&exclude=expired"]
    ct_area.run(cfg, ctx)
    assert len(asked) == 1                                                    # the copy of today is reused


def test_a_ca_you_did_not_name_is_for_you_to_check(monkeypatch, tmp_path):
    cfg, ctx, _ = world(monkeypatch, tmp_path, ROWS + [row("ff", EVIL, "login.example.org")])
    [r] = ct_area.run(cfg, ctx)
    assert r.status == "warn" and "Nobody You Know" in r.evidence and "login.example.org" in r.evidence and "ff" in r.evidence


def test_without_a_list_of_your_cas_nothing_passes(monkeypatch, tmp_path):
    cfg, ctx, _ = world(monkeypatch, tmp_path, ROWS, issuers=())
    [r] = ct_area.run(cfg, ctx)
    assert r.status == "warn" and "ct issuers=" in r.evidence and "Let's Encrypt" in r.evidence


@pytest.mark.parametrize("answer", [OSError("502"), b"<html>busy</html>", b"{}", b"[3]", b'[{"id": 1}]'])
def test_no_readable_answer_is_unknown(monkeypatch, tmp_path, answer):
    cfg, ctx, _ = world(monkeypatch, tmp_path, answer)
    [r] = ct_area.run(cfg, ctx)
    assert r.status == "unknown"


def test_no_certificates_at_all_is_said_not_failed(monkeypatch, tmp_path):
    cfg, ctx, _ = world(monkeypatch, tmp_path, [])
    [r] = ct_area.run(cfg, ctx)
    assert r.status == "pass" and "0 unexpired" in r.evidence


@pytest.mark.parametrize("bad", ["exa mple.org", "example.org&x=1", "../x", "%", "localhost"])
def test_what_is_not_a_domain_name_is_never_sent(monkeypatch, tmp_path, bad):
    cfg, ctx, asked = world(monkeypatch, tmp_path, ROWS, domains=(bad,))
    [r] = ct_area.run(cfg, ctx)
    assert r.status == "unknown" and asked == []


def test_nothing_listed_nothing_asked(monkeypatch, tmp_path):
    cfg, ctx, asked = world(monkeypatch, tmp_path, ROWS, domains=())
    assert ct_area.run(cfg, ctx) == [] and ct_area.news(cfg, ctx, {}) == [] and asked == []


def _pass(monkeypatch, tmp_path, rows, last, day, **kw):
    cfg, ctx, _ = world(monkeypatch, tmp_path, rows, day=day, **kw)
    alerts, state = ct_area.news(cfg, ctx, last), dict(last)
    statement.deliver(alerts, state, last, lambda *a: True, dry=False)
    return [a for a in alerts if a.title], state


def test_new_names_are_said_once_and_the_first_sight_only_remembered(monkeypatch, tmp_path):
    said, state = _pass(monkeypatch, tmp_path, ROWS, {}, date(2026, 12, 1))
    assert said == []
    more = ROWS + [row("0b", LE, "shop.example.org")]
    said, state = _pass(monkeypatch, tmp_path, more, state, date(2026, 12, 3))
    assert len(said) == 1 and "shop.example.org" in said[0].body and "www.example.org" not in said[0].body
    assert _pass(monkeypatch, tmp_path, more, state, date(2026, 12, 5))[0] == []
    _, state = _pass(monkeypatch, tmp_path, ROWS, state, date(2026, 12, 7))               # the certificate expired
    assert _pass(monkeypatch, tmp_path, more, state, date(2026, 12, 9))[0] == []          # the name was already known


def test_a_certificate_from_an_unnamed_ca_is_alerted_even_at_first_sight(monkeypatch, tmp_path):
    rows = ROWS + [row("ff", EVIL, "example.org")]
    said, state = _pass(monkeypatch, tmp_path, rows, {}, date(2026, 12, 1))
    assert len(said) == 1 and "Nobody You Know" in said[0].body
    assert _pass(monkeypatch, tmp_path, rows, state, date(2026, 12, 3))[0] == []


def test_not_being_able_to_look_is_said_on_the_second_pass(monkeypatch, tmp_path):
    said, state = _pass(monkeypatch, tmp_path, OSError("502"), {}, date(2026, 12, 1))
    assert said == []
    said, _ = _pass(monkeypatch, tmp_path, OSError("502"), state, date(2026, 12, 2))
    assert len(said) == 1 and "cannot check" in said[0].title


def test_a_pass_that_cannot_look_forgets_no_name(monkeypatch, tmp_path):
    import shutil
    from judged import __main__ as m, conf, notify
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    cfg = tmp_path / "judged.conf"
    cfg.write_text(conf.template().replace("ct domains= issuers=", "ct domains=example.org issuers=Encrypt").replace("feeds enabled=1", "feeds enabled=0"))
    assert "ct domains=example.org" in cfg.read_text()
    sent = []
    monkeypatch.setattr(notify, "send", lambda urls, title, body: sent.append((title, body)) or True)

    def once(rows):
        shutil.rmtree(tmp_path / "judged" / "feeds", ignore_errors=True)         # a later day: the copy is not reused
        world(monkeypatch, tmp_path, rows)
        sent.clear()
        m.once(cfg, dry=False)
        return [b for t, b in sent if "example.org" in t]

    assert once(ROWS) == []
    assert once(OSError("502")) == []
    [body] = once(ROWS + [row("0b", LE, "shop.example.org")])
    assert "shop.example.org" in body
