"""Dates a person wrote down (licences, other dates, domains, recurring duties) are in the audit and its report, not only in the alerts."""
from datetime import date, datetime, timezone

import pytest

from judged import conf, net, report
from judged.areas import deadlines_area
from judged.controls import Result
from judged.core import Item

TODAY = date(2026, 12, 5)


def run(lines, domain=None):
    class Ctx:
        today, shared = TODAY, {}

    kw = {"domain": domain} if domain else {}
    return {r.id: r for r in deadlines_area.run(conf.parse("notify lead_days=30,7\n" + lines), Ctx(), **kw)}


@pytest.mark.parametrize("line, ident, status, said", [
    ('licence "CAD seats" 2026-12-02 vendor=CadCo cost=4000 currency=EUR owner=piotr', "licence.cad-seats", "fail", "ended 3 days ago"),
    ('licence "IDE" 2026-12-02 auto_renews=1', "licence.ide", "warn", "write the new date down"),
    ('licence "IDE" 2026-12-20', "licence.ide", "warn", "15 days"),
    ('licence "IDE" 2027-12-20', "licence.ide", "pass", "380 days"),
    ('date "fire inspection" 2026-12-05', "date.fire-inspection", "warn", "0 days"),
    ('date "fire inspection" 2026-12-04', "date.fire-inspection", "fail", "ended 1 days ago"),
])
def test_licences_and_dates(line, ident, status, said):
    r = run(line)[ident]
    assert r.status == status and said in r.evidence and r.attested and r.maps == {}, r


def test_a_licence_says_who_and_how_much():
    e = run('licence "CAD seats" 2026-12-02 vendor=CadCo cost=4000 currency=EUR owner=piotr')["licence.cad-seats"].evidence
    assert "CadCo" in e and "4000 EUR" in e and "piotr" in e


@pytest.mark.parametrize("line, status, said", [
    ("obligation iso27001-surveillance last_done=2025-07-23", "fail", "overdue since 2026-07-23"),
    ("obligation iso27001-surveillance last_done=2025-12-20", "warn", "15 days"),
    ("obligation iso27001-surveillance last_done=2026-11-01", "pass", "next 2027-11-01"),
    ("obligation iso27001-surveillance last_done=2027-01-01", "fail", "in the future"),
    ("obligation iso27001-surveillance", "warn", "no last_done"),
    ("obligation iso27001-surveilance last_done=2026-01-01", "unknown", "no duty of that id"),
])
def test_recurring_duties(line, status, said):
    out = run(line)
    (r,) = out.values()
    assert r.status == status and said in r.evidence and r.id.startswith("obligation."), r


def test_an_unreviewed_interval_says_so_and_how_to_check_it():
    e = run("obligation iso27001-surveillance last_done=2026-11-01")["obligation.iso27001-surveillance"].evidence
    assert "interval not reviewed" in e and "certification body" in e


def test_an_event_driven_duty_has_no_date_to_report():
    assert run("obligation gdpr-breach") == {}


def test_domains():
    def found(host):
        return [Item("domain", host, datetime(2026, 12, 15, tzinfo=timezone.utc))]

    def broken(host):
        raise OSError("RDAP not reachable")

    r = run("domain example.org", found)["domain.example.org"]
    assert r.status == "warn" and "10 days" in r.evidence and not r.attested
    r = run("domain example.org", broken)["domain.example.org"]
    assert r.status == "unknown" and "RDAP not reachable" in r.evidence


def test_papers_stand_first_in_the_report_and_on_the_phone():
    rows = [Result("host.uid0", "Accounts with uid 0", "fail", "x"), Result("paperwork.hosting", "supplier Hosting", "fail", "y"),
            Result("licence.cad", "licence CAD", "fail", "z"), Result("review.a", "review A", "warn", "r"), Result("host.ssh", "SSH server", "warn", "s")]
    text = report.build(rows, today=TODAY)
    fix, look = text.split("## Fix first")[1].split("## Look at these")
    assert fix.index("licence CAD") < fix.index("supplier Hosting") < fix.index("Accounts with uid 0")
    assert look.index("review A") < look.index("SSH server")
    body = report.summary(rows, TODAY)[2]
    assert body.index("supplier Hosting") < body.index("Accounts with uid 0")


NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)


def key(expiry: datetime | None) -> str:
    return f"pub:u:3072:1:AAAAAAAAE083DFEB:1700000000:{int(expiry.timestamp()) if expiry else ''}::u:::scESC:\n"


@pytest.mark.parametrize("days, status", [(10, "warn"), (29, "warn"), (31, "pass")])
def test_a_gpg_key_close_to_its_end_is_not_fine(days, status):
    from datetime import timedelta
    (r,) = net.gpg_hygiene(key(NOW + timedelta(days=days)), NOW)
    assert r.status == status and (status == "pass" or f"expires in {days} days" in r.evidence), r


def test_the_certificate_issuer_is_named_even_without_an_organisation():
    cert = {"notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Mar  1 00:00:00 2026 GMT", "issuer": ((("commonName", "Widgets Example CA"),),)}
    out = {r.id: r for r in net.evaluate_tls("h", {"cert": cert, "version": "TLSv1.3"}, "x", "y", datetime(2026, 2, 1, tzinfo=timezone.utc))}
    assert "issued by Widgets Example CA" in out["tls.h.expiry"].evidence


def test_rdap_gives_its_own_client_name():
    """The .org registry answers 403 to the default Python-urllib name."""
    import io

    from judged import web
    asked = []

    def opener(request, timeout=0):
        asked.append(request.get_header("User-agent"))
        return io.BytesIO(b'{"events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}]}')

    assert web.rdap_expiry("example.org", opener)[1].year == 2027
    assert asked == ["judged/0 compliance check"]
