"""SPF's lookup limit (RFC 7208), MTA-STS (RFC 8461), TLS-RPT (RFC 8460) and DKIM keys (RFC 6376, 8301)."""
import base64
import shutil
import ssl
import subprocess

import pytest

from judged import areas, conf, mail
from judged.areas import mail_area


def dns(zone):
    """A resolver over a dict; a missing name answers empty, None stands for a failed lookup."""
    return lambda name, kind="TXT": zone[(name, kind)] if (name, kind) in zone else zone.get(name, [])


def lookups(record, zone=None):
    return mail.spf_lookups("d.test", [record], dns(zone or {}))


def test_ten_lookups_are_allowed_eleven_are_not():
    assert lookups("v=spf1 " + " ".join(["a"] * 10) + " ip4:192.0.2.1 -all").status == "pass"
    r = lookups("v=spf1 " + " ".join(["a"] * 11) + " -all")
    assert r.status == "fail" and "permerror" in r.evidence


def test_what_is_included_counts_too():
    zone = {"x.test": ["v=spf1 mx a:host.test ~exists:e.test include:y.test -all"], "y.test": ["v=spf1 ptr -mx/24 a/24 -all"]}
    r = lookups("v=spf1 +include:x.test -all", zone)
    assert r.status == "pass" and "8 of the 10" in r.evidence                 # include + mx a exists include + ptr mx a
    assert lookups("v=spf1 include:x.test a a -all", zone).status == "pass"
    assert lookups("v=spf1 include:x.test a a a -all", zone).status == "fail"


def test_redirect_counts_only_without_all():
    zone = {"r.test": ["v=spf1 " + "a " * 10 + "-all"]}
    assert lookups("v=spf1 redirect=r.test", zone).status == "fail"
    assert "0 of the 10" in lookups("v=spf1 -all redirect=r.test", zone).evidence


def test_a_loop_ends_as_too_many():
    assert lookups("v=spf1 include:l.test -all", {"l.test": ["v=spf1 include:l.test -all"]}).status == "fail"


@pytest.mark.parametrize("zone, status, said", [({"x.test": None}, "unknown", "x.test"), ({}, "fail", "no SPF record"),
                                                ({"x.test": ["v=spf1 -all", "v=spf1 -all"]}, "fail", "x.test")])
def test_a_target_that_cannot_be_read_or_has_no_record(zone, status, said):
    r = lookups("v=spf1 include:x.test -all", zone)
    assert r.status == status and said in r.evidence


def test_a_macro_target_cannot_be_followed():
    r = lookups("v=spf1 include:%{i}.x.test -all")
    assert r.status == "unknown" and "at least 1" in r.evidence


def test_without_one_record_there_is_nothing_to_count():
    assert mail.spf_lookups("d.test", [], dns({})) is None and mail.spf_lookups("d.test", None, dns({})) is None


POLICY = b"version: STSv1\r\nmode: enforce\r\nmx: *.mail.test\r\nmax_age: 604800\r\n"
STS = {"_mta-sts.d.test": ["v=STSv1; id=20261205;"], ("d.test", "MX"): ["10 mx1.mail.test.", "20 mx2.mail.test."]}


def sts(zone=STS, policy=POLICY, code=200):
    def get(host, scheme, path, method):
        assert (host, scheme, path) == ("mta-sts.d.test", "https", "/.well-known/mta-sts.txt")
        if isinstance(policy, Exception):
            raise policy
        return code, {"content-type": "text/plain"}, None, policy

    return mail.mta_sts("d.test", dns(zone), get)


def test_an_enforced_policy_that_covers_every_mx_passes():
    assert sts().status == "pass"


@pytest.mark.parametrize("kw, status, said", [
    (dict(zone={}), "warn", "no MTA-STS"),
    (dict(zone={"_mta-sts.d.test": None}), "unknown", "DNS"),
    (dict(zone={**STS, "_mta-sts.d.test": ["v=STSv1; id=1", "v=STSv1; id=2"]}), "warn", "no MTA-STS"),
    (dict(code=301), "fail", "301"),
    (dict(policy=ssl.SSLCertVerificationError("expired")), "fail", "certificate"),
    (dict(policy=OSError("unreachable")), "unknown", "unreachable"),
    (dict(policy=b"<html>hello</html>"), "fail", "version"),
    (dict(policy=POLICY.replace(b"enforce", b"testing")), "warn", "testing"),
    (dict(policy=POLICY.replace(b"enforce", b"maybe")), "fail", "mode"),
    (dict(policy=POLICY.replace(b"max_age: 604800\r\n", b"")), "fail", "max_age"),
    (dict(policy=POLICY.replace(b"mx: *.mail.test\r\n", b"")), "fail", "mx"),
    (dict(policy=POLICY.replace(b"*.mail.test", b"mx1.mail.test")), "fail", "mx2.mail.test"),
    (dict(policy=POLICY.replace(b"*.mail.test", b"*.test")), "fail", "mx1.mail.test"),       # * stands for one label only
    (dict(zone={**STS, ("d.test", "MX"): None}), "unknown", "MX"),
    (dict(zone={**STS, ("d.test", "MX"): []}), "fail", "d.test"),                            # no MX: the domain itself takes the mail
])
def test_mta_sts_problems(kw, status, said):
    r = sts(**kw)
    assert r.status == status and said in r.evidence, r


@pytest.mark.parametrize("records, status", [(["v=TLSRPTv1; rua=mailto:t@d.test"], "pass"), ([], "warn"), (["v=TLSRPTv1;"], "warn"),
                                             (["v=TLSRPTv1; rua=mailto:a@d.test", "v=TLSRPTv1; rua=mailto:b@d.test"], "warn"), (None, "unknown")])
def test_tls_reports(records, status):
    assert mail.tls_rpt("d.test", dns({"_smtp._tls.d.test": records})).status == status


def der(tag, body):
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def rsa(bits, wrapped=True):
    n = (1 << (bits - 1)) | 1
    key = der(0x30, der(0x02, b"\0" + n.to_bytes(bits // 8, "big")) + der(0x02, b"\x01\x00\x01"))
    if wrapped:                                                          # SubjectPublicKeyInfo, what most domains publish
        key = der(0x30, der(0x30, der(0x06, bytes.fromhex("2a864886f70d010101")) + der(0x05, b"")) + der(0x03, b"\0" + key))
    return base64.b64encode(key).decode()


def dkim(record):
    return mail.dkim_key("d.test", "s1", dns({"s1._domainkey.d.test": record if record is None or isinstance(record, list) else [record]}))


@pytest.mark.parametrize("record, status, said", [
    (f"v=DKIM1; k=rsa; p={rsa(2048)}", "pass", "2048"),
    (f"p={rsa(4096, wrapped=False)}", "pass", "4096"),                   # the bare RSAPublicKey of RFC 6376
    (f"v=DKIM1; p={rsa(1024)}", "warn", "1024"),
    (f"v=DKIM1; p={rsa(512)}", "fail", "512"),
    ("v=DKIM1; k=ed25519; p=" + base64.b64encode(b"k" * 32).decode(), "pass", "ed25519"),
    ("v=DKIM1; k=ed25519; p=AAAA", "fail", "ed25519"),
    ("v=DKIM1; p=", "fail", "revoked"),
    (f"v=DKIM1; t=y; p={rsa(2048)}", "warn", "testing"),
    (f"v=DKIM2; p={rsa(2048)}", "fail", "DKIM1"),
    ("v=DKIM1; p=@@@@", "fail", "decode"),
    ("v=DKIM1; p=" + rsa(2048)[:40], "fail", "decode"),
    ("v=DKIM1; k=gost; p=AAAA", "unknown", "gost"),
    ([], "fail", "no key"),
    (None, "unknown", "DNS"),
])
def test_dkim_keys(record, status, said):
    r = dkim(record)
    assert r.status == status and said in r.evidence, r


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl needed")
def test_the_size_of_a_real_key():
    pem = subprocess.run(["openssl", "genrsa", "3072"], capture_output=True, check=True).stdout
    pub = subprocess.run(["openssl", "rsa", "-pubout"], input=pem, capture_output=True, check=True).stdout.decode()
    r = dkim("v=DKIM1; k=rsa; p=" + "".join(pub.split("\n")[1:-2]))
    assert r.status == "pass" and "3072" in r.evidence


def test_dkim_lines_are_read_and_odd_names_never_reach_dig(monkeypatch):
    asked = []
    monkeypatch.setattr(mail, "txt", lambda name, kind="TXT": asked.append(name) or [])
    cfg = conf.parse("dkim d.test selectors=s1,s2\ndkim d.test selectors=+short\ndkim -f selectors=s1\ndkim d.test\n")
    out = mail_area.run(cfg, None)
    assert [r.status for r in out] == ["fail", "fail", "unknown", "unknown", "unknown"]
    assert asked == ["s1._domainkey.d.test", "s2._domainkey.d.test"]


def test_a_host_name_with_all_in_it_is_not_the_all_mechanism():
    assert mail.eval_spf("d.test", ["v=spf1 include:all.mail.test -all"]).status == "pass"
    assert mail.eval_spf("d.test", ["v=spf1 include:send-all.test"]).status == "fail"                 # no all at all


@pytest.mark.parametrize("zone, status, said", [
    ({"r.test": ["v=spf1 ip4:192.0.2.1 -all"]}, "pass", "via redirect=r.test"),
    ({"r.test": ["v=spf1 redirect=s.test"], "s.test": ["v=spf1 ~all"]}, "warn", "via redirect=s.test"),
    ({"r.test": ["v=spf1 +all"]}, "fail", "+all"),
    ({}, "fail", "permerror"),
    ({"r.test": None}, "unknown", "r.test"),
    ({"r.test": ["v=spf1 redirect=r.test"]}, "fail", "loop"),
])
def test_the_verdict_of_a_redirect_is_the_targets(zone, status, said):
    r = mail.eval_spf("d.test", ["v=spf1 redirect=r.test"], dns(zone))
    assert r.status == status and said in r.evidence, r


def test_a_redirect_with_a_macro_stays_a_warning():
    r = mail.eval_spf("d.test", ["v=spf1 redirect=%{d}.r.test"], dns({}))
    assert r.status == "warn" and "cannot be followed" in r.evidence
