"""Mail of your domains: whether they can be spoofed (SPF with its lookup limit, DMARC, DKIM keys for selectors you name) and whether
mail to them must be encrypted (MTA-STS, TLS-RPT). Rules from RFC 7208, 6376, 8301, 8461 and 8460."""
import base64
import http.client
import re
import ssl

from . import net, web
from .controls import M_CRYPTO, M_MAIL, Result


def txt(name: str, kind: str = "TXT") -> list | None:
    """The records of a name via dig; the quoted chunks of one TXT record are joined. None when the lookup failed."""
    rows = net.dig(name, kind)
    return None if rows is None else ["".join(re.findall(r'"([^"]*)"', row)) or row for row in rows]


def eval_spf(domain: str, records: list | None, lookup=None) -> Result:
    """The record's `all` term decides; without one the record named by redirect= decides (RFC 7208 6.1)."""
    rid, title = f"mail.{domain}.spf", f"{domain} SPF"
    say = lambda status, evidence: Result(rid, title, status, evidence, M_MAIL)
    if records is None:
        return say("unknown", "DNS lookup failed (dig missing or no resolver reachable)")
    spf = _spf(records)
    if not spf:
        return say("fail", "no SPF record")
    if len(spf) > 1:
        return say("fail", "several SPF records (invalid, receivers return permerror)")
    record, via, seen = spf[0], "", set()
    while True:
        terms = record.split()[1:]
        q = next((m.group(1) for t in terms if (m := re.fullmatch(r"([-~?+]?)all", t, re.I))), None)
        if q is not None:
            break
        target = next((t.split("=", 1)[1].rstrip(".") for t in terms if t.lower().startswith("redirect=")), None)
        if target is None:
            return say("fail", "no 'all' mechanism" + via)
        if lookup is None or not _name(target):
            return say("warn", f"redirect={target} cannot be followed here")
        if target.lower() in seen:
            return say("fail", f"redirect= loop at {target}: receivers return permerror")
        seen.add(target.lower())
        got = lookup(target)
        if got is None:
            return say("unknown", f"DNS lookup of the redirect target {target} failed")
        if len(_spf(got)) != 1:
            return say("fail", f"redirect={target} has not exactly one SPF record: receivers return permerror")
        record, via = _spf(got)[0], f" (via redirect={target})"
    st = {"-": "pass", "~": "warn"}.get(q, "fail")
    return say(st, {"-": "-all (hard fail)", "~": "~all (soft fail: spoofed mail is only flagged)",
                    "?": "?all (neutral: no protection)", "+": "+all (anyone may send)"}.get(q, "bare all = +all (anyone may send)") + via)


def eval_dmarc(domain: str, records: list | None) -> Result:
    rid, title = f"mail.{domain}.dmarc", f"{domain} DMARC"
    if records is None:
        return Result(rid, title, "unknown", "DNS lookup failed (dig missing or no resolver reachable)", M_MAIL)
    dm = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dm:
        return Result(rid, title, "fail", "no DMARC record at _dmarc." + domain, M_MAIL)
    tags = dict(t.strip().split("=", 1) for t in dm[0].split(";") if "=" in t)
    p = tags.get("p", "").lower()
    rua = "with reports (rua)" if "rua" in tags else "no aggregate reports (rua)"
    if p in ("reject", "quarantine"):
        return Result(rid, title, "pass", f"p={p}, {rua}", M_MAIL)
    return Result(rid, title, "warn", f"p={p or 'missing'}: monitoring only, spoofed mail is still delivered ({rua})", M_MAIL)


def _spf(records: list) -> list:
    return [r for r in records if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]


def spf_lookups(domain: str, records: list | None, lookup) -> Result | None:
    """How many terms of the record, and of what it includes, make a receiver ask DNS: more than 10 is a permanent error
    (RFC 7208 4.6.4). None when there is no single record to count, which eval_spf reports."""
    if records is None or len(_spf(records)) != 1:
        return None
    count, broken, unread = 0, [], []

    def walk(record):
        nonlocal count
        terms = record.split()[1:]
        every = any(re.fullmatch(r"[-~?+]?all", t, re.I) for t in terms)
        for t in terms:
            mech = re.fullmatch(r"[-~?+]?(include|a|mx|ptr|exists)(?:[:/](.*))?", t, re.I)
            redirect = None if every else re.fullmatch(r"redirect=(.*)", t, re.I)
            if count > 10 or not (mech or redirect):
                continue
            count += 1
            target = redirect.group(1) if redirect else mech.group(2) if mech.group(1).lower() == "include" else None
            if target is None:
                continue
            got = None if "%" in target or not _name(target.rstrip(".")) else lookup(target.rstrip("."))
            if got is None:
                unread.append(target)
            elif len(_spf(got)) != 1:
                broken.append(f"{target} has {'no SPF record' if not _spf(got) else 'several SPF records'}")
            else:
                walk(_spf(got)[0])

    walk(_spf(records)[0])
    rid, title = f"mail.{domain}.spflookups", f"{domain} SPF DNS lookups"
    if count > 10:
        return Result(rid, title, "fail", "more than 10 terms that need a DNS lookup: receivers must return permerror, so the record protects nothing", M_MAIL)
    if broken:
        return Result(rid, title, "fail", f"permerror at the receiver: {'; '.join(broken[:3])}", M_MAIL)
    if unread:
        return Result(rid, title, "unknown", f"at least {count} of the 10 allowed lookups; could not follow {', '.join(unread[:3])}", M_MAIL)
    return Result(rid, title, "pass", f"{count} of the 10 allowed lookups", M_MAIL)


NAME_RX = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(\.(?!-)[A-Za-z0-9_-]{1,63})*")


def _name(text: str) -> bool:
    """Safe to hand to dig: a DNS name, never an option."""
    return bool(NAME_RX.fullmatch(text))


def _tags(record: str) -> dict:
    return dict((k.strip(), v.strip()) for k, v in (t.split("=", 1) for t in record.split(";") if "=" in t))


def _covers(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern.startswith("*."):                                             # the whole left-most label, and only that one
        return "." in host and host.split(".", 1)[1] == pattern[2:]
    return pattern == host


def mta_sts(domain: str, lookup, get=web.fetch) -> Result:
    """RFC 8461: a TXT record announces a policy served over HTTPS; only `mode: enforce` makes senders refuse unencrypted delivery."""
    rid, title = f"mail.{domain}.mtasts", f"{domain} MTA-STS"
    say = lambda status, evidence: Result(rid, title, status, evidence, M_CRYPTO)
    records = lookup("_mta-sts." + domain)
    if records is None:
        return say("unknown", "DNS lookup failed")
    if len([r for r in records if r.startswith("v=STSv1;")]) != 1:
        return say("warn", f"no MTA-STS (not exactly one v=STSv1 record at _mta-sts.{domain}): senders may fall back to unencrypted mail")
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        code, _, _, body = get("mta-sts." + domain, "https", "/.well-known/mta-sts.txt", "GET")
    except ssl.SSLCertVerificationError as e:
        return say("fail", f"the certificate of the policy host is not valid, senders ignore the policy: {e}")
    except (OSError, http.client.HTTPException) as e:
        return say("unknown", f"cannot fetch {url}: {e}")
    if code != 200:
        return say("fail", f"{url} answers {code}; only 200 counts and redirects are not followed")
    pairs = [(k.strip(), v.strip()) for k, v in (l.split(":", 1) for l in body.decode(errors="replace").splitlines() if ":" in l)]
    first = {k: v for k, v in reversed(pairs)}
    allowed = [v for k, v in pairs if k == "mx"]
    mode = first.get("mode")
    if first.get("version") != "STSv1":
        return say("fail", "the policy has no `version: STSv1`")
    if mode not in ("enforce", "testing", "none"):
        return say("fail", f"mode {mode!r} is not enforce, testing or none")
    if not first.get("max_age", "").isdigit():
        return say("fail", "max_age is missing or not a number")
    if mode == "none":
        return say("warn", "mode none: the policy is switched off")
    if not allowed:
        return say("fail", "the policy names no mx")
    hosts = lookup(domain, "MX")
    if hosts is None:
        return say("unknown", "MX lookup failed, so what the policy covers cannot be compared")
    hosts = [h.split()[-1] for h in hosts] or [domain]                        # no MX record: the domain itself takes the mail (RFC 5321)
    outside = [h.rstrip(".") for h in hosts if not any(_covers(p, h) for p in allowed)]
    if outside:
        return say("fail" if mode == "enforce" else "warn", f"MX outside the policy's mx lines: {', '.join(outside[:5])}"
                   + ("; senders that honour it will not deliver there" if mode == "enforce" else f" (mode {mode})"))
    if mode == "testing":
        return say("warn", "mode testing: failures are only reported, mail is still delivered unprotected")
    return say("pass", f"mode enforce, max_age {first['max_age']} s, all {len(hosts)} MX covered (their certificates are not checked here)")


def tls_rpt(domain: str, lookup) -> Result:
    """RFC 8460: where other servers send reports about failed encrypted delivery."""
    rid, title = f"mail.{domain}.tlsrpt", f"{domain} TLS reports"
    records = lookup("_smtp._tls." + domain)
    if records is None:
        return Result(rid, title, "unknown", "DNS lookup failed")
    ours = [r for r in records if r.startswith("v=TLSRPTv1;")]
    if len(ours) != 1 or not _tags(ours[0]).get("rua"):
        return Result(rid, title, "warn", f"nobody is told when mail to you cannot be delivered encrypted (not exactly one v=TLSRPTv1 record with rua= at _smtp._tls.{domain})")
    return Result(rid, title, "pass", "reports are asked for (rua)")


def _der(blob: bytes, at: int) -> tuple:
    """(tag, start, end) of the DER element at `at`."""
    tag, size, at = blob[at], blob[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        size, at = int.from_bytes(blob[at:at + n], "big"), at + n
    if at + size > len(blob):
        raise ValueError("cut short")
    return tag, at, at + size


def rsa_bits(blob: bytes) -> int:
    """Modulus size of a DER RSA key, bare (RSAPublicKey) or wrapped (SubjectPublicKeyInfo)."""
    tag, start, _ = _der(blob, 0)
    first, a, b = _der(blob, start)
    if tag == 0x30 and first == 0x30:                                        # algorithm id, then the key inside a bit string
        bits, a, b = _der(blob, b)
        if bits != 0x03:
            raise ValueError("no key after the algorithm")
        return rsa_bits(blob[a + 1:b])
    if tag != 0x30 or first != 0x02:
        raise ValueError("not an RSA public key")
    return int.from_bytes(blob[a:b], "big").bit_length()


def dkim_key(domain: str, selector: str, lookup) -> Result:
    rid, title = f"mail.{domain}.dkim.{selector}", f"{domain} DKIM key {selector}"
    say = lambda status, evidence: Result(rid, title, status, evidence, M_MAIL)
    records = lookup(f"{selector}._domainkey.{domain}")
    if records is None:
        return say("unknown", "DNS lookup failed")
    keys = [r for r in records if "p" in _tags(r)]
    if len(keys) != 1:
        return say("fail", f"{'no key' if not keys else 'several keys'} published at {selector}._domainkey.{domain}")
    tags = _tags(keys[0])
    if tags.get("v", "DKIM1") != "DKIM1":
        return say("fail", f"v={tags['v']} is not DKIM1, verifiers discard the record")
    if not tags["p"]:
        return say("fail", "the key is revoked (empty p=): mail signed with this selector fails")
    kind = tags.get("k", "rsa")
    if kind not in ("rsa", "ed25519"):
        return say("unknown", f"key type {kind} is not known to judged")
    try:
        blob = base64.b64decode("".join(tags["p"].split()), validate=True)
        if kind == "ed25519":
            if len(blob) != 32:
                return say("fail", f"an ed25519 key has 32 bytes, this one {len(blob)}")
            status, ev = "pass", "ed25519 key"
        else:
            bits = rsa_bits(blob)
            status = "fail" if bits < 1024 else "warn" if bits < 2048 else "pass"
            ev = f"RSA {bits} bits" + (": signatures under 1024 bits are not valid (RFC 8301)" if bits < 1024 else ": use at least 2048 (RFC 8301)" if bits < 2048 else "")
    except (ValueError, IndexError) as e:
        return say("fail", f"p= does not decode to a key: {e}")
    if "y" in tags.get("t", "").split(":"):
        status, ev = ("warn" if status == "pass" else status), ev + "; testing flag t=y: receivers treat signed mail as unsigned"
    return say(status, ev)


def dkim(domain: str, selectors: list) -> list:
    """One result per selector you named; selectors cannot be listed from DNS."""
    if not _name(domain) or not selectors:
        why = f"{domain!r} is not a domain name" if not _name(domain) else "name the selectors in `dkim DOMAIN selectors=`, DNS cannot list them"
        return [Result(f"mail.{domain}.dkim", f"{domain} DKIM", "unknown", why, M_MAIL)]
    return [dkim_key(domain, s, txt) if _name(s) else Result(f"mail.{domain}.dkim.{s}", f"{domain} DKIM key {s}", "unknown", f"{s!r} is not a selector name", M_MAIL)
            for s in selectors]


def mail(domain: str) -> list:
    records = txt(domain)
    count = spf_lookups(domain, records, txt)
    return [eval_spf(domain, records, txt), *([count] if count else []), eval_dmarc(domain, txt("_dmarc." + domain)), mta_sts(domain, txt), tls_rpt(domain, txt)]
