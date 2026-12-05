"""Certificate Transparency: every publicly trusted certificate is logged, crt.sh searches the logs. A certificate for your domain
that you did not ask for shows up there. judged cannot know what you asked for, so it says which come from a CA you did not name
and which names it has not seen before. Unlike the public lists this question names your domain to crt.sh: only domains in
`ct domains=` are asked about."""
import json
import re
from types import SimpleNamespace
from urllib.parse import quote

from .. import feeds
from ..controls import M_CERT_WATCH
from ..statement import Alert, Result, blind

NAME, ORDER = "ct", 25
SPEC = {"ct": ((), {"domains": "list", "issuers": "list"}, "section")}
DEFAULTS = {"ct": {"domains": [], "issuers": []}}
DOC = {"ct": "Certificate Transparency: domains = your domains to look up on crt.sh (it learns which you watch); "
             "issuers = parts of the names of the CAs you use, such as Encrypt, certificates from others are listed"}
DOMAIN = re.compile(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}")


def parse(raw: bytes) -> list:
    """[{serial, issuer, names}] once per serial: a certificate and its precertificate are two log entries."""
    rows = json.loads(raw)
    if not isinstance(rows, list):
        raise ValueError("not a list of certificates")
    return list({r["serial_number"]: {"serial": r["serial_number"], "issuer": r["issuer_name"], "names": r["name_value"].split("\n")}
                 for r in rows}.values())


def _look(domain: str, cfg: dict, ctx) -> tuple:
    if not DOMAIN.fullmatch(domain):
        return None, "none", f"{domain!r} is not a domain name"
    feed = SimpleNamespace(NAME=f"ct-{domain}", URL=f"https://crt.sh/?q={quote(domain)}&output=json&exclude=expired", parse=parse)
    return feeds.load(feed, ctx.state, ctx.today, 1, cfg.get("feeds", {}).get("online", True))


def _others(certs: list, issuers: list) -> list:
    return [c for c in certs if not any(i.lower() in c["issuer"].lower() for i in issuers)]


def _said(c: dict) -> str:
    return f"{', '.join(c['names'][:3])} by {c['issuer']} (serial {c['serial']})"


def _domains(cfg: dict) -> list:
    return [d.lower() for d in cfg.get("ct", {}).get("domains", [])]


def run(cfg, ctx):
    issuers, out = cfg.get("ct", {}).get("issuers", []), []
    for d in _domains(cfg):
        certs, state, sentence = _look(d, cfg, ctx)
        title = f"{d}: certificates in the public logs"
        if certs is None:
            out.append(Result(f"ct.{d}", title, "unknown", sentence, M_CERT_WATCH))
            continue
        count = f"{len(certs)} unexpired certificate(s), {len({n for c in certs for n in c['names']})} name(s)"
        odd = _others(certs, issuers)
        if not issuers:
            seen = sorted({c["issuer"] for c in certs})
            status, ev = ("warn" if certs else "pass"), count + (f"; name the CAs you use in ct issuers=, seen: {'; '.join(seen[:5])}" if certs else "")
        elif odd:
            ev = f"{count}; {len(odd)} from a CA not in ct issuers=: {'; '.join(_said(c) for c in odd[:3])}. If you did not ask for it, have it revoked"
            status = "warn"
        else:
            status, ev = "pass", f"{count}, all from CAs in ct issuers= (that does not show you asked for each; new names are alerted)"
        if state != "fresh":
            status, ev = ("warn" if status == "pass" else status), f"{ev}; {sentence}"
        out.append(Result(f"ct.{d}", title, status, ev, M_CERT_WATCH))
    return out


def news(cfg, ctx, last: dict) -> list:
    """Names never seen before (the first sight is only remembered) and new certificates from a CA you did not name."""
    issuers, out = cfg.get("ct", {}).get("issuers", []), []
    for d in _domains(cfg):
        certs, state, sentence = _look(d, cfg, ctx)
        if state != "fresh":
            out.append(blind(f"certificate logs of {d}", sentence, last))
        if certs is None:
            continue
        key, names = f"ct:names:{d}", {n for c in certs for n in c["names"]}
        new = sorted(names - set(last[key])) if key in last else []
        out.append(Alert(key, sorted(names | set(last.get(key, []))), f"judged: new certificate names for {d}" if new else "",
                         f"in the public certificate logs for the first time: {', '.join(new[:20])}" + (f" (+{len(new) - 20} more)" if len(new) > 20 else "")))
        if issuers:
            key, odd = f"ct:odd:{d}", _others(certs, issuers)
            new = [c for c in odd if c["serial"] not in last.get(key, [])]
            out.append(Alert(key, sorted({c["serial"] for c in odd} | set(last.get(key, []))), f"judged: certificate for {d} from a CA you did not name" if new else "",
                             "; ".join(_said(c) for c in new[:5])))
    return out
