"""Mail of your domains: SPF, DMARC, MTA-STS and TLS-RPT for `company mail_domains=`, DKIM keys for the `dkim` lines."""
from .. import mail

NAME, ORDER = "mail", 100
SPEC = {"dkim": ((("domain", "str"),), {"selectors": "list"}, "item")}


def run(cfg, ctx):
    out = []
    for d in cfg.get("company", {}).get("mail_domains", []):
        out += mail.mail(d)
    for e in cfg.get("item", []):
        if e["kind"] == "dkim":
            out += mail.dkim(e["domain"].lower(), e.get("selectors", []))
    return out
