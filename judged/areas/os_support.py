"""Is this operating system still supported: /etc/os-release against the endoflife.date list (judged/feeds/endoflife.py). Only the
system itself, not the applications. A rolling release has no end date: what counts there is that updates are installed."""
import shlex
from datetime import date
from pathlib import Path

from ..controls import M_SUPPORTED, Result

NAME, ORDER = "os", 11
PATHS = ("/etc/os-release", "/usr/lib/os-release")
SOON = 90                                                       # days of warning before support ends (my choice)
PRODUCTS = {"debian": "debian", "ubuntu": "ubuntu", "fedora": "fedora", "rhel": "rhel", "rocky": "rocky-linux", "almalinux": "almalinux",
            "alpine": "alpine-linux", "opensuse-leap": "opensuse", "linuxmint": "linuxmint", "amzn": "amazon-linux", "centos": "centos",
            "freebsd": "freebsd"}                               # ID= in os-release; a wrong one here only gives `unknown`
PARTS = {"rhel": 1, "rocky-linux": 1, "almalinux": 1, "centos": 1, "centos-stream": 1, "alpine-linux": 2}    # 9.4 is listed as 9, 3.20.3 as 3.20
ROLLING = ("arch", "void", "gentoo", "artix", "opensuse-tumbleweed")


def fields(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and not k.startswith("#"):
            try:
                out[k] = " ".join(shlex.split(v))
            except ValueError:
                out[k] = v
    return out


def _r(status: str, evidence: str, maps=M_SUPPORTED) -> list:
    return [Result("os.supported", "Operating system is still supported", status, evidence, maps)]


def evaluate(os_release: str | None, data: dict | None, today: date) -> list:
    if os_release is None:
        return _r("unknown", f"cannot read {' or '.join(PATHS)}")
    f = fields(os_release)
    ident, version = f.get("ID", ""), f.get("VERSION_ID", "")
    if f.get("BUILD_ID") == "rolling" or ident in ROLLING:
        return _r("na", f"{ident} is a rolling release without an end date: it stays supported only while its updates are installed", {})
    if data is None:
        return _r("unknown", "no endoflife list to compare with")
    product = "centos-stream" if ident == "centos" and "Stream" in f.get("NAME", "") else PRODUCTS.get(ident)
    if product is None:
        return _r("unknown", f"judged does not know which entry of the list is ID={ident or '(none)'}")
    if not version:
        return _r("unknown", f"{ident}: no VERSION_ID in os-release (a testing or development branch?)")
    releases = data.get(product, {})
    name = ".".join(version.split(".")[:PARTS[product]]) if product in PARTS else version
    if name not in releases:
        return _r("unknown", f"{product} {version} is not in the list")
    end, ended, extended = releases[name]
    what = f"{product} {name} (endoflife.date)"
    left = (date.fromisoformat(end) - today).days if end else None
    if (left is not None and left <= 0) or (left is None and ended):
        more = f"; extended support is offered until {extended}, judged cannot tell whether you have it" if extended and extended > today.isoformat() else ""
        return _r("fail", f"{what}: support ended{f' {end}' if end else ''}{more}")
    if left is None:
        return _r("pass", f"{what}: supported, no end date announced")
    if left <= SOON:
        return _r("warn", f"{what}: support ends {end}, in {left} days")
    return _r("pass", f"{what}: supported until {end}")


def run(cfg, ctx):
    shared = ctx.shared.get("feeds", {})
    if "endoflife" not in shared:                               # feeds are off or the list is skipped
        return []
    text = None
    for path in PATHS:
        try:
            text = Path(path).read_text(errors="replace")
            break
        except OSError:
            continue
    return evaluate(text, shared["endoflife"], ctx.today)
