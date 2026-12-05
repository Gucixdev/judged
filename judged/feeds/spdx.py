"""The SPDX licence list: for every licence id, whether OSI approves it or the FSF calls it free. It names no licence families,
so what is copyleft or restricted stays with the table in judged/licences.py."""
import json

NAME = "spdx"
URL = "https://spdx.org/licenses/licenses.json"
DOC = "SPDX licence ids that OSI or the FSF approve"


def parse(raw: bytes) -> dict:
    """{licence id in lower case: OSI approved or FSF free}"""
    out = {l["licenseId"].lower(): bool(l.get("isOsiApproved") or l.get("isFsfLibre")) for l in json.loads(raw)["licenses"]}
    if not out:
        raise ValueError("an SPDX list without licences")
    return out
