"""endoflife.date: until when each operating system release gets updates. The whole list is downloaded (about 3 MB), so the request
does not say which system this machine runs; only the operating systems are kept."""
import json
from datetime import date

NAME = "endoflife"
URL = "https://endoflife.date/api/v1/products/full"
DOC = "endoflife.date support dates of operating systems"


def parse(raw: bytes) -> dict:
    """{product: {release: [end of life date | None, has ended, extended support end | None]}}"""
    out = {}
    for p in json.loads(raw)["result"]:
        if p["category"] != "os":
            continue
        releases = out[p["name"]] = {}
        for r in p["releases"]:
            end, extended = r["eolFrom"], r.get("eoesFrom")                     # extended support: most releases have no such field
            for d in (end, extended):
                if d is not None:
                    date.fromisoformat(d)
            releases[r["name"]] = [end, bool(r["isEol"]), extended]
    if not out:
        raise ValueError("no operating system in the list")
    return out
