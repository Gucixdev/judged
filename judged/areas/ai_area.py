"""AI providers the projects of `deps projects=` and `agents repos=` send to: approved by somebody, with a processing agreement."""
import glob
from pathlib import Path

from .. import aiproviders
from ..controls import Result

NAME, ORDER = "ai", 15
SPEC = {"aiprovider": ((("id", "str"),), {"owner": "str", "personal_data": "bool"}, "item")}


def run(cfg, ctx):
    a = cfg.get("agents", {})
    if not a.get("enabled", True) or "providers" in a.get("skip", []):
        return []
    items = cfg.get("item", [])
    approvals = {e["id"].lower(): e for e in items if e["kind"] == "aiprovider"}
    agreements = [e for e in items if e["kind"] == "contract" and e.get("type") == "dpa"]
    roots = {}
    for pattern in [*cfg.get("deps", {}).get("projects", []), *a.get("repos", [])]:
        full = str(Path(pattern).expanduser())
        roots.update(dict.fromkeys(sorted(glob.glob(full)) or [full]))
    out = []
    for root in roots:
        out += aiproviders.check(root, approvals, agreements, ctx.today)
    known = ", ".join(sorted(aiproviders.PROVIDERS))
    out += [Result(f"ai.approved.{i}", f"approval of {i}", "unknown", f"judged knows no provider of that name (typo? known: {known})")
            for i in approvals if i not in aiproviders.PROVIDERS]
    return out
