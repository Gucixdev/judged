"""Since when each finding has been open. Only the date of first sight is kept, in findings.json in the state folder."""
import json
import sys
from datetime import date
from pathlib import Path


def since(results: list, old: dict, today: date) -> dict:
    """{id: first seen} for what is open now. A pass or n/a closes a finding; `unknown` does not, and neither does silence when a
    part of judged crashed."""
    now = {r.id: r.status for r in results}
    lost = any(r.lost for r in results)
    out = {i: first for i, first in old.items() if now.get(i) == "unknown" or (i not in now and lost)}
    return out | {i: old.get(i, today.isoformat()) for i, s in now.items() if s in ("fail", "warn")}


def remember(results: list, path: Path, today: date) -> dict:
    try:
        old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        for first in old.values():
            date.fromisoformat(first)
    except (OSError, ValueError, TypeError, AttributeError) as e:     # a damaged book must not stop an audit; say so
        print(f"warn         {path} unreadable ({e}); every finding counts from today", file=sys.stderr)
        old = {}
    new = since(results, old, today)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(new, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(path)
    except OSError as e:
        print(f"warn         cannot save {path} ({e}); days open will not add up", file=sys.stderr)
    return new
