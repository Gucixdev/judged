"""Dates somebody wrote down, in the audit and its report as well as in the alerts: `licence`, `date`, `domain` and `obligation` lines.
A date typed into the config is a statement (marked as one); a domain's end is asked from RDAP. None of them speaks for a control."""
from datetime import timedelta

from .. import checks, obligations
from ..controls import Result

NAME, ORDER = "deadlines", 71


def _by_days(rid: str, title: str, left: int, text: str, warn_days: int, attested: bool, auto: bool = False) -> Result:
    if left < 0:
        status = "warn" if auto else "fail"
        said = f"ended {-left} days ago" + ("; it auto-renews: write the new date down" if auto else "")
    else:
        status, said = "warn" if left <= warn_days else "pass", f"{left} days left"
    return Result(rid, title, status, f"{said}{text}", attested=attested)


def _written(e: dict, today, warn_days: int) -> Result:
    kind, name, end = e["kind"], e["name"], e["expires"]
    facts = [str(end)]
    if "vendor" in e:
        facts.append(f"vendor {e['vendor']}")
    if "cost" in e:
        facts.append(f"cost {e['cost']:g} {e.get('currency', '(no currency)')}")
    if "owner" in e:
        facts.append(f"owner {e['owner']}")
    return _by_days(f"{kind}.{name.lower().replace(' ', '-')}", f"{kind} {name}", (end - today).days, f" ({', '.join(facts)})", warn_days,
                    True, bool(e.get("auto_renews")))


def _domain(host: str, today, warn_days: int, look) -> Result:
    rid, title = f"domain.{host}", f"domain {host}"
    try:
        end = look(host)[0].expires.date()
    except Exception as e:                                  # noqa: BLE001 - one domain must not hide the other dates
        return Result(rid, title, "unknown", f"registration end not known: {e}")
    return _by_days(rid, title, (end - today).days, f" (registration ends {end}, RDAP)", warn_days, False)


def _duty(e: dict, today, warn_days: int, catalog: dict) -> Result | None:
    ident = e["id"]
    rid, o = f"obligation.{ident}", catalog.get(ident)
    if o is None:
        return Result(rid, f"duty {ident}", "unknown", "there is no duty of that id (typo? `judged obligations` lists them)")
    if o["kind"] != "periodic":
        return None
    title = f"{o['framework']}: {o['title']}"
    note = f"; interval not reviewed, verify: {o['verify']}" if obligations.unreviewed(o, today) else ""
    if "last_done" not in e:
        return Result(rid, title, "warn", f"no last_done: nobody recorded when this was last done{note}", attested=True)
    last = e["last_done"]
    due = last + timedelta(days=o["cadence_days"])
    left = (due - today).days
    if last > today:
        status, said = "fail", f"last_done={last} is in the future"
    elif left < 0:
        status, said = "fail", f"overdue since {due} ({-left} days)"
    else:
        status, said = "warn" if left <= warn_days else "pass", f"next {due} ({left} days), last done {last}"
    return Result(rid, title, status, said + note, attested=True)


def run(cfg, ctx, domain=checks.domain):
    warn_days = max(cfg.get("notify", {}).get("lead_days", [30]))
    out = []
    for e in cfg.get("item", []):
        if e["kind"] in ("licence", "date"):
            out.append(_written(e, ctx.today, warn_days))
        elif e["kind"] == "domain":
            out.append(_domain(e["host"], ctx.today, warn_days, domain))
    catalog = {o["id"]: o for o in obligations.catalog()}
    return out + [r for e in cfg.get("obligation", []) if (r := _duty(e, ctx.today, warn_days, catalog))]
