"""dnf (Fedora, RHEL). NOT checked against a real dnf: `dnf -q check-update` exits 100 when updates exist and prints one package per line."""
from . import timer

NAME, TOOL = "dnf", "dnf"
AUTOMATIC = (("/usr/share/dnf5/dnf5-plugins/automatic.conf", False), ("/usr/share/dnf5/dnf5-plugins/automatic.conf.d", True),    # later wins
             ("/etc/dnf/dnf5-plugins/automatic.conf", False), ("/etc/dnf/automatic.conf", False), ("/etc/dnf/automatic.conf.d", True))
DB_GLOBS = ["/var/cache/dnf/*/repodata/repomd.xml"]


def pending(run):
    rc, out = run(["dnf", "-q", "check-update"])
    if rc is None or rc not in (0, 100):
        return None
    return 0 if rc == 0 else len([l for l in out.splitlines() if l.strip() and not l.startswith(("Obsoleting", "Security:")) and len(l.split()) == 3])


def apply_updates(env):
    """(value, file) of the last `apply_updates` in the order dnf5 documents (dnf4 has only /etc/dnf/automatic.conf); False when unset."""
    files = []
    for path, folder in AUTOMATIC:
        if folder:
            try:
                files += [f"{path}/{n}" for n in sorted(env.listdir(path)) if n.endswith(".conf")]
            except FileNotFoundError:
                pass
        else:
            files.append(path)
    value, where = False, ""
    for path in files:
        try:
            text = env.read(path)
        except FileNotFoundError:
            continue
        for line in text.splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip() == "apply_updates":
                value, where = v.strip().lower() in ("yes", "true", "1", "on"), path
    return value, where


def automatic(env):
    """dnf-automatic-install.timer installs whatever the file says; dnf-automatic.timer and dnf5-automatic.timer follow apply_updates
    (off by default). From the dnf and dnf5 documentation, never run against a real dnf (UNVERIFIED)."""
    units = {u: timer(env, u) for u in ("dnf-automatic-install.timer", "dnf5-automatic.timer", "dnf-automatic.timer")}
    if all(v is None for v in units.values()):
        return "unknown", "cannot ask systemd about the dnf-automatic timers"
    if units["dnf-automatic-install.timer"]:
        return "pass", "dnf-automatic-install.timer is enabled: it installs updates"
    on = [u for u, v in units.items() if v]
    if not on:
        return "warn", "no dnf-automatic timer is enabled: updates wait for a person"
    try:
        value, where = apply_updates(env)
    except OSError as e:
        return "unknown", f"{on[0]} is enabled, but its settings cannot be read: {e}"
    if value:
        return "pass", f"{on[0]} is enabled and {where} applies updates"
    return "warn", f"{on[0]} is enabled, but it does not install updates (apply_updates is off{f' in {where}' if where else ' by default'})"
