"""apt (Debian, Ubuntu). `apt-get -s upgrade` (simulation) lines starting with `Inst ` are upgrades; checked on Debian trixie (`./company`)."""
import re

from . import timer

NAME, TOOL = "apt", "apt-get"
DB_GLOBS = ["/var/lib/apt/lists/*_Packages*", "/var/lib/apt/lists/*_InRelease"]


def pending(run):
    rc, out = run(["apt-get", "-s", "upgrade"])
    return None if rc is None else len([l for l in out.splitlines() if l.startswith("Inst ")])


def automatic(env):
    """unattended-upgrades: the program, APT::Periodic::Unattended-Upgrade (the last file in apt.conf.d wins) and its timer."""
    folder, value = "/etc/apt/apt.conf.d", ""
    try:
        for name in sorted(env.listdir(folder)):
            text = re.sub(r"(?m)^\s*//.*$", "", env.read(f"{folder}/{name}"))
            for m in re.finditer(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text):
                value = m.group(1)
    except OSError as e:
        return "unknown", f"cannot read the apt settings: {e}"
    if value in ("", "0"):
        return "warn", "APT::Periodic::Unattended-Upgrade is not switched on: updates wait for a person"
    if not env.which("unattended-upgrade"):
        return "warn", "automatic upgrades are set, but unattended-upgrades is not installed"
    on = timer(env, "apt-daily-upgrade.timer")
    if on is None:
        return "unknown", "unattended-upgrades is set up; cannot ask whether apt-daily-upgrade.timer is enabled"
    if not on:
        return "warn", "unattended-upgrades is set up, but the apt-daily-upgrade.timer that runs it is not enabled"
    return "pass", "unattended-upgrades is installed, switched on and its timer is enabled (which origins it upgrades is not judged)"
