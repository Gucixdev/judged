"""Which package manager this machine uses, and how many updates wait. One file per package manager, found automatically:

    NAME = "xbps"
    TOOL = "xbps-install"                          # the program that must exist
    def pending(run) -> int | None                 # number of upgradable packages, None if it could not be listed
    DB_GLOBS = ["/var/db/xbps/*.plist"]            # package lists whose age tells how stale the answer is (optional)
    def automatic(env) -> (status, evidence)       # are updates installed without a person; env = hardening.Env

A new package manager is a new file. The first one whose TOOL is on PATH answers; none means `unknown`, not "no updates"."""
import importlib
import pkgutil
import shutil


def timer(env, unit: str):
    """True enabled, False not, None when systemd cannot be asked."""
    rc, out = env.run(["systemctl", "is-enabled", unit])
    return None if rc is None else out.strip() == "enabled"


def discover() -> list:
    return [importlib.import_module(f"{__name__}.{m.name}") for m in pkgutil.iter_modules(__path__)]


def current(which=shutil.which):
    for m in sorted(discover(), key=lambda m: m.NAME):
        if which(m.TOOL):
            return m
    return None
