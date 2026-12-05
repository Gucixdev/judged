"""Automatic sign-in: a device that starts a session without a password, PIN or biometric (Cyber Essentials: unlocking a device
takes one). Reads the settings of the login manager systemd runs (SDDM, GDM, LightDM, greetd) and systemd getty overrides. Only
SDDM's file order is applied (sddm.conf(5)); for the others any file that switches it on counts. GDM keys: gdm-settings-keys.h;
LightDM and greetd: their documentation; none of the three was run here, and the Debian GDM file names are from memory
(UNVERIFIED). The screen lock is a different setting and is not read."""
import configparser
import re
import tomllib

from ..controls import M_SIGNIN, Result

NAME, ORDER = "auto_login", 53
SDDM = (("/usr/lib/sddm/sddm.conf.d", None), ("/etc/sddm.conf.d", None), (None, "/etc/sddm.conf"))       # later wins
GDM = ("/etc/gdm/custom.conf", "/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf")
LIGHTDM = (("/usr/share/lightdm/lightdm.conf.d", None), ("/etc/lightdm/lightdm.conf.d", None), (None, "/etc/lightdm/lightdm.conf"))
GREETD = "/etc/greetd/config.toml"
UNITS = "/etc/systemd/system"
NONE = "display-manager"                                    # systemd echoes the asked name when nothing provides it
AGETTY = re.compile(r"^ExecStart=.*agetty.*\s(?:--autologin[ =]|-a\s+)([^\s]+)", re.M)


class Reader:
    """Files that exist, and what could not be read (so that a pass is never built on a file nobody saw)."""

    def __init__(self, env):
        self.env, self.blocked = env, []

    def listdir(self, d: str) -> list:
        try:
            return sorted(self.env.listdir(d))
        except FileNotFoundError:
            return []
        except OSError as e:
            self.blocked.append(f"{d} ({type(e).__name__})")
            return []

    def read(self, path: str):
        try:
            return self.env.read(path)
        except FileNotFoundError:
            return None
        except OSError as e:
            self.blocked.append(f"{path} ({type(e).__name__})")
            return None

    def files(self, places) -> list:
        """[(path, text)] for (folder, None) and (None, file) places, in order."""
        out = []
        for folder, one in places:
            for path in [one] if one else [f"{folder}/{n}" for n in self.listdir(folder) if n.endswith(".conf")]:
                text = self.read(path)
                if text is not None:
                    out.append((path, text))
        return out

    def ini(self, path: str, text: str) -> dict:
        p = configparser.ConfigParser(strict=False, interpolation=None, allow_no_value=True)
        p.optionxform = str
        try:
            p.read_string(text)
        except configparser.Error as e:
            self.blocked.append(f"{path} ({type(e).__name__})")
            return {}
        return {s: dict(p[s]) for s in p.sections()}


def sddm(rd) -> list:
    user, where = "", ""
    for path, text in rd.files(SDDM):
        sec = rd.ini(path, text).get("Autologin", {})
        if "User" in sec:
            user, where = (sec["User"] or "").strip(), path
    return [f"SDDM signs in {user} ({where})"] if user else []


def gdm(rd) -> list:
    out = []
    for path, text in rd.files([(None, p) for p in GDM]):
        sec = rd.ini(path, text).get("daemon", {})
        for on, who in (("AutomaticLoginEnable", "AutomaticLogin"), ("TimedLoginEnable", "TimedLogin")):
            if (sec.get(on) or "").strip().lower() in ("true", "1"):
                out.append(f"GDM {on}: signs in {(sec.get(who) or '?').strip()} ({path})")
    return out


def lightdm(rd) -> list:
    return [f"LightDM signs in {v.strip()} ({path})" for path, text in rd.files(LIGHTDM)
            for s, sec in rd.ini(path, text).items() if s.startswith("Seat") for k, v in sec.items() if k == "autologin-user" and (v or "").strip()]


def greetd(rd) -> list:
    text = rd.read(GREETD)
    if text is None:
        return []
    try:
        first = tomllib.loads(text).get("initial_session")
    except tomllib.TOMLDecodeError as e:
        rd.blocked.append(f"{GREETD} ({type(e).__name__})")
        return []
    return [f"greetd starts a session for {first.get('user', '?')} without a greeter ({GREETD})"] if first else []


def getty(rd) -> list:
    out = []
    for unit in rd.listdir(UNITS):
        if "getty@" in unit and unit.endswith(".service.d"):
            for path, text in rd.files([(f"{UNITS}/{unit}", None)]):
                out += [f"console signs in {m.group(1)} ({path})" for m in AGETTY.finditer(text)]
    return out


MANAGERS = {"sddm": sddm, "gdm": gdm, "gdm3": gdm, "lightdm": lightdm, "greetd": greetd}


def check(cfg, env):
    rd = Reader(env)
    rc, out = env.run(["systemctl", "show", "-p", "Id", "--value", "display-manager.service"])
    manager = out.strip().removesuffix(".service") if rc == 0 else ""
    if manager in MANAGERS:                                    # settings left behind by another one do nothing
        readers = [MANAGERS[manager]]
    elif manager in ("", NONE):                                # cannot tell which runs: any that switches it on counts
        readers = list(dict.fromkeys(MANAGERS.values()))
    else:
        readers = []
    found = [line for read in [*readers, getty] for line in read(rd)]
    if found:
        status, evidence = "warn", f"{'; '.join(found)}: whoever starts this device gets that session, unless a disk passphrase is asked first"
    elif rd.blocked:
        status, evidence = "unknown", f"cannot read {', '.join(rd.blocked)}"
    elif manager in MANAGERS:
        status, evidence = "pass", f"{manager} and the systemd consoles have no automatic sign-in set; the screen lock is not checked"
    elif manager == NONE:
        status, evidence = "pass", "systemd names no display manager and no console signs in by itself; the screen lock is not checked"
    elif manager:
        status, evidence = "unknown", f"login manager {manager}: judged cannot read its settings"
    else:
        status, evidence = "unknown", "cannot ask systemd which login manager runs"
    return [Result("hardening.auto_login", "Automatic sign-in", status, evidence, M_SIGNIN)]
