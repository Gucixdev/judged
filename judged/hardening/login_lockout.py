"""Lockout after failed sign-ins (Cyber Essentials: lock after at most 10 failures is one accepted way against guessing).

Reads the shared PAM stack and, when pam_faillock records failures there, its limit: an argument on that line beats
/etc/security/faillock.conf, which beats the built-in 3. `deny=0` counts and never locks (pam_faillock.c: `if (opts->deny && ...)`).
It covers the sign-ins that include this stack, not web or cloud accounts."""
from ..controls import M_LOCKOUT, Result

NAME, ORDER = "login_lockout", 52
STACKS = ("/etc/pam.d/system-auth", "/etc/pam.d/common-auth")          # Arch, Fedora, RHEL; Debian, Ubuntu
CONF = "/etc/security/faillock.conf"
DEFAULTS = {"deny": "3", "fail_interval": "900", "unlock_time": "600"}
MOST = 10


def _r(status: str, evidence: str) -> list:
    return [Result("hardening.login_lockout", "Lockout after failed sign-ins", status, evidence, M_LOCKOUT)]


def failure_line(text: str) -> list | None:
    """Arguments of the pam_faillock `authfail` line, None when no line records failures."""
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if words and words[0].lstrip("-") == "auth":
            for i, w in enumerate(words):
                if w.endswith("pam_faillock.so") and "authfail" in words[i + 1:]:
                    return words[i + 1:]
    return None


def settings(text: str) -> dict:
    """faillock.conf: `name = value` lines and bare flags, `#` comments."""
    out = {}
    for line in text.splitlines():
        k, _, v = line.split("#", 1)[0].partition("=")
        if k.strip():
            out[k.strip()] = v.strip()
    return out


def check(cfg, env):
    for path in STACKS:
        try:
            text = env.read(path)
            break
        except FileNotFoundError:
            continue
        except OSError as e:
            return _r("unknown", f"cannot read {path}: {e}")
    else:
        return _r("unknown", f"neither {' nor '.join(STACKS)} exists: judged does not know this PAM layout")
    args = failure_line(text)
    if args is None:
        return _r("warn", f"no lockout: no pam_faillock line in {path} records failed sign-ins (Cyber Essentials also accepts growing delays or MFA)")
    given = dict(a.partition("=")[::2] for a in args)
    conf = given.get("conf", CONF)
    try:
        values = {**DEFAULTS, **settings(env.read(conf)), **given}
    except FileNotFoundError:
        values = {**DEFAULTS, **given}
    except OSError as e:
        return _r("unknown", f"pam_faillock is in {path}, but {conf} cannot be read: {e}")
    if values["unlock_time"] == "never":                              # faillock.conf(5): the same as 0
        values["unlock_time"] = "0"
    try:
        deny, interval, unlock = (int(values[k]) for k in DEFAULTS)
    except ValueError:
        return _r("unknown", f"pam_faillock in {path}: deny, fail_interval or unlock_time is not a number")
    if deny == 0:
        return _r("warn", f"pam_faillock in {path} has deny=0: it counts failed sign-ins and never locks")
    if deny > MOST:
        return _r("warn", f"pam_faillock in {path} locks only after {deny} failures; the Cyber Essentials lock method allows at most {MOST}")
    how_long = f"for {unlock} s" if unlock else "until it is reset"
    return _r("pass", f"pam_faillock in {path} locks an account after {deny} failures within {interval} s, {how_long}; covers the sign-ins that use this file")
