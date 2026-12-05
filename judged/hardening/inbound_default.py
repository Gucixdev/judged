"""What a host firewall does with a connection no rule speaks of (Cyber Essentials: unauthenticated inbound is blocked by default).
ufw: its two files. firewalld: the target of the default zone (output format from its documentation, never run here). Other rule
sets can only be listed by root, so they are `unknown`. Which inbound rules exist, and why, is a person's review."""
from ..controls import M_INBOUND, Result

NAME, ORDER = "inbound_default", 55


def _r(status: str, evidence: str) -> list:
    return [Result("hardening.inbound_default", "Default for inbound connections", status, evidence, M_INBOUND)]


def shell_values(text: str) -> dict:
    return {k.strip(): v.strip().strip("\"'") for k, sep, v in (l.partition("=") for l in text.splitlines()) if sep and not k.lstrip().startswith("#")}


def _firewalld(env):
    rc, zone = env.run(["firewall-cmd", "--get-default-zone"])
    zone = zone.strip()
    rc2, text = env.run(["firewall-cmd", f"--zone={zone}", "--list-all"]) if rc == 0 else (None, "")
    target = next((l.split(":", 1)[1].strip() for l in text.splitlines() if l.strip().startswith("target:")), "")
    if rc2 != 0 or not target:
        return _r("unknown", "firewalld is active, but firewall-cmd did not tell the default zone and its target")
    where = f"firewalld default zone {zone}, target {target}"
    if target == "ACCEPT":
        return _r("fail", f"{where}: unsolicited inbound connections are accepted")
    if target in ("default", "DROP", "%%REJECT%%", "REJECT"):
        return _r("pass", f"{where}: what no rule allows is refused (other zones and the allowed services are not judged)")
    return _r("unknown", f"{where}: judged does not know this target")


def check(cfg, env):
    if env.service(["firewalld"])[0]:
        return _firewalld(env)
    try:
        on = shell_values(env.read("/etc/ufw/ufw.conf")).get("ENABLED", "").lower() == "yes"
        policy = shell_values(env.read("/etc/default/ufw")).get("DEFAULT_INPUT_POLICY", "").upper() if on else ""
    except FileNotFoundError:
        on, policy = False, ""
    except OSError as e:
        return _r("unknown", f"cannot read the ufw settings: {e}")
    if on and env.service(["ufw"])[0]:
        if policy in ("DROP", "REJECT"):
            return _r("pass", f"ufw is on, default for inbound is {policy} (what its rules allow is not judged)")
        if policy == "ACCEPT":
            return _r("fail", "ufw is on and accepts inbound connections no rule speaks of (DEFAULT_INPUT_POLICY=ACCEPT)")
        return _r("unknown", f"ufw is on, DEFAULT_INPUT_POLICY is {policy or 'not set'}")
    other = env.service(["nftables", "iptables"])[0]
    if other is False:
        return _r("warn", "neither ufw, firewalld nor an nftables or iptables service is in force: nothing here blocks inbound by default")
    if other:
        return _r("unknown", "nftables or iptables rules are loaded by a service; only root can list their default policy")
    return _r("unknown", "cannot ask the init system which firewall runs")
