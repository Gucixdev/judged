"""Four Cyber Essentials audits: lockout after failed sign-ins, automatic sign-in, automatic updates, default inbound policy."""
import pytest

from judged import hardening, pkgmgrs
from judged.hardening import auto_login, auto_updates, inbound_default, login_lockout
from test_hardening import Fake

STACK = "auth  required  pam_faillock.so  preauth\nauth  [success=1 default=bad]  pam_unix.so\nauth  [default=die]  pam_faillock.so  authfail{}\n"


def only(mod, env):
    [r] = mod.check({}, env)
    return r


# --- lockout after failed sign-ins ---------------------------------------------------------------------------------------------

def lockout(conf=None, args="", stack="/etc/pam.d/system-auth"):
    files = {stack: STACK.format(args)}
    if conf is not None:
        files["/etc/security/faillock.conf"] = conf
    return only(login_lockout, Fake(files=files))


@pytest.mark.parametrize("conf, args, status, says", [
    (None, "", "pass", "after 3 failures"),                                   # no file: the built-in default of pam_faillock
    ("# deny = 50\n", "", "pass", "after 3 failures"),                        # a comment sets nothing
    ("  deny = 10 \nunlock_time=0\n", "", "pass", "after 10 failures"),
    ("deny = 11\n", "", "warn", "only after 11 failures"),
    ("deny = 5\n", " deny=20", "warn", "only after 20 failures"),             # the line in the stack beats the file
    ("deny = 50\n", " deny=4", "pass", "after 4 failures"),
    ("deny = 0\n", "", "warn", "never locks"),
    ("deny = many\n", "", "unknown", "not a number"),
    ("unlock_time = never\nfail_interval = soon\n", "", "unknown", "not a number"),
])
def test_lockout_limit(conf, args, status, says):
    r = lockout(conf, args)
    assert (r.status, says in r.evidence) == (status, True), r.evidence
    assert r.maps["ce"] == ["acc-guessing", "cfg-unlock-guessing"]


def test_lockout_says_when_it_stays_until_someone_resets_it():
    assert all("until it is reset" in lockout(f"unlock_time = {v}").evidence for v in ("0", "never")) and "for 600 s" in lockout().evidence


def test_lockout_another_config_file_named_in_the_stack():
    files = {"/etc/pam.d/system-auth": STACK.format(" conf=/etc/other.conf"), "/etc/other.conf": "deny=30", "/etc/security/faillock.conf": "deny=3"}
    assert only(login_lockout, Fake(files=files)).status == "warn"


def test_lockout_debian_layout_missing_module_and_unreadable():
    assert lockout(stack="/etc/pam.d/common-auth").status == "pass"
    r = only(login_lockout, Fake(files={"/etc/pam.d/common-auth": "auth required pam_unix.so\n# auth required pam_faillock.so authfail\n"}))
    assert r.status == "warn" and "no lockout" in r.evidence
    r = only(login_lockout, Fake(files={"/etc/pam.d/system-auth": "auth required pam_faillock.so preauth\n"}))
    assert r.status == "warn"                                                                  # without authfail nothing is ever counted
    assert only(login_lockout, Fake()).status == "unknown"
    assert only(login_lockout, Fake(files={"/etc/pam.d/system-auth": PermissionError("no")})).status == "unknown"
    files = {"/etc/pam.d/system-auth": STACK.format(""), "/etc/security/faillock.conf": PermissionError("no")}
    assert only(login_lockout, Fake(files=files)).status == "unknown"


# --- automatic sign-in -------------------------------------------------------------------------------------------------------

DM = ("systemctl", "show", "-p", "Id", "--value", "display-manager.service")


def signin(files=None, dirs=None, dm="sddm.service", rc=0):
    return only(auto_login, Fake(files=files, dirs=dirs, cmds={DM: (rc, dm + "\n")}))


@pytest.mark.parametrize("dm, path, text", [
    ("sddm.service", "/etc/sddm.conf", "[Autologin]\nUser=anna\nSession=x\n"),
    ("gdm.service", "/etc/gdm/custom.conf", "[daemon]\nAutomaticLoginEnable=True\nAutomaticLogin=anna\n"),
    ("gdm3.service", "/etc/gdm3/daemon.conf", "[daemon]\nTimedLoginEnable = true\nTimedLogin = anna\n"),
    ("lightdm.service", "/etc/lightdm/lightdm.conf", "[Seat:*]\nautologin-user=anna\n"),
    ("greetd.service", "/etc/greetd/config.toml", '[default_session]\nuser="greeter"\n[initial_session]\ncommand="sway"\nuser="anna"\n'),
])
def test_automatic_sign_in_is_a_warning_naming_the_file(dm, path, text):
    r = signin({path: text}, dm=dm)
    assert r.status == "warn" and "anna" in r.evidence and path in r.evidence, r.evidence
    assert r.maps["ce"] == ["cfg-unlock", "cfg-authenticate"]


@pytest.mark.parametrize("dm, path, text", [
    ("sddm.service", "/etc/sddm.conf", "[Autologin]\nUser=\n[General]\nUser=anna\n"),
    ("gdm.service", "/etc/gdm/custom.conf", "[daemon]\n#AutomaticLoginEnable=True\nAutomaticLoginEnable=False\nAutomaticLogin=anna\n"),
    ("lightdm.service", "/etc/lightdm/lightdm.conf", "[Seat:*]\n#autologin-user=\n"),
    ("greetd.service", "/etc/greetd/config.toml", '[default_session]\ncommand="x"\nuser="greeter"\n'),
])
def test_switched_off_is_a_pass(dm, path, text):
    r = signin({path: text}, dm=dm)
    assert r.status == "pass" and "screen lock is not checked" in r.evidence, r.evidence


def test_sddm_files_override_each_other_in_the_documented_order():
    base = {"/usr/lib/sddm/sddm.conf.d/a.conf": "[Autologin]\nUser=anna\n"}
    dirs = {"/usr/lib/sddm/sddm.conf.d": ["a.conf"]}
    assert signin(base, dirs).status == "warn"
    assert signin({**base, "/etc/sddm.conf": "[Autologin]\nUser=\n"}, dirs).status == "pass"            # /etc/sddm.conf wins
    got = signin({"/etc/sddm.conf.d/z.conf": "[Autologin]\nUser=bob\n"}, {"/etc/sddm.conf.d": ["z.conf"]})
    assert got.status == "warn" and "bob" in got.evidence


def test_a_console_that_logs_in_by_itself():
    d = "/etc/systemd/system/getty@tty1.service.d"
    for line in ("ExecStart=-/sbin/agetty --autologin anna --noclear %I", "ExecStart=-/usr/bin/agetty -a anna %I"):
        r = signin({d + "/override.conf": "[Service]\nExecStart=\n" + line + "\n"}, {"/etc/systemd/system": ["getty@tty1.service.d"], d: ["override.conf"]},
                   dm="display-manager.service")
        assert r.status == "warn" and "anna" in r.evidence and "override.conf" in r.evidence, r.evidence
    assert signin(dm="display-manager.service").status == "pass"                                       # console only, nothing overrides


def test_what_cannot_be_read_or_is_not_known_is_unknown():
    assert signin(dm="qlogin.service").status == "unknown" and "qlogin" in signin(dm="qlogin.service").evidence
    assert signin(rc=None, dm="").status == "unknown"
    assert signin({"/etc/sddm.conf": PermissionError("no")}).status == "unknown"
    d = "/etc/systemd/system/getty@tty1.service.d"
    r = signin({d + "/o.conf": "ExecStart=-/sbin/agetty --autologin anna %I\n"}, {"/etc/systemd/system": ["getty@tty1.service.d"], d: ["o.conf"]}, dm="qlogin.service")
    assert r.status == "warn"                                                       # what was found is said even if something else is unknown


def test_settings_of_a_login_manager_that_does_not_run_are_not_a_finding():
    left = {"/etc/sddm.conf": "[Autologin]\nUser=anna\n"}
    assert signin(left, dm="gdm.service").status == "pass"
    assert signin(left, dm="qlogin.service").status == "unknown"
    assert signin(left, dm="display-manager.service").status == "warn" and signin(left, rc=1, dm="").status == "warn"


# --- automatic updates -------------------------------------------------------------------------------------------------------

def updates(tool, files=None, dirs=None, cmds=None, extra=()):
    env = Fake(files=files, dirs=dirs, cmds=cmds, tools=[tool, *extra] if tool else [])
    r = only(auto_updates, env)
    assert r.maps["ce"] == ["upd-automatic"]
    return r


def enabled(unit, yes=True):
    return {("systemctl", "is-enabled", unit): (0, "enabled\n") if yes else (1, "disabled\n")}


APT_ON = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'


def apt(text, timer=True, tool=True):
    return updates("apt-get", {"/etc/apt/apt.conf.d/20auto-upgrades": text},
                   {"/etc/apt/apt.conf.d": ["20auto-upgrades"]}, enabled("apt-daily-upgrade.timer", timer), ["unattended-upgrade"] if tool else [])


def test_apt():
    assert apt(APT_ON).status == "pass"
    assert apt('APT::Periodic::Unattended-Upgrade "0";\n').status == "warn"
    assert apt('// APT::Periodic::Unattended-Upgrade "1";\n').status == "warn"
    assert apt(APT_ON, timer=False).status == "warn" and "timer" in apt(APT_ON, timer=False).evidence
    assert apt(APT_ON, tool=False).status == "warn" and "not installed" in apt(APT_ON, tool=False).evidence
    r = updates("apt-get", {"/etc/apt/apt.conf.d/20auto-upgrades": APT_ON}, {"/etc/apt/apt.conf.d": ["20auto-upgrades"]}, extra=["unattended-upgrade"])
    assert r.status == "unknown"                                                       # the init system cannot be asked


def test_apt_the_last_file_wins():
    files = {"/etc/apt/apt.conf.d/20auto-upgrades": APT_ON, "/etc/apt/apt.conf.d/99off": 'APT::Periodic::Unattended-Upgrade "0";'}
    r = updates("apt-get", files, {"/etc/apt/apt.conf.d": ["99off", "20auto-upgrades"]}, enabled("apt-daily-upgrade.timer"), ["unattended-upgrade"])
    assert r.status == "warn"


def test_dnf():
    no = {k: v for u in ("dnf5-automatic.timer", "dnf-automatic.timer", "dnf-automatic-install.timer") for k, v in enabled(u, False).items()}
    assert updates("dnf", cmds=no).status == "warn"
    assert updates("dnf", cmds={**no, **enabled("dnf-automatic-install.timer")}).status == "pass"
    on = {**no, **enabled("dnf-automatic.timer")}
    assert updates("dnf", {"/etc/dnf/automatic.conf": "[commands]\napply_updates = yes\n"}, cmds=on).status == "pass"
    r = updates("dnf", {"/etc/dnf/automatic.conf": "[commands]\napply_updates = no\n"}, cmds=on)
    assert r.status == "warn" and "does not install" in r.evidence
    assert "by default" in updates("dnf", cmds=on).evidence
    assert updates("dnf", {"/etc/dnf/automatic.conf": PermissionError("no")}, cmds=on).status == "unknown"
    assert updates("dnf").status == "unknown"


def test_dnf5_the_later_file_wins():
    on = {**enabled("dnf-automatic-install.timer", False), **enabled("dnf-automatic.timer", False), **enabled("dnf5-automatic.timer")}
    vendor, host = "/usr/share/dnf5/dnf5-plugins/automatic.conf", "/etc/dnf/automatic.conf"
    yes, no = "[commands]\napply_updates = True\n", "[commands]\napply_updates = False\n"
    assert updates("dnf", {vendor: yes, host: no}, cmds=on).status == "warn"
    assert updates("dnf", {vendor: no, host: yes}, cmds=on).status == "pass"
    d = "/etc/dnf/automatic.conf.d"
    assert updates("dnf", {host: yes, d + "/z.conf": no, d + "/note.txt": yes}, {d: ["z.conf", "note.txt"]}, on).status == "warn"


def test_a_rolling_distribution_without_automatic_updates_is_said():
    for tool in ("pacman", "xbps-install"):
        r = updates(tool)
        assert r.status == "warn" and "review" in r.evidence
    assert updates(None).status == "unknown"


def test_every_package_manager_answers_about_automatic_updates():
    assert all(hasattr(m, "automatic") for m in pkgmgrs.discover())


# --- default inbound policy ----------------------------------------------------------------------------------------------------

def ufw(policy="DROP", on="yes", active=True, services=None):
    files = {"/etc/ufw/ufw.conf": f"# ENABLED=no\nENABLED={on}\n", "/etc/default/ufw": f'DEFAULT_INPUT_POLICY="{policy}"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'}
    r = only(inbound_default, Fake(files=files, services={"ufw": active, **(services or {})}))
    assert r.maps["ce"] == ["fw-inbound-default"]
    return r


def test_ufw_policy():
    assert ufw().status == "pass" and ufw("REJECT").status == "pass" and ufw("ACCEPT").status == "fail"
    assert ufw(on="no", active=False, services={"nftables": False}).status == "warn"
    assert ufw(active=False, services={"nftables": False}).status == "warn"             # configured, but not running
    assert ufw(on="no", active=False, services={"nftables": True}).status == "unknown"


def firewalld(target, rc=0):
    cmds = {("firewall-cmd", "--get-default-zone"): (rc, "public\n"),
            ("firewall-cmd", "--zone=public", "--list-all"): (rc, f"public\n  target: {target}\n  interfaces: \n")}
    return only(inbound_default, Fake(cmds=cmds, services={"firewalld": True}))


def test_firewalld_policy():
    assert firewalld("default").status == "pass" and firewalld("DROP").status == "pass" and firewalld("%%REJECT%%").status == "pass"
    assert firewalld("ACCEPT").status == "fail"
    assert firewalld("default", rc=252).status == "unknown" and firewalld("something-new").status == "unknown"


def test_rule_sets_only_root_can_read_are_unknown():
    assert only(inbound_default, Fake(services={"nftables": True})).status == "unknown"
    assert only(inbound_default, Fake(services={"nftables": False})).status == "warn"
    assert only(inbound_default, Fake(services=None)).status == "unknown"


def test_the_audits_are_found():
    assert {"login_lockout", "auto_login", "auto_updates", "inbound_default"} <= set(hardening.names())
