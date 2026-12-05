"""Automatic updates (Cyber Essentials: on wherever possible). The package manager's own file in judged/pkgmgrs/ answers;
Flatpak, firmware and applications installed another way are not covered."""
from .. import pkgmgrs
from ..controls import M_AUTO_UPDATES, Result

NAME, ORDER = "auto_updates", 54


def check(cfg, env):
    m = pkgmgrs.current(env.which)
    if m is None or not hasattr(m, "automatic"):
        status, evidence = "unknown", "no package manager judged knows how to ask about automatic updates"
    else:
        status, evidence = m.automatic(env)
    return [Result("hardening.auto_updates", "Automatic updates", status, evidence, M_AUTO_UPDATES)]
