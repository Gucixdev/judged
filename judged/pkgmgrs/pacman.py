"""pacman / paru (Arch, CachyOS). Checked on this machine."""
NAME, TOOL = "pacman", "pacman"
DB_GLOBS = ["/var/lib/pacman/sync/*.db"]


def pending(run):
    rc, out = run(["pacman", "-Qu"])
    return None if rc is None else len([l for l in out.splitlines() if l.strip()])


def automatic(env):
    return "warn", ("pacman has no automatic update of its own and judged looks for no home-made timer: Cyber Essentials asks for automatic "
                    "updates wherever possible; if you run one, record it with a `review` line")
