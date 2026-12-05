"""Every subcommand run for real (`python -m judged ...`) in a throwaway world: its output, its exit code, what it leaves on disk.
Areas that read this machine are switched off, and claims never rest on the host area, so the answers do not depend on where it runs."""
import json
import os
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

from judged import conf

REPO = Path(__file__).resolve().parent.parent
TOKEN = "gh" + "p_Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"          # built at run time: the repo never holds a literal key
QUIET = "flatpak enabled=0\nfeeds enabled=0\nhardening enabled=0\nagents enabled=0\n"


def day(n: int) -> str:
    return (date.today() + timedelta(days=n)).isoformat()


class World:
    def __init__(self, root: Path):
        self.root, self.state, self.cfg = root, root / "state", root / "judged.conf"
        self.env = {**os.environ, "XDG_STATE_HOME": str(self.state), "XDG_CONFIG_HOME": str(root / "config"),
                    "PYTHONPATH": str(REPO), "JUDGED_NOTIFY": ""}
        self.write("")

    def write(self, extra: str):
        self.cfg.write_text(conf.template() + QUIET + extra, encoding="utf-8")

    def run(self, *args, config: bool = True):
        cmd = [sys.executable, "-m", "judged", *args, *(["-c", str(self.cfg)] if config else [])]
        return subprocess.run(cmd, capture_output=True, text=True, env=self.env, cwd=self.root, timeout=250)

    def results(self, *args) -> dict:
        r = self.run("audit", "--json", *args)
        assert r.returncode in (0, 1), r.stderr
        return {x["id"]: x for x in json.loads(r.stdout)}


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def repo(path: Path, files: dict) -> Path:
    path.mkdir(parents=True)
    for name, text in files.items():
        (path / name).write_text(text, encoding="utf-8")
    git = ["git", "-C", str(path), "-c", "user.email=e@e.test", "-c", "user.name=t"]
    for c in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run(git + c, check=True, capture_output=True)
    return path


def row(markdown: str, control: str) -> str:
    return next(line for line in markdown.splitlines() if line.startswith(f"| {control} "))


# --- config -------------------------------------------------------------------------------------------------------------------

def test_the_printed_template_is_a_complete_config(world):
    t = world.run("config", "template", config=False)
    assert t.returncode == 0
    world.cfg.write_text(t.stdout, encoding="utf-8")
    c = world.run("config", "check")
    assert c.returncode == 0 and "complete, every option is stated" in c.stdout, c.stderr


def test_a_missing_option_is_exit_2_and_names_it(world):
    world.cfg.write_text("\n".join(x for x in conf.template().splitlines() if not x.startswith("links ")), encoding="utf-8")
    c = world.run("config", "check")
    assert c.returncode == 2 and "every option must be stated" in c.stderr and "links enabled=0" in c.stderr


@pytest.mark.parametrize("line, said", [("lnks enabled=1", "lnks"), ("links enabld=1", "enabld"), ("links enabled=maybe", "maybe")])
def test_a_typo_is_exit_2_with_its_line_number(world, line, said):
    world.write(line + "\n")
    c = world.run("config", "check")
    n = len(world.cfg.read_text().splitlines())
    assert c.returncode == 2 and said in c.stderr and f"judged.conf:{n}" in c.stderr and "Traceback" not in c.stderr, c.stderr


@pytest.mark.parametrize("args", [("audit",), ("check", "--dry-run"), ("renew", "--dry-run"), ("sbom",), ("links",), ("integrity", "show"), ("config", "check")])
def test_no_config_file_is_a_sentence_not_a_traceback(world, args):
    world.cfg.unlink()
    r = world.run(*args)
    assert r.returncode == 2 and "no config at" in r.stderr and "Traceback" not in r.stderr, r.stderr


def test_review_lines_to_fill_in_parse_back(world):
    r = world.run("config", "reviews", "--framework", "gdpr", config=False)
    assert r.returncode == 0 and "maps=gdpr:art30" in r.stdout and "maps=ce:" not in r.stdout
    conf.parse(r.stdout)


# --- audit, report, diff ------------------------------------------------------------------------------------------------------

def test_audit_reaches_the_controls_through_the_real_cli(world):
    leaky = repo(world.root / "leaky", {"notes.md": f"token {TOKEN}\n"})
    (world.root / "watched").mkdir()
    (world.root / "watched" / "a").write_text("1")
    world.write(f"secrets repos={leaky}\nintegrity enabled=1 paths={world.root / 'watched'}\n")
    assert world.run("integrity", "init").returncode == 0
    r = world.run("audit", "--framework", "iso27001")
    assert r.returncode == 1, r.stderr                                           # a token in a file is a fail
    assert "| fail |" in row(r.stdout, "A.5.17")
    assert "File integrity: " in row(r.stdout, "A.8.16")                         # was silently dropped: A.8.16 was not in the catalog
    assert "A.5.32" in r.stdout and "## GDPR" not in r.stdout
    assert TOKEN not in r.stdout + r.stderr and TOKEN[-12:] not in r.stdout


def test_a_processing_agreement_reaches_art_28_and_a_hosting_contract_does_not(world):
    world.write(f"contract Hosting {day(400)} type=contract\n")
    assert "| manual |" in row(world.run("audit", "--framework", "gdpr").stdout, "art28")
    world.write(f"contract Mailer {day(400)} type=dpa owner=anna\n")
    got = row(world.run("audit", "--framework", "gdpr").stdout, "art28")
    assert "| manual |" in got and "dpa Mailer" in got                    # one agreement in date does not show every processor has one
    world.write(f"contract Mailer {day(400)} type=dpa owner=anna\nreview processors months=12 last={day(0)} owner=anna proof=TICKET-1 maps=gdpr:art28\n")
    assert "| pass |" in row(world.run("audit", "--framework", "gdpr").stdout, "art28")
    world.write(f"contract Mailer {day(-1)} type=dpa\n")
    assert "| fail |" in row(world.run("audit", "--framework", "gdpr").stdout, "art28")


def test_a_control_nothing_speaks_for_is_manual_never_pass(world):
    out = world.run("audit", "--framework", "gdpr").stdout
    for cid in ("art25", "art28", "art30", "art33"):
        assert "| manual |" in row(out, cid), row(out, cid)


def test_a_statement_alone_is_marked_as_such(world):
    world.write(f'review "Records of processing" last={day(-10)} owner=anna proof=TICKET-1 maps=gdpr:art30\n')
    assert "pass (statements only)" in row(world.run("audit", "--framework", "gdpr").stdout, "art30")
    soa = world.run("audit", "--framework", "gdpr", "--soa").stdout
    assert "(statement, pass)" in soa and "needs a person" in soa


def test_json_results_name_only_catalog_controls(world):
    leaky = repo(world.root / "leaky", {"a.txt": "x\n"})
    world.write(f"secrets repos={leaky}\ncontract Mailer {day(40)} type=dpa\n")
    frameworks = conf.catalog()["frameworks"]
    for r in world.results().values():
        assert r["status"] in ("pass", "warn", "fail", "unknown", "na")
        for fw, ids in r["maps"].items():
            assert set(ids) <= set(frameworks[fw]["controls"]), (r["id"], fw, ids)


def test_report_is_saved_printed_and_compared(world):
    assert world.run("report", config=False).returncode == 1                     # nothing saved yet
    assert world.run("diff", config=False).returncode == 2
    world.write(f"contract Mailer {day(400)} type=dpa\n")
    assert world.run("audit", "--report").returncode in (0, 1)
    p = world.run("report", "--path", config=False)
    assert p.returncode == 0 and Path(p.stdout.strip()).is_file() and str(world.state) in p.stdout
    assert world.run("report", config=False).stdout == Path(p.stdout.strip()).read_text(encoding="utf-8")


def test_diff_exits_1_only_when_something_got_worse(world):
    def snapshot(name, days):
        world.write(f"contract Mailer {day(days)} type=dpa\n")
        out = world.root / f"{name}.json"
        out.write_text(world.run("audit", "--json").stdout, encoding="utf-8")
        return str(out)

    good, bad = snapshot("good", 400), snapshot("bad", -1)
    worse = world.run("diff", "--old", good, "--new", bad, config=False)
    assert worse.returncode == 1 and "Mailer" in worse.stdout, worse.stdout + worse.stderr
    assert world.run("diff", "--old", bad, "--new", good, config=False).returncode == 0
    junk = world.root / "junk.json"
    junk.write_text("not json")
    r = world.run("diff", "--old", good, "--new", str(junk), config=False)
    assert r.returncode == 2 and "Traceback" not in r.stderr, r.stderr


# --- check: alerts once -------------------------------------------------------------------------------------------------------

def test_dry_run_says_what_would_go_out_and_remembers_nothing(world):
    world.write(f'date "Seat licence" {day(3)}\ndate Far {day(400)}\n')
    for _ in range(2):
        r = world.run("check", "--dry-run")
        assert r.returncode == 0 and "would send" in r.stdout and "Seat licence" in r.stdout, r.stdout + r.stderr
    assert not (world.state / "judged" / "state.json").exists()


def test_one_broken_item_does_not_hide_the_others(world):
    world.write(f'date "Seat licence" {day(3)}\ngpg homedir={world.root / "no-such-dir"}\n')
    r = world.run("check", "--dry-run")
    assert "Seat licence" in r.stdout and "unknown: gpg" in r.stderr and "Traceback" not in r.stderr, r.stdout + r.stderr


# --- links, integrity, sbom, obligations, licences ----------------------------------------------------------------------------

def test_links_needs_paths_and_never_changes_them(world):
    assert world.run("links").returncode == 2
    d = world.root / "tree"
    d.mkdir()
    (d / "gone").symlink_to(d / "nothing")
    world.write(f"links enabled=1 paths={d}\n")
    r = world.run("links")
    assert r.returncode == 0 and "gone" in r.stdout and (d / "gone").is_symlink() and not (d / "gone").exists()


def test_integrity_baseline_is_made_once_and_replaced_only_by_accept(world):
    d = world.root / "w"
    d.mkdir()
    (d / "a").write_text("1")
    world.write(f"integrity enabled=1 paths={d}\n")
    assert world.run("integrity").returncode == 2
    assert world.run("integrity", "accept").returncode == 2                       # nothing to replace
    assert world.run("integrity", "init").returncode == 0
    assert world.run("integrity", "init").returncode == 2                         # never overwritten by init
    (d / "a").write_text("2")
    assert "warn" in world.run("integrity", "show").stdout
    assert world.results()["integrity.files"]["status"] == "warn"
    assert world.run("integrity", "accept").returncode == 0
    assert world.results()["integrity.files"]["status"] == "pass"


def test_sbom_prints_one_project_and_refuses_two_without_a_folder(world):
    lock = '[[package]]\nname = "time"\nversion = "0.1.43"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
    a, b = repo(world.root / "a", {"Cargo.lock": lock}), repo(world.root / "b", {"Cargo.lock": lock})
    one = world.run("sbom", "--project", str(a))
    assert one.returncode == 0 and json.loads(one.stdout)["components"][0]["name"] == "time", one.stderr
    world.write(f"deps projects={a},{b}\n")
    assert world.run("sbom").returncode == 2
    out = world.root / "out"
    assert world.run("sbom", "--format", "spdx", "--out", str(out)).returncode == 0
    assert sorted(p.name.split(".")[0] for p in out.iterdir()) == ["a", "b"]
    assert world.run("sbom", "--format", "nope", "--project", str(a)).returncode == 2


def test_obligations_and_licences_print_from_the_config(world):
    world.write(f'company regions=EU,PL\nlicence "Seats" {day(100)} cost=120 currency=EUR\n')
    o = world.run("obligations")
    assert o.returncode == 0 and "[UNREVIEWED]" in o.stdout
    lic = world.run("licences")
    assert lic.returncode == 0 and "Seats" in lic.stdout and "120" in lic.stdout


def test_renew_with_nothing_listed_is_quiet_success(world):
    r = world.run("renew", "--dry-run")
    assert r.returncode == 0 and r.stdout == "", r.stdout + r.stderr
