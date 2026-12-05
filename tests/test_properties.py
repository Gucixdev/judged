"""Properties checked on thousands of random inputs (fixed seeds, so a failure repeats). Two kinds: text from outside must never
crash judged, and the rules that decide a status must hold for every combination, not only the ones somebody thought of."""
import itertools
import random
import string
from datetime import date, datetime, timedelta, timezone

import pytest

from judged import conf, core, host, licences, lockfiles, pageassets, report, secrets, statement, vulninfo, web
from judged.statement import Result

ALPHABET = string.ascii_letters + string.digits + " \t\n\"'\\=,:#{}[]()<>/.-_@%*|&;$!?+~^`\0é€"


def junk(rng, size=300) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(size)))


# --- text from outside never crashes ------------------------------------------------------------------------------------------

def test_config_parser_answers_or_names_the_line():
    rng = random.Random(1)
    words = list(conf.spec()) + ["enabled=1", "enabled=", "=", "maps=ce:x", "maps=oops", "paths=/a,b", "name", "2026-13-45",
                                 "max_files=abc", "'", '"', "#", "\\", "include", "framework", "control", "x" * 50]
    for _ in range(3000):
        text = "\n".join(" ".join(rng.choice(words) if rng.random() < 0.8 else junk(rng, 12) for _ in range(rng.randrange(6)))
                         for _ in range(rng.randrange(1, 5)))
        try:
            conf.parse(text, "f.conf")
        except conf.ConfError as e:
            assert str(e).startswith("f.conf:"), (text, str(e))


# what a damaged or hostile file may hold: right syntax, wrong shape
SHAPES = ["", "[]", "{}", "null", "3", '"x"', '{"packages": []}', '{"packages": 3}', '{"packages": {"a": 3}}', '{"packages": [3]}',
          '{"packages-dev": {"a": 1}}', '{"default": []}', '{"default": {"a": 3}}', '{"default": {"a": {"version": 3}}}',
          'package = 3', 'package = [3]', '[package]\nname = "x"', '[[package]]\nsource = 3', '[[package]]\nname = 3\nversion = 4',
          "packages:\n  ?\n", "GEM\n  specs:\n", '"a@^1":\n  version 3\n', "\x00\x01\x02"]


@pytest.mark.parametrize("name", sorted(lockfiles.PARSERS))
def test_a_damaged_lockfile_is_reported_never_a_crash(name, tmp_path):
    rng = random.Random(name)
    f = tmp_path / name
    for text in SHAPES + [junk(rng) for _ in range(300)]:
        f.write_text(text, encoding="utf-8")
        pkgs, err = lockfiles.read(f)
        assert isinstance(pkgs, list) and (err is None or str(f) in err), (name, text)
        assert all(len(p) == 3 and all(isinstance(x, str) for x in p) for p in pkgs), (name, text, pkgs)


def test_other_outside_text_never_crashes():
    rng = random.Random(3)
    for _ in range(1500):
        t = junk(rng)
        licences.classify(t)
        vulninfo.cvss3(t)
        secrets.scan_text(t)
        secrets.scan_entropy(t, "a.txt")
        secrets.scan_emails(t, [])
        web.cookie_flags([t])
        pageassets.asset_urls(f"<img src='{t}'><source srcset=\"{t}\">", "example.org")
        pageassets.is_animated(rng.choice(["image/gif", "image/png", "x"]), t.encode())
        host.parse_sshd(t.replace("Include", "X").replace("include", "x"))


# --- licences against an independent reference --------------------------------------------------------------------------------

IDS = {"MIT": "permissive", "Apache-2.0": "permissive", "BSD-3-Clause": "permissive", "MPL-2.0": "weak-copyleft",
       "LGPL-3.0-only": "weak-copyleft", "GPL-3.0-or-later": "strong-copyleft", "AGPL-3.0-only": "strong-copyleft",
       "BUSL-1.1": "restricted", "CC-BY-NC-4.0": "restricted", "LicenseRef-nothing": "unknown"}


def tree(rng, depth):
    """(expression text, expected rank): OR lets you pick the easier side, AND binds both."""
    if depth == 0 or rng.random() < 0.35:
        i = rng.choice(list(IDS))
        return i, licences.RANK[IDS[i]]
    op = rng.choice(["AND", "OR"])
    parts = [tree(rng, depth - 1) for _ in range(rng.randrange(2, 4))]
    return "(" + f" {op} ".join(p[0] for p in parts) + ")", (max if op == "AND" else min)(p[1] for p in parts)


def test_every_licence_id_used_below_is_classed_as_expected():
    for i, cls in IDS.items():
        assert licences.classify(i)[0] == cls, i


def test_random_spdx_expressions_rank_like_the_reference():
    rng = random.Random(4)
    for _ in range(4000):
        text, want = tree(rng, 4)
        assert licences.RANK[licences.classify(text)[0]] == want, text


def test_and_binds_tighter_than_or_without_brackets():
    rng = random.Random(5)
    for _ in range(3000):
        groups = [[rng.choice(list(IDS)) for _ in range(rng.randrange(1, 4))] for _ in range(rng.randrange(1, 4))]
        text = " OR ".join(" AND ".join(g) for g in groups)
        want = min(max(licences.RANK[IDS[i]] for i in g) for g in groups)
        assert licences.RANK[licences.classify(text)[0]] == want, text


# --- status rules, exhaustively -----------------------------------------------------------------------------------------------

KINDS = [(s, a) for s in ("pass", "warn", "fail", "unknown", "na") for a in (False, True)]


def combos(n=3):
    for k in range(n + 1):
        yield from itertools.product(KINDS, repeat=k)


def results(combo):
    return [Result(f"r{i}", "t", s, "e", {}, attested=a) for i, (s, a) in enumerate(combo)]


def test_control_status_over_every_combination():
    rank = {"fail": 3, "warn": 2, "unknown": 1}
    for combo in combos():
        for confirm in (False, True):
            st = statement.control_status(results(combo), confirm)
            counted = [(s, a) for s, a in combo if s != "na"]
            worst = max((rank.get(s, 0) for s, _ in counted), default=0)
            if not counted:
                assert st == ("n/a" if any(a for _, a in combo) else "manual"), combo
            elif worst:
                assert rank[st] == worst, combo                                  # a problem is never hidden
            else:
                assert st == ("manual" if confirm and not any(a for _, a in counted) else "pass"), combo
            assert statement.control_status(results(combo)[::-1], confirm) == st            # order never matters


def test_adding_a_bad_result_never_improves_a_control():
    order = {"n/a": 0, "pass": 0, "manual": 0, "unknown": 1, "warn": 2, "fail": 3}
    for combo in combos(2):
        for extra in [("fail", False), ("warn", False), ("unknown", False)]:
            for confirm in (False, True):
                before = statement.control_status(results(combo), confirm)
                after = statement.control_status(results(combo + (extra,)), confirm)
                assert order[after] >= max(order[before], order[extra[0]]), (combo, extra)


# --- alerts: once per band, whatever the order of passes ----------------------------------------------------------------------

def test_an_item_alerts_exactly_once_per_band_on_the_way_down():
    rng = random.Random(6)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for _ in range(400):
        lead = sorted(rng.sample(range(1, 90), rng.randrange(1, 5)), reverse=True)
        item = core.Item("date", "x", now + timedelta(days=rng.randrange(1, 120)))
        state, said, t = {}, [], now
        while t < item.expires + timedelta(days=5):
            alerts, state = core.due([item], state, lead, t)
            said += [b for _, b in alerts]
            t += timedelta(hours=rng.randrange(1, 24 * 4))
        assert said == sorted(set(said), reverse=True), (lead, said)             # never twice, only ever more urgent
        assert said and said[-1] == -1, (lead, said)                             # an expired item has always been said


def test_a_report_compared_with_itself_has_no_regression():
    rng = random.Random(7)
    for _ in range(500):
        run = {f"i{i}": {"id": f"i{i}", "title": f"t{i}", "status": rng.choice(["pass", "warn", "fail", "unknown", "na"]), "evidence": junk(rng, 20)}
               for i in range(rng.randrange(8))}
        d = report.diff(run, run)
        assert not report.has_regression(d) and not d["gone"] and d["same"] == len(run)
        report.render_diff(d, "a", "b")


# --- CVSS ---------------------------------------------------------------------------------------------------------------------

def test_every_cvss3_vector_scores_in_range_and_worse_impact_never_scores_lower():
    levels = {"N": 0, "L": 1, "H": 2}
    for av, ac, pr, ui, s in itertools.product("NALP", "LH", "NLH", "NR", "UC"):
        scores = {}
        for c, i, a in itertools.product("NLH", repeat=3):
            v = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
            x = vulninfo.cvss3(v)
            assert x is not None and 0.0 <= x <= 10.0 and round(x, 1) == x, v
            scores[levels[c], levels[i], levels[a]] = x
        for k, x in scores.items():
            for axis in range(3):
                if k[axis] < 2:
                    up = k[:axis] + (k[axis] + 1,) + k[axis + 1:]
                    assert scores[up] >= x, (av, ac, pr, ui, s, k, up)


@pytest.mark.parametrize("vector, score", [                      # scores as published by NVD / FIRST for these vectors
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)])
def test_published_cvss_scores(vector, score):
    assert vulninfo.cvss3(vector) == score
