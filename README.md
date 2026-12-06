# judged

First of all a legal and compliance tool: a command-line daemon that collects machine evidence for Cyber Essentials, ISO 27001 and
GDPR, keeps what people stated next to it, shows what is still open before a certification audit, and watches the dates a company
cannot afford to miss and the official texts behind the rules. Every result is pass, warn or fail, and what cannot wait goes out as
an alert. It reads and reports; it never repairs, deletes or restores anything. Python 3.13;
[Apprise](https://github.com/caronc/apprise) is optional, for alerts. SSH and GPG key checks are here too, though they may later
move to a separate watching tool (see [docs/todo.md](docs/todo.md)).

    python3 -m venv .venv && .venv/bin/pip install apprise
    .venv/bin/python -m judged config template > judged.conf     # every option, with its default
    .venv/bin/python -m judged -c judged.conf audit --framework ce

Real output on a laptop with a fresh template config, of 2026-11-25, trimmed to two of 31 rows (exit code 1 when something fails):

    ## Cyber Essentials [UNREVIEWED control list]

    3 warn, 1 unknown, 27 manual

    | Control | Status | Evidence |
    |---|---|---|
    | fw-every-device Firewalls: every device in scope is behind a correctly configured firewall, its own or a network device | manual | Host firewall: ufw is active (systemd) |
    | acc-guessing Access: passwords are protected from guessing by at least one of MFA, growing delays with at most 10 tries in 5 minutes, or lock after at most 10 failures | warn | SSH server: password authentication on |

    _`pass (statements only)` rests on what people stated, with owner and proof; nothing was measured. This report is not a certificate._

## Commands

| Command | What it does |
|---|---|
| `audit --framework ce\|iso27001\|gdpr` | evidence per control, markdown or `--json`; `--notify` sends it |
| `audit --soa` | statement of applicability: per control, what proves it, and what is open before an audit |
| `check --dry-run` | every dated item (certificates, keys, domains, licences, contracts, reviews, certifications) and the alerts that would go out, changed official texts included |
| `renew --dry-run` | certificates due for renewal; runs your own ACME client |
| `obligations` | recurring and event deadlines for the regions in your config; `incident start TIME` gives the clock times |
| `sbom`, `licences`, `integrity`, `links` | bill of materials (CycloneDX, SPDX), licence audit from lockfiles, file baseline, symlinks |
| `diff` | what changed between two reports |
| `run --every 6` | the daemon: expiry and renewal pass every 6 hours |

## What it checks

- **Expiry:** TLS certificates, SSH and GPG keys, domains, licences, contracts with notice periods.
- **Host:** firewall, ports, SSH, sudoers, setuid files, kernel settings, updates, disk encryption, sandboxes, backup evidence.
- **Code:** secrets and e-mail addresses (shown masked), vulnerable dependencies (CISA exploited list included), licences,
  ClamAV malware scan, MISRA C, CERT C and shellcheck (off by default).
- **Web and AI agents:** headers, SPF, DMARC, images not in WebP; Claude Code permissions, MCP configs, AI providers in use.
- **People's part:** `review`, `certification` and `notapplicable` lines with owner, proof or reason; legal deadlines.
- **Official texts:** GDPR, NIS2, DORA and CRA amendments (EUR-Lex), Cyber Essentials pages, the Polish data protection
  act. A change stays `warn` until a person has read it; it adds no check by itself. Your own sources are one line each.

A check names a control only when its result bears on it: image formats, a broken symlink or a downloaded public list are evidence
for nothing, and only a data processing agreement speaks for GDPR Art. 28. One plug-in is one file, found automatically; one that
crashes is one `unknown` result, and then no control reads `pass`. All options: [docs/coverage.md](docs/coverage.md); how each check
works: [docs/reference.md](docs/reference.md).

## Pass, warn, fail and alerts

They live in [judged/statement.py](judged/statement.py). `fail` is certain, `warn` is for you to decide, `unknown` means it could
not look and is never a pass. A control with no evidence is `manual`; one resting on people's statements alone is `pass
(statements only)`. `check` and `run` alert once per band as a date gets close (30, 14, 7, 1 days) and once when a watched text
changes; a failed delivery is tried again. Secret values are never printed, only the name and `file:line`.

## Certification

judged measures what a machine can, records what people did, lists what is open (`audit --framework ce --soa`) and alerts before
reviews and certificates run out. A control covers far more than the machine judged measures, so in all three lists a
measurement can fail it but a pass needs your statement; `judged config reviews` prints one `review` line per control to fill
in. It issues no certificate: a certification body does (for Cyber Essentials, [licensed by
IASME](https://iasme.co.uk/articles/what-is-the-role-of-certification-bodies-when-certifying-to-cyber-essentials/)). Cyber
Essentials is 31 requirement lines in judged's own words (NCSC v3.3), ISO 27001 and GDPR are short lists, and no person or assessor
has reviewed any of them, so nothing open does not mean you will pass.

## For bigger companies: planned, not built

By impact, as an opinion ([docs/todo.md](docs/todo.md)): Windows and macOS checks; one view of many machines; SOC 2, more
ISO 27001, NIS2, DORA; cloud accounts, access reviews, MFA; time to fix per owner.

## Config

One file, one line per thing: `directive args key=value`. A typo is an error with its line number, and every option must be stated
(`judged config check` lists the missing ones). Notification URLs hold tokens: keep them in `~/.config/judged/notify` (mode 600)
or `JUDGED_NOTIFY`, never in the repo.

## Costs

What judged saves is unknown: it has no customer data. What misses and breaches cost, with sources: [docs/costs.md](docs/costs.md).
`notebooks/run` builds a short presentation (`notebooks/out/costs.pdf`) and adds up your own past misses, each with proof.

## Tests and limits

    .venv/bin/pip install pytest
    .venv/bin/python -m pytest -q tests --ignore=tests/e2e

About 780 tests, mostly against fake command output, plus fixed-seed random ones; `tests/mutate` checks that they notice a broken
module. `./e2e` (podman or docker) and `./company` (podman: a made-up company server, each claim beside its own proof) run it for real.
Linux only for host audits; borg, dinit, OpenRC, runit, xbps, dnf and rootful Docker were checked against documented formats only.
The control catalog is typed from memory. Scanning this repository reports its own test fixtures. Finished work:
[docs/done.md](docs/done.md).

Licence: MIT, see `LICENSE`.
