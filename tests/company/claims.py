"""What judged must say about the made-up company, each claim next to a proof gathered WITHOUT judged.
collect PHASE OUT: run the proof commands now (inside the container) and keep their output.
judge OUT: compare judged's answers with what was planted, write EVIDENCE.md, exit 1 when any claim does not hold."""
import json
import re
import subprocess
import sys
from pathlib import Path

P = "/srv/widgets/papers/papers.conf"
R = "/srv/widgets/repos/shop"
RESTIC = "restic -r /srv/backup --password-file /etc/judged/restic.pass"


def line(name):
    return f"grep -F '\"{name}\"' {P}; date +'today %F'"


def tls(host, port):
    return f"echo | openssl s_client -connect {host}:{port} -servername {host} 2>/dev/null | openssl x509 -noout -subject -enddate"


def osv(name, eco, version):
    return (f"curl -sS --max-time 30 -d '{{\"package\":{{\"name\":\"{name}\",\"ecosystem\":\"{eco}\"}},\"version\":\"{version}\"}}' https://api.osv.dev/v1/query"
            " | python3 -I -c 'import sys,json; v=json.load(sys.stdin).get(\"vulns\",[]); print(len(v),\"advisories at api.osv.dev:\",\" \".join(x[\"id\"] for x in v))'")


def C(area, planted, source, before, proof, after=None):
    """source = result id (audit JSON) or a file name; before/after = (status or None, regex that must be in the evidence or file)."""
    return {"area": area, "planted": planted, "source": source, "before": before, "after": after, "proof": proof}


CLAIMS = [
    C("papers", "hosting contract renews itself and the day to give notice has passed", "paperwork.hosting", ("fail", r"notice deadline passed 50 days ago"), line("Hosting")),
    C("papers", "money about to be locked in by auto-renewal", "paperwork.exposure", ("warn", r"24000 EUR"), line("Hosting")),
    C("papers", "office lease: 20 days left to decide", "paperwork.office-lease", ("warn", r"20 days to decide"), line("Office lease")),
    C("papers", "payroll processing agreement in order", "paperwork.payroll-dpa", ("pass", r"next deadline"), line("Payroll DPA")),
    C("papers", "AI processing agreement ran out; the company signs a new one", "paperwork.openai-dpa", ("fail", r"ended 20 days ago"), line("OpenAI DPA"), ("pass", "")),
    C("papers", "cyber insurance ends in 12 days", "paperwork.cyber-insurance", ("warn", r"12 days"), line("Cyber insurance")),
    C("papers", "trademark far from its date", "paperwork.widgets-trademark", ("pass", ""), line("WIDGETS trademark")),
    C("papers", "a supplier contract nobody owns", "paperwork.old-crm", ("warn", r"no owner"), line("Old CRM")),
    C("statements", "risk assessment done, owned, proof file present", "review.risk-assessment", ("pass", r"owner anna"), line("Risk assessment") + "; ls -l /srv/widgets/papers/risk-assessment.md"),
    C("statements", "quarterly access review overdue; then done", "review.access-review", ("fail", r"overdue since"), line("Access review"), ("pass", r"next due")),
    C("statements", "staff training claims a proof file that does not exist", "review.staff-training", ("warn", r"is not there"), line("Staff training") + "; ls /srv/widgets/papers/"),
    C("statements", "incident drill listed but never done", "review.incident-drill", ("fail", r"never done"), line("Incident drill")),
    C("statements", "asset list review that nobody answers for", "review.asset-list", ("warn", r"no owner"), line("Asset list")),
    C("statements", "Cyber Essentials certificate valid", "certification.cyber-essentials", ("pass", r"valid until"), line("Cyber Essentials")),
    C("statements", "another certificate expired 15 days ago", "certification.pci-attestation", ("fail", r"expired"), line("PCI attestation")),
    C("statements", "a control declared out of scope, with owner and reason", "notapplicable.iso27001.A.8.28", ("na", r"decided by anna"), f"grep notapplicable {P}"),
    C("papers", "licence ran out 3 days ago", "licence.cad-seats", ("fail", r"ended 3 days ago"), line("CAD seats")),
    C("papers", "the same licence on the alert list", "expiry.txt", (None, r"CAD seats"), line("CAD seats")),
    C("papers", "fire inspection in 5 days", "date.fire-inspection", ("warn", r"5 days left"), line("fire inspection")),
    C("papers", "domain registration end, asked from the registry", "domain.iana.org", ("pass", r"RDAP"),
      "curl -sSL --max-time 20 https://rdap.org/domain/iana.org | python3 -I -c 'import sys,json; print([e for e in json.load(sys.stdin)[\"events\"] if e[\"eventAction\"]==\"expiration\"])'"),
    C("law", "ISO 27001 surveillance audit done 500 days ago", "obligation.iso27001-surveillance", ("fail", r"overdue since"), f"grep obligation {P}; date +'today %F'"),
    C("law", "Cyber Essentials renewal recorded 100 days ago", "obligation.ce-cert", ("pass", r"next "), f"grep obligation {P}; date +'today %F'"),
    C("law", "the obligations calendar shows the missed one", "obligations.txt", (None, r"(?s)Overdue.*surveillance"), f"grep obligation {P}"),
    C("law", "reporting clocks after an incident noticed 20 hours ago", "incident.txt", (None, r"(?s)72 h.*"), "date +'now %F %H:%M %z'"),
    C("AI", "AI provider approved, but its processing agreement ran out; fixed by the new one", "ai.shop.openai", ("warn", r"ended"), f"cat {R}/requirements.txt; " + line("OpenAI DPA"), ("pass", r"OpenAI DPA")),
    C("AI", "a second AI provider called from the code, approved by nobody", "ai.shop.anthropic", ("warn", r"nobody approved"), f"grep -rn anthropic {R}/app"),
    C("code", "old libraries with published advisories (real OSV data)", "deps.shop.vulns", ("fail", r"(?i)django"), osv("django", "PyPI", "2.2.0")),
    C("code", "one advisory accepted by a named person until a date", "deps.shop.vulns", ("fail", r"waived: .*GHSA-p6mc-m468-83gw"), osv("lodash", "npm", "4.17.15") + f"; grep waive {P}"),
    C("code", "token deleted from the files but still in git history", "secrets.shop.history", ("fail", ""), f"git -C {R} log --oneline --name-status"),
    C("code", "a .env file nobody ignores", "secrets.shop.names.untracked", ("fail", r"\.env"), f"git -C {R} status --porcelain --untracked-files=all"),
    C("code", "customer address committed", "secrets.shop.emails", ("warn", r"crm-export"), f"cut -c1-22 {R}/crm-export.txt"),
    C("backup", "newest backup is five days old; a new one is made", "backup.latest", ("fail", ""), f"{RESTIC} snapshots --compact", ("pass", "")),
    C("backup", "backup misses /etc; the new one holds it", "backup.coverage", ("fail", r"/etc"), f"{RESTIC} ls latest 2>/dev/null | head -5", ("pass", "")),
    C("backup", "last restore test 400 days ago", "backup.restore", ("warn", r"400 days"), "grep '^backup' /etc/judged/judged.conf | tail -1"),
    C("web", "mail server certificate has 10 days; then reissued", "tls.mail.widgets.test.expiry", ("warn", ""), tls("mail.widgets.test", 8443), ("pass", "")),
    C("web", "web certificate fine, signer named", "tls.www.widgets.test.expiry", ("pass", r"issued by Widgets Example"), tls("www.widgets.test", 443)),
    C("web", "shop sends no security headers", "web.shop.widgets.test.headers", ("warn", r"(?i)strict-transport|content-security"), "curl -sSI https://shop.widgets.test/"),
    C("web", "www sends them", "web.www.widgets.test.headers", ("pass", ""), "curl -sSI https://www.widgets.test/"),
    C("web", "shop answers plain http without redirect", "web.shop.widgets.test.redirect", ("warn", ""), "curl -sSI http://shop.widgets.test/"),
    C("mail", "SPF ends in -all", "mail.widgets.test.spf", ("pass", r"-all"), "dig +short TXT widgets.test"),
    C("mail", "DMARC only watches (p=none)", "mail.widgets.test.dmarc", ("warn", r"none"), "dig +short TXT _dmarc.widgets.test"),
    C("mail", "DKIM key of 1024 bits", "mail.widgets.test.dkim.s1", ("warn", r"1024"), "openssl rsa -in /srv/widgets/bin/dkim.key -noout -text 2>/dev/null | head -1"),
    C("host", "SSH lets root and passwords in; then closed", "host.ssh", ("warn", r"password authentication on"), "sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication) '", ("pass", "")),
    C("host", "a second account with uid 0; then removed", "host.uid0", ("fail", r"support"), "awk -F: '$3==0' /etc/passwd", ("pass", "")),
    C("host", "OS updates waiting: compare the count with apt's", "host.updates", (None, r"\d+ pending \(apt\)"), "apt-get -s upgrade | grep -c '^Inst '; apt-get -s upgrade | grep '^Inst ' | cut -c1-80"),
    C("host", "nftables is on", "host.firewall", ("pass", r"nftables"), "nft list ruleset"),
    C("host", "a configuration file anyone may write to", "hardening.worldwritable", ("fail", r"widgets\.conf"), "ls -l /etc/widgets.conf"),
    C("keys", "the signing key ends in under two weeks", "expiry.txt", (None, r"(?i)gpg|pub "), "gpg --list-keys 2>/dev/null; date +'today %F'"),
    C("host", "a sudo rule without password", "hardening.sudoers", ("warn", r"(?i)nopasswd|piotr"), "sudo -l -U piotr"),
    C("host", "a configuration file changed after the baseline", "integrity.files", ("warn", r"sshd_config"), "tail -1 /etc/ssh/sshd_config; ls -l --time-style=full-iso /etc/ssh/sshd_config"),
    C("files", "link to a contract that is gone", "links.broken", ("warn", r"latest-contract"), "ls -l /srv/widgets/papers/"),
    C("delivery", "what the fixes changed, compared with the first pass", "diff.txt", (None, r"(?s)## Resolved.*OpenAI DPA"), line("OpenAI DPA")),
    C("delivery", "the report reaches the receiver", "notification.bin", (None, r"(?s)judged.*"), "head -c 400 /out/notification.bin"),
]


def collect(phase: str, out: Path):
    proofs = []
    for c in CLAIMS:
        r = subprocess.run(["bash", "-c", c["proof"]], capture_output=True, text=True, errors="replace", timeout=120)
        proofs.append((r.stdout + r.stderr).strip()[:1500])
    (out / f"proof-{phase}.json").write_text(json.dumps(proofs), encoding="utf-8")


def answer(out: Path, phase: str, source: str) -> tuple:
    """(status, text) judged gave; (None, None) when it gave nothing."""
    if "." in source and source.rsplit(".", 1)[1] in ("txt", "bin"):
        f = out / source
        return None, f.read_text(errors="replace") if f.exists() else None
    for r in json.loads((out / f"{phase}.json").read_text()):
        if r["id"] == source:
            return r["status"], r["evidence"]
    return None, None


def holds(got: tuple, want: tuple) -> bool:
    status, text = got
    return text is not None and (want[0] is None or status == want[0]) and re.search(want[1], text) is not None


def judge(out: Path) -> int:
    proofs = {p: json.loads((out / f"proof-{p}.json").read_text()) for p in ("before", "after")}
    rows, detail, bad = [], [], 0
    for n, c in enumerate(CLAIMS, 1):
        for phase in ("before", "after"):
            if not c[phase]:
                continue
            got = answer(out, phase, c["source"])
            ok = holds(got, c[phase])
            bad += not ok
            mark = "holds" if ok else "**DOES NOT HOLD**"
            said = "nothing" if got[1] is None else f"{got[0] or ''} {got[1]}".strip()
            if c["source"].endswith((".txt", ".bin")) and got[1] is not None:
                m = re.search(c[phase][1], got[1])
                said = "\n".join(got[1][max(0, m.start() - 80):m.start() + 500].splitlines()) if m else got[1][:800]
            rows.append(f"| {n} | {c['area']} | {c['planted']} | {phase} | {c[phase][0] or '-'} | {mark} |")
            detail.append(f"### {n} ({phase}) {c['planted']}: {mark}\n\nProof, gathered without judged: `{c['proof']}`\n\n```\n{proofs[phase][n - 1]}\n```\n\n"
                          f"judged, `{c['source']}`:\n\n```\n{said[:900]}\n```\n")
            print(("ok   " if ok else "FAIL ") + f"{n:2} {phase:6} {c['source']}: {c['planted']}" + ("" if ok else f"\n       judged said: {said[:300]!r}"))
    total = len(rows)
    counts = {}
    for r in json.loads((out / "before.json").read_text()):
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    head = ["# Evidence: judged on a made-up company server", "",
            f"{total - bad} of {total} claims hold. First pass: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) + " results.", "",
            "The company, its names, papers and problems are invented; the server (Debian, systemd, nginx, sshd, dnsmasq, nftables, restic,",
            "git, GPG) really runs, and vulnerability data is the public one of that day.", "",
            "**Not proved by this run:** real hardware (disk encryption, firmware), a public domain's DNS and certificates, delivery to a real",
            "phone or chat (a local receiver stands in), certificate issuance (`./e2e` does that with a test ACME server); the Flatpak,",
            "container, malware, GitHub and Certificate Transparency areas are off.", "",
            "Full reports: `report-before.md`, `report-after.md`, `soa.md`, `diff.txt`, `sbom/`, raw answers `before.json` / `after.json`.", "",
            "| # | area | planted | pass | expected | result |", "|---|---|---|---|---|---|"]
    (out / "EVIDENCE.md").write_text("\n".join(head + rows + ["", "## Proof by proof", ""] + detail), encoding="utf-8")
    print(f"\n{total - bad} of {total} claims hold")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1] == "collect":
        collect(sys.argv[2], Path(sys.argv[3]))
    else:
        sys.exit(judge(Path(sys.argv[2])))
