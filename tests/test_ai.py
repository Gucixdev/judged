"""Which AI providers a project sends to, whether somebody approved each, and whether a processing agreement stands behind it."""
import json
import subprocess
from datetime import date

import pytest
from test_cli import World

from judged import aiproviders, conf
from judged.areas import ai_area

TODAY = date(2026, 12, 5)
HOST = "https://api." + "anthropic.com/v1/messages"                       # built at run time, this file must not look like a user


def project(tmp_path, files: dict, name="app"):
    root = tmp_path / name
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    root.mkdir(exist_ok=True)
    return root


def audit(root, lines=""):
    cfg = conf.parse(f"deps projects={root}\nagents enabled=1\n" + lines)

    class Ctx:
        today, shared = TODAY, {}

    return {r.id: r for r in ai_area.run(cfg, Ctx())}


@pytest.mark.parametrize("files, provider", [
    ({"requirements.txt": "openai>=1.2\n"}, "openai"),
    ({"requirements-dev.txt": "Google_GenerativeAI[x] ; python_version > '3'\n"}, "google"),
    ({"web/package.json": json.dumps({"dependencies": {"@anthropic-ai/sdk": "^1"}})}, "anthropic"),
    ({"pyproject.toml": '[project]\nname = "x"\ndependencies = ["mistralai~=1.0"]\n'}, "mistral"),
    ({"go.mod": "module x\nrequire github.com/openai/openai-go/v3 v3.1.0\n"}, "openai"),
    ({"uv.lock": '[[package]]\nname = "groq"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n'}, "groq"),
    ({"src/a.py": f'URL = "{HOST}"\n'}, "anthropic"),
    ({".env.local": "BASE=https://my-co." + "openai.azure.com/\n"}, "azure-openai"),
    ({"x.yaml": "url: https://bedrock-runtime.eu-central-1." + "amazonaws.com\n"}, "bedrock"),
])
def test_a_provider_is_found_in_manifests_lockfiles_and_source(tmp_path, files, provider):
    r = audit(project(tmp_path, files))[f"ai.app.{provider}"]
    assert r.status == "warn" and f"aiprovider {provider} owner=" in r.evidence and "art28" in r.maps["gdpr"]


def test_where_it_was_seen_is_said_but_not_the_line(tmp_path):
    r = audit(project(tmp_path, {"src/a.py": f'# first\nURL = "{HOST}?key=hunter2"\n'}))["ai.app.anthropic"]
    assert "src/a.py:2" in r.evidence and "hunter2" not in r.evidence


@pytest.mark.parametrize("files", [
    {"requirements.txt": "openai-whisper-clone==1\nrequests==2\n# openai\n", "src/a.py": "host = 'api.openai.com.evil.test'\nx = 'myapi.openai.com'\n"},
    {"README.md": f"see {HOST}\n", "node_modules/x/a.js": f'"{HOST}"\n', "a.py": "pass\n"},
])
def test_what_is_not_use(tmp_path, files):
    out = audit(project(tmp_path, files))
    assert list(out) == ["ai.app.providers"] and out["ai.app.providers"].status == "pass" and out["ai.app.providers"].maps == {}


def test_nothing_read_is_not_nothing_used(tmp_path):
    assert audit(project(tmp_path, {}))["ai.app.providers"].status == "unknown"
    r = audit(project(tmp_path, {"package-lock.json": "{broken", "a.py": "pass\n"}, "b"))["ai.b.providers"]
    assert r.status == "unknown" and "package-lock.json" in r.evidence


USES = {"requirements.txt": "openai==1.0\n"}
DPA = 'contract "OpenAI DPA" 2027-06-01 type=dpa vendor=OpenAI owner=ann\n'


@pytest.mark.parametrize("lines, status, said", [
    ("aiprovider openai\n", "warn", "no owner"),
    ("aiprovider openai owner=ann\n", "warn", "no processing agreement"),
    ("aiprovider openai owner=ann\n" + DPA, "pass", "OpenAI DPA"),
    ("aiprovider openai owner=ann\n" + DPA.replace("2027-06-01", "2026-01-01"), "warn", "ended"),
    ("aiprovider openai owner=ann\n" + DPA.replace("2027-06-01", "2026-01-01") .replace("owner=ann\n", "owner=ann auto_renews=1\n"), "pass", "OpenAI DPA"),
    ("aiprovider openai owner=ann\n" + DPA.replace("type=dpa", "type=contract"), "warn", "no processing agreement"),
    ("aiprovider openai owner=ann personal_data=0\n", "pass", "ann states that no personal data"),
])
def test_approval_and_the_agreement_behind_it(tmp_path, lines, status, said):
    r = audit(project(tmp_path, USES), lines)["ai.app.openai"]
    assert r.status == status and said in r.evidence and not r.attested, r
    assert ("gdpr" in r.maps) == ("personal_data=0" not in lines)


def test_an_approval_of_a_name_judged_does_not_know_is_said(tmp_path):
    r = audit(project(tmp_path, USES), "aiprovider opneai owner=ann\n")["ai.approved.opneai"]
    assert r.status == "unknown" and "openai" in r.evidence


def test_switched_off_with_the_agents_section(tmp_path):
    root = project(tmp_path, USES)

    class Ctx:
        today, shared = TODAY, {}

    for lines in ("agents enabled=0\n", "agents enabled=1 skip=providers\n"):
        assert ai_area.run(conf.parse(f"deps projects={root}\n" + lines), Ctx()) == []


def test_every_provider_has_something_to_look_for():
    assert all(p["hosts"] or p["packages"] for p in aiproviders.PROVIDERS.values())


def test_the_audit_command_lists_it(tmp_path):
    w = World(tmp_path)
    root = project(tmp_path, USES)
    w.write(f"agents enabled=1 repos={root} skip=claude,mcp,instructions,envkeys\naiprovider openai owner=ann personal_data=0\n")
    out = w.results()
    assert out["ai.app.openai"]["status"] == "pass", [i for i in out if i.startswith("ai.")]


def test_in_a_git_repository_ignored_files_are_left_alone_but_env_files_are_not(tmp_path):
    root = project(tmp_path, {".gitignore": "cache/\n.env\n", "cache/x.json": f'"{HOST}"\n', ".env": "U=https://api." + "groq.com\n",
                              "graphify-out/graph.json": '"https://api.' + 'cohere.com"\n', "sub/new.py": "U = 'https://api." + "mistral.ai'\n"})
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    assert sorted(audit(root)) == ["ai.app.groq", "ai.app.mistral"]
