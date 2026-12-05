"""Which AI providers a project sends data to: seen as a package in a manifest or lockfile, or as an API address in a file.
Each needs somebody's approval (`aiprovider ID owner=`) and, unless that person states no personal data goes there, a current
processing agreement (`contract ... type=dpa vendor=ID`, GDPR Art. 28). Package names were looked up on their registries and the
addresses resolved on 2026-12-05. A provider reached any other way (a proxy, a setting made at run time) is not seen."""
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

from . import contracts, lockfiles
from .controls import Result

PROVIDERS = {
    "openai":       {"hosts": [r"api\.openai\.com"], "packages": {"PyPI": ["openai"], "npm": ["openai"], "Go": ["github.com/openai/openai-go", "github.com/sashabaranov/go-openai"],
                                                                  "crates.io": ["async-openai"], "Packagist": ["openai-php/client"], "RubyGems": ["openai", "ruby-openai"]}},
    "anthropic":    {"hosts": [r"api\.anthropic\.com"], "packages": {"PyPI": ["anthropic"], "npm": ["@anthropic-ai/sdk"], "Go": ["github.com/anthropics/anthropic-sdk-go"], "RubyGems": ["anthropic"]}},
    "google":       {"hosts": [r"generativelanguage\.googleapis\.com"], "packages": {"PyPI": ["google-generativeai", "google-genai"], "npm": ["@google/generative-ai", "@google/genai"], "Go": ["google.golang.org/genai"]}},
    "mistral":      {"hosts": [r"api\.mistral\.ai"], "packages": {"PyPI": ["mistralai"], "npm": ["@mistralai/mistralai"]}},
    "cohere":       {"hosts": [r"api\.cohere\.(?:com|ai)"], "packages": {"PyPI": ["cohere"], "npm": ["cohere-ai"]}},
    "groq":         {"hosts": [r"api\.groq\.com"], "packages": {"PyPI": ["groq"], "npm": ["groq-sdk"]}},
    "replicate":    {"hosts": [r"api\.replicate\.com"], "packages": {"PyPI": ["replicate"], "npm": ["replicate"]}},
    "together":     {"hosts": [r"api\.together\.xyz"], "packages": {"PyPI": ["together"], "npm": ["together-ai"]}},
    "bedrock":      {"hosts": [r"bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com"], "packages": {"npm": ["@aws-sdk/client-bedrock-runtime"]}},
    "azure-openai": {"hosts": [r"[a-z0-9-]+\.openai\.azure\.com"], "packages": {}},
    "openrouter":   {"hosts": [r"openrouter\.ai"], "packages": {}},
    "deepseek":     {"hosts": [r"api\.deepseek\.com"], "packages": {}},
    "xai":          {"hosts": [r"api\.x\.ai"], "packages": {}},
    "perplexity":   {"hosts": [r"api\.perplexity\.ai"], "packages": {}},
    "huggingface":  {"hosts": [r"router\.huggingface\.co"], "packages": {}},
    "litellm":      {"hosts": [], "packages": {"PyPI": ["litellm"]}},                   # a router: where it sends is set at run time
}
HOSTS = {i: re.compile(r"(?<![A-Za-z0-9.-])(?:" + "|".join(p["hosts"]) + r")(?![A-Za-z0-9-]|\.[A-Za-z0-9])", re.I) for i, p in PROVIDERS.items() if p["hosts"]}
CODE = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".php", ".rb", ".java", ".kt", ".cs", ".swift", ".c", ".cpp",
        ".sh", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".json", ".properties", ".tf"}
MAX_FILES, MAX_BYTES = 5000, 1_000_000
SKIP = lockfiles.SKIP_DIRS | {"graphify-out", "third_party"}
REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)", re.M)


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[_.]+", "-", name).lower() if eco == "PyPI" else name


def _of_package(eco: str, name: str) -> str | None:
    name = _norm(eco, name)
    for i, p in PROVIDERS.items():
        if any(name == n or (eco == "Go" and name.startswith(n + "/")) for n in p["packages"].get(eco, [])):
            return i
    return None


def _manifest(path: Path, text: str) -> list | None:
    """[(ecosystem, name)] a manifest asks for, pinned or not; None when the file is no manifest."""
    if path.name == "package.json":
        d = json.loads(text)
        return [("npm", n) for k in ("dependencies", "devDependencies", "optionalDependencies") for n in d.get(k, {})]
    if path.name == "pyproject.toml":
        p = tomllib.loads(text).get("project", {})
        wanted = p.get("dependencies", []) + [x for v in p.get("optional-dependencies", {}).values() for x in v]
        return [("PyPI", m.group(1)) for w in wanted if (m := REQUIREMENT.match(w))]
    if re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
        return [("PyPI", n) for n in REQUIREMENT.findall(text)]
    return None


def _git(root: Path, *args: str) -> list | None:
    try:
        r = subprocess.run(["git", "-C", str(root), "ls-files", "-z", *args], capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return [os.fsdecode(x) for x in r.stdout.split(b"\0") if x] if r.returncode == 0 else None


def _files(root: Path):
    """Relative paths worth a look. In a git repository: what git tracks or would track, plus ignored .env files; otherwise every file.
    Installed dependencies and generated trees are left out either way."""
    listed = _git(root, "-c", "-o", "--exclude-standard")
    if listed is None:
        for here, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP)
            yield from (os.path.relpath(os.path.join(here, n), root) for n in sorted(names))
        return
    listed += _git(root, "-o", "-i", "--exclude-standard", "--", ":(glob)**/.env", ":(glob)**/.env.*") or []
    yield from (rel for rel in sorted(set(listed)) if not SKIP.intersection(Path(rel).parts[:-1]))


def scan(root: Path) -> tuple:
    """({provider: {where: None}}, files read, what could not be read)."""
    found, read, trouble = {}, 0, []

    def seen(provider, where):
        found.setdefault(provider, {})[where] = None

    for rel in _files(root):
        path = root / rel
        n = path.name
        lock = n in lockfiles.PARSERS
        manifest = n in ("package.json", "pyproject.toml") or re.fullmatch(r"requirements[\w.-]*\.txt", n)
        if not (lock or manifest or path.suffix in CODE or n == ".env" or n.startswith(".env.")) or path.is_symlink() or not path.is_file():
            continue
        if read >= MAX_FILES:
            return found, read, trouble + [f"stopped after {MAX_FILES} files"]
        read += 1
        if lock and not manifest:                        # requirements.txt is both: read it as a manifest, unpinned lines count
            packages, error = lockfiles.read(path)
            trouble += [f"{rel} not readable as a lockfile"] if error else []
            for eco, name, version in packages:
                if i := _of_package(eco, name):
                    seen(i, f"package {name} {version} in {rel}")
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                trouble.append(f"{rel} is over {MAX_BYTES} bytes, not read")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for eco, name in (_manifest(path, text) or []) if manifest else []:
                if i := _of_package(eco, name):
                    seen(i, f"package {name} in {rel}")
        except (OSError, ValueError, AttributeError, TypeError) as e:
            trouble.append(f"{rel} not readable ({type(e).__name__})")
            continue
        for number, line in enumerate(text.splitlines(), 1):                       # the line itself is never quoted: it may hold a key
            for i, rx in HOSTS.items():
                if (m := rx.search(line)) and not any(w.startswith(m.group(0)) for w in found.get(i, {})):
                    seen(i, f"{m.group(0)} at {rel}:{number}")
    return found, read, trouble


def _verdict(provider: str, approval: dict | None, agreements: list, today) -> tuple:
    """(status, sentence, maps)."""
    if approval is None:
        return "warn", f"nobody approved it: `aiprovider {provider} owner=NAME`", contracts.M_PROCESSOR
    if not approval.get("owner"):
        return "warn", "approved with no owner: nobody is named to answer for it", contracts.M_PROCESSOR
    if not approval.get("personal_data", True):
        return "pass", f"approved; {approval['owner']} states that no personal data goes to it", contracts.M_SUPPLIERS
    mine = [e for e in agreements if str(e.get("vendor", "")).lower() == provider]
    current = [e for e in mine if contracts.terms(e, today)["end"] >= today]
    if current:
        return "pass", f"approved by {approval['owner']}; processing agreement \"{current[0]['name']}\" until {contracts.terms(current[0], today)['end']}", contracts.M_PROCESSOR
    why = f"the processing agreement \"{mine[0]['name']}\" ended {mine[0]['expires']}" if mine else f"no processing agreement (`contract NAME END type=dpa vendor={provider}`)"
    return "warn", f"approved by {approval['owner']} but {why}; needed if personal data goes to it, else say personal_data=0", contracts.M_PROCESSOR


def check(root: str, approvals: dict, agreements: list, today) -> list:
    root_p = Path(root).expanduser()
    name = root_p.name
    found, read, trouble = scan(root_p) if root_p.is_dir() else ({}, 0, [f"{root} is not a folder"])
    out = []
    for i, where in sorted(found.items()):
        status, sentence, maps = _verdict(i, approvals.get(i), agreements, today)
        places = list(where)
        more = f" (+{len(places) - 3} more)" if len(places) > 3 else ""
        out.append(Result(f"ai.{name}.{i}", f"{name} uses {i}", status, f"{'; '.join(places[:3])}{more}: {sentence}", maps))
    if trouble or not read:
        out.append(Result(f"ai.{name}.providers", f"{name} AI providers", "unknown", "; ".join(trouble[:3]) or "no manifest, lockfile or source file to read"))
    elif not found:
        out.append(Result(f"ai.{name}.providers", f"{name} AI providers", "pass", f"none seen in {read} manifests, lockfiles and source files"))
    return out
