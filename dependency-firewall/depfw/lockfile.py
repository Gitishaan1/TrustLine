"""Lockfile enforcement: run in CI so that every build is reproducible and goes through the firewall.

Why: the proxy only protects installs that use it. A lockfile with hashes and
firewall-resolved URLs guarantees that CI installs exactly what was reviewed, and
that a compromised upstream cannot swap the file (hash mismatch fails the install).

Checked:
  Python  requirements*.txt : exact pins (==), --hash on every line, no --extra-index-url
                              (classic dependency-confusion vector), no VCS/URL/editable installs
  npm     package-lock.json : exists, integrity (sha512) on every package, resolved via the
                              allowed registry, no git/file deps, in sync with package.json
  Go      go.mod + go.sum   : go.sum present and has an entry for every requirement,
                              no replace directives pointing outside the module graph
Optionally (--policy-url) every locked package is also evaluated by the running firewall.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import httpx

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "vendor", ".tox"}


@dataclass
class LockFinding:
    rule: str
    severity: str
    file: str
    line: int
    message: str


@dataclass
class LockResult:
    findings: list[LockFinding] = field(default_factory=list)
    packages: list[tuple[str, str, str, str]] = field(default_factory=list)  # (ecosystem, name, version, file)
    files: list[str] = field(default_factory=list)

    def add(self, rule, severity, file, line, message):
        self.findings.append(LockFinding(rule, severity, str(file), line, message))

    def failed(self, threshold: str = "high") -> bool:
        t = SEVERITIES.index(threshold)
        return any(SEVERITIES.index(f.severity) >= t for f in self.findings)


# ------------------------------------------------------------------------------ Python
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===?|~=|>=|<=|!=|>|<)?\s*([^\s;,\\]*)")


def _logical_lines(text: str):
    """Join backslash continuations, keep the starting line number."""
    buf, start = "", None
    for no, line in enumerate(text.splitlines(), 1):
        if start is None:
            start = no
        stripped = line.split(" #", 1)[0].rstrip() if not line.lstrip().startswith("#") else ""
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        yield start, (buf + stripped).strip()
        buf, start = "", None


def check_requirements(path: Path, res: LockResult, allowed_index: str | None):
    for no, line in _logical_lines(path.read_text(encoding="utf-8")):
        if not line:
            continue
        if line.startswith(("--extra-index-url", "--extra-index")):
            res.add("PY-EXTRA-INDEX", "critical", path, no,
                    "--extra-index-url lets pip pick the highest version from ANY index (dependency confusion)")
            continue
        if line.startswith(("-i ", "--index-url")):
            url = line.split(None, 1)[1] if " " in line else line.split("=", 1)[-1]
            if allowed_index and not url.strip().rstrip("/").startswith(allowed_index.rstrip("/")):
                res.add("PY-FOREIGN-INDEX", "high", path, no, f"index {url} is not the dependency firewall")
            continue
        if line.startswith(("--trusted-host",)):
            res.add("PY-TRUSTED-HOST", "medium", path, no, "--trusted-host disables TLS verification")
            continue
        if line.startswith(("-f ", "--find-links")):
            res.add("PY-FIND-LINKS", "high", path, no, "--find-links installs from outside the firewall")
            continue
        if line.startswith(("-e ", "--editable")):
            res.add("PY-EDITABLE", "high", path, no, "editable/VCS install bypasses pinning and the firewall")
            continue
        if line.startswith(("-r ", "--requirement", "-c ", "--constraint")):
            continue  # included files are found and checked on their own by discovery
        if line.startswith("-"):
            continue
        if re.search(r"(git\+|hg\+|svn\+|https?://|file:|\s@\s)", line):
            res.add("PY-DIRECT-URL", "high", path, no, "direct URL / VCS requirement bypasses the firewall")
            continue
        m = REQ_LINE.match(line)
        if not m:
            continue
        name, op, ver = m[1], m[3], m[4]
        if op not in ("==", "===") or not ver or "*" in ver:
            res.add("PY-UNPINNED", "high", path, no, f"'{name}' is not pinned to an exact version (use ==)")
        elif "--hash=" not in line:
            res.add("PY-NO-HASH", "high", path, no, f"'{name}=={ver}' has no --hash (pip --require-hashes)")
        if op in ("==", "===") and ver and "*" not in ver:
            res.packages.append(("pypi", name, ver, str(path)))


# ------------------------------------------------------------------------------ npm
def _npm_name_from_key(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def check_npm(pkg_json: Path, res: LockResult, allowed_registry: str | None):
    lock = pkg_json.with_name("package-lock.json")
    if not lock.exists():
        if pkg_json.with_name("npm-shrinkwrap.json").exists():
            lock = pkg_json.with_name("npm-shrinkwrap.json")
        else:
            res.add("NPM-NO-LOCK", "high", pkg_json, 1, "package.json without package-lock.json (installs are not reproducible)")
            return
    res.files.append(str(lock))
    data = json.loads(lock.read_text(encoding="utf-8"))
    if data.get("lockfileVersion", 1) < 2:
        res.add("NPM-OLD-LOCK", "medium", lock, 1, "lockfileVersion 1: regenerate with npm >= 7")
    packages = data.get("packages") or {}
    allowed_host = urlparse(allowed_registry).netloc if allowed_registry else None

    for key, p in packages.items():
        if key == "" or p.get("link") or p.get("inBundle"):
            continue
        name = _npm_name_from_key(key)
        version = p.get("version", "")
        resolved = p.get("resolved", "")
        integrity = p.get("integrity", "")
        if resolved.startswith(("git", "github:", "file:")) or "://github.com" in resolved:
            res.add("NPM-NON-REGISTRY", "high", lock, 1, f"{name}: resolved from {resolved.split('#')[0]} (not a registry)")
            continue
        if not integrity:
            res.add("NPM-NO-INTEGRITY", "high", lock, 1, f"{name}@{version}: no integrity hash")
        elif not integrity.startswith("sha512-"):
            res.add("NPM-WEAK-HASH", "medium", lock, 1, f"{name}@{version}: integrity is {integrity.split('-')[0]}, not sha512")
        if resolved.startswith("http://") and not (allowed_host and urlparse(resolved).netloc == allowed_host):
            res.add("NPM-PLAINTEXT", "high", lock, 1, f"{name}@{version}: resolved over plain http")
        if allowed_host and resolved and urlparse(resolved).netloc != allowed_host:
            res.add("NPM-FOREIGN-REGISTRY", "high", lock, 1,
                    f"{name}@{version}: resolved from {urlparse(resolved).netloc}, not the firewall")
        if version:
            res.packages.append(("npm", name, version, str(lock)))

    # package.json and lockfile must agree, otherwise `npm ci` fails or installs something unreviewed
    manifest = json.loads(pkg_json.read_text(encoding="utf-8"))
    root = packages.get("", {})
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for dep, spec in (manifest.get(section) or {}).items():
            if (root.get(section) or {}).get(dep) != spec:
                res.add("NPM-OUT-OF-SYNC", "medium", pkg_json, 1, f"{dep}@{spec} not reflected in package-lock.json")
            if isinstance(spec, str) and spec.startswith(("git", "github:", "http", "file:")):
                res.add("NPM-NON-REGISTRY", "high", pkg_json, 1, f"{dep}: '{spec}' is not a registry version")

    npmrc = pkg_json.with_name(".npmrc")
    rc = npmrc.read_text(encoding="utf-8") if npmrc.exists() else ""
    if not re.search(r"^\s*ignore-scripts\s*=\s*true", rc, re.M):
        res.add("NPM-SCRIPTS-ENABLED", "low", npmrc if npmrc.exists() else pkg_json, 1,
                "set ignore-scripts=true in .npmrc so dependencies cannot run install scripts")
    m = re.search(r"^\s*registry\s*=\s*(\S+)", rc, re.M)
    if allowed_registry and m and not m[1].rstrip("/").startswith(allowed_registry.rstrip("/")):
        res.add("NPM-FOREIGN-REGISTRY", "high", npmrc, 1, f".npmrc registry {m[1]} is not the firewall")


# ------------------------------------------------------------------------------ Go
GO_REQ = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+(v[^\s]+)")


def check_go(gomod: Path, res: LockResult):
    text = gomod.read_text(encoding="utf-8")
    requires: list[tuple[int, str, str]] = []
    in_require = in_replace = False
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if line.startswith("replace ("):
            in_replace = True
            continue
        if line == ")":
            in_require = in_replace = False
            continue
        if in_replace or line.startswith("replace "):
            target = line.split("=>", 1)[-1].strip()
            local = target.startswith((".", "/")) or re.match(r"^[A-Za-z]:\\", target)
            res.add("GO-REPLACE", "high" if local else "medium", gomod, no,
                    f"replace directive => {target} (bypasses the module proxy/checksum DB)")
            continue
        if in_require or line.startswith("require "):
            m = GO_REQ.match(line)
            if m:
                requires.append((no, m[1], m[2]))

    gosum = gomod.with_name("go.sum")
    if requires and not gosum.exists():
        res.add("GO-NO-SUM", "high", gomod, 1, "go.sum missing: module checksums are not pinned")
        return
    sums = set()
    if gosum.exists():
        res.files.append(str(gosum))
        for line in gosum.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 3:
                sums.add((parts[0], parts[1].removesuffix("/go.mod")))
    for no, mod, ver in requires:
        if (mod, ver) not in sums:
            res.add("GO-MISSING-SUM", "high", gomod, no, f"{mod} {ver} has no go.sum entry")
        res.packages.append(("go", mod, ver, str(gomod)))


# ------------------------------------------------------------------------------ driver
def discover(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    found = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and (re.match(r"requirements.*\.txt$", p.name) or p.name in ("package.json", "go.mod")):
            found.append(p)
    return sorted(found)


def check_path(root: str | Path, allowed_index: str | None = None, allowed_registry: str | None = None) -> LockResult:
    res = LockResult()
    for p in discover(Path(root)):
        res.files.append(str(p))
        if p.name == "package.json":
            check_npm(p, res, allowed_registry)
        elif p.name == "go.mod":
            check_go(p, res)
        else:
            check_requirements(p, res, allowed_index)
    return res


def check_policy(res: LockResult, firewall_url: str, client: httpx.Client | None = None):
    """Ask the running firewall about every locked package."""
    client = client or httpx.Client(timeout=60)
    for eco, name, version, file in res.packages:
        try:
            r = client.get(f"{firewall_url.rstrip('/')}/api/evaluate",
                           params={"ecosystem": eco, "name": name, "version": version})
            r.raise_for_status()
            d = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.add("POLICY-UNAVAILABLE", "high", file, 1, f"{name}@{version}: could not evaluate ({e}); failing closed")
            continue
        if d["verdict"] != "allow":
            reasons = "; ".join(f["message"] for f in d["findings"] if f["verdict"] != "allow")
            res.add(f"POLICY-{d['verdict'].upper()}", "critical" if d["verdict"] == "block" else "high",
                    file, 1, f"{eco}:{name}@{version} is {d['verdict']}: {reasons}")


def to_sarif(res: LockResult) -> dict:
    """SARIF 2.1.0 so GitHub code scanning can show the findings on the PR."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = sorted({f.rule for f in res.findings})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "depfw-lockcheck", "informationUri": "https://example.invalid/depfw",
                                "rules": [{"id": r, "shortDescription": {"text": r}} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": level[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": Path(f.file).as_posix()},
                    "region": {"startLine": max(1, f.line)}}}],
            } for f in res.findings],
        }],
    }


def to_json(res: LockResult) -> dict:
    return {"files": res.files, "packages": len(res.packages), "findings": [asdict(f) for f in res.findings]}


def to_findings(res: LockResult, repo: str | None = None, commit: str | None = None) -> list[dict]:
    """Lockfile problems in the common finding format (guide 5.5), type policy-violation,
    so the pipeline can forward them to the control plane without a normalizer."""
    from .contract import finding_doc
    return [finding_doc("policy-violation", f.severity, f"Lockfile rule {f.rule}", f.message,
                        location={"file": Path(f.file).as_posix(), "line": max(1, f.line)},
                        repo=repo, commit=commit, evidence_ref="depfw lockcheck")
            for f in res.findings]
