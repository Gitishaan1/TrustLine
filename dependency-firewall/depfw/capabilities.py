"""R1: package capability diffing.

Idea: a library's *behaviour* rarely changes between patch releases. If version
1.4.2 of a date-formatting library never touched the network, and 1.4.3 suddenly
reads ~/.aws/credentials and has a postinstall script, that change is far more
suspicious than either version on its own. (This is what the event-stream,
ua-parser-js and many 2024-25 npm worm compromises looked like.)

So we:
1. open the package archive in memory (never on disk, never executed),
2. statically scan the code for *capabilities* (network, process execution,
   credential paths, install hooks, obfuscation, native binaries ...),
3. compare against the previous version and report capabilities that were ADDED.

This is pattern matching, not a full program analysis: it can be evaded by a
determined attacker, and the report says so. Its job is to raise the cost of the
common, lazy attacks and to give reviewers a focused diff.
"""
from __future__ import annotations

import io
import json
import re
import tarfile
import zipfile
from dataclasses import dataclass, field

MAX_FILES = 20_000
MAX_TOTAL_BYTES = 300 * 1024 * 1024     # uncompressed; protects against archive bombs
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024   # larger text files are skipped (noted in report)
MAX_EVIDENCE = 5

PY = (".py", ".pyw")
JS = (".js", ".mjs", ".cjs", ".ts")
GO = (".go",)
SH = (".sh", ".bash", ".ps1", ".bat", ".cmd")
CODE = PY + JS + GO + SH

# capability -> list of (file extensions, regex)
RULES: dict[str, list[tuple[tuple, re.Pattern]]] = {
    "network": [
        (PY, re.compile(r"\b(import socket|from socket|urllib\.request|import requests|http\.client|import httpx|import aiohttp|ftplib|smtplib)\b")),
        (JS, re.compile(r"require\(\s*['\"](https?|net|dns|tls|dgram|axios|node-fetch)['\"]\s*\)|\bfetch\(|XMLHttpRequest|from\s+['\"](https?|net|axios|node-fetch)['\"]")),
        (GO, re.compile(r"\"net/http\"|\"net\"")),
        (SH, re.compile(r"\b(curl|wget|Invoke-WebRequest|nc)\b")),
    ],
    "process_exec": [
        (PY, re.compile(r"\bsubprocess\b|os\.system\(|os\.popen\(|os\.exec[lv]p?e?\(|pty\.spawn")),
        (JS, re.compile(r"child_process|\bexecSync\(|\bspawnSync\(|shelljs")),
        (GO, re.compile(r"\"os/exec\"|syscall\.Exec")),
    ],
    "filesystem_write": [
        (PY, re.compile(r"open\([^)]*,\s*['\"][wa]b?['\"]|shutil\.(rmtree|move|copy)|os\.(remove|unlink|rename)\(")),
        (JS, re.compile(r"fs\.(writeFile|appendFile|rm|rmdir|unlink|rename|createWriteStream)(Sync)?\(")),
        (GO, re.compile(r"os\.(WriteFile|Create|Remove|RemoveAll|Rename)\(")),
    ],
    "env_access": [
        (PY, re.compile(r"os\.environ|os\.getenv\(")),
        (JS, re.compile(r"process\.env\b")),
        (GO, re.compile(r"os\.(Getenv|Environ|LookupEnv)\(")),
    ],
    "dynamic_code": [
        (PY, re.compile(r"(?<![.\w])(eval|exec)\(|__import__\(|marshal\.loads|compile\([^)]*['\"]exec['\"]")),
        (JS, re.compile(r"(?<![.\w])eval\(|new\s+Function\(|vm\.runIn(New|This)?Context")),
    ],
    "credential_access": [
        (CODE, re.compile(
            r"\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|"
            r"\.kube/config|/etc/shadow|/etc/passwd|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|"
            r"Login Data|wallet\.dat|\.gnupg", re.I)),
    ],
    "obfuscation": [
        (CODE, re.compile(r"[A-Za-z0-9+/]{300,}={0,2}")),                 # long base64 blob
        (CODE, re.compile(r"(\\x[0-9a-fA-F]{2}){30,}")),                  # long hex-escape string
        (JS, re.compile(r"String\.fromCharCode\((\s*\d+\s*,){20,}")),
        (PY, re.compile(r"(exec|eval)\(\s*(base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)")),
        (JS, re.compile(r"eval\(\s*(atob|Buffer\.from)\(")),
    ],
}

BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe")
BINARY_EXT = (".so", ".dll", ".dylib", ".node", ".exe", ".pyd")
NPM_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
# Capabilities that make an install hook or setup.py actually dangerous
DANGEROUS_IN_INSTALL = {"network", "process_exec", "credential_access", "obfuscation", "dynamic_code"}


class ArchiveError(Exception):
    pass


@dataclass
class CapabilityReport:
    capabilities: dict[str, list[dict]] = field(default_factory=dict)
    files_scanned: int = 0
    files_skipped: int = 0

    def add(self, cap: str, file: str, line: int, snippet: str):
        ev = self.capabilities.setdefault(cap, [])
        if len(ev) < MAX_EVIDENCE:
            ev.append({"file": file, "line": line, "snippet": snippet.strip()[:160]})

    def to_dict(self) -> dict:
        return {"capabilities": self.capabilities, "files_scanned": self.files_scanned,
                "files_skipped": self.files_skipped}


def read_archive(data: bytes, filename: str) -> dict[str, bytes]:
    """Return {path: content} for an sdist/wheel/npm tgz/Go zip, with size limits."""
    files: dict[str, bytes] = {}
    total = 0
    lower = filename.lower()
    try:
        if lower.endswith((".whl", ".zip", ".egg")):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    total += info.file_size
                    if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                        raise ArchiveError("archive exceeds size/file-count limits (possible archive bomb)")
                    files[info.filename] = zf.read(info)
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar")):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    total += m.size
                    if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                        raise ArchiveError("archive exceeds size/file-count limits (possible archive bomb)")
                    f = tf.extractfile(m)
                    files[m.name] = f.read() if f else b""
        else:
            raise ArchiveError(f"unsupported archive type: {filename}")
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError) as e:
        raise ArchiveError(f"corrupt archive: {e}") from e
    return files


def _scan_text(report: CapabilityReport, path: str, text: str):
    for cap, rules in RULES.items():
        for rule_exts, rx in rules:
            if not path.lower().endswith(rule_exts):
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if cap == "obfuscation" and "sourceMappingURL" in line:
                    continue  # inline source maps are long base64 but harmless
                if rx.search(line):
                    report.add(cap, path, lineno, line)
                    break


def scan(data: bytes, filename: str) -> CapabilityReport:
    files = read_archive(data, filename)
    report = CapabilityReport()
    for path, content in files.items():
        low = path.lower()
        if low.endswith(BINARY_EXT) or content[:4].startswith(BINARY_MAGIC):
            report.add("native_binary", path, 0, f"{len(content)} bytes binary")
            continue
        if low.endswith(".go") and b'import "C"' in content:
            report.add("native_binary", path, 0, 'cgo: import "C"')

        # .pth files in a wheel run on EVERY python start-up if a line starts with "import"
        if low.endswith(".pth"):
            for i, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
                if line.startswith(("import ", "import\t")):
                    report.add("startup_hook", path, i, line)
            continue

        # npm install scripts
        if low.endswith("package.json") and low.count("/") <= 1:
            try:
                pkg = json.loads(content)
                for s in NPM_INSTALL_SCRIPTS:
                    if s in (pkg.get("scripts") or {}):
                        report.add("install_hook", path, 0, f'"{s}": "{pkg["scripts"][s]}"')
            except (ValueError, AttributeError):
                pass
            continue
        if low.endswith("binding.gyp") and low.count("/") <= 1:
            report.add("install_hook", path, 0, "binding.gyp => node-gyp build runs at install")

        if not low.endswith(CODE):
            continue
        if len(content) > MAX_SCAN_FILE_BYTES:
            report.files_skipped += 1
            continue
        report.files_scanned += 1
        text = content.decode("utf-8", "replace")
        _scan_text(report, path, text)

        # setup.py runs at `pip install` of an sdist. It is only an "install hook" worth
        # flagging if it does something dangerous, not merely calling setup(...).
        if low.endswith("setup.py") and low.count("/") <= 1:
            sub = CapabilityReport()
            _scan_text(sub, path, text)
            bad = DANGEROUS_IN_INSTALL & set(sub.capabilities)
            if bad or "cmdclass" in text:
                report.add("install_hook", path, 0,
                           f"setup.py uses {sorted(bad) or ['cmdclass']} at install time")
    return report


def diff(old: dict | None, new: dict) -> dict:
    """Compare two report dicts. Returns added/removed capability names + evidence for added."""
    old_caps = set((old or {}).get("capabilities", {}))
    new_caps = set(new.get("capabilities", {}))
    added = sorted(new_caps - old_caps)
    return {
        "baseline": old is not None,
        "added": added,
        "removed": sorted(old_caps - new_caps),
        "unchanged": sorted(old_caps & new_caps),
        "evidence": {c: new["capabilities"][c] for c in added},
    }


def merge(reports: list[dict]) -> dict | None:
    """Union of several reports (e.g. all wheels of one version)."""
    if not reports:
        return None
    caps: dict[str, list] = {}
    for r in reports:
        for c, ev in r.get("capabilities", {}).items():
            caps.setdefault(c, []).extend(ev[: MAX_EVIDENCE - len(caps.get(c, []))])
    return {"capabilities": caps}
