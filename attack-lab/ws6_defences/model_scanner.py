"""Model file scanner (R10): find code hidden inside "pickle" model files.

Why this matters: many machine-learning model files are Python pickles. Loading a pickle can
run ANY code the author put in it (pickle was designed to rebuild Python objects, and it does
that by calling functions). So downloading a model and loading it can be the same as running
an attacker's program. This scanner reads the pickle instructions WITHOUT running them and
looks for calls to dangerous functions.

How it works, step by step:
  1. pickletools.genops walks through the pickle's instructions (opcodes) safely.
  2. Instructions named GLOBAL / STACK_GLOBAL / INST import a function or class: "module name".
     We record every (module, name) pair the file asks for.
  3. A pair on the DENY list (os.system, subprocess.*, builtins.exec, ...) means block.
  4. A pair on neither list is "unknown": reported, but allowed unless strict=True.

Limits (say these in the report): it cannot see code hidden by unusual tricks such as chained
getattr calls built from memo references; it does not understand non-pickle formats (use
safetensors, which cannot run code, when you can); and a determined attacker may find a
dangerous function that is not on the list, so the deny list needs maintenance.
"""
from __future__ import annotations

import hashlib
import io
import pickletools
import zipfile
from dataclasses import dataclass, field

# Whole modules that a model file has no business importing.
DENY_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "pty", "ctypes", "importlib",
    "webbrowser", "http", "urllib", "ftplib", "smtplib", "telnetlib", "multiprocessing",
    "runpy", "code", "codeop", "pdb", "commands", "popen2", "asyncio", "threading", "signal",
}
# Individual dangerous functions in otherwise normal modules.
DENY_GLOBALS = {
    ("builtins", "eval"), ("builtins", "exec"), ("builtins", "compile"), ("builtins", "open"),
    ("builtins", "__import__"), ("__builtin__", "eval"), ("__builtin__", "exec"),
    ("__builtin__", "open"), ("__builtin__", "__import__"), ("pickle", "loads"),
    ("pickle", "load"), ("marshal", "loads"), ("base64", "b64decode"),
}
# Things real model files legitimately use.
KNOWN_SAFE = {
    ("collections", "OrderedDict"), ("collections", "defaultdict"), ("collections", "deque"),
    ("builtins", "set"), ("builtins", "frozenset"), ("builtins", "slice"), ("builtins", "complex"),
    ("builtins", "bytearray"), ("builtins", "range"), ("builtins", "dict"), ("builtins", "list"),
    ("numpy", "dtype"), ("numpy.core.multiarray", "_reconstruct"), ("numpy.core.multiarray", "scalar"),
    ("numpy._core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "scalar"), ("numpy", "ndarray"),
    ("torch._utils", "_rebuild_tensor_v2"), ("torch", "FloatStorage"), ("torch", "LongStorage"),
    ("torch", "HalfStorage"), ("torch", "DoubleStorage"), ("torch", "BFloat16Storage"),
    ("torch", "Size"), ("torch.nn.modules.container", "Sequential"),
}
STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}


@dataclass
class ScanResult:
    verdict: str                      # "allow" or "block"
    sha256: str
    findings: list = field(default_factory=list)     # each: {severity, module, name, reason}
    globals_seen: list = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.verdict == "block"

    def summary(self) -> str:
        if not self.findings:
            return "no dangerous calls found"
        return "; ".join(f"{f['severity']}: {f['module']}.{f['name']} ({f['reason']})" for f in self.findings)


def _classify(module: str, name: str, strict: bool):
    top = module.split(".")[0]
    if (module, name) in DENY_GLOBALS:
        return "critical", f"calls {module}.{name}, which runs arbitrary code"
    if top in DENY_MODULES:
        return "critical", f"imports the '{top}' module, which a model file should never need"
    if (module, name) in KNOWN_SAFE:
        return None
    return ("high" if strict else "low"), "not on the list of functions known to be safe in model files"


def scan_pickle_bytes(data: bytes, strict: bool = False) -> ScanResult:
    findings, seen, strings = [], [], []
    try:
        for opcode, arg, _pos in pickletools.genops(io.BytesIO(data)):
            if opcode.name in STRING_OPS:
                strings.append(arg)
                strings = strings[-2:]
            pair = None
            if opcode.name in ("GLOBAL", "INST") and isinstance(arg, str):
                module, _, name = arg.replace("\n", " ").partition(" ")
                pair = (module, name)
            elif opcode.name == "STACK_GLOBAL":
                if len(strings) == 2:
                    pair = (strings[0], strings[1])
                else:
                    findings.append({"severity": "high", "module": "?", "name": "?",
                                     "reason": "STACK_GLOBAL with names the scanner could not resolve"})
            if pair:
                seen.append(f"{pair[0]}.{pair[1]}")
                hit = _classify(pair[0], pair[1], strict)
                if hit:
                    findings.append({"severity": hit[0], "module": pair[0], "name": pair[1], "reason": hit[1]})
    except Exception as exc:   # a file we cannot even parse is not safe to load
        findings.append({"severity": "high", "module": "?", "name": "?", "reason": f"unreadable pickle: {exc}"})
    block = any(f["severity"] in ("critical", "high") for f in findings)
    return ScanResult("block" if block else "allow", hashlib.sha256(data).hexdigest(), findings, seen)


def scan_file(path: str, strict: bool = False) -> ScanResult:
    """Scan a .pkl file, or every .pkl inside a zip-style checkpoint (such as PyTorch .pt)."""
    with open(path, "rb") as fh:
        data = fh.read()
    if zipfile.is_zipfile(io.BytesIO(data)):
        merged = ScanResult("allow", hashlib.sha256(data).hexdigest())
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if name.endswith(".pkl"):
                    inner = scan_pickle_bytes(zf.read(name), strict)
                    merged.findings += [{**f, "reason": f"{name}: {f['reason']}"} for f in inner.findings]
                    merged.globals_seen += inner.globals_seen
        if any(f["severity"] in ("critical", "high") for f in merged.findings):
            merged.verdict = "block"
        return merged
    return scan_pickle_bytes(data, strict)