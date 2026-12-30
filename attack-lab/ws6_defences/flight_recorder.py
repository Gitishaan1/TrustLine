"""R6: the build flight recorder.

An aircraft's flight recorder keeps a tamper-proof record of what happened so investigators can
replay it. This does the same for a build:

  1. RECORD   run the build command under `strace` (Linux) and keep three kinds of facts:
                 exec     every program that was started
                 connect  every network or socket connection that was attempted (ip:port)
                 watch    every attempt to open a credential-looking file (.aws/credentials, .ssh/id_*, ...)
  2. CHAIN    each record contains the hash of the record before it (a "hash chain"). Change, delete
              or reorder ONE record and every later hash stops matching, so tampering is visible.
  3. BASELINE run the build cleanly a few times; remember the normal programs and connections.
  4. CHECK    a new build that does something never seen in clean builds is a deviation: an alert.

What it can and cannot see (say this in the report):
  * It sees programs and connection ATTEMPTS, not data content and not what a program does in memory.
  * An attacker who controls the build machine could also tamper with the recorder itself. The chain
    makes edits to the log visible, but it only proves integrity if the final hash ("head") is stored
    somewhere the attacker cannot reach (the control plane or the transparency log). `check --send`
    includes the head hash in the alert for exactly that reason.
  * It needs the `strace` program (sudo apt install strace) and Linux.

Command line:
    python -m ws6_defences.flight_recorder record  --out rec.jsonl [--build-id ID] -- <command ...>
    python -m ws6_defences.flight_recorder baseline --out baseline.json rec1.jsonl rec2.jsonl ...
    python -m ws6_defences.flight_recorder check   --baseline baseline.json rec.jsonl
    python -m ws6_defences.flight_recorder verify  rec.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64

# Files that a build step has no normal reason to open.
WATCH_PATTERNS = [
    r"\.aws/credentials", r"\.aws/config", r"\.ssh/id_", r"\.netrc$", r"\.docker/config\.json$",
    r"\.kube/config$", r"/proc/[0-9]+/environ$", r"\.git-credentials$", r"\.config/gcloud/",
]
WATCH_RE = re.compile("|".join(WATCH_PATTERNS))

EXEC_RE = re.compile(r'^(?P<pid>\d+)\s+execve\("(?P<path>[^"]*)", \[(?P<argv>.*?)\], ')
CONNECT_RE = re.compile(r'^(?P<pid>\d+)\s+connect\(\d+, \{sa_family=(?P<family>AF_\w+),(?P<rest>[^}]*)\}')
OPEN_RE = re.compile(r'^(?P<pid>\d+)\s+openat\([^,]*, "(?P<path>[^"]*)"')


class RecorderError(Exception):
    pass


# --------------------------------------------------------------------------
# Parsing strace output into events
# --------------------------------------------------------------------------
def parse_strace(text: str) -> list:
    """Turn raw strace lines into a list of {"kind": ..., ...} events."""
    events = []
    for line in text.splitlines():
        m = EXEC_RE.match(line)
        if m:
            if ") = -1" in line:        # the shell tried a directory on PATH and it was not there
                continue
            argv = re.findall(r'"((?:[^"\\]|\\.)*)"', m["argv"])[:6]
            events.append({"kind": "exec", "path": m["path"], "argv": [a[:120] for a in argv], "pid": int(m["pid"])})
            continue
        m = CONNECT_RE.match(line)
        if m:
            dest = _connect_dest(m["family"], m["rest"])
            if dest:
                events.append({"kind": "connect", "dest": dest, "pid": int(m["pid"])})
            continue
        m = OPEN_RE.match(line)
        if m and WATCH_RE.search(m["path"]):
            events.append({"kind": "watch", "path": m["path"], "pid": int(m["pid"])})
    return events


def _connect_dest(family: str, rest: str):
    if family == "AF_INET":
        port = re.search(r"sin_port=htons\((\d+)\)", rest)
        addr = re.search(r'inet_addr\("([^"]+)"\)', rest)
        return f"{addr[1]}:{port[1]}" if port and addr else None
    if family == "AF_INET6":
        port = re.search(r"sin6_port=htons\((\d+)\)", rest)
        addr = re.search(r'inet_pton\(AF_INET6, "([^"]+)"', rest)
        return f"[{addr[1]}]:{port[1]}" if port and addr else None
    if family == "AF_UNIX":
        path = re.search(r'sun_path="([^"]*)"', rest)
        return f"unix:{path[1]}" if path else None
    return None


def normalise_exec(path: str) -> str:
    """Make program paths comparable between runs (random temp folders, /bin vs /usr/bin)."""
    path = re.sub(r"^/bin/", "/usr/bin/", path)
    path = re.sub(r"^/sbin/", "/usr/sbin/", path)
    return re.sub(r"^/tmp/[^/]+", "/tmp/*", path)


# --------------------------------------------------------------------------
# The tamper-evident log (hash chain)
# --------------------------------------------------------------------------
def _digest(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ChainWriter:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "w", encoding="utf-8")
        self.prev, self.seq = GENESIS, 0

    def add(self, kind: str, data: dict) -> None:
        record = {"seq": self.seq, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "kind": kind, "data": data, "prev": self.prev}
        record["hash"] = _digest(record)
        self.fh.write(json.dumps(record, sort_keys=True) + "\n")
        self.prev, self.seq = record["hash"], self.seq + 1

    def close(self) -> str:
        self.fh.close()
        return self.prev                         # the "head": store this somewhere the attacker cannot reach


def read_chain(path) -> list:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def verify_chain(path) -> tuple:
    """Returns (ok, message). Detects an edited, removed, inserted or reordered record."""
    try:
        records = read_chain(path)
    except (ValueError, OSError) as exc:
        return False, f"log unreadable: {exc}"
    prev = GENESIS
    for index, record in enumerate(records):
        if record.get("seq") != index:
            return False, f"record {index}: sequence number is {record.get('seq')} (a record was removed, added or moved)"
        if record.get("prev") != prev:
            return False, f"record {index}: does not follow the previous record (chain broken)"
        if record.get("hash") != _digest(record):
            return False, f"record {index}: content does not match its hash (record was edited)"
        prev = record["hash"]
    if not records:
        return False, "log is empty"
    return True, f"{len(records)} records, head {prev[:16]}..."


def head_of(path) -> str:
    records = read_chain(path)
    return records[-1]["hash"] if records else GENESIS


# --------------------------------------------------------------------------
# Recording
# --------------------------------------------------------------------------
def have_strace() -> bool:
    return shutil.which("strace") is not None


def run_command(cmd: list, *, record_to=None, build_id: str = "", env=None, cwd=None, timeout: int = 120):
    """Run `cmd`. If `record_to` is given, run it under strace and write the hash-chained log there.
    Returns (CompletedProcess, head_hash_or_None)."""
    if record_to is None:
        return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=cwd, timeout=timeout), None
    if not have_strace():
        raise RecorderError("`strace` is not installed (Debian/Ubuntu: sudo apt install strace)")
    raw = tempfile.NamedTemporaryFile(prefix="trustline-strace-", delete=False)
    raw.close()
    try:
        traced = ["strace", "-f", "-qq", "-s", "256", "-e", "trace=execve,connect,openat", "-o", raw.name, "--"] + list(cmd)
        started = time.time()
        proc = subprocess.run(traced, capture_output=True, text=True, env=env, cwd=cwd, timeout=timeout)
        events = parse_strace(Path(raw.name).read_text(errors="replace"))
        writer = ChainWriter(record_to)
        writer.add("start", {"build_id": build_id, "command": [str(c)[:200] for c in cmd]})
        for event in events:
            writer.add(event.pop("kind"), event)
        writer.add("end", {"returncode": proc.returncode, "seconds": round(time.time() - started, 2)})
        return proc, writer.close()
    finally:
        os.unlink(raw.name)


def facts_of(path) -> dict:
    """The things we compare: sets of normalised programs, destinations and watched files."""
    facts = {"exec": set(), "connect": set(), "watch": set()}
    for record in read_chain(path):
        data = record["data"]
        if record["kind"] == "exec":
            facts["exec"].add(normalise_exec(data["path"]))
        elif record["kind"] == "connect":
            facts["connect"].add(data["dest"])
        elif record["kind"] == "watch":
            facts["watch"].add(data["path"])
    return facts


# --------------------------------------------------------------------------
# Baseline and checking
# --------------------------------------------------------------------------
def build_baseline(paths: list) -> dict:
    """Combine several CLEAN recordings. Each item remembers in how many runs it was seen."""
    baseline = {"version": 1, "runs": len(paths), "exec": {}, "connect": {}, "watch": {}}
    for path in paths:
        ok, message = verify_chain(path)
        if not ok:
            raise RecorderError(f"refusing to learn from a damaged recording {path}: {message}")
        for kind, items in facts_of(path).items():
            for item in items:
                baseline[kind][item] = baseline[kind].get(item, 0) + 1
    return baseline


SEVERITY = {"watch": "critical", "connect": "high", "exec": "medium"}


@dataclass
class CheckResult:
    verdict: str                       # "clean", "note" or "alert"
    deviations: list = field(default_factory=list)      # {kind, item, severity}
    chain_ok: bool = True
    chain_message: str = ""
    head: str = ""

    @property
    def alert(self) -> bool:
        return self.verdict == "alert" or not self.chain_ok


def check(path, baseline: dict, min_runs: int = 1) -> CheckResult:
    ok, message = verify_chain(path)
    result = CheckResult("clean", chain_ok=ok, chain_message=message, head=head_of(path) if ok else "")
    if not ok:
        result.verdict = "alert"
        return result
    for kind, items in facts_of(path).items():
        for item in sorted(items):
            if baseline.get(kind, {}).get(item, 0) < min_runs:
                result.deviations.append({"kind": kind, "item": item, "severity": SEVERITY[kind]})
    severities = [d["severity"] for d in result.deviations]
    new_exec = sum(1 for d in result.deviations if d["kind"] == "exec")
    if any(s in ("critical", "high") for s in severities) or new_exec >= 2:
        result.verdict = "alert"
    elif severities:
        result.verdict = "note"
    return result


def to_event(result: CheckResult, build_id: str, recording_name: str) -> dict:
    """A runtime_alert event (common envelope) describing the deviations."""
    from framework import events
    lines = "; ".join(f"{d['kind']} {d['item']} ({d['severity']})" for d in result.deviations[:8]) \
        or result.chain_message
    payload = {
        "schema_version": "1.0", "source": "ws6-flight-recorder", "workstream": 6, "type": "runtime-alert",
        "severity": "critical" if not result.chain_ok or any(d["severity"] == "critical" for d in result.deviations) else "high",
        "title": "Build behaved differently from clean builds" if result.chain_ok else "Build recording was tampered with",
        "description": f"Build {build_id}: {lines}",
        "build_id": build_id, "deviations": result.deviations, "recording": recording_name,
        "log_head_hash": result.head, "chain_ok": result.chain_ok,
    }
    return events.make_envelope("runtime_alert", "build", build_id, payload, producer="ws6-flight-recorder")


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="R6 build flight recorder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("record")
    p.add_argument("--out", required=True)
    p.add_argument("--build-id", default="manual")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("baseline")
    p.add_argument("--out", required=True)
    p.add_argument("recordings", nargs="+")
    p = sub.add_parser("check")
    p.add_argument("--baseline", required=True)
    p.add_argument("--send", action="store_true", help="send a runtime_alert event if the check fails")
    p.add_argument("--build-id", default="manual")
    p.add_argument("recording")
    p = sub.add_parser("verify")
    p.add_argument("recording")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "record":
            command = [c for c in args.command if c != "--"] if args.command and args.command[0] == "--" else args.command
            proc, head = run_command(command, record_to=args.out, build_id=args.build_id)
            print(f"recorded to {args.out}; command exit {proc.returncode}; head {head}")
            return proc.returncode
        if args.cmd == "baseline":
            data = build_baseline(args.recordings)
            Path(args.out).write_text(json.dumps(data, indent=2, sort_keys=True))
            print(f"baseline from {data['runs']} runs: {len(data['exec'])} programs, {len(data['connect'])} connections")
            return 0
        if args.cmd == "verify":
            ok, message = verify_chain(args.recording)
            print(("OK: " if ok else "TAMPERED: ") + message)
            return 0 if ok else 1
        if args.cmd == "check":
            baseline = json.loads(Path(args.baseline).read_text())
            result = check(args.recording, baseline)
            print(f"verdict: {result.verdict}; chain: {result.chain_message}")
            for d in result.deviations:
                print(f"  {d['severity']:<8} {d['kind']:<8} {d['item']}")
            if result.alert and args.send:
                from framework.config import load_config
                from framework.events import EventClient
                sent = EventClient(load_config()).send(to_event(result, args.build_id, os.path.basename(args.recording)))
                print("alert sent" if sent else "alert saved to the outbox (control plane unreachable)")
            return 1 if result.alert else 0
    except RecorderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())