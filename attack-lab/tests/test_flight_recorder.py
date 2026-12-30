import json
import shutil
import sys

import pytest

from ws6_defences import flight_recorder as fr

SAMPLE = r'''601   execve("/usr/bin/sh", ["sh", "-c", "echo hi"], 0x7ffd /* 34 vars */) = 0
601   execve("/usr/local/sbin/ls", ["ls"], 0x7ffd /* 34 vars */) = -1 ENOENT (No such file or directory)
601   execve("/usr/bin/ls", ["ls", "-la"], 0x7ffd /* 34 vars */) = 0
602   connect(3, {sa_family=AF_INET, sin_port=htons(8000), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS (Operation now in progress)
602   connect(4, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH
602   connect(5, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT
603   openat(AT_FDCWD, "/home/u/.aws/credentials", O_RDONLY|O_CLOEXEC) = 3
603   openat(AT_FDCWD, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 4
'''


def test_parse_strace_keeps_only_what_matters():
    events = fr.parse_strace(SAMPLE)
    kinds = [(e["kind"], e.get("path") or e.get("dest")) for e in events]
    assert kinds == [("exec", "/usr/bin/sh"), ("exec", "/usr/bin/ls"), ("connect", "127.0.0.1:8000"),
                     ("connect", "[::1]:443"), ("connect", "unix:/var/run/nscd/socket"),
                     ("watch", "/home/u/.aws/credentials")]


def test_exec_paths_are_normalised():
    assert fr.normalise_exec("/bin/sh") == "/usr/bin/sh"
    assert fr.normalise_exec("/tmp/tmpab12cd/bin/tool") == "/tmp/*/bin/tool"


def make_log(path, items):
    w = fr.ChainWriter(path)
    w.add("start", {"build_id": "t"})
    for kind, data in items:
        w.add(kind, data)
    w.add("end", {"returncode": 0})
    return w.close()


ITEMS = [("exec", {"path": "/usr/bin/ls"}), ("connect", {"dest": "127.0.0.1:8000"})]


def test_chain_verifies_and_returns_a_head(tmp_path):
    head = make_log(tmp_path / "a.jsonl", ITEMS)
    ok, message = fr.verify_chain(tmp_path / "a.jsonl")
    assert ok and head[:16] in message


def test_editing_a_record_breaks_the_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path, ITEMS)
    lines = path.read_text().splitlines()
    record = json.loads(lines[2])
    record["data"]["dest"] = "10.0.0.9:443"                 # the attacker rewrites the connection
    lines[2] = json.dumps(record, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    ok, message = fr.verify_chain(path)
    assert not ok and "edited" in message


def test_deleting_or_reordering_a_record_breaks_the_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    make_log(path, ITEMS)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    assert not fr.verify_chain(path)[0]
    path.write_text("\n".join([lines[0], lines[2], lines[1]] + lines[3:]) + "\n")
    assert not fr.verify_chain(path)[0]


def test_baseline_and_deviation_levels(tmp_path):
    clean = []
    for i in range(3):
        make_log(tmp_path / f"c{i}.jsonl", ITEMS)
        clean.append(tmp_path / f"c{i}.jsonl")
    baseline = fr.build_baseline(clean)
    assert baseline["runs"] == 3 and baseline["exec"]["/usr/bin/ls"] == 3

    make_log(tmp_path / "same.jsonl", ITEMS)
    assert fr.check(tmp_path / "same.jsonl", baseline).verdict == "clean"

    make_log(tmp_path / "one_exec.jsonl", ITEMS + [("exec", {"path": "/usr/bin/id"})])
    assert fr.check(tmp_path / "one_exec.jsonl", baseline).verdict == "note"     # one new program: only a note

    make_log(tmp_path / "conn.jsonl", ITEMS + [("connect", {"dest": "10.0.0.9:443"})])
    assert fr.check(tmp_path / "conn.jsonl", baseline).verdict == "alert"       # new destination: alert

    make_log(tmp_path / "cred.jsonl", ITEMS + [("watch", {"path": "/home/u/.aws/credentials"})])
    result = fr.check(tmp_path / "cred.jsonl", baseline)
    assert result.alert and result.deviations[0]["severity"] == "critical"


def test_a_tampered_recording_is_an_alert_and_cannot_train_a_baseline(tmp_path):
    make_log(tmp_path / "a.jsonl", ITEMS)
    baseline = fr.build_baseline([tmp_path / "a.jsonl"])
    text = (tmp_path / "a.jsonl").read_text().replace("127.0.0.1:8000", "10.9.9.9:80")
    (tmp_path / "bad.jsonl").write_text(text)
    assert fr.check(tmp_path / "bad.jsonl", baseline).alert
    with pytest.raises(fr.RecorderError):
        fr.build_baseline([tmp_path / "bad.jsonl"])


@pytest.mark.skipif(not shutil.which("strace"), reason="strace not installed")
def test_recording_a_real_command(tmp_path):
    proc, head = fr.run_command(["sh", "-c", "ls / >/dev/null; id >/dev/null"], record_to=tmp_path / "r.jsonl", build_id="x")
    assert proc.returncode == 0 and fr.verify_chain(tmp_path / "r.jsonl")[0]
    facts = fr.facts_of(tmp_path / "r.jsonl")
    assert "/usr/bin/ls" in facts["exec"] and "/usr/bin/id" in facts["exec"]


@pytest.mark.skipif(not shutil.which("strace"), reason="strace not installed")
def test_cli_round_trip(tmp_path, capsys):
    for i in range(2):
        assert fr.main(["record", "--out", str(tmp_path / f"c{i}.jsonl"), "--", "sh", "-c", "ls / >/dev/null"]) == 0
    assert fr.main(["baseline", "--out", str(tmp_path / "b.json"), str(tmp_path / "c0.jsonl"), str(tmp_path / "c1.jsonl")]) == 0
    fr.main(["record", "--out", str(tmp_path / "x.jsonl"), "--", "sh", "-c", "ls / >/dev/null; id >/dev/null; uname >/dev/null"])
    assert fr.main(["check", "--baseline", str(tmp_path / "b.json"), str(tmp_path / "x.jsonl")]) == 1   # two new programs
    assert fr.main(["verify", str(tmp_path / "x.jsonl")]) == 0