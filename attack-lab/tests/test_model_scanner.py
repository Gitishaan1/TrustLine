import collections
import io
import pickle
import zipfile

import pytest

from ws6_defences import model_scanner as ms


class Evil:
    def __init__(self, func, *args):
        self.func, self.args = func, args

    def __reduce__(self):
        return (self.func, self.args)


def evil_exec(): return pickle.dumps(Evil(exec, "print(1)"))
def evil_system():
    import os
    return pickle.dumps(Evil(os.system, "echo hi"))
def evil_subprocess():
    import subprocess
    return pickle.dumps(Evil(subprocess.Popen, ["echo", "hi"]))


@pytest.mark.parametrize("protocol", [0, 1, 2, 3, 4, 5])
@pytest.mark.parametrize("make", [evil_exec, evil_system, evil_subprocess])
def test_dangerous_pickles_are_blocked_in_every_protocol(make, protocol):
    import os, subprocess
    func = {"evil_exec": exec, "evil_system": os.system, "evil_subprocess": subprocess.Popen}[make.__name__]
    args = {"evil_exec": ("print(1)",), "evil_system": ("echo hi",), "evil_subprocess": (["echo", "hi"],)}[make.__name__]
    data = pickle.dumps(Evil(func, *args), protocol=protocol)
    result = ms.scan_pickle_bytes(data)
    assert result.blocked, (make.__name__, protocol, result.globals_seen)


def test_benign_model_is_allowed():
    data = pickle.dumps({"layers": ["a"], "weights": collections.OrderedDict(a=[1.0, 2.0]), "meta": {1, 2}})
    result = ms.scan_pickle_bytes(data)
    assert not result.blocked and result.findings == []


def test_unknown_global_is_reported_but_allowed_unless_strict():
    data = pickle.dumps(collections.Counter(a=1))          # collections.Counter is not on the safe list
    assert not ms.scan_pickle_bytes(data).blocked
    assert ms.scan_pickle_bytes(data, strict=True).blocked


def test_garbage_is_not_safe():
    assert ms.scan_pickle_bytes(b"\x80\x05not really a pickle").blocked


def test_zip_checkpoint_with_a_bad_inner_pickle_is_blocked(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", evil_exec())
        zf.writestr("archive/version", "3")
    path = tmp_path / "model.pt"
    path.write_bytes(buf.getvalue())
    result = ms.scan_file(str(path))
    assert result.blocked and "archive/data.pkl" in result.summary()


def test_scanner_never_executes_the_file(tmp_path):
    marker = tmp_path / "ran"
    code = f"open({str(marker)!r}, 'w').write('x')"
    path = tmp_path / "m.pkl"
    path.write_bytes(pickle.dumps(Evil(exec, code)))
    ms.scan_file(str(path))
    assert not marker.exists()