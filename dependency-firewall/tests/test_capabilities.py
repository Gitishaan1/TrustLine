"""R1 capability scanning and diffing on synthetic (harmless) package archives."""
import json

import pytest
from conftest import make_tgz, make_wheel, make_zip

from depfw import capabilities as cap


def npm_pkg(index_js="module.exports = 1;", scripts=None, extra=None):
    return make_tgz({"package/package.json": json.dumps({"name": "x", "version": "1.0.0", "scripts": scripts or {}}),
                     "package/index.js": index_js, **(extra or {})})


def caps(data, fn):
    return set(cap.scan(data, fn).capabilities)


def test_clean_package_has_no_risky_capabilities():
    assert caps(npm_pkg(), "x-1.0.0.tgz") == set()


def test_npm_postinstall_is_install_hook():
    assert "install_hook" in caps(npm_pkg(scripts={"postinstall": "node setup.js"}), "x.tgz")


def test_credential_and_network_access_detected():
    js = "const fs=require('fs'); const https=require('https');\nfs.readFileSync(process.env.HOME+'/.npmrc')"
    found = caps(npm_pkg(js), "x.tgz")
    assert {"network", "credential_access", "env_access"} <= found


def test_pth_file_in_wheel_is_startup_hook():
    whl = make_wheel("x", "1.0", extra={"evil.pth": "import os; os.system('echo hi')\n"})
    assert "startup_hook" in caps(whl, "x-1.0-py3-none-any.whl")


def test_setup_py_with_network_is_install_hook_but_plain_setup_is_not():
    plain = make_tgz({"x-1.0/setup.py": "from setuptools import setup\nsetup(name='x')\n"})
    bad = make_tgz({"x-1.0/setup.py": "import urllib.request\nfrom setuptools import setup\n"
                                      "urllib.request.urlopen('http://203.0.113.5/x')\nsetup(name='x')\n"})
    assert "install_hook" not in caps(plain, "x-1.0.tar.gz")
    assert "install_hook" in caps(bad, "x-1.0.tar.gz")


def test_obfuscation_detected_but_source_maps_ignored():
    blob = "A" * 400
    assert "obfuscation" in caps(npm_pkg(f"eval(atob('{blob}'))"), "x.tgz")
    assert "obfuscation" not in caps(npm_pkg(f"//# sourceMappingURL=data:application/json;base64,{blob}"), "x.tgz")


def test_native_binary_detected_by_magic_bytes():
    assert "native_binary" in caps(npm_pkg(extra={"package/bin/helper": b"\x7fELF\x02\x01\x01" + b"\0" * 50}), "x.tgz")


def test_go_module_exec_detected():
    z = make_zip({"m@v1.0.0/run.go": 'package m\nimport "os/exec"\nfunc R(){ exec.Command("sh").Run() }\n'})
    assert "process_exec" in caps(z, "v1.0.0.zip")


def test_archive_bomb_limit(monkeypatch):
    monkeypatch.setattr(cap, "MAX_TOTAL_BYTES", 1000)
    with pytest.raises(cap.ArchiveError):
        cap.scan(npm_pkg("x" * 5000), "x.tgz")


def test_corrupt_archive_raises():
    with pytest.raises(cap.ArchiveError):
        cap.scan(b"not an archive", "x.tgz")


def test_diff_reports_only_added_capabilities():
    old = cap.scan(npm_pkg("const h=require('https');"), "x.tgz").to_dict()
    new = cap.scan(npm_pkg("const h=require('https'); require('child_process').execSync('id')",
                           scripts={"postinstall": "node i.js"}), "x.tgz").to_dict()
    d = cap.diff(old, new)
    assert d["added"] == ["install_hook", "process_exec"]
    assert d["unchanged"] == ["network"]
    assert d["evidence"]["process_exec"][0]["file"] == "package/index.js"
