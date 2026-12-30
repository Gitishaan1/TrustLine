import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from framework import safety
from framework.config import load_config
from framework.safety import SafetyViolation


@pytest.fixture
def cfg(tmp_path):
    return load_config({"ATTACK_LAB_RESULTS": str(tmp_path / "r")})


def test_lab_flag_required(cfg, monkeypatch):
    monkeypatch.delenv("TRUSTLINE_LAB", raising=False)
    with pytest.raises(SafetyViolation):
        safety.require_lab(cfg)
    monkeypatch.setenv("TRUSTLINE_LAB", "1")
    safety.require_lab(cfg)


@pytest.mark.parametrize("url", [
    "http://example.com/",                    # public host, not allowlisted
    "http://8.8.8.8/",                        # public IP
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata address
    "ftp://localhost/file",                   # wrong scheme
    "file:///etc/passwd",
    "http:///nohost",
])
def test_outside_urls_are_refused(cfg, url):
    with pytest.raises(SafetyViolation):
        safety.check_url(url, cfg)


def test_lab_urls_are_allowed(cfg):
    safety.check_url("http://localhost:9999/beacon", cfg)
    safety.check_url("http://127.0.0.1:8000/health", cfg)


def test_extra_hosts_must_still_resolve_to_private_addresses(tmp_path):
    cfg = load_config({"LAB_EXTRA_HOSTS": "example.com", "ATTACK_LAB_RESULTS": str(tmp_path)})
    # allowlisted by name, but if it resolves publicly (or not at all) it is still refused
    with pytest.raises(SafetyViolation):
        safety.check_url("http://example.com/", cfg)


def test_redirects_are_not_followed(cfg):
    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        resp = safety.guarded_request(cfg, "GET", f"http://127.0.0.1:{server.server_address[1]}/")
        assert resp.status == 302          # we saw the redirect but did not go there
    finally:
        server.shutdown()


@pytest.mark.parametrize("cmd", ["ls -la", ["bash", "-c", "id"], ["python3", "x.py"], [], "rm -rf /"])
def test_bad_commands_refused(cfg, cmd):
    with pytest.raises(SafetyViolation):
        safety.guarded_run(cfg, cmd)


def test_allowed_command_runs(cfg):
    result = safety.guarded_run(cfg, ["git", "--version"])
    assert result.returncode == 0


def test_marker_path_rules():
    assert safety.marker_path("A07").name == "trustline-marker-A07"
    with pytest.raises(SafetyViolation):
        safety.marker_path("../../etc/passwd")


def test_audit_log_records_decisions(cfg):
    with pytest.raises(SafetyViolation):
        safety.check_url("http://example.com/", cfg)
    log = (cfg.results_dir / "audit.log").read_text()
    assert '"allowed": false' in log and "example.com" in log


def test_windows_style_program_names_match_the_allowlist():
    assert safety.program_name("/x/Scripts/pip.exe") == "pip"
    assert safety.program_name("git.EXE") == "git"
    assert safety.program_name("/usr/bin/git") == "git"
    assert safety.program_name("evil.exe") == "evil"          # still not on the allowlist