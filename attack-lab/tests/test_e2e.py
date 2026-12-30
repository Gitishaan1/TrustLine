"""End to end: the real runner, real listener, mock control plane, self-test attack."""
import json

from framework import events, results, runner
from framework.card import load_all_cards
from framework.config import load_config

from tests.conftest import ROOT


def card():
    return load_all_cards(ROOT / "cards")["A00"]


def run(cfg, mode, simulate):
    return runner.run_attack(card(), cfg, mode=mode, params={"simulate": simulate}, timeout=2)


def test_baseline_unnoticed_attack_is_missed(lab):
    cfg, cp, ls = lab
    r = run(cfg, "baseline", "none")
    assert r["outcome"] == "missed"
    assert r["effect_occurred"] and r["beacons"] == 1 and not r["alert_seen"]


def test_detected_attack_records_time_to_detect(lab):
    cfg, cp, ls = lab
    r = run(cfg, "protected", "detect")
    assert r["outcome"] == "detected"
    assert r["alert_seen"] and r["time_to_detect_seconds"] is not None


def test_prevention_is_verified_only_after_a_baseline_success(lab):
    cfg, cp, ls = lab
    first = run(cfg, "protected", "prevent")
    assert first["outcome"] == "prevented"
    assert first["prevention_verified"] is False          # no baseline yet: do not trust it
    run(cfg, "baseline", "none")
    second = run(cfg, "protected", "prevent")
    assert second["prevention_verified"] is True


def test_crashing_attack_is_errored_and_cleaned_up(lab):
    cfg, cp, ls = lab
    r = run(cfg, "protected", "error")
    assert r["outcome"] == "errored" and "simulated attack failure" in r["error"]
    assert not (ROOT.parent / "x").exists()               # sanity: nothing odd created


def test_marker_is_removed_after_every_run(lab):
    cfg, cp, ls = lab
    run(cfg, "baseline", "none")
    from framework.safety import marker_path
    assert not marker_path("A00").exists()


def test_lab_events_never_count_as_detections(lab):
    cfg, cp, ls = lab
    r = run(cfg, "protected", "none")          # only attack_run events exist in the control plane
    assert r["outcome"] == "missed"
    types = [e["event_type"] for e in cp.state.events]
    assert types.count("attack_run") == 2      # started + finished


def test_events_reach_the_control_plane_in_the_agreed_format(lab):
    cfg, cp, ls = lab
    run(cfg, "baseline", "none")
    for e in cp.state.events:
        assert e["schema_version"] == "1.0" and e["producer"] == "ws6-attack-lab"
        assert e["subject"]["type"] == "attack"


def test_old_detections_from_other_runs_do_not_count(lab):
    cfg, cp, ls = lab
    run(cfg, "protected", "detect")            # leaves a finding mentioning run 1
    r = run(cfg, "protected", "none")          # run 2 must not reuse it
    assert r["outcome"] == "missed"


def test_control_plane_down_saves_events_and_refuses_to_guess(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUSTLINE_LAB", "1")
    import threading
    from listener import listener as listener_mod
    ls = listener_mod.make_server(port=0)
    threading.Thread(target=ls.serve_forever, daemon=True).start()
    cfg = load_config({
        "TRUSTLINE_API_URL": "http://127.0.0.1:9",        # nothing listens here
        "ATTACK_LISTENER_URL": f"http://127.0.0.1:{ls.server_address[1]}",
        "ATTACK_LAB_RESULTS": str(tmp_path / "res"),
        "ATTACK_POLL_INTERVAL": "0.1",
    })
    try:
        r = run(cfg, "baseline", "none")
        assert r["outcome"] == "errored" and "unreachable" in r["error"]
        outbox = (cfg.results_dir / "outbox.jsonl").read_text().splitlines()
        assert len(outbox) == 2                              # started + finished kept for later
    finally:
        ls.shutdown()


def test_export_csv(lab, tmp_path):
    cfg, cp, ls = lab
    run(cfg, "baseline", "none")
    out = tmp_path / "out.csv"
    assert results.export_csv(cfg, out) == 1
    header = out.read_text().splitlines()[0]
    assert "outcome" in header and "time_to_detect_seconds" in header
