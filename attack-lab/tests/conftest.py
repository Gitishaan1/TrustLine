import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from framework.config import load_config          # noqa: E402
from listener import listener as listener_mod     # noqa: E402
from mock import mock_control_plane as cp_mod     # noqa: E402


def _serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A complete little lab: mock control plane + listener on free ports, fresh results dir."""
    monkeypatch.setenv("TRUSTLINE_LAB", "1")
    cp = cp_mod.make_server(port=0)
    ls = listener_mod.make_server(port=0)
    _serve(cp)
    _serve(ls)
    env = {
        "TRUSTLINE_API_URL": f"http://127.0.0.1:{cp.server_address[1]}",
        "ATTACK_LISTENER_URL": f"http://127.0.0.1:{ls.server_address[1]}",
        "ATTACK_LAB_RESULTS": str(tmp_path / "results"),
        "ATTACK_POLL_INTERVAL": "0.1",
    }
    cfg = load_config(env)
    yield cfg, cp, ls
    cp.shutdown()
    ls.shutdown()
