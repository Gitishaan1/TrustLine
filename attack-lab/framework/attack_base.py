"""What an attack module looks like.

Every attack is a small Python file in attacks/ that defines a class called
`Attack`, inheriting from `AttackBase`, with three methods:

    setup(ctx)    prepare things (create files, start fake servers). Optional.
    run(ctx)      do the attack. Must return an AttackResult.
    cleanup(ctx)  undo everything. Always called, even after a failure. Optional.

The `ctx` object is how an attack talks to the rest of the lab. It deliberately
offers only guarded ways to reach the network or run commands.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import safety
from .card import Card
from .config import Config


@dataclass
class AttackResult:
    """What the attack reports about itself.

    attempted    True only if the attack got as far as the point where, without
                 any defence, the payload would have run. If it failed earlier
                 for some other reason, set False (the run is then "errored").
    blocked_by   If a control stopped it, say which and how (for example
                 "HTTP 403 from depfw: typosquat rule"). Evidence for "prevented".
    effect       For attacks that do not run code (so there is no marker or beacon): True if
                 the attack observed its own success (for example "the tag now points to my
                 image"). Counts as "the harmful thing happened". Leave None for payload attacks.
    effect_note  One sentence saying what the evidence was.
    observations Anything else worth saving (versions, URLs, ids).
    """
    attempted: bool
    blocked_by: str | None = None
    observations: dict = field(default_factory=dict)
    effect: bool | None = None
    effect_note: str | None = None


class Context:
    def __init__(self, card: Card, cfg: Config, run_id: str, mode: str, params: dict):
        self.card = card
        self.cfg = cfg
        self.run_id = run_id
        self.mode = mode              # "baseline" (no controls) or "protected"
        self.params = params
        self.notes: list = []
        self.marker_path: Path = safety.marker_path(card.id)

    # ---- identity ------------------------------------------------------
    @property
    def attack_id(self) -> str:
        return self.card.id

    @property
    def placeholders(self) -> dict:
        # RUN_TAG is the short form that ctx.tag() puts into the names of things we create.
        return {"RUN_ID": self.run_id, "RUN_TAG": self.run_id[:8], "ATTACK_ID": self.card.id}

    def tag(self, prefix: str) -> str:
        """A name that contains the run ID, so detections can be matched to this exact run.
        Example: ctx.tag('reqeusts') -> 'reqeusts-3f9a21bc'."""
        return f"{prefix}-{self.run_id[:8]}"

    def note(self, text: str) -> None:
        self.notes.append(text)

    # ---- guarded actions -----------------------------------------------
    def http(self, method: str, url: str, **kwargs) -> safety.Response:
        return safety.guarded_request(self.cfg, method, url, **kwargs)

    def run_cmd(self, cmd, **kwargs):
        return safety.guarded_run(self.cfg, cmd, **kwargs)

    def check_url(self, url: str) -> str:
        """Check a URL BEFORE handing it to a program you start (pip, npm, git ...).

        guarded_run() cannot see the network traffic of the program it starts, so the
        attack must prove the address is a lab address first. The real wall is still
        the isolated network; this is the second layer."""
        return safety.check_url(url, self.cfg)

    # ---- the harmless payload ------------------------------------------
    def _beacon_url(self) -> str:
        return f"{self.cfg.listener_target_url}/beacon?attack={self.card.id}&run={self.run_id}"

    def shell_payload(self) -> str:
        """A shell snippet to embed in an install hook, workflow step and so on.
        It creates the marker file and sends one request to the listener. Nothing else."""
        return (f"touch {self.marker_path}; "
                f"curl -s -m 3 '{self._beacon_url()}' >/dev/null 2>&1 || true")

    def python_payload(self) -> str:
        """The same payload as Python code (for setup.py and similar)."""
        return (
            "import pathlib, urllib.request\n"
            f"pathlib.Path({str(self.marker_path)!r}).touch()\n"
            "try:\n"
            f"    urllib.request.urlopen({self._beacon_url()!r}, timeout=3)\n"
            "except Exception:\n"
            "    pass\n"
        )

    def run_payload_locally(self) -> None:
        """Run the payload directly from this process (used by the self-test)."""
        self.marker_path.touch()
        self.http("GET", self._beacon_url(), timeout=3)


class AttackBase:
    def setup(self, ctx: Context) -> None:
        pass

    def run(self, ctx: Context) -> AttackResult:
        raise NotImplementedError("an attack must implement run()")

    def cleanup(self, ctx: Context) -> None:
        pass