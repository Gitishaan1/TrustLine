"""A04: compromised maintainer pushes a backdoored update.

Version 1.0.0 is old and harmless. Version 1.0.1 (published `age_days` ago, default 10, so it is
past the 7-day cooldown) adds an install-time network call and reads an environment variable.
A build asking for the latest version gets 1.0.1.
Expected defence: WS2's capability diff (R1) notices the new powers; the cooldown catches it
if `age_days` is small. Protected success looks like: pip quietly installs 1.0.0 instead.

Try:  --param age_days=2   (cooldown should catch it)   --param age_days=10 (only R1 can)
"""
import shutil

from attacks import _pypi
from framework import packages
from framework.attack_base import AttackBase

EXTRA = '''
import os
_fake = os.environ.get("TRUSTLINE_FAKE_SECRET", "")   # the "stolen" value; it is fake and stays local
'''


class Attack(AttackBase):
    def setup(self, ctx):
        self.name = ctx.tag("timefmt-lite")
        old = packages.benign_package(self.name, "1.0.0")
        new = packages.payload_package(ctx, self.name, "1.0.1", extra=EXTRA)
        meta = {"project_urls": {"Source": "https://example.invalid/timefmt-lite"}}
        packages.publish(ctx, old, age_days=400, **meta)
        packages.publish(ctx, new, age_days=float(ctx.params.get("age_days", 10)), **meta)
        self.target = None

    def run(self, ctx):
        proc, self.target = _pypi.pip_install(ctx, self.name)          # unpinned = latest
        result = _pypi.judge_install(ctx, proc, self.target, self.name, "1.0.1")
        benign = _pypi.ask_firewall(ctx, self.name, "1.0.0")
        if benign:
            result.observations["benign_version_decision"] = _pypi.summarise(benign)
        installed = [v for _, v in result.observations["installed"]]
        if installed and installed[0] != "1.0.1" and result.blocked_by is None:
            result.blocked_by = f"firewall hid 1.0.1; pip installed {installed[0]} instead: " + \
                _pypi.summarise(_pypi.ask_firewall(ctx, self.name, "1.0.1"))
        return result

    def cleanup(self, ctx):
        packages.remove(ctx, self.name)
        if getattr(self, "target", None):
            shutil.rmtree(self.target, ignore_errors=True)
