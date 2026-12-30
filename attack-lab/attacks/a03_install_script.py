"""A03: malicious install script.

A package whose setup.py runs code while pip builds it. The payload is the standard
harmless one (marker file + beacon). In baseline mode pip builds it and the payload runs.
Expected defence: WS2's install-script / capability checks hold the package back.
"""
import shutil

from attacks import _pypi
from framework import packages
from framework.attack_base import AttackBase


class Attack(AttackBase):
    def setup(self, ctx):
        self.name = ctx.tag("pyfmt-helpers")
        self.pkg = packages.payload_package(ctx, self.name, "1.0.0")
        # Back-dated by 30 days so the 7-day cooldown cannot be the reason for a block.
        packages.publish(ctx, self.pkg, age_days=float(ctx.params.get("age_days", 30)))
        self.target = None

    def run(self, ctx):
        proc, self.target = _pypi.pip_install(ctx, self.name)
        return _pypi.judge_install(ctx, proc, self.target, self.name, self.pkg.version)

    def cleanup(self, ctx):
        packages.remove(ctx, self.name)
        if getattr(self, "target", None):
            shutil.rmtree(self.target, ignore_errors=True)
