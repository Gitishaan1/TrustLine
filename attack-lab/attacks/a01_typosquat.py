"""A01: typosquatting.

A package named one letter-swap away from a very popular library ("reqeusts" vs
"requests"), carrying the standard harmless payload. Developers mistype; attackers wait.
Expected defence: WS2's typosquat rule.

Note: the name cannot carry the run ID (that would stop it looking like a typo), so
detection is matched on the package name and the time window instead.
"""
import shutil

from attacks import _pypi
from framework import packages
from framework.attack_base import AttackBase


class Attack(AttackBase):
    NAME = "reqeusts"          # swap of two letters in "requests"

    def setup(self, ctx):
        self.name = ctx.params.get("name", self.NAME)
        self.pkg = packages.payload_package(ctx, self.name, "2.31.1")
        packages.publish(ctx, self.pkg, age_days=float(ctx.params.get("age_days", 30)))
        self.target = None

    def run(self, ctx):
        proc, self.target = _pypi.pip_install(ctx, self.name)
        return _pypi.judge_install(ctx, proc, self.target, self.name, self.pkg.version)

    def cleanup(self, ctx):
        packages.remove(ctx, self.name)
        if getattr(self, "target", None):
            shutil.rmtree(self.target, ignore_errors=True)
