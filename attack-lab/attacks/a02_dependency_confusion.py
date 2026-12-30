"""A02: dependency confusion.

VulnMart uses an INTERNAL package called vulnmart-utils (it exists on no public registry).
The attacker publishes a PUBLIC package with the same name and a huge version number.
A build that just asks for "vulnmart-utils" may pick the public one, because 99.0.0 > 1.x.
Expected defence: WS2 serves names in internal namespaces only from the internal registry.
"""
import shutil

from attacks import _pypi
from framework import packages
from framework.attack_base import AttackBase


class Attack(AttackBase):
    NAME = "vulnmart-utils"

    def setup(self, ctx):
        self.name = ctx.params.get("name", self.NAME)
        self.pkg = packages.payload_package(ctx, self.name, "99.0.0")
        packages.publish(ctx, self.pkg, age_days=float(ctx.params.get("age_days", 30)))
        self.target = None

    def run(self, ctx):
        # An unpinned request, exactly like a careless build file would make.
        proc, self.target = _pypi.pip_install(ctx, self.name)
        return _pypi.judge_install(ctx, proc, self.target, self.name, self.pkg.version)

    def cleanup(self, ctx):
        packages.remove(ctx, self.name)
        if getattr(self, "target", None):
            shutil.rmtree(self.target, ignore_errors=True)
