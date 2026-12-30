"""A00: the framework self-test.

`--param simulate=` chooses what the pretend world does:
    none     payload runs, nobody notices          -> outcome "missed"
    detect   payload runs, a pretend defender      -> outcome "detected"
             sends a finding that mentions this run
    prevent  a pretend control blocks the payload  -> outcome "prevented"
    error    the attack itself crashes             -> outcome "errored"
"""
from framework import events
from framework.attack_base import AttackBase, AttackResult


class Attack(AttackBase):
    def run(self, ctx):
        simulate = ctx.params.get("simulate", "none")

        if simulate == "error":
            raise RuntimeError("simulated attack failure")

        if simulate == "prevent" and ctx.mode == "protected":
            # We got as far as the payload and "a control" refused it.
            return AttackResult(attempted=True, blocked_by="simulated control: request denied")

        ctx.run_payload_locally()

        if simulate == "detect":
            # Pretend to be a defender (for example WS2's firewall) reporting a finding.
            finding = events.make_envelope(
                "finding", "package", f"pkg:pypi/{ctx.tag('selftest')}@1.0",
                {"title": "Simulated detection", "severity": "high", "run": ctx.run_id},
                producer="ws2-simulated-defender")
            events.EventClient(ctx.cfg).send(finding)
        return AttackResult(attempted=True, observations={"simulate": simulate})
