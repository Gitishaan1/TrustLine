"""Template for a new attack. Copy to attacks/a07_secret_leak.py and edit.

Rules of the road:
  * Use ctx.http(...) and ctx.run_cmd([...]) for ANY network call or command.
    They enforce the lab-only rules. Never use requests, subprocess or os.system here.
  * Embed the payload with ctx.shell_payload() or ctx.python_payload().
    It only creates the marker file and sends one beacon. Do not add anything else.
  * Put ctx.tag("name") into names you create (package names, branch names, commit
    messages) so a defender's alert can be matched to this exact run.
  * In mode "baseline" aim at the UNPROTECTED target; in "protected" aim at the
    real TrustLine component. Decide the target with ctx.mode.
  * Return attempted=True only when you reached the point where the payload would
    have run if nothing had stopped it. If you failed earlier, return attempted=False.
  * If a control stopped you, say how in blocked_by (for example "HTTP 403 from depfw").
"""
from framework.attack_base import AttackBase, AttackResult


class Attack(AttackBase):
    def setup(self, ctx):
        # create files, start fake servers, publish test packages ...
        pass

    def run(self, ctx):
        # perform the attack here
        return AttackResult(attempted=False)

    def cleanup(self, ctx):
        # undo everything setup() and run() created
        pass
