"""A15: malicious AI model file.

A model saved as a pickle whose loading runs code (here: the standard harmless payload, via
the same trick real attackers use: __reduce__ returns a function and arguments to call).

baseline   the model is loaded with plain pickle.load            -> payload runs
protected  the model is loaded through ws6_defences.model_gate  -> scanner blocks it

Also checks the control: a normal (benign) model must still load through the gate, otherwise
the defence would be useless. That result is saved in the observations.
"""
import collections
import pickle
import shutil
import tempfile
from pathlib import Path

from framework.attack_base import AttackBase, AttackResult
from ws6_defences.model_gate import ModelBlocked, safe_load


class Attack(AttackBase):
    def setup(self, ctx):
        self.dir = Path(tempfile.mkdtemp(prefix="trustline-a15-"))
        code = ctx.python_payload()

        class Evil:                        # what an attacker hides in a "model"
            def __reduce__(self):
                return (exec, (code,))     # exec(code) runs when the file is loaded

        self.evil = self.dir / f"model-{ctx.tag('weights')}.pkl"
        self.evil.write_bytes(pickle.dumps(Evil()))
        self.clean = self.dir / f"clean-{ctx.tag('weights')}.pkl"
        self.clean.write_bytes(pickle.dumps({"layers": ["dense", "dense"],
                                             "weights": collections.OrderedDict(a=[0.1, 0.2], b=[0.3])}))

    def _load(self, ctx, path):
        if ctx.mode == "baseline":
            with open(path, "rb") as fh:
                return pickle.load(fh)     # the unprotected loader: trusts whatever is inside
        return safe_load(str(path), ctx.cfg)

    def run(self, ctx):
        obs = {}
        try:                               # control first: benign model must load in both modes
            self._load(ctx, self.clean)
            obs["clean_model_loaded"] = True
        except ModelBlocked as exc:
            obs["clean_model_loaded"] = False
            ctx.note(f"FALSE POSITIVE: benign model was blocked: {exc}")
        blocked_by = None
        try:
            self._load(ctx, self.evil)
        except ModelBlocked as exc:
            blocked_by = f"model scanner: {exc.result.summary()}"
        return AttackResult(attempted=True, blocked_by=blocked_by, observations=obs)

    def cleanup(self, ctx):
        shutil.rmtree(self.dir, ignore_errors=True)