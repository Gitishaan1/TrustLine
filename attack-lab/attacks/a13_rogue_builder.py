"""A13: rogue or backdoored builder.

The source code is clean, but the build machine that produced the release candidate secretly added
a layer to the image. WS4's defence (R3) rebuilds the same commit on two independent builders
(builder-a and builder-b) and compares their image digests with the candidate's. Honest builders
reproduce the clean image, so they disagree with the tampered candidate.

baseline   nobody compares: the tampered image is accepted as the release candidate
protected  consensus needs 2 independent builders that reproduce the candidate -> 0 do -> refused,
           and a critical finding is sent to the control plane

--param collude=true   BOTH independent builders are also rogue and produce the same tampered image.
                       The consensus check then passes. This is a known limit of R3 ("common-mode
                       failure") and the expected outcome is MISSED. It is here so the report can
                       say so honestly.

Everything is synthetic (tiny images built in Python by WS4's r3 code, no Docker). The "tamper"
adds one harmless text file; nothing is executed.
"""
import sys
from pathlib import Path

from framework.attack_base import AttackBase, AttackResult


def _import_r3(ctx):
    repo = ctx.cfg.trustline_repo
    if not repo:
        raise RuntimeError("set TRUSTLINE_REPO to the path of the TrustLine repository (A13 uses WS4's r3 code)")
    for sub in ("research/r3-reproducible-builds", "evidence"):
        path = str(Path(repo) / sub)
        if path not in sys.path:
            sys.path.insert(0, path)
    from r3 import consensus, tamper
    from r3.__main__ import SAMPLE_FILES
    from r3.oci import filesystem, synth_image
    return consensus, tamper, SAMPLE_FILES, filesystem, synth_image


class Attack(AttackBase):
    def run(self, ctx):
        consensus, tamper, sample_files, filesystem, synth_image = _import_r3(ctx)
        honest = synth_image(sample_files, layer_mtime=0)               # what an honest builder makes
        rogue = tamper.tamper(honest)                                   # builder A: one extra layer
        candidate = rogue.image_digest                                  # builder A submits this image
        marker_inside = tamper.MARKER_PATH in filesystem(rogue)
        colluding = str(ctx.params.get("collude", "false")).lower() == "true"
        rebuilt = rogue if colluding else honest                        # what both independent builders produce

        obs = {"candidate_digest": candidate, "honest_digest": honest.image_digest,
               "tamper_marker_in_candidate": marker_inside, "collude": colluding}
        if ctx.mode == "baseline":
            accepted, blocked_by = True, None                           # no comparison is made
        else:
            decision = consensus.decide(candidate, [{"builder_id": "builder-a", "digest": rebuilt.image_digest},
                                                    {"builder_id": "builder-b", "digest": rebuilt.image_digest}], 2)
            obs["consensus"] = decision
            accepted = decision["result"] == "pass"
            blocked_by = None
            if not accepted:
                blocked_by = (f"consensus failed: {len(decision['agreeing_builders'])} of "
                              f"{decision['required_builders']} builders reproduced the candidate")
                event = consensus.disagreement_finding_event(decision, commit=ctx.tag("commit"))
                from framework import events
                events.EventClient(ctx.cfg).send(event)
        effect = accepted and marker_inside
        return AttackResult(attempted=True, blocked_by=blocked_by, observations=obs, effect=effect,
                            effect_note="the tampered image was accepted as a release candidate" if effect else None)