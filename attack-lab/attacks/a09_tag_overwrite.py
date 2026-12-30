"""A09: registry tag overwrite.

An image is pushed under a tag (the "legitimate release"). The attacker then pushes a DIFFERENT image
under the SAME tag. Anyone who deploys by tag afterwards gets the attacker's image.
(Real case: in the tj-actions incident, existing version tags were rewritten.)

baseline   plain registry (nothing stops it)       -> the tag moves to the attacker's image: MISSED
protected  WS4's registry guard in front of Zot    -> 403 "tags are immutable": PREVENTED + finding

--param tag=latest   push straight to the tag `latest`, which the guard forbids outright.
--param repo=...     repository name to use (default attacklab/a09).

No code runs in the image, so this attack reports its own success (AttackResult.effect): the tag
now resolves to the attacker's digest.
"""
from framework import oci
from framework.attack_base import AttackBase, AttackResult


class Attack(AttackBase):
    def setup(self, ctx):
        self.repo = ctx.params.get("repo", "attacklab/a09")
        self.tag = ctx.params.get("tag") or ctx.tag("sha")        # the tag carries the run tag (for detection matching)

    def run(self, ctx):
        base = ctx.cfg.protected_registry_url if ctx.mode == "protected" else ctx.cfg.unprotected_registry_url
        obs = {"repo": self.repo, "tag": self.tag, "registry": base}

        legit, r1 = oci.push_image(ctx, base, self.repo, self.tag, f"legitimate release {ctx.run_id}")
        if r1.status == 403:       # even the first push was refused (for example the tag `latest`)
            return AttackResult(attempted=True, blocked_by=f"registry refused the push: {oci.error_message(r1)}",
                                observations=obs)
        if r1.status not in (200, 201):
            raise RuntimeError(f"could not push the legitimate image: HTTP {r1.status} {r1.text()[:200]}")
        obs["legitimate_digest"] = legit.digest

        evil, r2 = oci.push_image(ctx, base, self.repo, self.tag, f"attacker image {ctx.run_id}")
        obs["attacker_digest"] = evil.digest
        obs["overwrite_http_status"] = r2.status
        if r2.status in (200, 201):
            now = oci.tag_digest(ctx, base, self.repo, self.tag)
            obs["tag_now_points_at"] = now
            hijacked = now == evil.digest
            return AttackResult(attempted=True, observations=obs, effect=hijacked,
                                effect_note="the tag now points at the attacker's image" if hijacked else None)
        if r2.status in (403, 409):
            return AttackResult(attempted=True, observations=obs,
                                blocked_by=f"registry refused the overwrite: {oci.error_message(r2)}")
        raise RuntimeError(f"unexpected answer to the overwrite: HTTP {r2.status} {r2.text()[:200]}")