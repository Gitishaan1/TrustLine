"""Multi-builder consensus.

The image that is about to be released (the "candidate", built by WS3's
pipeline or by builder A) is accepted for HIGH-RISK use only if at least
`required` independent builders rebuilt the same commit and got the SAME
digest. Each agreeing builder then signs a consensus attestation with its
OWN key (attest-consensus.sh); the Kyverno policy 50-require-builder-consensus
demands two such signatures.

A builder whose rebuild does not match never signs "matched: true". So one
compromised builder cannot reach consensus on its own.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "evidence")))
from trustline_evidence import events  # noqa: E402

PREDICATE_TYPE = "https://trustline.lab/attestations/consensus/v1"


def builder_predicate(*, builder_id: str, candidate_digest: str, rebuilt_digest: str, source_repo: str,
                      commit: str, reproducibility_score: float, compared_at: str = None) -> dict:
    """What ONE builder signs about the candidate image."""
    return {
        "builder_id": builder_id,
        "candidate_digest": candidate_digest,
        "rebuilt_digest": rebuilt_digest,
        "matched": candidate_digest == rebuilt_digest,
        "reproducibility_score": reproducibility_score,
        "source": {"repository": source_repo, "commit": commit},
        "compared_at": compared_at or events.utc_now(),
        "method": "independent rebuild with SOURCE_DATE_EPOCH + rewrite-timestamp; digest equality",
    }


def decide(candidate_digest: str, rebuilds: list, required: int = 2) -> dict:
    """rebuilds: [{"builder_id": ..., "digest": ...}]. Counts DISTINCT builders whose digest matches."""
    agreeing = sorted({r["builder_id"] for r in rebuilds if r["digest"] == candidate_digest})
    disagreeing = sorted({r["builder_id"] for r in rebuilds if r["digest"] != candidate_digest})
    return {
        "candidate_digest": candidate_digest,
        "required_builders": required,
        "agreeing_builders": agreeing,
        "disagreeing_builders": disagreeing,
        "digests_seen": sorted({r["digest"] for r in rebuilds}),
        "result": "pass" if len(agreeing) >= required else "fail",
    }


def disagreement_finding_event(decision: dict, commit: str = None, evidence_ref: str = None) -> dict:
    """A critical finding for the control plane when builders do not agree."""
    finding = events.new_finding(
        source="r3-consensus",
        type="policy-violation",
        severity="critical",
        title="Independent builders produced different images",
        description=(f"Only {len(decision['agreeing_builders'])} of {decision['required_builders']} required builders "
                     f"reproduced {decision['candidate_digest']}; disagreeing: {', '.join(decision['disagreeing_builders']) or 'none'}. "
                     "One builder may be compromised (attack 13)."),
        artifact=decision["candidate_digest"],
        commit=commit,
        evidence_ref=evidence_ref,
    )
    return events.new_event("finding", "ws4-r3", "artifact", decision["candidate_digest"], finding)
