"""Admin API, served on port 8100 (guide 5.3). Contract: docs/ws2/INTERFACE.md.

  GET  /health                              service health (guide 5.7: every service has one)
  POST /admin/quarantine {purl, reason}     response hook for the kill switch (guide 5.8)
  POST /admin/release    {purl}             response hook (guide 5.8)
  GET  /admin/quarantine                    packages currently held by /admin/quarantine
  /api/...                                  review queue, approvals, blocks, scores, events

Read endpoints are open inside the lab network. Anything that changes state needs
`Authorization: Bearer $DEPFW_ADMIN_TOKEN`. The two guide 5.8 hooks also accept the
shared lab token $TRUSTLINE_API_TOKEN, so the kill switch (workstream 6) can call them
without holding our admin token. With no token configured, state changes are refused.
"""
from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from . import trust
from .firewall import Firewall
from .models import Ecosystem
from .purl import PurlError, parse_purl
from .upstream import UpstreamError

router = APIRouter(prefix="/api")
admin_router = APIRouter(prefix="/admin")
health_router = APIRouter()


def fw(request: Request) -> Firewall:
    return request.app.state.fw


def require_admin(authorization: str = Header(default=""), x_depfw_user: str = Header(default="")) -> str:
    """Returns the acting user's name for the audit trail."""
    token = os.environ.get("DEPFW_ADMIN_TOKEN")
    if not token:
        raise HTTPException(403, "admin API disabled: DEPFW_ADMIN_TOKEN not set")
    supplied = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(supplied.encode(), token.encode()):
        raise HTTPException(401, "invalid admin token")
    return x_depfw_user or "admin"


def require_hook_token(authorization: str = Header(default=""), x_depfw_user: str = Header(default="")) -> str:
    """For the guide 5.8 hooks: our admin token or the shared lab token."""
    tokens = {"admin": os.environ.get("DEPFW_ADMIN_TOKEN"), "platform": os.environ.get("TRUSTLINE_API_TOKEN")}
    if not any(tokens.values()):
        raise HTTPException(403, "admin API disabled: neither DEPFW_ADMIN_TOKEN nor TRUSTLINE_API_TOKEN is set")
    supplied = authorization.removeprefix("Bearer ").strip().encode()
    for who, token in tokens.items():
        if token and hmac.compare_digest(supplied, token.encode()):
            return x_depfw_user or who
    raise HTTPException(401, "invalid token")


class DecisionBody(BaseModel):
    note: str = Field(min_length=3, description="why: required for the audit trail")


class ApproveBody(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    note: str = Field(min_length=3)


class DenyBody(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str = "*"
    reason: str = Field(min_length=3)


class KillSwitchBody(BaseModel):
    enabled: bool
    reason: str = ""


class CapDiffBody(BaseModel):
    ecosystem: Ecosystem
    name: str
    old: str
    new: str


class HoldBody(BaseModel):
    purl: str = Field(examples=["pkg:npm/lodash@4.17.20"])
    reason: str = Field(min_length=1, max_length=1000)


class ReleaseBody(BaseModel):
    purl: str


@health_router.get("/health")
async def health(request: Request):
    f = fw(request)
    return {"status": "ok", "service": "depfw", "mode": f.policy.mode, "killswitch": f.killswitch(),
            "pending_quarantine": len(f.store.list_quarantine("pending")),
            "admin_holds": len(f.store.list_holds())}


# ---------------------------------------------------------------- guide 5.8 response hooks
def _purl(value: str):
    try:
        return parse_purl(value)
    except PurlError as e:
        raise HTTPException(422, f"invalid purl: {e}")


@admin_router.post("/quarantine")
async def admin_quarantine(body: HoldBody, request: Request, user: str = Depends(require_hook_token)):
    """Stop serving a package (every version, or the one in the purl) and list it for review."""
    eco, name, version = _purl(body.purl)
    f = fw(request)
    hold = f.store.add_hold(eco.value, name, version, body.reason, user)
    f.events.manual_decision(eco, name, version, "quarantine", "admin-quarantine", body.reason, user)
    return {"status": "quarantined", "purl": body.purl, "hold": hold}


@admin_router.post("/release")
async def admin_release(body: ReleaseBody, request: Request, user: str = Depends(require_hook_token)):
    """Lift admin holds. A purl without version lifts every hold on the package.
    Normal policy checks still apply afterwards: release is not an approval."""
    eco, name, version = _purl(body.purl)
    f = fw(request)
    released = f.store.release_holds(eco.value, name, version, user)
    if released:
        f.events.manual_decision(eco, name, version, "allow", "admin-release",
                                 "admin quarantine lifted; normal policy checks apply again", user)
    return {"status": "released" if released else "not-held", "purl": body.purl, "released": released}


@admin_router.get("/quarantine")
async def admin_holds(request: Request, include_released: bool = False):
    return fw(request).store.list_holds(active_only=not include_released)


@router.get("/evaluate")
async def evaluate(ecosystem: Ecosystem, name: str, version: str, request: Request, deep: bool = False):
    """Policy decision for one version without downloading it. Used by `depfw lockcheck` in CI."""
    try:
        return (await fw(request).evaluate(ecosystem, name, version, deep=deep, record=False)).to_dict()
    except UpstreamError as e:
        raise HTTPException(502, str(e))


@router.get("/score/{ecosystem}/{name:path}")
async def score(ecosystem: Ecosystem, name: str, request: Request, version: str | None = None):
    """R7 trust score with the full breakdown of deductions."""
    f = fw(request)
    try:
        meta = await f.meta(ecosystem, name)
    except UpstreamError as e:
        raise HTTPException(502, str(e))
    if not meta.exists or not meta.versions:
        raise HTTPException(404, "package not found")
    from .versions import newest
    version = version or newest(ecosystem, meta.versions) or newest(ecosystem, meta.versions, stable_only=False)
    d = await f.evaluate(ecosystem, name, version, meta, deep=True, record=False)
    return {"ecosystem": ecosystem.value, "name": d.name, "version": version, "score": d.trust_score,
            "grade": trust.grade(d.trust_score) if d.trust_score is not None else None,
            "breakdown": d.trust_breakdown, "verdict": d.verdict.value}


# ---------------------------------------------------------------- quarantine & approval
@router.get("/quarantine")
async def list_quarantine(request: Request, status: str | None = None):
    return fw(request).store.list_quarantine(status)


def _decide(request: Request, qid: int, status: str, user: str, note: str):
    f = fw(request)
    q = f.store.get_quarantine(qid)
    if not q:
        raise HTTPException(404, "no such quarantine entry")
    if q["status"] != "pending":
        raise HTTPException(409, f"entry already {q['status']} by {q['decided_by']}")
    q = f.store.decide(qid, status, user, note)
    f.events.manual_decision(Ecosystem(q["ecosystem"]), q["name"], q["version"],
                             "allow" if status == "approved" else "block",
                             "manual-approval" if status == "approved" else "manual-rejection", note, user)
    return q


@router.post("/quarantine/{qid}/approve")
async def approve(qid: int, body: DecisionBody, request: Request, user: str = Depends(require_admin)):
    return _decide(request, qid, "approved", user, body.note)


@router.post("/quarantine/{qid}/reject")
async def reject(qid: int, body: DecisionBody, request: Request, user: str = Depends(require_admin)):
    return _decide(request, qid, "rejected", user, body.note)


@router.post("/approve")
async def pre_approve(body: ApproveBody, request: Request, user: str = Depends(require_admin)):
    """Approve a specific version before anyone asks for it (e.g. an urgent security fix in cooldown)."""
    f = fw(request)
    q = f.store.quarantine(body.ecosystem.value, body.name, body.version, [{"check": "manual", "message": body.note}], None)
    if q["status"] == "pending":
        q = f.store.decide(q["id"], "approved", user, body.note)
    f.events.manual_decision(body.ecosystem, body.name, body.version, "allow", "manual-approval", body.note, user)
    return q


# ---------------------------------------------------------------- incident response hooks (R9)
@router.get("/deny")
async def list_deny(request: Request):
    return fw(request).store.list_runtime_deny()


@router.post("/deny")
async def add_deny(body: DenyBody, request: Request, user: str = Depends(require_admin)):
    """Block a package (or one version) immediately, without editing the policy file."""
    f = fw(request)
    from .config import normalize_name
    rid = f.store.add_runtime_deny(body.ecosystem.value, normalize_name(body.ecosystem, body.name),
                                   body.version, body.reason, user)
    f.events.manual_decision(body.ecosystem, body.name, body.version, "block", "runtime-deny", body.reason, user)
    return {"id": rid}


@router.delete("/deny/{rid}")
async def remove_deny(rid: int, request: Request, user: str = Depends(require_admin)):
    f = fw(request)
    entry = next((d for d in f.store.list_runtime_deny() if d["id"] == rid), None)
    if entry is None:
        raise HTTPException(404, "no such deny entry")
    f.store.remove_runtime_deny(rid)
    f.events.manual_decision(Ecosystem(entry["ecosystem"]), entry["name"], entry["version"], "allow",
                             "runtime-deny-removed", f"deny #{rid} removed; normal policy checks apply again", user)
    return {"removed": rid}


@router.post("/killswitch")
async def killswitch(body: KillSwitchBody, request: Request, user: str = Depends(require_admin)):
    """While enabled, nothing new is served from public registries (internal + approved only)."""
    f = fw(request)
    state = {"enabled": body.enabled, "reason": body.reason, "by": user}
    f.store.set_setting("killswitch", state)
    # firewall-wide state, not about one package: kept in our own log only
    f.events.emit("firewall_state", "depfw", {"killswitch": state}, subject_type="service")
    return state


# ---------------------------------------------------------------- R1 capabilities & events
@router.get("/capabilities/{ecosystem}/{name:path}/{version}")
async def get_capabilities(ecosystem: Ecosystem, name: str, version: str, request: Request):
    return fw(request).store.get_capabilities(ecosystem.value, name, version)


@router.post("/capdiff")
async def capdiff(body: CapDiffBody, request: Request):
    try:
        return await fw(request).capdiff(body.ecosystem, body.name, body.old, body.new)
    except UpstreamError as e:
        raise HTTPException(502, str(e))


@router.get("/events")
async def events(request: Request, since: int = 0, limit: int = 500):
    return fw(request).store.events_since(since, min(limit, 5000))


@router.get("/events/{event_id}")
async def event_by_id(event_id: str, request: Request):
    """Target of a finding's evidence_ref: the stored event including its raw evidence."""
    e = fw(request).store.get_event(event_id)
    if not e:
        raise HTTPException(404, "no such event")
    return e


@router.get("/stats")
async def stats(request: Request):
    """Summary numbers for the dashboard."""
    f = fw(request)
    counts: dict[str, int] = {}
    for e in f.store.events_since(0, 1_000_000):
        counts[e["type"]] = counts.get(e["type"], 0) + 1
    q = f.store.list_quarantine()
    return {
        "events_by_type": counts,
        "quarantine": {s: sum(1 for x in q if x["status"] == s) for s in ("pending", "approved", "rejected")},
        "runtime_denies": len(f.store.list_runtime_deny()),
        "mode": f.policy.mode,
    }
