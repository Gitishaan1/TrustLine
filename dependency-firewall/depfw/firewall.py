"""The policy engine: decides ALLOW / QUARANTINE / BLOCK for one package version.

Order of evaluation (most authoritative first):
  1. denylist (policy file) and runtime deny (added by incident response)  -> BLOCK
  2. internal namespace?  -> dependency-confusion rules, internal registry only
  3. typosquat check                                     (skipped for allow-listed names)
  4. cooldown                                            (skipped for allow-listed exact versions)
  5. capability diff (R1)                                (only when we hold the artifact)
  6. OSV known-malicious / known-vulnerable              (only on download, if enabled)
  7. trust score (R7) thresholds
  -> strictest verdict wins
  8. human decisions: an approved quarantine entry turns QUARANTINE into ALLOW,
     a rejected one turns it into BLOCK. Approvals never override a BLOCK.
     An admin quarantine (POST /admin/quarantine) then holds the package anyway.
  9. kill switch: while active, nothing new comes from the public registries.
"""
from __future__ import annotations

import logging

from . import capabilities, contract, trust
from .checks import confusion, cooldown, typosquat
from .config import Policy, normalize_name
from .db import Store
from .events import EventBus
from .internal import InternalRegistry
from .models import Decision, Ecosystem, Finding, PackageMeta, Verdict, strictest
from .purl import to_purl
from .upstream import Upstream, UpstreamError
from .versions import is_prerelease, newest, previous

log = logging.getLogger("depfw.firewall")

FIRST_SEEN_RISKY = {"install_hook", "startup_hook", "credential_access", "obfuscation"}
# Findings about one specific version; the others (typosquat, confusion) are about the name.
PER_VERSION_CHECKS = {"known-malicious", "integrity", "capability-diff", "archive"}


class Firewall:
    def __init__(self, policy: Policy, store: Store, upstream: Upstream, internal: InternalRegistry, events: EventBus):
        self.policy = policy
        self.store = store
        self.upstream = upstream
        self.internal = internal
        self.events = events
        self._typosquat_cache: dict[tuple, list[Finding]] = {}

    # ------------------------------------------------------------------ helpers
    def allows(self, decision: Decision) -> bool:
        """Should the proxy serve it? In monitor mode we log but never refuse (baseline runs)."""
        return decision.verdict == Verdict.ALLOW or self.policy.mode == "monitor"

    def killswitch(self) -> dict:
        return self.store.get_setting("killswitch", {"enabled": False})

    async def meta(self, eco: Ecosystem, name: str) -> PackageMeta:
        if self.policy.is_internal(eco, name):
            if eco == Ecosystem.PYPI:
                return self.internal.pypi(name)[0]
            if eco == Ecosystem.NPM:
                return self.internal.npm(name)[0]
            return self.internal.go(name)
        if eco == Ecosystem.PYPI:
            return (await self.upstream.pypi(name))[0]
        if eco == Ecosystem.NPM:
            return (await self.upstream.npm(name))[0]
        return await self.upstream.go(name)

    async def _public_versions(self, eco: Ecosystem, name: str) -> list[str] | None:
        """For internal names: does the PUBLIC registry also have this name? (attack indicator)"""
        try:
            if eco == Ecosystem.PYPI:
                m = (await self.upstream.pypi(name))[0]
            elif eco == Ecosystem.NPM:
                m = (await self.upstream.npm(name))[0]
            else:
                m = await self.upstream.go(name)
        except UpstreamError:
            return None
        return sorted(m.versions) if m.exists else None

    def _typosquat(self, eco, name) -> list[Finding]:
        key = (eco, name)
        if key not in self._typosquat_cache:
            self._typosquat_cache[key] = typosquat.check(self.policy, eco, name, self.internal.names(eco))
        return self._typosquat_cache[key]

    # ------------------------------------------------------------------ main decision
    async def evaluate(
        self,
        eco: Ecosystem,
        name: str,
        version: str,
        meta: PackageMeta | None = None,
        extra: list[Finding] = (),
        deep: bool = False,
        record: bool = True,
    ) -> Decision:
        name = normalize_name(eco, name)
        findings: list[Finding] = []
        score, breakdown = None, []

        # 1. hard denies
        if rule := self.policy.denied(eco, name, version):
            findings.append(Finding("denylist", "critical", Verdict.BLOCK, f"denied by policy: {rule.reason or 'listed'}"))
        if rd := self.store.runtime_denied(eco.value, name, version):
            findings.append(Finding("runtime-deny", "critical", Verdict.BLOCK,
                                    f"blocked by {rd['created_by']}: {rd['reason']}", {"deny_id": rd["id"]}))

        internal = self.policy.is_internal(eco, name)
        allow_rule = self.policy.allowed(eco, name, version)
        pinned_allow = bool(allow_rule and not allow_rule.all_versions)

        if internal:
            # 2. dependency confusion: internal registry only
            imeta = meta if (meta and meta.exists) else await self.meta(eco, name)
            internal_versions = sorted(imeta.versions) if imeta.exists else []
            findings += confusion.check(name, internal_versions, await self._public_versions(eco, name))
            if internal_versions and version not in internal_versions:
                findings.append(Finding("dependency-confusion", "high", Verdict.BLOCK,
                                        f"version {version} of internal package '{name}' is not in the internal registry"))
        else:
            meta = meta or await self.meta(eco, name)
            vmeta = meta.versions.get(version) if meta.exists else None
            if vmeta is None:
                findings.append(Finding("not-found", "low", Verdict.BLOCK, f"{name}@{version} not found upstream"))
            else:
                # 3. typosquat
                if not allow_rule:
                    findings += self._typosquat(eco, name)
                # 4. cooldown
                if not pinned_allow:
                    findings += cooldown.check(self.policy, eco, vmeta)
                # 5. capability diff results passed in by inspect_artifact()
                findings += list(extra)
                # 6. OSV
                vulns = []
                if deep:
                    if eco == Ecosystem.PYPI:
                        await self.upstream.pypi_version_details(meta, version)
                    vulns = await self.upstream.osv(eco, name, version)
                    malicious = [v for v in vulns if str(v.get("id", "")).startswith("MAL-")]
                    if malicious:
                        findings.append(Finding("known-malicious", "critical", Verdict.BLOCK,
                                                f"OSV lists this version as malicious: {[v['id'] for v in malicious]}",
                                                {"osv": malicious}))
                # 7. trust score
                score, breakdown = trust.score(meta, version, findings, vulns)
                if not allow_rule:
                    if score < self.policy.trust_block_below:
                        findings.append(Finding("trust-score", "high", Verdict.BLOCK,
                                                f"trust score {score} below block threshold {self.policy.trust_block_below}"))
                    elif score < self.policy.trust_quarantine_below:
                        findings.append(Finding("trust-score", "medium", Verdict.QUARANTINE,
                                                f"trust score {score} below quarantine threshold {self.policy.trust_quarantine_below}"))

        verdict = strictest(f.verdict for f in findings)
        decision = Decision(eco, name, version, verdict, findings, score, breakdown)

        # 8. human decisions
        q = self.store.get_quarantine_entry(eco.value, name, version)
        human_approved = pinned_allow or bool(q and q["status"] == "approved")
        if verdict == Verdict.QUARANTINE:
            if pinned_allow:
                decision.verdict, decision.overridden_by = Verdict.ALLOW, "policy-allowlist"
            elif q and q["status"] == "approved":
                decision.verdict, decision.overridden_by = Verdict.ALLOW, f"approval:{q['id']} by {q['decided_by']}"
            elif q and q["status"] == "rejected":
                decision.verdict, decision.overridden_by = Verdict.BLOCK, f"rejected:{q['id']} by {q['decided_by']}"
            elif record:
                q = self.store.quarantine(eco.value, name, version, [f.to_dict() for f in findings], score)
                decision.findings.append(Finding("quarantine", "info", Verdict.QUARANTINE,
                                                 f"held for review as quarantine entry #{q['id']}", {"quarantine_id": q["id"]}))

        # 8b. admin quarantine (guide 5.8, e.g. the kill switch): wins over approvals and allowlists
        if hold := self.store.active_hold(eco.value, name, version):
            if decision.verdict != Verdict.BLOCK:
                decision.verdict, decision.overridden_by = Verdict.QUARANTINE, None
            decision.findings.append(Finding("admin-quarantine", "high", Verdict.QUARANTINE,
                                             f"quarantined by {hold['created_by']}: {hold['reason']}",
                                             {"hold_id": hold["id"]}))

        # 9. kill switch: only internal packages and explicitly approved versions still flow
        ks = self.killswitch()
        if ks.get("enabled") and not internal and decision.verdict == Verdict.ALLOW and not human_approved:
            decision.verdict = Verdict.BLOCK
            decision.findings.append(Finding("kill-switch", "high", Verdict.BLOCK,
                                             f"kill switch active: {ks.get('reason', '')}"))

        self._emit(decision, record)
        return decision

    def _emit(self, d: Decision, record: bool):
        """Suspicious results become `finding` events; every recorded decision (allow too)
        becomes a `package_decision` event (guide 5.6). Repeats are suppressed."""
        for f in d.findings:
            if contract.is_reported(f):
                version = d.version if f.check in PER_VERSION_CHECKS else "*"
                self.events.finding(f, d.ecosystem, d.name, version,
                                    dedupe_key=(d.ecosystem, d.name, version, f.check, f.verdict))
        if record:
            self.events.decision(d, enforced=self.policy.mode == "enforce")

    # ------------------------------------------------------------------ index filtering
    async def visible_versions(self, eco: Ecosystem, name: str, meta: PackageMeta) -> tuple[list[str], dict]:
        """Which versions may appear in an index page. Only the newest refused version is put in
        the quarantine queue (so the queue shows what developers actually tried to get)."""
        decisions = {v: await self.evaluate(eco, name, v, meta, record=False) for v in meta.versions}
        refused = [v for v, d in decisions.items() if d.verdict != Verdict.ALLOW]
        if refused:
            target = newest(eco, refused) or newest(eco, refused, stable_only=False)
            decisions[target] = await self.evaluate(eco, name, target, meta, record=True)
        allowed = [v for v, d in decisions.items() if self.allows(d)]
        return allowed, decisions

    # ------------------------------------------------------------------ R1 at download time
    async def inspect_artifact(self, eco: Ecosystem, name: str, version: str, filename: str,
                               data: bytes, meta: PackageMeta | None) -> Decision:
        name = normalize_name(eco, name)
        extra: list[Finding] = []
        if self.policy.capdiff_enabled and not self.policy.is_internal(eco, name) and meta is not None:
            try:
                report = capabilities.scan(data, filename).to_dict()
            except capabilities.ArchiveError as e:
                extra.append(Finding("archive", "high", Verdict.BLOCK, str(e)))
            else:
                self.store.put_capabilities(eco.value, name, version, filename, report)
                extra += await self._capdiff_findings(eco, name, version, filename, report, meta)
        return await self.evaluate(eco, name, version, meta, extra=extra, deep=True, record=True)

    async def _capdiff_findings(self, eco, name, version, filename, report, meta) -> list[Finding]:
        base_version, base_report = await self.baseline(eco, name, version, filename, meta)
        d = capabilities.diff(base_report, report)
        d["baseline_version"] = base_version
        # R1 research data: kept in our own log only (not a control-plane event type)
        self.events.emit("capability_diff", to_purl(eco, name, version),
                         {"ecosystem": eco.value, "name": name, "version": version, "filename": filename, "diff": d},
                         dedupe_key=(eco, name, version, filename))
        if base_report is not None:
            risky = [c for c in d["added"] if c in self.policy.capdiff_quarantine_on]
            if risky:
                return [Finding("capability-diff", "high", Verdict.QUARANTINE,
                                f"{version} adds {risky} compared to {base_version}", d)]
            if d["added"]:
                return [Finding("capability-diff", "low", Verdict.ALLOW,
                                f"{version} adds {d['added']} compared to {base_version}", d)]
            return []
        # No earlier version exists at all: judge the package on its own.
        risky = sorted(FIRST_SEEN_RISKY & set(report["capabilities"]))
        if risky and not self.policy.allowed(eco, name, None):
            return [Finding("capability-diff", "medium", Verdict.QUARANTINE,
                            f"first version seen has {risky}; needs review", d)]
        return []

    async def baseline(self, eco, name, version, filename, meta) -> tuple[str | None, dict | None]:
        """Capabilities of the previous version: from our store, or fetched and scanned now."""
        candidates = [v for v, vm in meta.versions.items() if not vm.yanked]
        if not is_prerelease(eco, version):
            candidates = [v for v in candidates if not is_prerelease(eco, v)] or candidates
        prev = previous(eco, candidates, version)
        if prev is None:
            return None, None
        stored = self.store.get_capabilities(eco.value, name, prev)
        if stored:
            return prev, capabilities.merge(stored)
        art = await self.artifact_for(eco, name, prev, like=filename)
        if not art:
            return prev, None
        try:
            data = await self.upstream.fetch_bytes(art["url"])
            rep = capabilities.scan(data, art["filename"]).to_dict()
        except (UpstreamError, capabilities.ArchiveError) as e:
            log.warning("baseline scan of %s %s failed: %s", name, prev, e)
            return prev, None
        self.store.put_capabilities(eco.value, name, prev, art["filename"], rep)
        return prev, rep

    async def artifact_for(self, eco, name, version, like: str | None = None) -> dict | None:
        """Find a downloadable artifact of `version`, preferring the same kind as `like`."""
        if eco == Ecosystem.GO:
            return {"url": self.upstream.go_url(name, f"@v/{version}.zip"), "filename": f"{version}.zip"}
        if eco == Ecosystem.NPM:
            _, doc = await self.upstream.npm(name)
            tarball = ((doc.get("versions") or {}).get(version) or {}).get("dist", {}).get("tarball")
            return {"url": tarball, "filename": tarball.rsplit("/", 1)[-1]} if tarball else None
        _, files = await self.upstream.pypi(name)
        files = [f for f in files if f["version"] == version]
        if not files:
            return None

        def rank(f):
            fn = f["filename"]
            same_tag = like and like.endswith(".whl") and fn.endswith(".whl") and fn.split("-", 2)[-1] == like.split("-", 2)[-1]
            same_kind = like and (fn.endswith(".whl") == like.endswith(".whl"))
            return (bool(same_tag), bool(same_kind), fn.endswith("none-any.whl"))

        return max(files, key=rank)

    async def capdiff(self, eco: Ecosystem, name: str, old: str, new: str) -> dict:
        """On-demand R1 diff between two versions (API/CLI)."""
        name = normalize_name(eco, name)
        reports = {}
        for v in (old, new):
            art = await self.artifact_for(eco, name, v)
            if not art:
                raise UpstreamError(f"no artifact for {name} {v}")
            reports[v] = capabilities.scan(await self.upstream.fetch_bytes(art["url"]), art["filename"]).to_dict()
            self.store.put_capabilities(eco.value, name, v, art["filename"], reports[v])
        d = capabilities.diff(reports[old], reports[new])
        d.update(baseline_version=old, version=new)
        return d


