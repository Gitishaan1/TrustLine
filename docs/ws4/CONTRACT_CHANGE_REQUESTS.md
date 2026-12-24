# WS4 contract change requests (for the team lead)

None of these changes a port, schema, endpoint, folder or naming rule from section 5. They fill in details the guide leaves open, which other workstreams depend on. Per section 5.10 they need the lead's approval and an entry in `/docs/CONTRACT_CHANGELOG.md` before others build on them. Until then, WS4 uses the proposals below.

---
### CR-1 Exact fields of the scan summary predicate
- **What**: WS3 writes `{tools, counts{critical,high,medium,low,info}, critical_cves, pipeline_run_id, gate_result}`. WS4 adds `image`, `schema_version` and `vex{applied, document_id, justified_critical, justified_cves, unjustified_critical}`. Schema: `evidence/schemas/scan-summary-v1.schema.json`.
- **Why**: guide 5.4 only says "tool names, counts per severity, pipeline run ID and gate result". The admission rule "zero criticals or VEX-justified" needs the CVE IDs of the criticals and one number to check (`vex.unjustified_critical`).
- **Affected**: WS3 (produces the file), WS5 (displays it), WS6 (measures).

### CR-2 Payload fields of WS4 events
- **What**: `sbom_published`, `attestation_published`, `artifact_signed`, `policy_decision` payloads as listed in `docs/ws4/INTERFACE.md` §6 (code: `evidence/trustline_evidence/payloads.py`). `policy_decision.decision` ∈ {allow, deny}, `action` ∈ {admission, blocklist-add, blocklist-remove}, `enforcement` ∈ {enforce, audit}.
- **Why**: guide 5.6 names the event types and their meaning, but not the fields.
- **Affected**: WS5 (validation, storage, dashboard), WS6 (metrics).

### CR-3 Blocklist ConfigMap data format
- **What**: ConfigMap `trustline-system/trustline-blocklist` keys `digests` (JSON list of `sha256:...`) and `reasons` (JSON object). Only changed via `block-digest.sh` / `unblock-digest.sh`, which print a JSON result line and accept `--reason` and `--evict`.
- **Why**: guide 5.8 names the ConfigMap and scripts, not the data layout. ConfigMap keys cannot contain `:`, so one key per digest is impossible.
- **Affected**: WS6 (kill switch).

### CR-4 Namespace `trustline-runtime` excluded from admission
- **What**: WS6's runtime sensors (Falco/Tetragon, third-party images) run in namespace `trustline-runtime`, which the admission policies do not check (like `kube-system`).
- **Why**: those images are not built by our pipeline, so they have no TrustLine evidence. The alternative is to mirror them into `registry:5000` and sign them. That is better, but it is more work for WS6.
- **Affected**: WS6. **Decision needed: exclusion (current) or mirror-and-sign?**

### CR-5 Approved builder ID
- **What**: `APPROVED_BUILDER_ID=https://trustline.lab/builders/ws3-secure-pipeline/v1`. WS3's pipeline sets `TRUSTLINE_BUILDER_ID` to exactly this value.
- **Affected**: WS3.

### CR-6 Compose conventions for `make up`
- **What**: compose files at the paths in INTERFACE.md §7, networks declared `external`, one Compose project per file (`trustline-ws<N>-<folder>`), start order WS4→WS5→WS2→WS1→WS6→WS3.
- **Affected**: all workstreams.

### CR-7 Host port override for the registry
- **What**: `REGISTRY_HOST_PORT` (default 5000) changes only the port on the **laptop**. Inside the lab it is always `registry:5000`.
- **Why**: macOS uses port 5000 for AirPlay Receiver.
- **Affected**: nobody inside the lab. Laptop users on macOS.

### CR-8 Producer names
- **What**: `ws4-evidence`, `ws4-registry-guard`, `ws4-admission`, `ws4-r3`.
- **Affected**: WS5 (filters).
