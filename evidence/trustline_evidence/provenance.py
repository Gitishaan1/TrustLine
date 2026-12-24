"""Build a SLSA provenance v1 predicate.

Provenance is the "receipt" of a build: which builder made the image, from
which source commit, with which workflow, and when. cosign wraps this
predicate in an in-toto Statement whose "subject" is the image digest, then
signs it. The admission policy later checks runDetails.builder.id against the
approved builder.

Spec: https://slsa.dev/spec/v1.0/provenance
"""

from __future__ import annotations

import os
import re
from typing import Mapping, Optional

from .events import TIMESTAMP_RE, utc_now

BUILD_TYPE = "https://trustline.lab/buildtypes/container-image/v1"
DEFAULT_LOCAL_BUILDER = "https://trustline.lab/builders/local-dev/v1"  # NOT approved by the admission policy
COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")


def build_provenance(
    *,
    builder_id: str,
    source_repo: str,
    commit: str,
    git_ref: Optional[str] = None,
    workflow_path: Optional[str] = None,
    run_id: Optional[str] = None,
    run_attempt: Optional[str] = None,
    server_url: str = "https://github.com",
    started_on: Optional[str] = None,
    finished_on: Optional[str] = None,
    builder_version: Optional[dict] = None,
    extra_dependencies: Optional[list] = None,
) -> dict:
    """Return the predicate part (buildDefinition + runDetails). Raises ValueError on bad input."""
    if not builder_id.startswith("https://"):
        raise ValueError("builder_id must be an https:// URI, e.g. https://trustline.lab/builders/ws3-secure-pipeline/v1")
    if not source_repo or source_repo.count("/") < 1:
        raise ValueError("source_repo must look like owner/repo")
    if not COMMIT_RE.match(commit or ""):
        raise ValueError("commit must be a git commit SHA (7 to 64 lower-case hex characters)")
    for label, value in (("started_on", started_on), ("finished_on", finished_on)):
        if value and not TIMESTAMP_RE.match(value):
            raise ValueError(f"{label} must be ISO 8601 UTC like 2026-12-25T10:30:00Z")

    source_uri = f"git+{server_url.rstrip('/')}/{source_repo}"
    external = {"source": {"uri": source_uri + (f"@{git_ref}" if git_ref else ""), "digest": {"gitCommit": commit}}}
    if workflow_path:
        external["workflow"] = {"path": workflow_path, "ref": git_ref, "repository": source_uri}

    dependencies = [{"uri": source_uri, "digest": {"gitCommit": commit}}]
    dependencies.extend(extra_dependencies or [])

    metadata = {}
    if run_id:  # a link to the exact pipeline run that did the build
        invocation = f"{server_url.rstrip('/')}/{source_repo}/actions/runs/{run_id}"
        if run_attempt:
            invocation += f"/attempts/{run_attempt}"
        metadata["invocationId"] = invocation
    if started_on:
        metadata["startedOn"] = started_on
    metadata["finishedOn"] = finished_on or utc_now()

    builder = {"id": builder_id}
    if builder_version:
        builder["version"] = builder_version

    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": external,
            "internalParameters": {"pipeline_run_id": run_id} if run_id else {},
            "resolvedDependencies": dependencies,
        },
        "runDetails": {"builder": builder, "metadata": metadata, "byproducts": []},
    }


def provenance_from_env(env: Mapping[str, str] = os.environ) -> dict:
    """Build provenance from GitHub Actions variables (or their local stand-ins).

    TRUSTLINE_BUILDER_ID   who is building (default: local-dev, which admission rejects)
    GITHUB_REPOSITORY      owner/repo
    GITHUB_SHA             commit being built
    GITHUB_REF             e.g. refs/heads/main
    GITHUB_WORKFLOW_REF    owner/repo/.github/workflows/secure-pipeline.yml@refs/heads/main
    GITHUB_RUN_ID / GITHUB_RUN_ATTEMPT
    BUILD_STARTED_ON / BUILD_FINISHED_ON (ISO 8601 UTC, optional)
    """
    workflow_ref = env.get("GITHUB_WORKFLOW_REF", "")
    workflow_path = None
    if workflow_ref:
        # "owner/repo/.github/workflows/x.yml@refs/heads/main" -> ".github/workflows/x.yml"
        path_part = workflow_ref.split("@", 1)[0]
        parts = path_part.split("/", 2)
        workflow_path = parts[2] if len(parts) == 3 else path_part
    return build_provenance(
        builder_id=env.get("TRUSTLINE_BUILDER_ID") or DEFAULT_LOCAL_BUILDER,
        source_repo=env.get("GITHUB_REPOSITORY") or "trustline-group05/trustline",
        commit=(env.get("GITHUB_SHA") or "").lower(),
        git_ref=env.get("GITHUB_REF") or None,
        workflow_path=workflow_path,
        run_id=env.get("GITHUB_RUN_ID") or None,
        run_attempt=env.get("GITHUB_RUN_ATTEMPT") or None,
        server_url=env.get("GITHUB_SERVER_URL") or "https://github.com",
        started_on=env.get("BUILD_STARTED_ON") or None,
        finished_on=env.get("BUILD_FINISHED_ON") or None,
    )
