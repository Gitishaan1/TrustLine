"""The decisions of the registry guard, as plain functions (easy to test and explain).

Why a guard? Zot (the image store) lets a user who may push also overwrite a
tag. Then "vulnmart/api:9c1e7b3" could silently point at a different, evil
image (attack 9: registry tampering / tag overwrite). The guard refuses that:
once a tag exists it can never point at different content.

Two kinds of tags are allowed to change, because cosign uses them to store
signatures and attestations next to the image:
    sha256-<digest>.sig   sha256-<digest>.att   sha256-<digest>.sbom   sha256-<digest>
Changing them cannot change the image itself (they are addressed by the
image digest), and anything pushed there must still verify with the lab key.
"""

from __future__ import annotations

import hashlib
import re
from typing import Optional

# /v2/<name>/manifests/<reference>   (reference = tag or digest)
MANIFEST_PATH_RE = re.compile(r"^/v2/(?P<name>[a-z0-9]+(?:(?:[._-]|__)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._-]|__)[a-z0-9]+)*)*)"
                              r"/manifests/(?P<ref>[^/]+)$")
SIGSTORE_TAG_RE = re.compile(r"^sha256-[0-9a-f]{64}(?:\.(?:sig|att|sbom))?$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def parse_manifest_path(path: str) -> Optional[tuple]:
    """'/v2/vulnmart/api/manifests/abc' -> ('vulnmart/api', 'abc'), else None."""
    match = MANIFEST_PATH_RE.match(path)
    return (match.group("name"), match.group("ref")) if match else None


def is_digest_reference(ref: str) -> bool:
    # Tags may not contain ':', digests always do, so this is unambiguous.
    return ":" in ref


def is_sigstore_tag(tag: str) -> bool:
    return bool(SIGSTORE_TAG_RE.match(tag))


def manifest_digest(body: bytes) -> str:
    """Content digest of a manifest = sha256 of its exact bytes (OCI spec)."""
    return "sha256:" + hashlib.sha256(body).hexdigest()


def decide_tag_push(tag: str, existing_digest: Optional[str], new_digest: str,
                    denied_tags: frozenset = frozenset()) -> tuple:
    """Return (allowed: bool, reason: str) for a PUT of a manifest under a tag.

    existing_digest is the digest the tag points at now, or None if the tag is new.
    """
    if is_sigstore_tag(tag):
        return True, "signature/attestation tag (managed by cosign)"
    if tag in denied_tags:
        return False, (f"tag '{tag}' is not allowed in TrustLine: tag images with the git commit SHA "
                       "and deploy them by digest (guide 5.4)")
    if existing_digest is None:
        return True, "new tag"
    if existing_digest == new_digest:
        return True, "same content pushed again (idempotent)"
    return False, (f"tag '{tag}' already points at {existing_digest} and tags are immutable in TrustLine. "
                   "Push a new tag (the new git commit SHA) instead.")
