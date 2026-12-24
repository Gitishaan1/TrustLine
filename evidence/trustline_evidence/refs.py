"""Parse and check container image references.

Guide 5.4: images are always identified by their content digest, for example
    registry:5000/vulnmart/api@sha256:<64 hex characters>
A tag (":latest", ":abc123") can be moved to another image at any time, so a
reference without a digest is refused here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import quote

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# Lower-case path components separated by / . _ - (simplified OCI rule).
REPOSITORY_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


@dataclass(frozen=True)
class ImageRef:
    registry: str  # e.g. "registry:5000"
    repository: str  # e.g. "vulnmart/api"
    digest: str  # e.g. "sha256:3f..."
    tag: Optional[str] = None  # informational only, never trusted

    @property
    def canonical(self) -> str:
        """registry/repository@digest: the only form TrustLine trusts."""
        return f"{self.registry}/{self.repository}@{self.digest}"

    @property
    def digest_hex(self) -> str:
        return self.digest.split(":", 1)[1]

    @property
    def purl(self) -> str:
        """Package URL of the image (purl spec, type 'oci'). Used in OpenVEX."""
        name = self.repository.rsplit("/", 1)[-1]
        version = quote(self.digest, safe="")  # "sha256:.." -> "sha256%3A.."
        repo_url = quote(f"{self.registry}/{self.repository}", safe="/:")
        return f"pkg:oci/{name}@{version}?repository_url={repo_url}"

    def with_registry(self, registry: str) -> "ImageRef":
        """Same image, reached through another host name (e.g. localhost:5000)."""
        return ImageRef(registry, self.repository, self.digest, self.tag)


def is_digest(value: str) -> bool:
    return bool(DIGEST_RE.match(value or ""))


def parse_image_ref(ref: str) -> ImageRef:
    """Split 'host[:port]/repo[:tag]@sha256:...' into its parts, or raise ValueError."""
    ref = (ref or "").strip()
    if "@" not in ref:
        raise ValueError(
            f"'{ref}' has no digest. Use registry/repo@sha256:<digest>; tags alone are not trusted (guide 5.4)."
        )
    name, digest = ref.rsplit("@", 1)
    if not is_digest(digest):
        raise ValueError(f"'{digest}' is not a sha256 digest (expected sha256: + 64 lower-case hex characters)")

    tag = None
    last_part = name.rsplit("/", 1)[-1]
    if ":" in last_part:  # a ':' after the last '/' starts a tag, not a port
        name, tag = name.rsplit(":", 1)
        if not TAG_RE.match(tag):
            raise ValueError(f"invalid tag '{tag}'")

    if "/" not in name:
        raise ValueError(f"'{ref}' has no registry host; expected e.g. registry:5000/vulnmart/api@sha256:...")
    registry, repository = name.split("/", 1)
    if not ("." in registry or ":" in registry or registry == "localhost"):
        raise ValueError(f"'{registry}' does not look like a registry host (expected host:port, e.g. registry:5000)")
    if not REPOSITORY_RE.match(repository):
        raise ValueError(f"invalid repository name '{repository}' (lower-case letters, digits, '.', '_', '-', '/')")
    return ImageRef(registry=registry, repository=repository, digest=digest, tag=tag)
