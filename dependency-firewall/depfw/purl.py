"""Package URLs (purl): how the whole platform names a package (guide section 5.4).

    pkg:pypi/requests@2.31.0
    pkg:npm/lodash@4.17.20
    pkg:npm/%40vulnmart/auth@1.0.0          (npm scope: the '@' is written as %40)
    pkg:golang/github.com/acme/lib@v1.2.0   (Go modules use the purl type "golang")

Inside the firewall a package is (Ecosystem, name, version). These two functions
convert between that and the purl string other workstreams send and expect.
"""
from __future__ import annotations

from urllib.parse import quote, unquote

from .config import normalize_name
from .models import Ecosystem

PURL_TYPE = {Ecosystem.PYPI: "pypi", Ecosystem.NPM: "npm", Ecosystem.GO: "golang"}
ECOSYSTEM_OF = {v: k for k, v in PURL_TYPE.items()}
MAX_LEN = 512


class PurlError(ValueError):
    pass


def to_purl(eco: Ecosystem, name: str, version: str | None = None) -> str:
    """'*' or None as version gives a purl for the whole package (every version)."""
    name = normalize_name(eco, name)
    path = "/".join(quote(part, safe="") for part in name.split("/"))
    out = f"pkg:{PURL_TYPE[eco]}/{path}"
    if version and version != "*":
        out += "@" + quote(version, safe="")
    return out


def parse_purl(purl: str) -> tuple[Ecosystem, str, str | None]:
    """'pkg:npm/%40acme/tool@1.0.0' -> (Ecosystem.NPM, '@acme/tool', '1.0.0').
    The version is None when the purl names the whole package."""
    if not isinstance(purl, str) or len(purl) > MAX_LEN or not purl.startswith("pkg:"):
        raise PurlError("a purl must be a string starting with 'pkg:'")
    body = purl[4:].lstrip("/").split("#", 1)[0].split("?", 1)[0]   # drop subpath and qualifiers
    ptype, sep, rest = body.partition("/")
    eco = ECOSYSTEM_OF.get(ptype.lower())
    if eco is None:
        raise PurlError(f"unsupported purl type '{ptype}' (supported: pypi, npm, golang)")
    version = None
    at = rest.rfind("@")
    if at > 0:   # at == 0 is an unencoded npm scope such as '@acme/tool', not a version
        rest, version = rest[:at], unquote(rest[at + 1:]) or None
    parts = [unquote(p) for p in rest.split("/") if p]
    if not sep or not parts or any(p in (".", "..") for p in parts):
        raise PurlError("purl has no valid package name")
    return eco, normalize_name(eco, "/".join(parts)), version
