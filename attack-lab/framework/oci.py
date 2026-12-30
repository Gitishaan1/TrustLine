"""Pushing a tiny container image to a registry over plain HTTP (the OCI distribution API).

No Docker needed. An image here is: one config file, one layer (a tar.gz holding a text file),
and a manifest that lists them. Pushing it takes four kinds of request:
    POST  /v2/<repo>/blobs/uploads/            start an upload (answer: where to send the data)
    PUT   <that location>?digest=sha256:...    send a blob (config or layer)
    PUT   /v2/<repo>/manifests/<tag>           register the manifest under a tag   <- the interesting one
    HEAD  /v2/<repo>/manifests/<tag>           ask which digest a tag points at
All requests go through ctx.http, so the lab safety guard checks every address.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from urllib.parse import urljoin

MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass
class Image:
    config: bytes
    layer: bytes
    manifest: bytes

    @property
    def digest(self) -> str:
        return sha(self.manifest)


def build_image(label: str) -> Image:
    """A tiny image whose single file contains `label`. Different label = different digest."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        raw = label.encode()
        info = tarfile.TarInfo("marker.txt")
        info.size, info.mtime = len(raw), 1_700_000_000
        tar.addfile(info, io.BytesIO(raw))
    tar_bytes = tar_buf.getvalue()
    layer = gzip.compress(tar_bytes, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers", "diff_ids": [sha(tar_bytes)]}},
                        sort_keys=True).encode()
    manifest = json.dumps({"schemaVersion": 2, "mediaType": MANIFEST_TYPE,
                           "config": {"mediaType": CONFIG_TYPE, "digest": sha(config), "size": len(config)},
                           "layers": [{"mediaType": LAYER_TYPE, "digest": sha(layer), "size": len(layer)}]},
                          sort_keys=True).encode()
    return Image(config, layer, manifest)


def _headers(ctx, extra: dict | None = None) -> dict:
    headers = dict(extra or {})
    if ctx.cfg.registry_user:
        token = base64.b64encode(f"{ctx.cfg.registry_user}:{ctx.cfg.registry_password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    return headers


def _header(resp, name: str):
    for key, value in resp.headers.items():
        if key.lower() == name.lower():
            return value
    return None


def push_blob(ctx, base: str, repo: str, data: bytes) -> None:
    start = ctx.http("POST", f"{base}/v2/{repo}/blobs/uploads/", headers=_headers(ctx), timeout=15)
    if start.status != 202 or not _header(start, "Location"):
        raise RuntimeError(f"registry would not start a blob upload: HTTP {start.status} {start.text()[:200]}")
    location = urljoin(base + "/", _header(start, "Location"))
    joiner = "&" if "?" in location else "?"
    done = ctx.http("PUT", f"{location}{joiner}digest={sha(data)}",
                    headers=_headers(ctx, {"Content-Type": "application/octet-stream"}), data=data, timeout=30)
    if done.status not in (201, 204):
        raise RuntimeError(f"blob upload failed: HTTP {done.status} {done.text()[:200]}")


def put_manifest(ctx, base: str, repo: str, ref: str, manifest: bytes):
    return ctx.http("PUT", f"{base}/v2/{repo}/manifests/{ref}",
                    headers=_headers(ctx, {"Content-Type": MANIFEST_TYPE}), data=manifest, timeout=30)


def tag_digest(ctx, base: str, repo: str, tag: str):
    resp = ctx.http("HEAD", f"{base}/v2/{repo}/manifests/{tag}",
                    headers=_headers(ctx, {"Accept": MANIFEST_TYPE}), timeout=15)
    return _header(resp, "Docker-Content-Digest") if resp.status == 200 else None


def push_image(ctx, base: str, repo: str, tag: str, label: str):
    """Upload blobs, then register the manifest under `tag`. Returns (image, manifest_response)."""
    image = build_image(label)
    push_blob(ctx, base, repo, image.config)
    push_blob(ctx, base, repo, image.layer)
    return image, put_manifest(ctx, base, repo, tag, image.manifest)


def error_message(resp) -> str:
    """The human message from an OCI error body, or the start of the body."""
    try:
        return resp.json()["errors"][0]["message"]
    except (ValueError, KeyError, IndexError, TypeError):
        return resp.text()[:200]