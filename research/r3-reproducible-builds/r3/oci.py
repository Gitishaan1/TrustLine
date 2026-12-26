"""Read and write OCI image layouts packed as a .tar file.

An OCI image is a few JSON files plus "blobs", all addressed by their sha256:
    index.json   -> points at the manifest
    manifest     -> lists the config blob and the layer blobs
    config       -> settings + rootfs.diff_ids (sha256 of each UNcompressed layer)
    layers       -> tar(.gz) archives of files, applied in order
The IMAGE DIGEST is the sha256 of the manifest bytes. Two builds are bit-for-bit
identical exactly when their manifest digests are equal.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass, field

INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_GZIP_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(doc) -> bytes:
    return json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()


@dataclass
class Layout:
    """An OCI layout in memory: blobs by digest + the index."""
    blobs: dict = field(default_factory=dict)  # "sha256:..." -> bytes
    index: dict = field(default_factory=dict)

    # ------------------------------------------------------------ reading
    @classmethod
    def from_tar(cls, path: str) -> "Layout":
        layout = cls()
        with tarfile.open(path, "r:*") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                name = member.name.lstrip("./")
                data = tar.extractfile(member).read()
                if name == "index.json":
                    layout.index = json.loads(data)
                elif name.startswith("blobs/"):
                    algo, hexdigest = name.split("/")[1:3]
                    layout.blobs[f"{algo}:{hexdigest}"] = data
        if not layout.index:
            raise ValueError(f"{path} is not an OCI layout (no index.json)")
        return layout

    def json_blob(self, digest: str) -> dict:
        return json.loads(self.blobs[digest])

    def manifest_descriptor(self) -> dict:
        """Descriptor of the single-platform image manifest (follows one nested index)."""
        desc = self.index["manifests"][0]
        if desc.get("mediaType") in INDEX_TYPES:
            nested = self.json_blob(desc["digest"])
            real = [m for m in nested["manifests"]
                    if (m.get("platform") or {}).get("os") != "unknown"]  # skip attestation manifests
            desc = real[0]
        return desc

    @property
    def image_digest(self) -> str:
        return self.manifest_descriptor()["digest"]

    def manifest(self) -> dict:
        return self.json_blob(self.image_digest)

    def config(self) -> dict:
        return self.json_blob(self.manifest()["config"]["digest"])

    # ------------------------------------------------------------ writing
    def write_tar(self, path: str) -> None:
        """Deterministic tar: sorted names, fixed times and owners (so equal layouts give equal files)."""
        def add(tar, name, data):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid = len(data), 0, 0o644, 0, 0
            tar.addfile(info, io.BytesIO(data))
        with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tar:
            add(tar, "oci-layout", canonical_json({"imageLayoutVersion": "1.0.0"}))
            add(tar, "index.json", canonical_json(self.index))
            for digest in sorted(self.blobs):
                algo, hexdigest = digest.split(":")
                add(tar, f"blobs/{algo}/{hexdigest}", self.blobs[digest])


# ---------------------------------------------------------------- layers

def make_layer(files: dict, mtime: int = 0) -> tuple:
    """files: {"/path": bytes or (bytes, mode)} -> (gzip blob, diff_id). Deterministic."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(files):
            value = files[path]
            data, mode = value if isinstance(value, tuple) else (value, 0o644)
            info = tarfile.TarInfo(path.lstrip("/"))
            info.size, info.mtime, info.mode, info.uid, info.gid = len(data), mtime, mode, 0, 0
            tar.addfile(info, io.BytesIO(data))
    uncompressed = raw.getvalue()
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0) as gz:  # mtime=0: no timestamp in the gzip header
        gz.write(uncompressed)
    return compressed.getvalue(), sha256(uncompressed)


def layer_files(blob: bytes) -> list:
    """Entries of one layer: dicts with path, type, mode, uid, gid, size, mtime, linkname, sha256."""
    entries = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
        for m in tar.getmembers():
            entry = {"path": "/" + m.name.lstrip("./"), "type": "dir" if m.isdir() else "file" if m.isfile()
                     else "symlink" if m.issym() else "hardlink" if m.islnk() else "other",
                     "mode": m.mode, "uid": m.uid, "gid": m.gid, "size": m.size, "mtime": int(m.mtime),
                     "linkname": m.linkname or None, "sha256": None}
            if m.isfile():
                entry["sha256"] = sha256(tar.extractfile(m).read())
            entries.append(entry)
    return entries


def filesystem(layout: Layout) -> dict:
    """The final file tree after applying all layers in order (honours OCI whiteout files)."""
    tree = {}
    for layer in layout.manifest()["layers"]:
        for entry in layer_files(layout.blobs[layer["digest"]]):
            path = entry["path"]
            base = path.rsplit("/", 1)[-1]
            parent = path.rsplit("/", 1)[0]
            if base == ".wh..wh..opq":  # opaque dir: hide everything below parent from lower layers
                tree = {p: e for p, e in tree.items() if not p.startswith(parent + "/")}
                continue
            if base.startswith(".wh."):  # whiteout: file deleted in this layer
                gone = f"{parent}/{base[4:]}"
                tree = {p: e for p, e in tree.items() if p != gone and not p.startswith(gone + "/")}
                continue
            tree[path] = entry
    return tree


def synth_image(files: dict, *, created: str = "1970-01-01T00:00:00Z", arch: str = "amd64",
                layer_mtime: int = 0) -> Layout:
    """Build a tiny one-layer OCI image in memory (for tests and the no-Docker demo)."""
    blob, diff_id = make_layer(files, mtime=layer_mtime)
    config = {"architecture": arch, "os": "linux", "created": created,
              "config": {"Cmd": ["/app/run"], "WorkingDir": "/app"},
              "rootfs": {"type": "layers", "diff_ids": [diff_id]},
              "history": [{"created": created, "created_by": "COPY app /app"}]}
    config_bytes = canonical_json(config)
    manifest = {"schemaVersion": 2, "mediaType": MANIFEST_TYPE,
                "config": {"mediaType": CONFIG_TYPE, "digest": sha256(config_bytes), "size": len(config_bytes)},
                "layers": [{"mediaType": LAYER_GZIP_TYPE, "digest": sha256(blob), "size": len(blob)}]}
    manifest_bytes = canonical_json(manifest)
    layout = Layout()
    layout.blobs = {sha256(blob): blob, sha256(config_bytes): config_bytes, sha256(manifest_bytes): manifest_bytes}
    layout.index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [{"mediaType": MANIFEST_TYPE, "digest": sha256(manifest_bytes),
                                   "size": len(manifest_bytes)}]}
    return layout
