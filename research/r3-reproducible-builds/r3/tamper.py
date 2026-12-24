"""Simulate a rogue (compromised) builder - attack 13 in the guide's attack matrix.

A real attacker who controls a build machine can add code to the image while
the source code stays clean. We imitate that SAFELY: we append one extra layer
containing a harmless text file (a "marker"). Nothing is executed.

The resulting image looks normal and has a new, valid digest. The only way
to notice is to compare it with an independent rebuild - which is exactly
what R3's consensus check does.
"""

from __future__ import annotations

import copy

from .oci import CONFIG_TYPE, LAYER_GZIP_TYPE, MANIFEST_TYPE, Layout, canonical_json, make_layer, sha256

MARKER_PATH = "/opt/trustline-r3/tampered-builder-marker.txt"
MARKER_TEXT = b"HARMLESS TRUSTLINE R3 TEST MARKER: this layer was added by a simulated rogue builder.\n"


def tamper(layout: Layout, *, path: str = MARKER_PATH, content: bytes = MARKER_TEXT) -> Layout:
    """Return a NEW layout with one extra layer holding the marker file (input is not changed)."""
    out = Layout(blobs=dict(layout.blobs), index=copy.deepcopy(layout.index))
    manifest = copy.deepcopy(layout.manifest())
    config = copy.deepcopy(layout.config())

    blob, diff_id = make_layer({path: content})
    out.blobs[sha256(blob)] = blob
    config["rootfs"]["diff_ids"].append(diff_id)
    config.setdefault("history", []).append({"created": config.get("created"), "created_by": "(rogue builder step)"})
    config_bytes = canonical_json(config)
    out.blobs[sha256(config_bytes)] = config_bytes

    manifest["config"] = {"mediaType": manifest["config"].get("mediaType", CONFIG_TYPE),
                          "digest": sha256(config_bytes), "size": len(config_bytes)}
    manifest["layers"].append({"mediaType": LAYER_GZIP_TYPE, "digest": sha256(blob), "size": len(blob)})
    manifest_bytes = canonical_json(manifest)
    out.blobs[sha256(manifest_bytes)] = manifest_bytes
    new_desc = {"mediaType": manifest.get("mediaType", MANIFEST_TYPE), "digest": sha256(manifest_bytes),
                "size": len(manifest_bytes)}

    top = out.index["manifests"][0]
    if top["digest"] == layout.image_digest:  # index.json points straight at the manifest
        out.index["manifests"][0] = {**top, **new_desc}
    else:  # index.json -> image index -> manifest: rewrite the nested index too
        nested = copy.deepcopy(layout.json_blob(top["digest"]))
        nested["manifests"] = [({**m, **new_desc} if m["digest"] == layout.image_digest else m)
                               for m in nested["manifests"]]
        nested_bytes = canonical_json(nested)
        out.blobs[sha256(nested_bytes)] = nested_bytes
        out.index["manifests"][0] = {**top, "digest": sha256(nested_bytes), "size": len(nested_bytes)}
    return out
