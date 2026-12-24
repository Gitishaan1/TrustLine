"""Compare two builds of the same commit and compute a reproducibility score.

Levels of "the same", from strongest to weakest:
  1. bit-for-bit: the image digests are equal (score 100, nothing else to check)
  2. same files:  every file has the same content, mode and owner, but some
                  metadata differs (timestamps, layer packing) -> digest differs
  3. different:   some files were added, removed or changed

Reproducibility score (0-100) = files that are identical in both builds
(content + mode + owner + link target) divided by all files that appear in
either build. Timestamps are reported separately and do not lower the score,
because they are the classic harmless cause of non-reproducibility; a changed
or added file is what a tampered builder would produce.
"""

from __future__ import annotations

from .oci import Layout, filesystem

COMPARED = ("type", "mode", "uid", "gid", "sha256", "linkname")


def compare_layouts(a: Layout, b: Layout, *, name_a: str = "a", name_b: str = "b", max_listed: int = 50) -> dict:
    digest_a, digest_b = a.image_digest, b.image_digest
    fs_a, fs_b = filesystem(a), filesystem(b)
    paths = sorted(set(fs_a) | set(fs_b))
    only_a = [p for p in paths if p not in fs_b]
    only_b = [p for p in paths if p not in fs_a]
    changed, metadata_only, identical = [], [], 0
    for p in paths:
        if p in fs_a and p in fs_b:
            ea, eb = fs_a[p], fs_b[p]
            diffs = [k for k in COMPARED if ea.get(k) != eb.get(k)]
            if diffs:
                changed.append({"path": p, "differs_in": diffs})
            else:
                identical += 1
                if ea.get("mtime") != eb.get("mtime"):
                    metadata_only.append(p)
    total = len(paths)
    bit_for_bit = digest_a == digest_b
    score = 100.0 if bit_for_bit else (round(100.0 * identical / total, 2) if total else 0.0)
    config_a, config_b = a.config(), b.config()
    config_diffs = sorted(k for k in set(config_a) | set(config_b) if config_a.get(k) != config_b.get(k))
    return {
        "builders": [name_a, name_b],
        "digests": {name_a: digest_a, name_b: digest_b},
        "bit_for_bit": bit_for_bit,
        "reproducibility_score": score,
        "files_total": total,
        "files_identical": identical,
        "files_only_in": {name_a: only_a[:max_listed], name_b: only_b[:max_listed]},
        "files_changed": changed[:max_listed],
        "timestamp_only_differences": len(metadata_only),
        "config_fields_differing": config_diffs,
        "layers": {name_a: len(a.manifest()["layers"]), name_b: len(b.manifest()["layers"])},
        "verdict": "reproducible" if bit_for_bit else ("same-files" if score == 100.0 else "different"),
    }


def to_markdown(result: dict) -> str:
    a, b = result["builders"]
    lines = [
        f"# R3 comparison: {a} vs {b}", "",
        "| | |", "|---|---|",
        f"| verdict | **{result['verdict']}** |",
        f"| reproducibility score | {result['reproducibility_score']} / 100 |",
        f"| bit-for-bit identical | {result['bit_for_bit']} |",
        f"| {a} digest | `{result['digests'][a]}` |",
        f"| {b} digest | `{result['digests'][b]}` |",
        f"| files identical / total | {result['files_identical']} / {result['files_total']} |",
        f"| timestamp-only differences | {result['timestamp_only_differences']} |",
        f"| config fields differing | {', '.join(result['config_fields_differing']) or 'none'} |", "",
    ]
    for who in (a, b):
        if result["files_only_in"][who]:
            lines += [f"Files only in **{who}**:", ""] + [f"- `{p}`" for p in result["files_only_in"][who]] + [""]
    if result["files_changed"]:
        lines += ["Changed files:", ""] + [f"- `{c['path']}` ({', '.join(c['differs_in'])})" for c in result["files_changed"]] + [""]
    return "\n".join(lines)
