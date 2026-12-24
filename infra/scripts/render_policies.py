#!/usr/bin/env python3
"""Render the Kyverno admission policies (WS4).

Copies policies/admission/*.yaml unchanged and fills in the *.yaml.tpl
templates, writing everything to infra/.generated/policies/ (git-ignored),
which infra/scripts/apply-policies.sh then applies to the cluster.

Placeholders
  __TRUSTLINE_ATTESTORS__     on a line of its own: replaced by a Kyverno attestor list
                              with the lab public key (+ the previous key during rotation)
  __APPROVED_BUILDER_ID__     inline: the builder ID accepted in SLSA provenance
  __R3_CONSENSUS_ATTESTORS__  on a line of its own: both R3 builder keys, count 2

Usage (normally called by apply-policies.sh):
  render_policies.py --pub evidence/keys/cosign.pub --builder-id https://... \
      [--previous-pub evidence/keys/previous/cosign.pub] [--rekor-url URL --rekor-pubkey FILE] \
      [--consensus-pub evidence/keys/builder-a.pub --consensus-pub evidence/keys/builder-b.pub]

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PLACEHOLDER_RE = re.compile(r"__[A-Z0-9_]+__")
PEM_RE = re.compile(r"^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?$")


def read_public_key(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        pem = fh.read().strip() + "\n"
    if not PEM_RE.match(pem):
        raise ValueError(f"{path} is not a PEM public key (expected -----BEGIN PUBLIC KEY-----)")
    return pem.strip()


def _indent(text: str, spaces: int) -> list:
    return [(" " * spaces + line) if line else "" for line in text.splitlines()]


def key_entry(pem: str, rekor_url: str = "", rekor_pubkey: str = "") -> list:
    """One attestor entry for a public key, as YAML lines (no indentation yet)."""
    lines = ["- keys:", "    publicKeys: |-"] + _indent(pem, 8)
    if rekor_url:
        lines += ["    rekor:", f"      url: {rekor_url}"]
        if rekor_pubkey:
            lines += ["      pubkey: |-"] + _indent(rekor_pubkey, 8)
    else:
        # Key-based lab signing without a transparency log (docs/ws4/SIGNING_MODES.md).
        lines += ["    rekor:", "      ignoreTlog: true", "    ctlog:", "      ignoreSCT: true"]
    return lines


def attestors_block(pems: list, count: int, rekor_url: str = "", rekor_pubkey: str = "") -> list:
    lines = [f"- count: {count}", "  entries:"]
    for pem in pems:
        lines += _indent("\n".join(key_entry(pem, rekor_url, rekor_pubkey)), 4)
    return lines


def render_text(template: str, values: dict, blocks: dict) -> str:
    """Replace line placeholders (blocks, keeping indentation) and inline placeholders (values)."""
    out = []
    for line in template.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            out.append(line)  # comments may mention placeholder names; leave them as documentation
            continue
        if stripped in blocks:
            indent = len(line) - len(line.lstrip())
            out += [(" " * indent + b) if b else "" for b in blocks[stripped]]
            continue
        for name, value in values.items():
            line = line.replace(name, value)
        out.append(line)
    text = "\n".join(out) + "\n"
    code = "\n".join(l for l in out if not l.strip().startswith("#"))
    left = sorted(set(PLACEHOLDER_RE.findall(code)))
    if left:
        raise ValueError(f"unfilled placeholders: {left}")
    return text


def render_all(src: str, out: str, *, pub: str, builder_id: str, previous_pub: str = "",
               rekor_url: str = "", rekor_pubkey_file: str = "", consensus_pubs=()) -> list:
    if not builder_id.startswith("https://"):
        raise ValueError("--builder-id must be an https:// URI")
    pems = [read_public_key(pub)]
    if previous_pub and os.path.exists(previous_pub):
        pems.append(read_public_key(previous_pub))  # rotation grace period: either key is accepted
    rekor_pem = read_public_key(rekor_pubkey_file) if rekor_pubkey_file else ""
    blocks = {"__TRUSTLINE_ATTESTORS__": attestors_block(pems, 1, rekor_url, rekor_pem)}
    consensus = [p for p in consensus_pubs if p and os.path.exists(p)]
    if len(consensus) >= 2:
        blocks["__R3_CONSENSUS_ATTESTORS__"] = attestors_block([read_public_key(p) for p in consensus], 2)
    values = {"__APPROVED_BUILDER_ID__": builder_id}

    os.makedirs(out, exist_ok=True)
    for old in os.listdir(out):  # start clean so a removed policy does not linger
        if old.endswith(".yaml"):
            os.remove(os.path.join(out, old))
    written = []
    for name in sorted(os.listdir(src)):
        path = os.path.join(src, name)
        if not os.path.isfile(path) or not (name.endswith(".yaml") or name.endswith(".yaml.tpl")):
            continue
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if name.endswith(".tpl"):
            if "__R3_CONSENSUS_ATTESTORS__" in text and "__R3_CONSENSUS_ATTESTORS__" not in blocks:
                print(f"[ws4] skip {name}: R3 builder keys not found (run gen-lab-keys.sh --builders)", file=sys.stderr)
                continue
            text = render_text(text, values, blocks)
            name = name[: -len(".tpl")]
        target = os.path.join(out, name)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(text)
        written.append(target)
    return written


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--src", default=os.path.join(ROOT, "policies", "admission"))
    p.add_argument("--out", default=os.path.join(ROOT, "infra", ".generated", "policies"))
    p.add_argument("--pub", default=os.path.join(ROOT, "evidence", "keys", "cosign.pub"))
    p.add_argument("--previous-pub", default=os.path.join(ROOT, "evidence", "keys", "previous", "cosign.pub"))
    p.add_argument("--builder-id", default=os.environ.get("APPROVED_BUILDER_ID",
                                                          "https://trustline.lab/builders/ws3-secure-pipeline/v1"))
    p.add_argument("--rekor-url", default=os.environ.get("REKOR_URL", ""))
    p.add_argument("--rekor-pubkey", default="")
    p.add_argument("--consensus-pub", action="append", default=None)
    args = p.parse_args(argv)
    consensus = args.consensus_pub or [os.path.join(ROOT, "evidence", "keys", f"builder-{x}.pub") for x in ("a", "b")]
    try:
        for path in render_all(args.src, args.out, pub=args.pub, builder_id=args.builder_id,
                               previous_pub=args.previous_pub, rekor_url=args.rekor_url,
                               rekor_pubkey_file=args.rekor_pubkey, consensus_pubs=consensus):
            print(path)
    except (ValueError, FileNotFoundError) as exc:
        print(f"[ws4] ERROR {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
