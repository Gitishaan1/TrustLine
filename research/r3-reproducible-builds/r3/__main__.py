"""R3 command line. Run from research/r3-reproducible-builds/:  python3 -m r3 <command>

  inspect <image.tar>                         print digest, layers and file count
  compare <a.tar> <b.tar> [--names a b] [--out DIR]   reproducibility score (+ JSON and Markdown report)
  tamper <in.tar> <out.tar>                   simulate a rogue builder (adds a harmless marker file)
  synth <out.tar> [--variant honest|timestamp] build a tiny OCI image without Docker (demo/tests)
  consensus --candidate DIGEST --rebuild builder=DIGEST ... [--required 2] [--send]
  predicate --builder-id URI --candidate D --rebuilt D --repo R --commit C --score S --out FILE
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import compare as cmp
from . import consensus
from .oci import Layout, filesystem, synth_image
from .tamper import tamper

SAMPLE_FILES = {
    "/app/run": (b"#!/bin/sh\necho 'VulnMart sample service'\n", 0o755),
    "/app/requirements.txt": b"fastapi==0.95.0\nrequests==2.25.0\n",
    "/app/main.py": b"print('hello from the R3 sample app')\n",
}


def _dump(doc, path=None):
    text = json.dumps(doc, indent=2, sort_keys=True)
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return text


def _repo_relative(path):
    """evidence_ref for teammates: a path inside the repo, not this laptop's absolute path."""
    if not path:
        return path
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    full = os.path.abspath(path)
    return os.path.relpath(full, root) if full.startswith(root + os.sep) else path


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="r3", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("inspect"); s.add_argument("tar")
    s = sub.add_parser("compare"); s.add_argument("a"); s.add_argument("b")
    s.add_argument("--names", nargs=2, default=["builder-a", "builder-b"]); s.add_argument("--out")
    s = sub.add_parser("tamper"); s.add_argument("src"); s.add_argument("dst")
    s = sub.add_parser("synth"); s.add_argument("dst"); s.add_argument("--variant", default="honest", choices=["honest", "timestamp"])
    s = sub.add_parser("consensus"); s.add_argument("--candidate", required=True)
    s.add_argument("--rebuild", action="append", default=[], help="builder-id=sha256:...")
    s.add_argument("--required", type=int, default=2); s.add_argument("--commit"); s.add_argument("--out")
    s.add_argument("--send", action="store_true", help="send a finding to the control plane if consensus fails")
    s = sub.add_parser("predicate")
    for flag in ("--builder-id", "--candidate", "--rebuilt", "--repo", "--commit", "--out"):
        s.add_argument(flag, required=True)
    s.add_argument("--score", type=float, required=True)
    args = p.parse_args(argv)

    try:
        if args.cmd == "inspect":
            layout = Layout.from_tar(args.tar)
            print(_dump({"digest": layout.image_digest, "layers": len(layout.manifest()["layers"]),
                         "files": len(filesystem(layout))}))
        elif args.cmd == "compare":
            result = cmp.compare_layouts(Layout.from_tar(args.a), Layout.from_tar(args.b),
                                         name_a=args.names[0], name_b=args.names[1])
            if args.out:
                _dump(result, os.path.join(args.out, f"compare-{args.names[0]}-vs-{args.names[1]}.json"))
                with open(os.path.join(args.out, f"compare-{args.names[0]}-vs-{args.names[1]}.md"), "w") as fh:
                    fh.write(cmp.to_markdown(result))
            print(_dump(result))
        elif args.cmd == "tamper":
            tampered = tamper(Layout.from_tar(args.src))
            tampered.write_tar(args.dst)
            print(_dump({"tampered_digest": tampered.image_digest, "out": args.dst}))
        elif args.cmd == "synth":
            # "timestamp" = same files, different file times: shows the score is not fooled by timestamps
            layout = synth_image(SAMPLE_FILES, layer_mtime=0 if args.variant == "honest" else 1767225600)
            layout.write_tar(args.dst)
            print(_dump({"digest": layout.image_digest, "out": args.dst}))
        elif args.cmd == "consensus":
            rebuilds = [dict(zip(("builder_id", "digest"), r.rsplit("=", 1))) for r in args.rebuild]
            decision = consensus.decide(args.candidate, rebuilds, args.required)
            if decision["result"] == "fail" and args.send:
                event = consensus.disagreement_finding_event(decision, args.commit, _repo_relative(args.out))
                spool = os.path.join(args.out or ".", "events.spool.jsonl")
                decision["finding_event"] = {"event_id": event["event_id"],
                                             "status": consensus.events.send_event(event, spool_path=spool).status}
            print(_dump(decision, os.path.join(args.out, "consensus.json") if args.out else None))
            return 0 if decision["result"] == "pass" else 1
        elif args.cmd == "predicate":
            pred = consensus.builder_predicate(builder_id=args.builder_id, candidate_digest=args.candidate,
                                               rebuilt_digest=args.rebuilt, source_repo=args.repo,
                                               commit=args.commit, reproducibility_score=args.score)
            print(_dump(pred, args.out))
    except (ValueError, KeyError, FileNotFoundError) as exc:
        print(f"[r3] ERROR {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
