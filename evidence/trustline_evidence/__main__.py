"""Command line for the WS4 evidence helpers.

Run from the repository root:
    PYTHONPATH=evidence python3 -m trustline_evidence <command> [options]

Commands
    ref            check an image reference and print its parts as JSON
    provenance     write a SLSA provenance v1 predicate (from CI variables)
    scan-summary   check WS3's scan summary and add the VEX result
    mock-scan      write a mock scan summary (for local tests only)
    vex            write an OpenVEX document from simple statements
    sbom-stats     print component counts of a CycloneDX SBOM
    emit           build one event and send it to the control plane
    publish-events send all evidence events for one image (end of sign-and-attest.sh)
    replay         re-send events that were spooled while the control plane was down
    examples       write the sample files in docs/ws4/examples/
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import events, predicates
from .provenance import provenance_from_env
from .refs import parse_image_ref
from .sbom import sbom_stats
from .scan_summary import enrich_scan_summary, mock_scan_summary
from .vex import build_openvex


def _read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(path: str, doc) -> None:
    if path == "-":
        json.dump(doc, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")


def cmd_ref(args) -> int:
    ref = parse_image_ref(args.image)
    if args.registry:
        ref = ref.with_registry(args.registry)
    print(json.dumps({
        "registry": ref.registry, "repository": ref.repository, "digest": ref.digest,
        "digest_hex": ref.digest_hex, "tag": ref.tag, "canonical": ref.canonical, "purl": ref.purl,
    }))
    return 0


def cmd_provenance(args) -> int:
    _write_json(args.out, provenance_from_env())
    return 0


def cmd_scan_summary(args) -> int:
    image = parse_image_ref(args.image)
    vex_doc = _read_json(args.vex) if args.vex else None
    doc = enrich_scan_summary(_read_json(args.input), image, vex_doc)
    _write_json(args.out, doc)
    if doc["vex"]["unjustified_critical"]:
        print(f"[ws4-evidence] WARNING: {doc['vex']['unjustified_critical']} critical finding(s) without a VEX "
              "justification: the admission policy will refuse this image.", file=sys.stderr)
    return 0


def cmd_mock_scan(args) -> int:
    counts = json.loads(args.counts) if args.counts else None
    _write_json(args.out, mock_scan_summary(args.run_id, counts, args.critical_cve))
    return 0


def cmd_vex(args) -> int:
    image = parse_image_ref(args.image)
    statements = _read_json(args.statements)
    if isinstance(statements, dict):
        statements = statements.get("statements", [])
    _write_json(args.out, build_openvex(image, statements))
    return 0


def cmd_sbom_stats(args) -> int:
    print(json.dumps(sbom_stats(_read_json(args.sbom))))
    return 0


def cmd_emit(args) -> int:
    payload = _read_json(args.payload_file) if args.payload_file else json.loads(args.payload or "{}")
    event = events.new_event(args.type, args.producer, args.subject_type, args.subject_id, payload)
    result = events.send_event(event, spool_path=args.spool)
    print(json.dumps({"event_id": event["event_id"], "event_type": args.type, "status": result.status,
                      "http_status": result.http_status}))
    return 0 if result.status in ("accepted", "spooled", "disabled") else 1


def cmd_replay(args) -> int:
    sent, left = events.replay(args.spool)
    print(json.dumps({"sent": sent, "still_spooled": left}))
    return 0 if left == 0 else 1


def cmd_publish_events(args) -> int:
    """Send sbom_published, attestation_published (one per type) and artifact_signed,
    and write evidence-summary.json. Used at the end of sign-and-attest.sh."""
    from . import payloads

    image = parse_image_ref(args.image)
    out_dir = args.out_dir
    spool = os.path.join(out_dir, "events.spool.jsonl")
    sent = []

    def send(event_type, payload):
        event = events.new_event(event_type, "ws4-evidence", "artifact", image.digest, payload)
        result = events.send_event(event, spool_path=spool)
        sent.append({"event_type": event_type, "event_id": event["event_id"], "status": result.status})

    stats = sbom_stats(_read_json(os.path.join(out_dir, "sbom.cdx.json")))
    send("sbom_published", payloads.sbom_published(image, stats, os.path.join(out_dir, "sbom.cdx.json")))
    for item in args.attested:  # "type=file"
        ptype, _, path = item.partition("=")
        send("attestation_published", payloads.attestation_published(image, ptype, path, args.signer))
    send("artifact_signed", payloads.artifact_signed(image, args.signer, args.key_fingerprint, args.tlog or None))

    summary = {
        "image": image.canonical,
        "digest": image.digest,
        "signer_identity": args.signer,
        "key_fingerprint": args.key_fingerprint,
        "transparency_log": args.tlog or None,
        "attestations": [dict(zip(("type", "file"), a.split("=", 1))) for a in args.attested],
        "sbom": stats,
        "events": sent,
        "self_verified": True,
        "created_at": events.utc_now(),
    }
    _write_json(os.path.join(out_dir, "evidence-summary.json"), summary)
    print(json.dumps({"events": sent}))
    return 0


def cmd_examples(args) -> int:
    from .examples import write_examples

    for path in write_examples(args.out):
        print(path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="trustline_evidence", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ref", help="check an image reference")
    p.add_argument("image")
    p.add_argument("--registry", help="replace the registry host (e.g. registry:5000)")
    p.set_defaults(func=cmd_ref)

    p = sub.add_parser("provenance", help="write SLSA provenance v1 predicate from CI variables")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_provenance)

    p = sub.add_parser("scan-summary", help="check and enrich WS3's scan summary")
    p.add_argument("--image", required=True)
    p.add_argument("--in", dest="input", required=True)
    p.add_argument("--vex")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_scan_summary)

    p = sub.add_parser("mock-scan", help="write a mock scan summary (tests only)")
    p.add_argument("--out", required=True)
    p.add_argument("--run-id", default="local-mock-run")
    p.add_argument("--counts", help='JSON, e.g. {"critical": 1, "high": 2}')
    p.add_argument("--critical-cve", action="append", default=[])
    p.set_defaults(func=cmd_mock_scan)

    p = sub.add_parser("vex", help="write an OpenVEX document")
    p.add_argument("--image", required=True)
    p.add_argument("--statements", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_vex)

    p = sub.add_parser("sbom-stats", help="count SBOM components")
    p.add_argument("--sbom", required=True)
    p.set_defaults(func=cmd_sbom_stats)

    p = sub.add_parser("emit", help="send one event to the control plane")
    p.add_argument("--type", required=True, choices=sorted(events.EVENT_TYPES))
    p.add_argument("--producer", default="ws4-evidence")
    p.add_argument("--subject-type", default="artifact", choices=sorted(events.SUBJECT_TYPES))
    p.add_argument("--subject-id", required=True)
    p.add_argument("--payload")
    p.add_argument("--payload-file")
    p.add_argument("--spool", help="file to keep the event in if the control plane is down")
    p.set_defaults(func=cmd_emit)

    p = sub.add_parser("replay", help="re-send spooled events")
    p.add_argument("--spool", required=True)
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("publish-events", help="send the WS4 evidence events for one image")
    p.add_argument("--image", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--signer", required=True)
    p.add_argument("--key-fingerprint")
    p.add_argument("--tlog", default="")
    p.add_argument("--attested", action="append", default=[], help="predicateType=file (repeat)")
    p.set_defaults(func=cmd_publish_events)

    p = sub.add_parser("predicate-types", help="print the predicate type URIs")
    p.set_defaults(func=lambda a: print(json.dumps(predicates.ALL, indent=2)) or 0)

    p = sub.add_parser("examples", help="write sample files for other workstreams")
    p.add_argument("--out", default="docs/ws4/examples")
    p.set_defaults(func=cmd_examples)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"[ws4-evidence] ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
