"""TrustLine WS4 evidence helpers.

Small helpers used by evidence/sign-and-attest.sh and by the other WS4
services. They use only the Python standard library, so they run in any CI
runner that has Python 3.11 without installing anything.

  refs.py          parse image references (registry:5000/vulnmart/api@sha256:...)
  predicates.py    the attestation "predicate types" (one place, used everywhere)
  provenance.py    build a SLSA provenance v1 predicate (who built what, how)
  scan_summary.py  check the scan summary from WS3 and add the VEX result
  vex.py           build an OpenVEX document ("this CVE does not affect us, because...")
  sbom.py          read a CycloneDX SBOM and count its components
  events.py        build and send events in the common format (guide 5.5 and 5.6)
"""

__version__ = "0.1.0"
