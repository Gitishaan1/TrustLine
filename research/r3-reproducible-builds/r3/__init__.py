"""R3 - reproducible builds and multi-builder consensus (WS4 Tier 2 research).

  oci.py        read / write OCI image layouts (what `docker buildx --output type=oci` produces)
  compare.py    compare two builds of the same commit and compute a reproducibility score
  tamper.py     simulate a rogue builder that slips one extra file into the image
  consensus.py  decide whether independent builders agree, and build the consensus attestation
Standard library only.
"""
