# How WS4 works (in simple words)

Think of a shipping port.

**1. The paperwork (`evidence/sign-and-attest.sh`).** When WS3's pipeline has built an image, it calls our script with the image's fingerprint (its *digest*, `sha256:...`). Changing even one byte of the image changes the fingerprint. The script writes four papers about exactly that fingerprint:
- an **ingredient list** (SBOM): every library inside the image, made by Syft;
- a **receipt** (SLSA provenance): which builder made it, from which commit, with which workflow;
- a **scan report**: how many problems the scanners found, and how many critical ones are excused by a written reason (VEX);
- the **excuse letters** themselves (OpenVEX), if there are any.

It then **signs** the image and each paper with the lab's private key (cosign) and stores the signatures next to the image in the registry. Finally it tells the control plane what it did (`sbom_published`, `attestation_published`, `artifact_signed` events).

**2. The vault (`registry:5000`).** Images live in our private registry (Zot). In front of it stands our **registry guard**. Once a label (tag) such as `vulnmart/api:9c1e7b3` has been given to an image, it can never be moved to another image. Anyone who tries is refused, and the attempt is reported as a finding.

**3. The doorman (Kyverno in the Kubernetes cluster).** Before any container starts, Kyverno checks five rules. The image must come from our registry. It must be named by fingerprint, not by label. It must carry a valid lab signature. Its papers must be present and correct: right builder, SBOM present, no unexcused critical problems. And it must not be on the **blocklist**. If any rule fails, the container is refused. A small helper (decision-reporter) tells the control plane about every allow and every deny.

**4. The emergency stop (`block-digest.sh`).** If something is found to be poisoned, WS6's kill switch puts its fingerprint on the blocklist. From then on the doorman refuses it everywhere. With `--evict`, copies that are already running are removed as well.

**5. One button (`make up`).** WS4 also builds the lab: two Docker networks (a normal one, and an isolated one for attacks with no internet), the cluster, keys, and a Makefile that starts all six workstreams in the right order.

**Research (R3).** One builder could be secretly hacked. So for important releases, two *independent* builders rebuild the same code. If they get the same fingerprint, both sign. If one builder slipped something in, the fingerprints differ, the honest builder refuses to sign, and the doorman refuses the image.
