# Authenticated Quorum-Based AI Governance with Cryptographic Provenance

**Verifiable Endorsements and Witnessed Audit Records — Research Artifact v3.0.0**

This repository accompanies the research of Samaa Elnagar, Olusola Olabanjo, and Efosa Idemudia. The revised prototype combines role-based authenticated approval policies, portable governance credentials, exact submitted-artifact and evidence binding, and a separately keyed witness for a coordinator-local audit log.

The reviewer services are simulated policy judges with distinct signing identities. The prototype records outcomes of configured authorization rules; it does not implement replicated Byzantine consensus or determine legal compliance. The original application and its historical research results are preserved separately from the revised implementation.

## Getting started

- **[Revised artifact overview and quick start](REVIEWER_START_HERE.md)** — start here for the current implementation.
- [Implementation, trust model, policy rules and reproduction guide](docs/REVIEWER_REVISION.md)
- [Docker Desktop validation evidence and reproduction](DOCKER_EVIDENCE_README.md)
- [Release manifest and SHA-256 file checksums](results/reviewer_revision/revision_manifest.json)
- [Archived result tables and figures](results/reviewer_revision/publication/)
- [Historical implementation and experimental documentation](ARTIFACT_README.md)

## Evaluation at a glance

The repeated Linux-process benchmark campaign comprises 27 configurations, five repetitions per configuration, and 100 requests per trial. The separate Docker Desktop evaluation uses six native ARM64 containers. Their measurements are reported independently rather than pooled.

| Evaluation | Recorded result |
|---|---:|
| Repeated benchmark trials | 135 |
| Benchmark requests | 13,500 |
| Independently verified credential/block pairs | 11,809 |
| Verified benchmark witness checkpoints | 120 |
| Predefined adversarial checks matching expected outcomes | 53 |
| Trained synthetic-model policy scenarios | 12 |
| Revised unit tests | 23 passed |
| Native Docker Desktop validation checks | 52 passed |
| Docker validation credential/block pairs | 25 verified |
| Docker validation individual endorsement signatures | 99 verified |
| Docker validation witness checkpoints | 3 verified |

Of the 11,809 benchmark commitments, 1,500 are from the matched issuer-only baseline and 10,309 are from multi-reviewer configurations. The 53 adversarial outcomes include documented limitations; they are not 53 successful attack preventions. Each deployment used one physical host, with simulated policies and synthetic evidence.

## Verify the released artifact

Use Python 3.12 and the pinned dependencies. From the repository root:

```sh
python3 -m venv .review-venv
source .review-venv/bin/activate
python -m pip install -r requirements-reviewer.txt
python -m unittest discover -s tests -p 'test_reviewer_revision.py' -v
python -m reviewer_revision.manifest
```

Follow the reproduction guide for offline credential/witness verification, full benchmark audits, fresh measurements, and isolated Docker deployment. Never overwrite the archived results with a new run or publish private keys, replay stores, or `.review-runtime`.

## Cite and license

Use the versioned [v3.0.0 release](https://github.com/olabanjoolusola/ai-governance-bft/releases/tag/v3.0.0) and the metadata in [CITATION.cff](CITATION.cff) when citing the revised software and data. The software is distributed under the [MIT License](LICENSE).
