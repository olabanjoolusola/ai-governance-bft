# Authenticated quorum-based AI governance - revised research artifact

This is the revised implementation and experimental evidence accompanying **Authenticated Quorum-Based AI Governance with Cryptographic Provenance: Verifiable Endorsements and Witnessed Audit Records** by Samaa Elnagar, Olusola Olabanjo and Efosa Idemudia.

The revision is additive. The historical coordinator, validators, Docker Compose application, ledger and experimental files remain available. All new application code is under `reviewer_revision/`. The new experiment outputs are under `results/reviewer_revision/`. The prototype is a coordinator-based authorization system with authenticated reviewer endorsements and a separately keyed checkpoint witness; it does not implement replicated Byzantine consensus or determine legal compliance.

## Start here

- [Implementation, policy rules, trust model and reproduction guide](docs/REVIEWER_REVISION.md)
- [Docker Desktop validation and public-evidence audit](DOCKER_EVIDENCE_README.md)
- [Release manifest](results/reviewer_revision/revision_manifest.json)
- [Repeated benchmark summary](results/reviewer_revision/final_artifact_audit.json)
- [Docker validation summary](results/reviewer_revision/docker_validation/docker_validation_summary.json)
- [Publication figures](results/reviewer_revision/publication/figures/) and [generated tables](results/reviewer_revision/publication/sections/)

## Verify the artifact

Use Python 3.12. Install the pinned core requirements in an isolated environment:

```sh
python3 -m venv .review-venv
source .review-venv/bin/activate
python -m pip install -r requirements-reviewer.txt
python -m unittest discover -s tests -p 'test_reviewer_revision.py' -v
python -m reviewer_revision.manifest
```

The manifest records the complete publication scope, file sizes and SHA-256 checksums. The public evidence does not require access to any private signing key. Verify its checksums before running new experiments, and use a separate output directory for each repetition. The historical 3,645-block ledger and benchmark data are not pooled with the new campaign.

## Recorded evaluation

The repeated Linux process campaign comprises 27 configurations, five repetitions each and 100 requests per trial: 13,500 submissions, 11,809 committed credential/block pairs (1,500 issuer-only and 10,309 multi-reviewer approvals), 1,691 pending decisions and 120 verified signed checkpoints. All 53 predefined adversarial outcomes matched their expected results, including documented attacks outside the protection boundary. The 12 trained-model scenarios demonstrate how different authorization rules handle the same submitted evidence.

The separate Apple Silicon Docker Desktop validation uses six containers and passed 52 functional checks and 23 revised unit tests. The preserved public archive contains 25 verified credential/block pairs, 99 individual reviewer signatures and three verified witness checkpoints. Its 20-request concurrency smoke test is not a repeated performance benchmark. Neither deployment demonstrates geographic or administrative independence.

## Recreate the published result tables and figures

After installing `requirements-reviewer-analysis.txt`, use:

```sh
python experiments/reviewer_publication/generate_tables.py results/reviewer_revision
python experiments/reviewer_publication/generate_figures.py results/reviewer_revision
```

These scripts write new table/figure files beside the scripts in `experiments/reviewer_publication/`; the archive of original publication figures and tables under `results/reviewer_revision/publication/` remains unchanged. Numeric tables derive from the preserved aggregate data; regenerated graphics may differ in metadata or fonts. Use the supplied files for exact archival comparison.

Do not commit private signing keys, replay databases, `.review-runtime/`, local validation output, access tokens, or unpublished manuscript correspondence. The default research services are a controlled synthetic test deployment, not a production service.
