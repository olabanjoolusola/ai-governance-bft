# Revised implementation and experimental reproduction

## Status and reproducibility

This is the revised research implementation accompanying *Authenticated Quorum-Based AI Governance with Cryptographic Provenance: Verifiable Endorsements and Witnessed Audit Records*. The revision is additive: it does not replace the legacy coordinator, validators, shared cryptography, or historical ledger. The revised module and its pinned requirements support separate reproduction of the implementation and measurements. Begin with [the artifact overview](../REVIEWER_START_HERE.md).

The repeated statistical evaluation uses separate Python processes on one Linux host. A separate six-container Apple Silicon Docker Desktop deployment passed 52 functional checks and the 23 revised unit tests. The exact standalone validation kit and the preserved public evidence accompany this release; see [the Docker evidence guide](../DOCKER_EVIDENCE_README.md). No real authorities, independent organization administrators, geographic deployment, human compliance reviewers, or production security are claimed.

The historical series comprises 624 pre-credential approval blocks followed by 3,021 credential-linked approvals in the previously reported 3,645-block ledger. These earlier-version results are distinct from the new 13,500-request campaign. The historical 426/500 versus 500/500 inconsistency could not be reconciled from the available raw records; the revised evaluation reports new auditable counts rather than speculating about its cause. The original data directories are outside the scope of the additive release.

## What was implemented

- Full signed validator payloads and their SHA-256 hashes in the credential. Every vote binds the ledger ID, request ID, record digest, submitted model-byte digest, policy ID/version/hash, validator identity and scope, and explicit rule outcomes. The relying party recomputes hashes and Ed25519 signatures against an independently supplied public trust bundle. Passing the issuer's signature alone is insufficient for a multi-reviewer credential.
- Canonicalization deliberately accepts the integer-only JSON subset needed by the protocol: strict UTF-8, UTF-16 property sorting, safe integers, booleans, strings, arrays, and objects. It rejects floating-point numbers, duplicate parsed properties and lone surrogates. Issuer proofs reproduce the normative cryptographic construction of `eddsa-jcs-2022` in W3C Data Integrity EdDSA §3.3 and its published appendix B.3 vector. A second verification implementation in Node.js passed the genuine fixture and rejected the coordinator-forged one. This is restricted protocol/cryptographic interoperability evidence, not a complete W3C conformance or external wallet evaluation. The custom application JSON-LD context uses JSON-typed extension terms.
- A coordinator-local SQLite transaction writes the approval and its credential together, with persistent replay reservation. Pending or rejected decisions remain in request status, not in the approval ledger. A pending request is a terminal result for a single submission; review/retry requires a new request ID. The system has no PBFT phases, replicated ordering, view changes or agreement among validators.
- A separately keyed checkpoint witness checks the full hash chain, authenticates all newly anchored credential links and endorsements, and persists the height and head hash. The verifier checks a separately obtained signed checkpoint and inclusion in its committed prefix. Recomputing the entire local SHA-256 chain is trivial; an independently retained checkpoint detects changes to its covered prefix, including truncation and divergent reanchoring. A checkpoint is explicitly created after each benchmark run, outside timed submission latency. Suffixes not yet anchored can be rewritten and coordinator censorship is possible. The witness does not validate legal claims, and the first checkpoint is only as trustworthy as the evidence supplied before it is anchored. Checkpoints are not replicated consensus or a general transparency log.
- Submitted artifact and evidence bytes are rehashed by the coordinator and reviewers. The offline verifier optionally rehashes an independently presented model file and/or recomputes rules from the original submission. A malicious applicant can still create a new self-consistent but misleading submission. The prototype does not verify that a deployed runtime executes those exact bytes, the source of applicant evidence, or legal compliance of an actual model.
- Three multi-reviewer profiles distinguish the quorum semantics: equal 3 of 4; 3 of 4 with federal and state review mandatory; all four mandatory (4 of 4). A separate issuer-only experimental baseline applies all the same synthetic checks locally, signs once, and uses the same canonicalization, HTTP interface, replay, credential and SQLite implementation. It has no validator endorsements. The full role-specific policy experiments are documented below; the all-required profile is a scenario/control, not a fourth throughput benchmark.
- Local trust-snapshot revocation checks reject revoked credential IDs and validator, issuer or witness keys. The snapshots must be authenticated and fresh through a trusted out-of-band process. A did:key identifies one public key; replacement creates a new DID/trust configuration. This prototype preserves historical verification under archived snapshots but has no network revocation service, W3C Bitstring Status List, signed trust-history distribution, or automatic online key rotation. The coordinator holds a single issuer key. Multiple visible signatures preserve review attribution; they are not a threshold signature produced from key shares.

### Decision rule

Let `A` denote distinct authenticated approving reviewers, `R` the distinct authentic rejecting reviewers, `V` the configured four roles, and `M` the mandatory subset. A policy approves when `|A| >= q` and `M` is a subset of `A`. If `M` intersects `R`, or `|V|-|R| < q`, the request is rejected; otherwise the request is pending. Duplicate votes never add weight; an exposed equivocator's conflicting votes are excluded. Three of four is 75%, not two thirds. The design employs endorsement policies rather than a Byzantine replica safety theorem.

## Rule definitions and traceability

All policies use `AI-GOV-DEMO`, version `2026.2`, and a pinned policy digest. Roles are simulated, and regulatory names only motivate documentation categories. These are author-defined illustrative checks, not statutory obligations or prescribed numerical standards. Checks of the supplied Boolean flags and numeric values are automated; human evaluation is not part of the measured prototype.

| Role and rule | Implemented predicate | Illustrative mapping |
|---|---|---|
| Common C1 | Declared risk label is not `prohibited` | NIST AI RMF MAP/MANAGE; EU AI Act risk classification, with no automatic Article 5 determination |
| Common C2 | Model card documents intended use | NIST MAP; EU AI Act Arts. 11 and 13 |
| Federal F1, F2 | Submitted legal-basis and risk-management documentation flags are true | NIST GOVERN/MAP; EU AI Act Art. 9 documentation motivation |
| State S1, S2 | Data provenance and privacy-review documentation flags are true | NIST GOVERN/MAP; EU AI Act Art. 10 data-governance motivation |
| Industry I1, I2 | Reported accuracy >= 0.85 and robustness documentation flag is true | NIST MEASURE; EU AI Act Art. 15 |
| Responsible AI R1, R2 | Reported demographic parity gap <= 0.10 and oversight documentation flag is true | NIST MEASURE/GOVERN; EU AI Act Arts. 10 and 14 |

Sources: [NIST AI RMF 1.0](https://doi.org/10.6028/NIST.AI.100-1), [Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj), [W3C VC Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/), [W3C Data Integrity EdDSA](https://www.w3.org/TR/vc-di-eddsa/), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html).

### Threat and trust model

| Capability | Tested defense or remaining assumption |
|---|---|
| Modify model record, artifact or evidence bytes without updating the digest | Recomputed digest mismatch prevents voting/commitment |
| Modify an applicant's assertions and submit fresh consistent digests | Can pass; cryptography gives integrity, not factual truth |
| Forge or reuse a vote for a different request, ledger or policy | Offline verification checks full binding and pinned keys |
| Duplicate an endorsement or lower the embedded threshold | Rejected against distinct identities and externally pinned policy |
| Coordinator private key compromised | Can sign arbitrary issuer proofs, withhold votes, refuse service, rewrite unanchored history; cannot alone fabricate authentic validator endorsements or witness signature |
| Conflicting signed transcripts from a validator | Detectable when both transcripts are available; honest validator persists its first vote and refuses a new binding for that request |
| Colluding validator keys | Fewer than three cannot approve a uniformly rejecting case; three including required roles can approve false rule claims; offline signature verification cannot establish factual truth |
| Rehash/rollback/fork local ledger | Unanchored hash chain can pass; previously retained authentic witness checkpoint detects alterations to covered history |
| Witness key compromised or stale checkpoint used | Trust guarantee fails or covers only the old prefix; assume independently protected fresh checkpoint and trusted public pins |
| Administrator/root compromise on this single host | Can potentially access all runtime files, keys and databases; genuine administrative separation untested |
| Malicious service transport, DoS or network unavailability | Signature/binding checks; availability governed by thresholds. No TLS/mTLS, authentication of applicants, public-service hardening, sustained partition recovery, or coordinator failover in this research deployment |

An authenticated mandatory-role approval cannot be replaced by a different role, but a rejection by an optional role does not prevent approval when the selected threshold is reached. For non-substitutable regulatory and technical requirements use the all-required profile or a formally authorized policy with other explicit conditions. The current profile selection is experimental; it is not a recommendation for an actual jurisdiction.

## Reproduce the implementation and measurements

Run from the root of the branch that contains the revision additions. Use Python 3.12. The core dependencies are pinned to the measured versions in `requirements-reviewer.txt`; the model demonstration and plots use `requirements-reviewer-analysis.txt`.

```sh
python3 -m venv .review-venv
source .review-venv/bin/activate
python -m pip install -r requirements-reviewer-analysis.txt
python -m unittest discover -s tests -p 'test_reviewer_revision.py' -v
python -m reviewer_revision.manifest
python -m reviewer_revision.adversarial --output results/reviewer_new/adversarial
python -m reviewer_revision.model_case --output results/reviewer_new/model_case
python -m reviewer_revision.benchmark --output results/reviewer_new/benchmarks --requests 100 --repetitions 5
python -m reviewer_revision.plot_results --benchmarks results/reviewer_new/benchmarks --output results/reviewer_new/figures
python -m reviewer_revision.audit_results --benchmarks results/reviewer_new/benchmarks --output results/reviewer_new/audit.json
```

Use a fresh output directory each time. The harness provisions distinct laboratory keys, uses ephemeral loopback ports, starts four reviewer services, a delay proxy, a coordinator and a separate witness as needed, and cleans up all temporary keys/databases. `--families matched-baseline network-fault` or smaller `--requests`/`--repetitions` are available for quick checks; do not use those as the full statistical campaign. No legacy `data/` files are written by the revision.

The offline verifier needs public trust, local policy and optionally the original request and ledger checkpoint. Example using saved public artifacts:

```sh
RESULTS=results/reviewer_revision/adversarial
python -m reviewer_revision.verify \
  --trust "$RESULTS/public_trust.json" --policy "$RESULTS/policy.json" \
  --credential "$RESULTS/positive_credential.json" \
  --request "$RESULTS/positive_request.json" \
  --ledger "$RESULTS/ledger.json" --checkpoint "$RESULTS/witness_checkpoint.json"
node reviewer_revision/verify_crypto.mjs \
  "$RESULTS/positive_credential.json" "$RESULTS/public_trust.json" "$RESULTS/policy.json"
```

### Isolated Docker instructions

```sh
python -m reviewer_revision.bootstrap --root .review-runtime
docker compose -f docker-compose.reviewer.yml config
docker compose -f docker-compose.reviewer.yml up -d --build
docker compose -f docker-compose.reviewer.yml ps
python -m reviewer_revision.demo --output results/reviewer_docker_smoke
docker compose -f docker-compose.reviewer.yml down
```

The new Compose project exposes coordinator and witness on loopback ports 8180 and 8181. It uses four distinct reviewer runtime directories and disjoint issuer/witness mounts. Only the public trust directory is shared read-only. It does not mount the older ledger or reuse archived validator keys. Keep `.review-runtime` private; never publish its contents or replace trust keys silently. The checked-in results contain public keys and signed synthetic evidence only. A receiving organization must obtain its own trusted copy of the public pins and latest witness checkpoint through a separate channel. Switching policy/issuer for a persisted database needs a new ledger namespace or a designed migration, which is beyond this experiment.

### Experimental design, observed results and boundaries

- 27 repeated configurations; five trials per configuration; 100 submissions per trial, 13,500 requests total. Closed-loop concurrent clients; direct baseline concurrency 1, 10, 20, network concurrency 1, 5, 10, 20. All trials start with a fresh coordinator and witness database; four reviewer processes use distinct keys/stores; each trial receives a new ledger ID. Scenario order is shuffled using seed 20261211. The restart needed after the 99/100 run retains the earlier trials and keys in their public records. There is no warmup and connection establishment is included. The application-level proxy delays all responses by a uniform jitter around the selected nominal value after forwarding the request, and optionally supplies deterministic seeded 503 loss. It is not a physical WAN or a TCP packet-loss simulator.
- Audited trial results: 11,809 committed credentials/blocks; 1,691 pending requests; 0 rejected requests in this all-valid synthetic load workload. Expected refusal and collusion tested separately. The 27 configurations include six fault/availability configurations; zero-commit cases have zero *committed* throughput regardless of completed HTTP requests. Use the raw CSV and the aggregate JSON/CSV, which distinguish attempted requests per second and committed requests per second.
- Direct, one client: issuer-only baseline about 198.69 commits/s and 4.70 ms; equal 3-of-4 68.33 commits/s and 14.06 ms; mandatory roles 66.39 commits/s and 14.47 ms. Their matched architecture deliberately isolates the cost of independent reviews and signed evidence relative to the issuer-only workflow. It is not a benchmark of Fabric or another deployed external platform.
- The delayed international profile achieves 3.84 commits/s with one client and 30.48 with ten clients, at mean latencies 259.69 and 314.59 ms respectively. Twenty clients attain 28.65 commits/s and 657.38 ms mean latency. The national profile at 20 clients has 499/500 commitments; an authentic mandatory endorsement was missing for one pending request, with detailed per-validator cause unavailable in that first campaign row. Preserve the observation; do not impute the cause, round it to 500, or exclude it. The raw record and original stopped-trial summary are retained.
- Equal threshold availability: 500/500 with all four available, 500/500 with federal process stopped, 0/500 with two stopped. Mandatory profile: 500/500 with an optional response route unavailable, 0/500 with a mandatory route unavailable, 0/500 with two optional routes unavailable. Delayed profile plus 20% independent reviewer-response loss yielded 310/500 commitments (62%). Assuming otherwise perfect responses and independent availability `p=0.8`, mandatory-role success is `p^2[1-(1-p)^2]=0.6144` (61.44%); the empirical estimate is a descriptive comparison, not validation of every possible network model.
- All 1,500 separate offline verifier operations (five batches of 100 per mode) returned valid under their corresponding pinned policy. Issuer-only: 857.91 verifications/s, 1.166 ms mean latency. Equal-quorum: 325.79/s, 3.087 ms. Mandatory-quorum: 333.30/s, 3.022 ms. This timed verification includes signatures and all vote hashes and authorization bindings, but excludes optional artifact files, complete evidence documents and ledger membership proofs. Issuance benchmark audits include those stronger offline checks and a signed witness checkpoint after each trial.
- Unit tests include the original five, W3C cryptographic vector, issuer/key/policy/adversarial and persistence cases. The separate adversarial campaign checks 53 outcomes, including intentional failures of the old assumptions (rehashing, self-asserted metadata, collusion). Node's independent crypto check passes the genuine fixture and rejects a forged one. No claim that all attacks are prevented.
- Scenario-based design-science assessment trains a synthetic logistic-regression model on 3,000 records and measures its frozen integer-quantized artifact on a held-out 1,000 records. Accuracy is 95.3%, with absolute synthetic group selection-rate disparity 0.021236. Reversing all coefficient signs changes accuracy to 4.7% without changing the absolute disparity. The industry reviewer rejects the poor model. The equal and two-mandatory-role policies nevertheless approve using other roles; the all-required profile rejects it. Incorrect substituted model bytes are rejected for all profiles. This provides an explicit user-task demonstration for submitters, reviewers and auditors, not an expert survey or production model-quality validation.

Run-level means, sample standard deviations, and 95% Student-t intervals (five independent trials per configuration, four degrees of freedom) are saved for throughput, mean latency and P95 (each run's interpolated P95 then averaged). Five runs do not establish production-scale external validity. Do not compare absolute measurements on this Linux host to earlier Apple Silicon Docker values as if they were the same experimental condition. Store the actual host/software, request bytes and timeout settings with the data. A byte-level ledger digest belongs in the manifest rather than the article body.

## Related-system positioning (qualitative)

| Approach | Primary protection | Difference from the revision |
|---|---|---|
| Hyperledger Fabric | Signed endorsement policy plus ordering and replicated permissioned state | Similar N-of-M role policy; the present system lacks ordering and distributed state. No head-to-head performance claim. |
| Certificate Transparency / Sigstore Rekor | Independently auditable Merkle-backed transparency evidence | Witnessed linear prefix protects an anchored governance history, without Merkle inclusion/consistency proofs, public logging or gossip. |
| in-toto / SLSA | Artifact-bound supply-chain step/build attestations | Complementary; the present application records review-role claims and its own evidence digests, not an end-to-end build chain. |
| OpenSSF Model Signing | Signed model artifact manifests and verification | Model bytes are bound to governance endorsements here; a standardized multi-file signing bundle and deployment enforcement are future integrations. |
| C2PA | Media/content provenance and signed manifests | Complementary content-level attestations; this artifact is about AI-model review, not authenticity of generated media. |
| FROST or other threshold signatures | Collective signing under a group public key | Separate review signatures remain inspectable for attribution here; no distributed key generation or threshold signing ceremony is implemented. |
| Proposed revision | Externally verifiable review endorsements and a witnessed coordinator-local log | Application-specific governance semantics and portable audit evidence; no claim of new consensus or cryptographic primitive. |

Selected primary literature and technical sources:

- Androulaki et al., *Hyperledger Fabric: A Distributed Operating System for Permissioned Blockchains*, EuroSys 2018, [doi:10.1145/3190508.3190538](https://doi.org/10.1145/3190508.3190538); [Fabric endorsement documentation](https://hyperledger-fabric.readthedocs.io/en/latest/gateway.html).
- Torres-Arias et al., *in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes*, USENIX Security 2019, [publisher page](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias); [SLSA provenance specification](https://slsa.dev/spec/v1.1/provenance).
- Newman, Meyers, and Torres-Arias, *Sigstore: Software Signing for Everybody*, ACM CCS 2022, [doi:10.1145/3548606.3560596](https://doi.org/10.1145/3548606.3560596); [Rekor documentation](https://docs.sigstore.dev/logging/overview/).
- Laurie et al., *Certificate Transparency Version 2.0*, RFC 9162, [technical specification](https://www.rfc-editor.org/rfc/rfc9162.html).
- [OpenSSF Model Signing](https://openssf.org/projects/model-signing/); [C2PA technical specifications](https://c2pa.org/specifications/).
- *The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures*, RFC 9591, [technical specification](https://www.rfc-editor.org/rfc/rfc9591.html).
- Hevner et al., *Design Science in Information Systems Research*, MIS Quarterly 28(1), 2004, [publisher page](https://aisel.aisnet.org/misq/vol28/iss1/6/).

## Verify the archived evaluation and reproduce figures

The measured public evidence under `results/reviewer_revision/` is preserved separately from new runs. To recheck all archived committed credentials, checkpoint signatures and ledger links, run:

```sh
python -m reviewer_revision.manifest
python -m reviewer_revision.audit_results --benchmarks results/reviewer_revision/benchmarks --output results/reviewer_new/archived_audit.json
```

The audit reconstructs deterministic synthetic requests and checks all saved artifacts using the corresponding public pins and policy. It does not need private keys. Its elapsed time varies by execution environment. The paper's final figures and generated numeric tables are archived under `results/reviewer_revision/publication/`; the publication rendering scripts are under `experiments/reviewer_publication/`. The earlier plot versions in `results/reviewer_revision/figures/` remain as historical experiment outputs.

Do not infer full Byzantine consensus, immutable decentralized control, production scalability, legal compliance, or economic superiority over external blockchains from these measurements. The measured one-host environments, synthetic policy predicates and public trust assumptions limit the conclusions.
