# AI Governance BFT Research Artifact

## Overview

This artifact implements and evaluates a permissioned AI-governance decision system comprising four independently identified validator services and one governance coordinator. A governance decision is committed when at least three of the four validators return valid, cryptographically signed approval votes. Version 2.0 additionally issues a W3C Verifiable Credentials Data Model 2.0 governance credential for every committed decision and binds its SHA-256 digest to the hash-linked ledger.

## Architecture

The deployment contains:

- Federal regulator validator
- State regulator validator
- Industry standards validator
- Responsible AI validator
- Governance coordinator
- Toxiproxy network-emulation service

Each validator maintains a distinct persistent Ed25519 private key. The coordinator verifies votes against a read-only registry of pinned validator identities and public keys.

## Consensus Configuration

- Validators: 4
- Assumed fault tolerance: 1 validator
- Commit quorum: 3 approvals
- Decision rule: commit when approvals are greater than or equal to 3

The deployment implements authenticated quorum-based governance decision collection with a \(3\)-of-\(4\) commit rule. It should not be described as a complete implementation of the PBFT three-phase protocol because it does not currently implement PBFT pre-prepare, prepare, commit, view-change, or validator-to-validator message phases.

## Security Controls

The implementation includes:

- Canonical JSON hashing
- SHA-256 model-record integrity checking
- Persistent Ed25519 validator keys
- Ed25519 vote signatures
- Pinned validator identities and public keys
- Validator identity and authority verification
- Persistent request replay protection
- Append-only hash-linked governance ledger
- Independent ledger verification
- W3C Verifiable Credential issuance after quorum
- Ed25519 Data Integrity proofs using `eddsa-jcs-2022`
- Self-contained `did:key` issuer identity
- Credential-to-ledger hash binding
- Independent credential verification
- Detection of validator public-key substitution
- Read-only coordinator trust-registry mount

## Prerequisites

The evaluated environment used:

- Docker Desktop 29.7.2
- Docker Compose 5.4.0
- Apple Silicon `aarch64`
- 10 logical CPUs
- 7.748 GiB allocated Docker memory
- Python 3.12 container base
- Toxiproxy 2.12.0

Exact Python dependency versions are recorded in:

```text
results/container_requirements_frozen.txt
```

## Main Deployment

Start or rebuild the complete deployment with:

```bash
docker compose up -d --build
```

Display container status with:

```bash
docker compose ps
```

Check coordinator health with:

```bash
curl -s http://localhost:8080/health \
  | python3 -m json.tool
```

Check all validator health endpoints with:

```bash
for port in 8001 8002 8003 8004; do
  echo "Testing port $port"
  curl -s "http://localhost:$port/health"
  echo
done
```

The validator endpoints are:

| Validator | Host port | Authority | Policy scope |
|---|---:|---|---|
| Federal | 8001 | Federal Regulator | federal-law |
| State | 8002 | State Regulator | state-law |
| Industry | 8003 | Industry Standards Body | sector-standard |
| Responsible AI | 8004 | Responsible AI Board | fairness-and-ethics |

The coordinator is exposed on host port `8080`.

## Governance Submission

Submit a governance request with:

```bash
curl -s -X POST \
  http://localhost:8080/governance/submit \
  -H "Content-Type: application/json" \
  --data @evidence/governance_request.json \
  | python3 -m json.tool
```

A successful commitment requires at least three valid approval votes. Each accepted vote must:

1. Originate from a configured validator URL.
2. Match the pinned validator identifier.
3. Match the pinned authority.
4. Match the pinned Ed25519 public key.
5. Have a valid cryptographic signature.
6. Refer to the submitted request identifier.
7. Refer to the submitted model-record hash.

## W3C Verifiable Credentials

Each committed response contains a `verifiable_credential` object. The
credential uses the W3C Verifiable Credentials Data Model 2.0 context and
contains the model identity and hashes, policy identity and version, quorum
result, validator evidence, and target ledger height. Individual validator
signatures remain the evidence for the quorum decision; the coordinator's
persistent credential-issuer key signs the resulting governance credential.

Inspect the pinned credential issuer with:

```bash
curl -s http://localhost:8080/credentials/issuer \
  | python3 -m json.tool
```

Retrieve a credential, preserving the colons in its URN, with:

```bash
curl -s \
  "http://localhost:8080/credentials/urn:uuid:CREDENTIAL-UUID" \
  | python3 -m json.tool
```

Verify a credential through the API with:

```bash
python3 - <<'PY'
import json
import urllib.request

decision = json.load(open("results/decision_with_vc.json"))
payload = json.dumps({
    "credential": decision["verifiable_credential"],
    "expected_record_hash": decision["ledger_block"]["record_hash"],
}).encode()
request = urllib.request.Request(
    "http://localhost:8080/credentials/verify",
    data=payload,
    headers={"Content-Type": "application/json"},
)
print(json.dumps(json.load(urllib.request.urlopen(request)), indent=2))
PY
```

Run the credential security tests with:

```bash
docker run --rm ai-governance-bft:latest \
  python -m unittest -v tests.test_credentials
```

The tests cover a valid credential, modified claims, an incorrect issuer,
an incorrect model-record hash, and an incorrect verification key.

## Ledger Verification

Verify the production ledger independently with:

```bash
docker run --rm \
  -v "$(pwd):/workspace" \
  -w /workspace \
  ai-governance-bft:latest \
  python -m shared.verify_ledger \
  data/coordinator/ledger.jsonl \
  --credentials-dir data/coordinator/credentials
```

Final verified production-ledger state:

- Validation result: `true`
- Block count: `624`
- Latest block hash:  
  `8af2a57e37e2f17027197cf9705787dd4b0ecdc0bc96dc7b8fb129bd02c60a89`
- Ledger-file SHA-256:  
  `3a04af00bb4c95c904fb1bb0c4dc7fdcb21fc444901f08a7de0dfc72c0cf53f8`

The verification program checks:

- Sequential block heights
- Previous-hash linkage
- Recalculated block hashes
- Ledger-chain continuity
- Credential-file presence for credential-bearing blocks
- Credential identifiers and ledger-bound credential hashes

The performance values below were collected before the W3C credential layer
was added. They remain baseline results and must not be represented as
measurements of credential issuance. Generate a separate credential-enabled
measurement with:

```bash
python experiments/credential_benchmark.py \
  --request evidence/governance_request.json \
  --requests 20
```

## Functional and Adversarial Tests

The deployment demonstrated the following behaviours:

| Test | Expected outcome | Observed outcome |
|---|---|---|
| Four validators available | Commit with four approvals | Passed |
| One validator unavailable | Commit with three approvals | Passed |
| Two validators unavailable | Do not commit | Passed |
| All validators reject | Do not commit | Passed |
| Tampered model record | Reject before voting | Passed |
| Replayed request identifier | Return HTTP 409 | Passed |
| Tampered ledger copy | Detect hash mismatch | Passed |
| Substituted validator key | Reject substituted vote | Passed |
| Restart with persistent keys | Preserve all four identities | Passed |
| Restart with replay registry | Preserve used request identifiers | Passed |

When a substituted federal-validator public key was presented, the coordinator excluded that vote with the error:

```text
Validator public key does not match the pinned key
```

The three remaining valid approvals still satisfied the configured quorum.

## Principal Distributed Results

| Scenario | Unavailable validators | Commit rate | Throughput (requests/s) | Mean latency (ms) | Median latency (ms) | P95 latency (ms) |
|---|---:|---:|---:|---:|---:|---:|
| All four validators available | 0 | 1.000 | 122.11 | 7.78 | 7.82 | 8.33 |
| One validator unavailable | 1 | 1.000 | 103.61 | 9.24 | 7.92 | 8.75 |
| Two validators unavailable | 2 | 0.000 | 87.25 | 11.05 | 10.16 | 11.92 |

With one validator unavailable:

- Throughput decreased by `15.16%`.
- Mean latency increased by `18.78%`.
- All 100 requests were still committed.

With two validators unavailable:

- No request achieved the three-vote quorum.
- The commit rate was `0.000`.
- The ledger remained unchanged.

These observations are consistent with the configured \(3\)-of-\(4\) quorum rule.

## Concurrent-Load Results

Each concurrency level used 100 requests.

| Concurrency | Commit rate | Throughput (requests/s) | Mean latency (ms) | Median latency (ms) | P95 latency (ms) |
|---:|---:|---:|---:|---:|---:|
| 1 | 1.000 | 119.67 | 8.32 | 8.19 | 9.17 |
| 5 | 1.000 | 134.67 | 36.92 | 36.30 | 46.76 |
| 10 | 1.000 | 128.05 | 77.39 | 77.39 | 90.64 |
| 20 | 1.000 | 126.49 | 155.75 | 153.94 | 204.83 |

The highest observed throughput was `134.67 requests/s` at concurrency 5. Increasing concurrency beyond five did not improve throughput and primarily increased request latency, indicating saturation and queueing in the local deployment.

## Controlled Network Profiles

Network impairment was introduced through Toxiproxy while retaining the same four-validator quorum configuration.

| Scenario | Failed validators | Commit rate | Throughput (requests/s) | Mean latency (ms) | P95 latency (ms) |
|---|---:|---:|---:|---:|---:|
| Proxy baseline | 0 | 1.000 | 125.46 | 7.56 | 8.32 |
| National profile | 0 | 1.000 | 14.77 | 67.25 | 71.99 |
| International profile | 0 | 1.000 | 4.27 | 233.46 | 252.08 |
| International plus one failure | 1 | 1.000 | 4.28 | 232.90 | 254.71 |

Relative to the proxy baseline:

- The national profile reduced throughput by `88.23%` and increased mean latency by `789.28%`.
- The international profile reduced throughput by `96.59%` and increased mean latency by `2987.32%`.
- The international-plus-one-failure profile retained a `1.000` commit rate because three validators remained available.

The national profile applied approximately 25 ms of latency with 5 ms of jitter in each direction. The international profile applied approximately 90 ms of latency with 25 ms of jitter in each direction.

## Toxiproxy Configuration

Toxiproxy provides four validator proxies:

| Proxy | Listen port | Upstream |
|---|---:|---|
| federal-validator-proxy | 9001 | federal-validator:8000 |
| state-validator-proxy | 9002 | state-validator:8000 |
| industry-validator-proxy | 9003 | industry-validator:8000 |
| responsible-ai-validator-proxy | 9004 | responsible-ai-validator:8000 |

The Toxiproxy control API is exposed on host port `8474`. The isolated chaos-test coordinator is exposed on host port `8082`.

Inspect all proxies with:

```bash
curl -s http://localhost:8474/proxies \
  | python3 -m json.tool
```

## Publication Figures

The following publication figures are provided in both PNG and PDF formats:

```text
results/figures/distributed_fault_tolerance.png
results/figures/distributed_fault_tolerance.pdf
results/figures/concurrent_load_scaling.png
results/figures/concurrent_load_scaling.pdf
results/figures/controlled_network_profiles.png
results/figures/controlled_network_profiles.pdf
```

These figures report:

1. Commit behaviour and performance under validator unavailability.
2. Throughput and latency under increasing client concurrency.
3. Performance under controlled national and international network profiles.

## Evidence Locations

- Raw and summarized measurements: `results/`
- Publication figures: `results/figures/`
- Experiment programs: `experiments/`
- Validator implementation: `validator/`
- Coordinator implementation: `coordinator/`
- Shared models, cryptography, replay, and ledger verification: `shared/`
- Validator policy configuration: `policies/`
- Trust configuration: `config/`
- Example governance evidence: `evidence/`
- Production ledger: `data/coordinator/ledger.jsonl`
- Reproducibility manifest: `results/reproducibility_manifest.json`
- Frozen container dependencies: `results/container_requirements_frozen.txt`
- Final ledger verification: `results/final_ledger_verification.json`
- Final ledger checksum: `results/final_ledger_file_sha256.txt`

## Reproducibility Records

Reproducibility-manifest SHA-256:

```text
db72e5b7c91359a36c2880016d946e737f93eec26099a240a60eccf4cc3c1ead
```

Frozen-dependency-file SHA-256:

```text
4efd367125e68a9dd71f1d63b8c1d1b361fb32944b2c690a6e48f25a91769310
```

Production-ledger-file SHA-256:

```text
3a04af00bb4c95c904fb1bb0c4dc7fdcb21fc444901f08a7de0dfc72c0cf53f8
```

## Reproducibility Manifest

Regenerate the manifest with:

```bash
python3 experiments/create_reproducibility_manifest.py
```

Validate its JSON syntax with:

```bash
python3 -m json.tool \
  results/reproducibility_manifest.json \
  > /dev/null \
  && echo "MANIFEST JSON: VALID"
```

Calculate its checksum with:

```bash
shasum -a 256 \
  results/reproducibility_manifest.json
```

The manifest records:

- Host and container environment
- Docker and Docker Compose versions
- Container image identities
- Exact container dependency versions
- Source-file checksums
- Experiment-file checksums
- Figure-file checksums
- Trust-registry checksum
- Ledger block count and checksum

## Data Interpretation

The reported throughput values measure completed governance submissions per second from the benchmark client. Latency values measure end-to-end client-observed submission time, including concurrent validator requests, signature verification, quorum evaluation, and ledger processing.

A `committed: false` response is a completed governance request but not a ledger commitment. Consequently, throughput under the two-validator-failure scenario represents processed requests rather than successful ledger commitments. Commit rate must therefore be interpreted together with throughput.

## W3C Verifiable Governance Credentials

The coordinator issues a W3C Verifiable Credential only after a
governance request obtains the required three-of-four approval
quorum. Each credential uses a persistent `did:key` issuer identity
and an Ed25519 `eddsa-jcs-2022` Data Integrity proof. The credential
records the governed model, policy version, quorum requirement,
decision, and signed validator evidence.

The corresponding ledger block stores the credential identifier,
credential hash, and issuer. This creates a bidirectional integrity
relationship between the hash-linked governance ledger and the
portable credential artifact.

Credential verification rejects modified claims, incorrect issuers,
wrong signing keys, incorrect model hashes, and invalid proofs. The
issuer identity and public key persist across coordinator restarts.

### W3C Credential Evaluation

Five credential security unit tests passed. These tests covered a
valid credential, credential tampering, incorrect issuer identity,
incorrect model hash, and signing with an untrusted key.

A 500-request verification benchmark produced a valid rate of 1.000.
Mean verification throughput was 2,056.78 verifications per second.
Mean, median, and P95 verification latencies were 0.487 ms, 0.455 ms,
and 0.522 ms, respectively.

The production credential store contained 3,021 credentials occupying
9.42 MiB. Mean and median credential sizes were 3,270 and 3,327 bytes.
Every credential-enabled ledger block referenced an available
credential, and no stored credential was unreferenced.

### Repeated Controlled-Network Evaluation

Each controlled-network scenario comprised five independent
repetitions of 100 requests. Every repetition used a fresh ledger,
replay registry, credential store, and issuer identity. Error values
reported below are between-run standard deviations.

| Scenario | Failed validators | Commit rate | Throughput, mean ± SD (requests/s) | Mean latency, mean ± SD (ms) | P95 latency (ms) |
|---|---:|---:|---:|---:|---:|
| Proxy baseline | 0 | 1.000 | 113.32 ± 1.60 | 8.54 ± 0.12 | 9.24 |
| Controlled national latency | 0 | 1.000 | 12.04 ± 0.05 | 82.69 ± 0.34 | 87.97 |
| Controlled international latency | 0 | 1.000 | 3.75 ± 0.01 | 266.18 ± 0.42 | 277.54 |
| International latency plus one failure | 1 | 1.000 | 3.79 ± 0.01 | 263.24 ± 0.58 | 277.97 |

The national profile introduced 60 ms of downstream latency with
10 ms jitter on every validator path. The international profile used
220 ms latency with 30 ms jitter. These are controlled emulation
profiles and are not measurements from real geographically
distributed institutions.

Relative to the proxy baseline, the national profile reduced
throughput by 89.37% and increased mean latency by 868.45%. The
international profile reduced throughput by 96.69% and increased mean
latency by 3,017.48%.

Under international latency with the federal validator unavailable,
all 500 requests still committed. An audit of all 500 resulting
credentials found exactly three approvals per credential, no federal
validator evidence, no credential-to-ledger hash mismatch, and no
missing or orphaned artifacts.

The small performance difference between the international scenarios
with and without one failure falls within ordinary experimental
variation and is treated as essentially unchanged performance.

### Final Integrity Checkpoint

After the production experiments, the ledger contained 3,645 blocks
and passed independent hash-chain verification. The latest block hash
was:

```text
42db72795ce187f5bee7744e35499a263826c34fbe95752d0baa421a7b4392db

## Important Limitations

The validators are independently deployed and cryptographically identified, but they currently execute the same deterministic policy logic and are hosted on one Docker Desktop machine. The results therefore demonstrate process, key, storage, quorum, and controlled network-fault separation, rather than geographic or administrative independence across physically separate institutions.

The coordinator remains a single orchestration point. Although validator unavailability is tolerated according to the configured quorum, coordinator failure tolerance and replicated coordinator state are outside the present implementation.

The deployment implements authenticated quorum aggregation rather than the complete PBFT protocol. Claims in publications should use terms such as “BFT-inspired,” “quorum-based,” or “authenticated \(3\)-of-\(4\) governance validation” unless PBFT message phases, replica state-machine agreement, view changes, and Byzantine leader handling are subsequently implemented.

The latency and throughput measurements were obtained on one Apple Silicon Docker Desktop host. They should be treated as controlled prototype results, not as measurements of a geographically distributed production deployment.

## Recommended Citation Scope

This artifact supports claims that:

- Four validator services were deployed as separate containers.
- Each validator possessed a distinct persistent Ed25519 identity.
- The coordinator enforced pinned-key verification.
- Three valid approvals were required for commitment.
- One unavailable validator was tolerated.
- Two unavailable validators prevented commitment.
- Replay, model-record tampering, ledger tampering, and key substitution were detected.
- Controlled network latency substantially reduced throughput and increased end-to-end latency.
- The complete 624-block production ledger passed independent hash-chain verification.

Claims of complete PBFT consensus, institutional independence, or production-scale geographic deployment are not supported by the current artifact.
