# Supplemental evidence from the Docker Desktop validation

This section of the public artifact preserves the completed Docker Desktop validation of the revised prototype. It supplements the repeated Linux-process evaluation; it does not replace historical data or contain private runtime keys or databases.

## Contents and integrity

- `results/reviewer_revision/docker_validation/reviewer_docker_validation_results_public.zip`: the entire 66-file run archive. The original 64 recorded files are unchanged and all their digests and sizes verify. The runner's console log was not included in its manifest; the single local user-directory path in that log has been anonymized. The original upload and public-copy SHA-256 digests and the exact modification are documented in `public_archive_provenance.json`. The unmodified upload is retained separately in the author's files.
- `independent_docker_audit.json`: results of the work-environment audit of the original upload. It includes 25 independently checked credentials, 99 individually authenticated endorsements, three signed witness checkpoints, the container inventory analysis, and the cross-runtime Node.js cryptographic check.
- `independent_public_audit.json`: the separate check of the sanitized public archive. All manifest-listed observations and cryptographic artifacts are unchanged.
- `AI_Governance_Docker_Validation.zip`: the exact standalone source and validation runner supplied for the completed Mac run, including its isolated Compose configuration. The source modules used for the research implementation were unchanged; only the validation modules, a separate image tag, and the validation-specific ignore settings were added.
- `reviewer_revision/audit_docker_evidence.py`: offline audit script, which uses the previously delivered revision's public verification modules. The other two supplied modules are the validation client and container topology auditor. The validation ZIP also contains the complete shell runner, so future users can reproduce the test in a new isolated directory.

## Measured outcomes

The run began at 04:29 UTC on 12 December 2026 (23:29 EST on 11 December). Docker Desktop 4.88.1, Engine 29.7.2, Compose 5.4.0, native ARM64 Linux image, 10 VM logical CPUs, and 8,319,504,384 bytes of VM memory. Six application containers were healthy before and after stop/start; container IDs remained unchanged, process IDs changed, and the four validators, issuer and witness retained all six registered signing identities. Their writable runtime mounts remained separate; public trust mounts were read-only. Only coordinator and witness were published on loopback ports.

All 52 checks and 23 revised unit tests passed. There were 29 schema-valid governance submissions: 25 approvals, two deliberate policy rejections, and two pending decisions caused by missing mandatory reviews. In addition, three tampered inputs returned HTTP 400 and three replay attempts returned HTTP 409. The logs record 35 total submissions, three successful checkpoints, and one rejected conflicting-checkpoint attempt. All 25 committed credentials and their original evidence, ledger links and retained checkpoint membership passed offline verification. All 99 embedded endorsements (98 approvals and one optional rejection) and all three checkpoint signatures verified. A separate Node.js implementation cross-checked the issuer and endorsement signatures of all 25 credentials. The intentionally changed credential was rejected by both implementations. No server error was reported; cleanup returned zero.

The 20-request, five-client concurrent smoke case committed 20/20; mean client latency 50.804 ms, median 39.682 ms, and linearly interpolated P95 98.655 ms. This is one small functional validation run, not a repeated throughput experiment or a statistical performance comparison. Keep it separate from the 13,500-request repeatable Linux-process benchmark campaign. These results do not establish geographically distributed deployment or full Byzantine agreement.

## Re-audit and reproduce

The audit can be executed after copying these additive paths into the reviewer-revision source tree (Python 3.12 and `requirements-reviewer.txt` dependencies):

```sh
python -m reviewer_revision.audit_docker_evidence \
  results/reviewer_revision/docker_validation/reviewer_docker_validation_results_public.zip \
  --node-verifier reviewer_revision/verify_crypto.mjs \
  --output results/reviewer_new/rechecked_public_audit.json
```

The optional `--node-verifier` requires Node.js. No Docker daemon, live government/regulatory endpoint, or private key is needed to verify the public artifacts. Cryptographic checks establish consistency against the separately preserved public pins, not independent authentication of the origin of the entire ZIP or legal validity of its synthetic claims. The negative decision summaries and outage observations are supported by saved logs/responses, rather than independently preserved signed transcripts of every noncommit vote.

To repeat the Mac test, extract the nested validation-kit ZIP into a new isolated directory and run `bash run_docker_validation.sh` there. Never include `.review-runtime` in an archive or Git commit. The unified publication manifest records the code and both evidence collections. The two original archives were checked before preparing this release; the public validation ZIP is byte-for-byte unchanged.

The test does not modify the known cold-start limitation of the original Compose configuration (all four validators are prerequisites), or the known optional-role override semantics of the selected policy. The all-required profile remains available in the original revised code for non-substitutable roles.
