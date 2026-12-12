"""Re-audit a completed Docker validation archive without Docker or private keys.

Hashes establish consistency with the accompanying manifest, not authenticated
provenance of the entire archive. Signature verification requires the retained
public trust bundle. Logs and noncommit summaries are reported observations.
"""

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import statistics
import subprocess
from tempfile import TemporaryDirectory
import zipfile

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_anchored_chain, verify_membership
from reviewer_revision.credentials import verify_credential
from reviewer_revision.crypto import digest
from reviewer_revision.ledger import verify_chain
from reviewer_revision.profiles import validate_policy, validate_trust
from reviewer_revision.requests import parse_request


def audit(archive, node_verifier=None):
    with archive.open("rb") as stream:
        source_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None, "ZIP CRC failure"
        entries = [entry for entry in z.infolist() if not entry.is_dir()]
        roots = {PurePosixPath(entry.filename).parts[:2] for entry in entries}
        assert len(roots) == 1, "Expected one validation run"
        root = next(iter(roots))
        assert root[0] == "validation-results" and re.fullmatch(r"reviewvalidation-[0-9]{14}-[0-9]+", root[1]), "Unexpected project root"
        files = {}
        for entry in entries:
            path = PurePosixPath(entry.filename)
            assert not path.is_absolute() and ".." not in path.parts and not stat.S_ISLNK(entry.external_attr >> 16)
            name = PurePosixPath(*path.parts[2:]).as_posix()
            assert name not in files, "Duplicate ZIP path"
            assert not re.search(r"(^|/)(\.review-runtime|\.git|\.env)(/|$)|private[_-]?key|seen[_-]?requests|\.(pem|key|p12|pfx|sqlite3?|db)(-.*)?$", name, re.I), f"Sensitive path: {name}"
            value = z.read(entry)
            assert not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{20,}", value), f"PEM data: {name}"
            assert not re.search(rb"gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?i:authorization:\s*(?:bearer|basic)\s+\S+)", value), f"Common token pattern: {name}"
            files[name] = value

    def load(name):
        return json.loads(files[name])

    manifest = load("public_evidence_sha256.json")
    listed = {row["path"] for row in manifest}
    assert len(listed) == len(manifest)
    uncovered = sorted(set(files) - listed)
    assert uncovered == ["console.log", "public_evidence_sha256.json"], uncovered
    for row in manifest:
        content = files[row["path"]]
        assert len(content) == row["size_bytes"] and hashlib.sha256(content).hexdigest() == row["sha256"], f"Manifest mismatch: {row['path']}"

    summary = load("docker_validation_summary.json")
    phases = {name.removeprefix("checks/").removesuffix(".json"): load(name) for name in sorted(files) if name.startswith("checks/")}
    expected_phases = {"baseline": 17, "optional-down": 2, "mandatory-down": 1, "two-down": 1, "recovered": 5, "restart": 9, "offline": 1, "container-initial": 8, "container-restarted": 8}
    assert {name: len(rows) for name, rows in phases.items()} == expected_phases
    assert all(row["passed"] is True for rows in phases.values() for row in rows)
    assert summary["status"] == "PASS" and summary["exit_code"] == 0 and summary["completed"] and summary["project"] == root[1] and summary["checks_passed"] == summary["checks_total"] == sum(expected_phases.values()) == 52
    assert not summary["failures"] and not summary["missing_phases"] and not summary["invalid_reports"]
    assert summary["new_unit_tests_passed"] == 23 and b"Ran 23 tests" in files["unit_tests.txt"] and b"\nOK\n" in files["unit_tests.txt"] and files["cleanup_exit_code.txt"].strip() == b"0"
    assert len(re.findall(rb"^test_.*\.\.\. ok\s*$", files["unit_tests.txt"], re.M)) == 23

    trust = validate_trust(load("public_trust.json"))
    policy = validate_policy(load("policy.json"))
    assert policy["profile"] == "mandatory-quorum" and policy["mandatory_validators"] == ["federal", "state"] and policy["required_quorum"] == 3
    assert load("bootstrap.txt")["trust_sha256"] == digest(trust)
    assert load("bootstrap.txt")["ledger_id"] == trust["ledger_id"]
    env = files["docker_environment.txt"].decode().splitlines()
    versions = json.loads(env[2])
    image, os_name, architecture = map(json.loads, files["image_identity.txt"].decode().split())
    assert os_name == "linux" and architecture == versions["Server"]["Arch"] == versions["Client"]["Arch"] == "arm64"
    services = {f"{name}-validator": f"validators/{name}" for name in trust["validators"]} | {"coordinator": "issuer", "witness": "witness"}
    inventories = {label: load(f"container_inventory/{label}.json") for label in ("initial", "restarted")}
    for label, rows in inventories.items():
        assert len(rows) == 6 and set(row["service"] for row in rows) == set(services)
        assert len({row["container_id"] for row in rows}) == len({row["pid"] for row in rows}) == 6
        assert len({ip for row in rows for ip in row["networks"].values() if ip}) == 6
        for row in rows:
            assert row["health"] == "healthy" and row["project"] == root[1] and row["image_id"] == image and row["pid"] > 0
            assert set(row["networks"]) == {root[1] + "_review-network"}
            mounts = {m["destination"]: m for m in row["mounts"]}
            assert len(row["mounts"]) == 2 and set(mounts) == {"/public", "/runtime"}
            assert mounts["/public"] == {"source": ".review-runtime/public", "destination": "/public", "rw": False, "type": "bind"}
            assert mounts["/runtime"] == {"source": ".review-runtime/" + services[row["service"]], "destination": "/runtime", "rw": True, "type": "bind"}
            ports = [port for entries in row["ports"].values() if entries for port in entries]
            expected_port = {"coordinator": "8180", "witness": "8181"}.get(row["service"])
            assert ports == ([{"HostIp": "127.0.0.1", "HostPort": expected_port}] if expected_port else [])
    containers_same = {row["service"]: row["container_id"] for row in inventories["initial"]} == {row["service"]: row["container_id"] for row in inventories["restarted"]}
    pids_changed = all(a["pid"] != b["pid"] for a, b in zip(inventories["initial"], inventories["restarted"]))
    assert containers_same and pids_changed
    expected_identity = {"ledger_id": trust["ledger_id"], "profile": policy["profile"], "required_quorum": policy["required_quorum"], "mandatory_validators": policy["mandatory_validators"], "issuer": trust["issuer"]["key_id"], "witness": trust["witness"]["key_id"], "validators": {name: value["key_id"] for name, value in trust["validators"].items()}}
    assert load("initial_identities.json") == expected_identity
    for phase in ("baseline", "recovered", "restart"):
        assert phases[phase][0]["observed"] == expected_identity

    submissions = {}
    for name in sorted(files):
        if name.startswith("submissions/") and name.endswith(".json"):
            row = load(name)
            request, response = row["request"], row["response"]
            parse_request(request, policy, trust["ledger_id"])
            identifier = request["request_id"]
            assert identifier == response["request_id"] and identifier not in submissions
            assert response["status"] == response["assessment"]["status"]
            assert response["profile"] == policy["profile"] and row["summary"]["http_status"] == 200
            assert response["committed"] is (response["status"] == "approved")
            if not response["committed"]:
                assert response["credential"] is None and response["block"] is None
            submissions[identifier] = row
    counts = Counter(row["response"]["status"] for row in submissions.values())
    assert counts == {"approved": 25, "rejected": 2, "pending": 2}
    scenarios = {
        "baseline": ("approved", 4, 0, 0),
        "federal-reject": ("rejected", 3, 1, 0),
        "prohibited": ("rejected", 0, 4, 0),
        "optional-reject": ("approved", 3, 1, 0),
        "optional-down": ("approved", 3, 0, 1),
        "mandatory-down": ("pending", 3, 0, 1),
        "two-down": ("pending", 2, 0, 2),
        "recovered": ("approved", 4, 0, 0),
        "after-restart": ("approved", 4, 0, 0),
    }
    observed = []
    for case, expected in scenarios.items():
        row = submissions[f"docker-validation-{case}"]
        response = row["response"]
        a = response["assessment"]
        outcome = (response["status"], len(a["approvals"]), len(a["rejections"]), len(a["missing"]))
        assert outcome == expected
        assert row["summary"]["block_delta"] == int(response["committed"])
        observed.append({"scenario": case, "status": outcome[0], "approvals": outcome[1], "rejections": outcome[2], "missing": outcome[3], "ledger_delta": row["summary"]["block_delta"]})

    exports = {name: load(name + "_ledger.json") for name in ("baseline", "before_restart", "final")}
    checkpoints = {name: load(name + "_checkpoint.json") for name in exports}
    sizes = {"baseline": 2, "before_restart": 24, "final": 25}
    for name, export in exports.items():
        assert len(export["blocks"]) == len(export["credentials"]) == export["block_count"] == sizes[name]
        check = verify_anchored_chain(export["blocks"], checkpoints[name], trust, require_latest=True)
        assert check["valid"] and check["checkpoint_valid"] and check["anchored_block_count"] == sizes[name], check
    final = exports["final"]
    for name in ("baseline", "before_restart"):
        assert exports[name]["blocks"] == final["blocks"][:sizes[name]] and exports[name]["credentials"] == final["credentials"][:sizes[name]]
    checked = []
    for block, credential in zip(final["blocks"], final["credentials"]):
        row = submissions[block["request_id"]]
        assert row["response"]["credential"] == credential and row["response"]["block"] == block and row["response"]["committed"]
        check = verify_membership(credential, final["blocks"], checkpoints["final"], trust, policy, original_request=row["request"])
        assert check["valid"] and check["issuer_proof_valid"] and check["endorsements_valid"] and check["artifact_checked"] and check["evidence_content_checked"] and check["checkpoint_valid"] and check["ledger_link_valid"] and check["anchored_membership_valid"], check
        checked.append(check)
    logged = {row["credential_id"]: row for row in load("offline_credential_checks.json")}
    assert len(logged) == len(checked) == 25 and all(logged[row["credential_id"]] == row for row in checked)
    rewritten = load("rewritten_ledger_copy.json")
    assert verify_chain(rewritten, trust["ledger_id"])["valid"] and not verify_anchored_chain(rewritten, checkpoints["baseline"], trust)["valid"]
    assert not verify_anchored_chain(exports["baseline"]["blocks"][:-1], checkpoints["baseline"], trust)["valid"]
    modified = deepcopy(final["credentials"][0]); modified["credentialSubject"]["modelRecord"]["intended_use"] = "modified credential"
    assert not verify_credential(modified, trust, policy)["valid"]

    node_checked = 0
    if node_verifier is not None:
        with TemporaryDirectory(prefix="docker-evidence-public-") as tmp:
            path = Path(tmp)
            write_json(path / "trust.json", trust)
            write_json(path / "policy.json", policy)
            for credential in final["credentials"]:
                write_json(path / "credential.json", credential)
                proc = subprocess.run(["node", str(node_verifier.resolve()), str(path / "credential.json"), str(path / "trust.json"), str(path / "policy.json")], capture_output=True, text=True, timeout=20, check=True)
                value = json.loads(proc.stdout)
                assert value["valid"] and value["issuer_proof_valid"] and value["endorsements_valid"]
                node_checked += 1
            write_json(path / "credential.json", modified)
            proc = subprocess.run(["node", str(node_verifier.resolve()), str(path / "credential.json"), str(path / "trust.json"), str(path / "policy.json")], capture_output=True, text=True, timeout=20)
            assert proc.returncode != 0 and not json.loads(proc.stdout)["valid"]

    concurrency = load("concurrency_observations.json")
    assert len(concurrency) == 20 and len({r["request_id"] for r in concurrency}) == 20
    assert all(row["http_status"] == 200 and row["committed"] and row["credential_valid"] and submissions[row["request_id"]]["summary"] == row for row in concurrency)
    latencies = [row["client_latency_ms"] for row in concurrency]
    log = files["compose_logs.txt"].decode()
    http = Counter(re.findall(r'"(GET|POST)\s+([^ ]+)\s+HTTP/1\.[01]"\s+([0-9]{3})', log))
    statuses = {code: count for (method, endpoint, code), count in http.items() if method == "POST" and endpoint == "/governance/submit"}
    assert statuses == {"200": 29, "400": 3, "409": 3}
    assert http[("POST", "/checkpoints", "200")] == 3 and http[("POST", "/checkpoints", "409")] == 1
    assert not re.search(r"Traceback|ERROR:|\"\s+5[0-9]{2}\s", log, re.I)
    personal_paths = sorted(name for name, data in files.items() if re.search(rb"/Users/(?!\[redacted\])[^/\s]+/", data))
    assert set(personal_paths) <= {"console.log"}, personal_paths

    result = {
        "status": "PASS", "project": summary["project"], "source_archive_sha256": source_hash,
        "archive_files": len(files), "verified_manifest_entries": len(manifest), "manifest_exclusions": uncovered,
        "private_key_and_common_token_pattern_scan": "PASS", "files_with_local_home_paths": personal_paths,
        "deployment_checks_passed": 52, "unit_tests_passed": 23, "phase_counts": expected_phases,
        "environment": {"recorded_utc_start": env[0], "host_os": env[1], "docker_desktop": versions["Server"]["Platform"]["Name"], "engine": versions["Server"]["Version"], "compose": env[3], "image_id": image, "image_os": os_name, "image_architecture": architecture, "resources": env[-1]},
        "healthy_containers": 6, "same_containers_after_restart": containers_same, "all_service_pids_changed_after_restart": pids_changed, "distinct_signing_identities": len(set([*expected_identity["validators"].values(), expected_identity["issuer"], expected_identity["witness"]])),
        "submission_http_status_counts": statuses, "policy_submissions": len(submissions), "outcomes": dict(counts), "scenarios": observed,
        "verified_credentials": len(checked), "independent_node_crypto_checks": node_checked,
        "verified_endorsement_signatures_in_final_credentials": sum(row["approval_count"] + row["rejection_count"] for row in checked),
        "verified_checkpoint_count": len(checkpoints), "checkpoint_block_counts": sizes, "checkpoint_heads": {name: checkpoint["block_hash"] for name, checkpoint in checkpoints.items()},
        "rewritten_history_rejected_against_checkpoint": True, "truncated_history_rejected": True, "modified_credential_rejected": True,
        "concurrent_smoke_test": {"clients": 5, "requests": 20, "committed": 20, "mean_client_latency_ms": statistics.mean(latencies), "median_client_latency_ms": statistics.median(latencies), "p95_client_latency_ms": statistics.quantiles(latencies, n=100, method="inclusive")[94], "sd_client_latency_ms": statistics.stdev(latencies), "minimum_client_latency_ms": min(latencies), "maximum_client_latency_ms": max(latencies)},
        "server_error_patterns_found": 0, "cleanup_exit_code": 0,
        "interpretation": ["Local audit of records captured during the author's Docker Desktop run; Docker was not rerun in the audit environment.", "Archive hash consistency does not independently attest the source of logs or authenticate the supplied trust registry.", "All positive credentials and retained witness checkpoint signatures were verified with the run's separately preserved public pins and policy.", "Noncommit observations are checked against the logs and saved response records; no standalone negative vote transcript was retained for them.", "The 20-request timing check is a single functional smoke run, separate from the repeated Linux process benchmark campaign."],
        "known_limits": summary["known_limits"],
    }
    return result, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--node-verifier", type=Path)
    args = parser.parse_args()
    result, _ = audit(args.archive, args.node_verifier)
    write_json(args.output, result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
