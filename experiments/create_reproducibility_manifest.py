import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
FIGURES_DIR = RESULTS_DIR / "figures"

OUTPUT_PATH = (
    RESULTS_DIR
    / "reproducibility_manifest.json"
)

LEDGER_PATH = (
    PROJECT_ROOT
    / "data"
    / "coordinator"
    / "ledger.jsonl"
)

TRUST_REGISTRY_PATH = (
    PROJECT_ROOT
    / "config"
    / "trusted_validators.json"
)

PROXY_TRUST_REGISTRY_PATH = (
    PROJECT_ROOT
    / "config"
    / "trusted_validators_proxy.json"
)

FINAL_LEDGER_VERIFICATION_PATH = (
    RESULTS_DIR
    / "final_post_experiment_ledger_verification.json"
)

INVALID_EXPERIMENT_IDENTIFIERS = {
    "distributed-20261004-211737",
}

SENSITIVE_DIRECTORY_NAMES = {
    "credentials",
}

SENSITIVE_FILE_NAMES = {
    "seen_requests.txt",
    "credential_issuer_private_key.pem",
    "trusted_validators.before_w3c.json",
}

SENSITIVE_SUFFIXES = {
    ".pem",
    ".p12",
    ".pfx",
    ".key",
}


def sha256_file(path: Path) -> str:
    """Calculate the SHA-256 digest of a file."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def run_command(command: list[str]) -> str:
    """Run a command from the project root."""
    result = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    return result.stdout.strip()


def file_record(path: Path) -> dict:
    """Create a reproducibility record for one file."""
    relative_path = path.relative_to(PROJECT_ROOT)

    return {
        "path": str(relative_path),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def is_publishable_file(path: Path) -> bool:
    """
    Return True only for files that are safe and appropriate
    for inclusion in the public reproducibility manifest.
    """
    if not path.is_file():
        return False

    relative_path = path.relative_to(PROJECT_ROOT)
    relative_text = str(relative_path)

    if path.name in SENSITIVE_FILE_NAMES:
        return False

    if path.suffix.lower() in SENSITIVE_SUFFIXES:
        return False

    if any(
        part in SENSITIVE_DIRECTORY_NAMES
        for part in relative_path.parts
    ):
        return False

    if any(
        identifier in relative_text
        for identifier in INVALID_EXPERIMENT_IDENTIFIERS
    ):
        return False

    if path == OUTPUT_PATH:
        return False

    return True


def collect_matching_files(
    directory: Path,
    patterns: list[str],
) -> list[dict]:
    """
    Collect unique, publishable files matching one or more
    glob patterns.
    """
    paths = set()

    for pattern in patterns:
        paths.update(directory.glob(pattern))

    publishable_paths = [
        path
        for path in paths
        if is_publishable_file(path)
    ]

    return [
        file_record(path)
        for path in sorted(
            publishable_paths,
            key=lambda item: str(
                item.relative_to(PROJECT_ROOT)
            ),
        )
    ]


def load_ledger() -> list[dict]:
    """Read and parse the append-only JSONL ledger."""
    if not LEDGER_PATH.exists():
        raise FileNotFoundError(
            f"Ledger does not exist: {LEDGER_PATH}"
        )

    blocks = []

    for line_number, line in enumerate(
        LEDGER_PATH.read_text(
            encoding="utf-8"
        ).splitlines(),
        start=1,
    ):
        if not line.strip():
            continue

        try:
            blocks.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(
                "Invalid JSON in ledger at line "
                f"{line_number}"
            ) from exc

    if not blocks:
        raise ValueError("The ledger contains no blocks")

    return blocks


def load_final_ledger_verification() -> dict:
    """Load the final independent ledger verification result."""
    if not FINAL_LEDGER_VERIFICATION_PATH.exists():
        raise FileNotFoundError(
            "Final ledger verification file is missing: "
            f"{FINAL_LEDGER_VERIFICATION_PATH}"
        )

    verification = json.loads(
        FINAL_LEDGER_VERIFICATION_PATH.read_text(
            encoding="utf-8"
        )
    )

    if verification.get("valid") is not True:
        raise ValueError(
            "Final ledger verification did not report "
            "a valid ledger"
        )

    return verification


def main():
    """Generate the complete reproducibility manifest."""
    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    ledger_blocks = load_ledger()
    latest_block = ledger_blocks[-1]
    ledger_verification = (
        load_final_ledger_verification()
    )

    if (
        ledger_verification.get("block_count")
        != len(ledger_blocks)
    ):
        raise ValueError(
            "Ledger verification block count does not "
            "match the current ledger"
        )

    if (
        ledger_verification.get("latest_hash")
        != latest_block["block_hash"]
    ):
        raise ValueError(
            "Ledger verification latest hash does not "
            "match the current ledger"
        )

    docker_version = run_command(
        [
            "docker",
            "version",
            "--format",
            "{{.Client.Version}}",
        ]
    )

    compose_version = run_command(
        [
            "docker",
            "compose",
            "version",
            "--short",
        ]
    )

    application_image = run_command(
        [
            "docker",
            "image",
            "inspect",
            "ai-governance-bft:latest",
            "--format",
            "{{.Id}}",
        ]
    )

    toxiproxy_image = run_command(
        [
            "docker",
            "image",
            "inspect",
            "ghcr.io/shopify/toxiproxy",
            "--format",
            "{{.Id}}",
        ]
    )

    experiment_files = collect_matching_files(
        RESULTS_DIR,
        [
            # Original distributed experiments.
            "distributed-*-summary.json",
            "distributed-*-raw.csv",
            "distributed_scenario_comparison.*",
            "network_profile_comparison.*",
            "concurrent_benchmark_*",

            # W3C credential tests and benchmarks.
            "credential_verification*.json",
            "decision_with_vc*.json",
            "tampered_credential*.json",
            "ledger_verification_with_w3c.json",
            "w3c_issuer*.json",
            "w3c_*.json",
            "w3c_*.csv",
            "w3c_*.txt",

            # Repeated W3C experiment summaries.
            "w3c_*_logs/*.json",
            "w3c_*_logs/*.csv",
            "w3c_*_logs/*.txt",
            "w3c_isolated_concurrency/*.json",
            "w3c_isolated_concurrency/*.csv",
            "w3c_isolated_concurrency/*.md",
            "w3c_network_profiles/*.json",
            "w3c_network_profiles/*.csv",
            "w3c_network_profiles/*.md",

            # Final integrity evidence.
            "final_post_experiment_*",
            "final_w3c_*",
        ],
    )

    figure_files = collect_matching_files(
        FIGURES_DIR,
        [
            "*.png",
            "*.pdf",
        ],
    )

    source_files = collect_matching_files(
        PROJECT_ROOT,
        [
            "Dockerfile",
            "docker-compose.yml",
            "requirements.txt",
            "shared/*.py",
            "validator/*.py",
            "coordinator/*.py",
            "experiments/*.py",
            "tests/*.py",
            "config/*.json",
            "policies/*.json",
            "evidence/*.json",
            "ARTIFACT_README.md",
        ],
    )

    manifest = {
        "manifest_version": "1.1",
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "project": {
            "name": "AI Governance BFT",
            "architecture": (
                "Four permissioned validators, one "
                "coordinator, and a three-of-four quorum"
            ),
            "credential_profile": (
                "W3C Verifiable Credentials Data Model "
                "2.0 with did:key issuer identities and "
                "Ed25519 eddsa-jcs-2022 proofs"
            ),
        },
        "environment": {
            "host_platform": platform.platform(),
            "python_version": platform.python_version(),
            "docker_version": docker_version,
            "docker_compose_version": compose_version,
            "container_dependencies": file_record(
                RESULTS_DIR
                / "container_requirements_frozen.txt"
            ),
        },
        "container_images": {
            "application": {
                "tag": "ai-governance-bft:latest",
                "image_id": application_image,
            },
            "toxiproxy": {
                "tag": "ghcr.io/shopify/toxiproxy",
                "image_id": toxiproxy_image,
            },
        },
        "ledger": {
            "block_count": len(ledger_blocks),
            "latest_hash": latest_block["block_hash"],
            "file": file_record(LEDGER_PATH),
            "independent_verification": {
                "valid": ledger_verification["valid"],
                "block_count": ledger_verification[
                    "block_count"
                ],
                "latest_hash": ledger_verification[
                    "latest_hash"
                ],
                "verification_file": file_record(
                    FINAL_LEDGER_VERIFICATION_PATH
                ),
            },
        },
        "trusted_validator_registries": {
            "direct": file_record(
                TRUST_REGISTRY_PATH
            ),
            "proxy": file_record(
                PROXY_TRUST_REGISTRY_PATH
            ),
        },
        "evaluation": {
            "credential_unit_tests": {
                "tests": 5,
                "passed": 5,
                "result_file": (
                    "results/"
                    "final_w3c_credential_unit_tests.txt"
                ),
            },
            "credential_verification_benchmark": (
                "results/"
                "w3c_verification_benchmark.json"
            ),
            "credential_storage_analysis": (
                "results/"
                "w3c_storage_overhead.json"
            ),
            "network_profile_comparison": (
                "results/w3c_network_profiles/"
                "w3c_network_profile_comparison.json"
            ),
            "network_profile_repetitions": 5,
            "requests_per_network_repetition": 100,
        },
        "source_files": source_files,
        "experiment_files": experiment_files,
        "figure_files": figure_files,
    }

    OUTPUT_PATH.write_text(
        json.dumps(
            manifest,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "manifest": str(
                    OUTPUT_PATH.relative_to(
                        PROJECT_ROOT
                    )
                ),
                "manifest_version": (
                    manifest["manifest_version"]
                ),
                "source_files": len(source_files),
                "experiment_files": len(
                    experiment_files
                ),
                "figure_files": len(figure_files),
                "ledger_blocks": len(ledger_blocks),
                "latest_hash": latest_block[
                    "block_hash"
                ],
                "ledger_sha256": sha256_file(
                    LEDGER_PATH
                ),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()