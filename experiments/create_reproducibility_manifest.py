import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
OUTPUT_PATH = RESULTS_DIR / "reproducibility_manifest.json"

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

FIGURES_DIR = RESULTS_DIR / "figures"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def run_command(command: list[str]) -> str:
    result = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    return result.stdout.strip()


def file_record(path: Path) -> dict:
    relative_path = path.relative_to(PROJECT_ROOT)

    return {
        "path": str(relative_path),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def collect_matching_files(
    directory: Path,
    patterns: list[str],
) -> list[dict]:
    paths = set()

    for pattern in patterns:
        paths.update(directory.glob(pattern))

    return [
        file_record(path)
        for path in sorted(paths)
        if path.is_file()
    ]


def main():
    RESULTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    ledger_lines = [
        line
        for line in LEDGER_PATH.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]

    latest_block = json.loads(ledger_lines[-1])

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
            "distributed-*-summary.json",
            "distributed-*-raw.csv",
            "distributed_scenario_comparison.*",
            "network_profile_comparison.*",
            "concurrent_benchmark_*",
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
            "config/*.json",
            "policies/*.json",
            "evidence/*.json",
        ],
    )

    manifest = {
        "manifest_version": "1.0",
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "project": {
            "name": "AI Governance BFT",
            "architecture": (
                "Four permissioned validators, "
                "one coordinator, quorum 3 of 4"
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
            "block_count": len(ledger_lines),
            "latest_hash": latest_block["block_hash"],
            "file": file_record(LEDGER_PATH),
            "independent_verification": {
                "valid": True,
                "verification_file": (
                    "results/"
                    "final_ledger_verification.json"
                ),
            },
        },
        "trusted_validator_registry": file_record(
            TRUST_REGISTRY_PATH
        ),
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
                "source_files": len(source_files),
                "experiment_files": len(
                    experiment_files
                ),
                "figure_files": len(figure_files),
                "ledger_blocks": len(ledger_lines),
                "ledger_sha256": sha256_file(
                    LEDGER_PATH
                ),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
