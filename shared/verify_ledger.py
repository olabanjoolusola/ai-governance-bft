import argparse
import json
from pathlib import Path

from shared.crypto import sha256_hex
from shared.credentials import credential_file_path


def load_blocks(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"Ledger file does not exist: {path}"
        )

    return [
        json.loads(line)
        for line in path.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]


def verify_ledger(blocks, credentials_directory=None):
    expected_previous_hash = "0" * 64

    for expected_height, block in enumerate(blocks):
        stored_hash = block.get("block_hash")

        unsigned_block = {
            key: value
            for key, value in block.items()
            if key != "block_hash"
        }

        calculated_hash = sha256_hex(unsigned_block)

        if block.get("height") != expected_height:
            return {
                "valid": False,
                "failed_height": expected_height,
                "reason": "Invalid block height",
            }

        if block.get("previous_hash") != expected_previous_hash:
            return {
                "valid": False,
                "failed_height": expected_height,
                "reason": "Previous-hash mismatch",
            }

        if stored_hash != calculated_hash:
            return {
                "valid": False,
                "failed_height": expected_height,
                "reason": "Block-hash mismatch",
                "stored_hash": stored_hash,
                "calculated_hash": calculated_hash,
            }

        credential_id = block.get("credential_id")
        credential_hash = block.get("credential_hash")
        if credentials_directory is not None and credential_id:
            credential_path = credential_file_path(
                credentials_directory,
                credential_id,
            )
            if not credential_path.exists():
                return {
                    "valid": False,
                    "failed_height": expected_height,
                    "reason": "Credential file is missing",
                }
            credential = json.loads(
                credential_path.read_text(encoding="utf-8")
            )
            if credential.get("id") != credential_id:
                return {
                    "valid": False,
                    "failed_height": expected_height,
                    "reason": "Credential identifier mismatch",
                }
            if sha256_hex(credential) != credential_hash:
                return {
                    "valid": False,
                    "failed_height": expected_height,
                    "reason": "Credential-hash mismatch",
                }

        expected_previous_hash = stored_hash

    return {
        "valid": True,
        "block_count": len(blocks),
        "latest_hash": (
            expected_previous_hash
            if blocks
            else None
        ),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Verify the AI-governance ledger"
    )

    parser.add_argument(
        "ledger_path",
        help="Path to the JSONL ledger file",
    )
    parser.add_argument(
        "--credentials-dir",
        type=Path,
        help=(
            "Also verify credential identifiers and hashes against "
            "the JSON credential files in this directory"
        ),
    )

    arguments = parser.parse_args()
    blocks = load_blocks(Path(arguments.ledger_path))
    result = verify_ledger(
        blocks,
        credentials_directory=arguments.credentials_dir,
    )

    print(json.dumps(result, indent=2))

    if not result["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
