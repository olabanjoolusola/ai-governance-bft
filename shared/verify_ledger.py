import argparse
import json
from pathlib import Path

from shared.crypto import sha256_hex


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


def verify_ledger(blocks):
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

    arguments = parser.parse_args()
    blocks = load_blocks(Path(arguments.ledger_path))
    result = verify_ledger(blocks)

    print(json.dumps(result, indent=2))

    if not result["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
