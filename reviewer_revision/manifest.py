"""Verify the released artifact or create a manifest of its explicitly listed files."""

import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "results/reviewer_revision/revision_manifest.json"


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write refreshed hashes to a separate file; do not modify the released manifest")
    args = parser.parse_args()
    recorded = json.loads(MANIFEST.read_text())
    current = []
    mismatches = []
    for row in recorded["files"]:
        path = ROOT / row["path"]
        if not path.is_file():
            mismatches.append({"path": row["path"], "error": "missing"})
            continue
        observed = {"path": row["path"], "size_bytes": path.stat().st_size, "sha256": digest_file(path)}
        current.append(observed)
        if observed != row:
            mismatches.append({"path": row["path"], "error": "checksum or size mismatch"})
    if args.output:
        destination = args.output.resolve()
        if destination == MANIFEST:
            parser.error("write a new manifest outside the released evidence tree")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as stream:
            json.dump({**recorded, "files": current, "source_mismatches": mismatches}, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps({"valid": not mismatches, "files_verified": len(current), "errors": mismatches}, indent=2))
    if mismatches:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
