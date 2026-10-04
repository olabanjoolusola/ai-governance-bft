import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from shared.credentials import did_key, verify_governance_credential


def main():
    parser = argparse.ArgumentParser(
        description="Verify a stored W3C AI-governance credential"
    )
    parser.add_argument("credential_path")
    parser.add_argument("issuer_private_key_path")
    parser.add_argument("--record-hash")
    arguments = parser.parse_args()

    credential = json.loads(
        Path(arguments.credential_path).read_text(encoding="utf-8")
    )
    private_key = serialization.load_pem_private_key(
        Path(arguments.issuer_private_key_path).read_bytes(),
        password=None,
    )
    result = verify_governance_credential(
        credential=credential,
        expected_issuer=did_key(private_key),
        public_key=private_key.public_key(),
        expected_record_hash=arguments.record_hash,
    )
    print(json.dumps(result, indent=2))
    if not result["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
