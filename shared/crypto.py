import base64
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_bytes(data: dict) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data) -> str:
    if not isinstance(data, bytes):
        data = canonical_bytes(data)

    return hashlib.sha256(data).hexdigest()


def load_or_create_private_key(path: str) -> Ed25519PrivateKey:
    key_path = Path(path)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    if key_path.exists():
        return serialization.load_pem_private_key(
            key_path.read_bytes(),
            password=None,
        )

    private_key = Ed25519PrivateKey.generate()

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    key_path.write_bytes(pem)
    key_path.chmod(0o600)

    return private_key


def public_key_base64(private_key: Ed25519PrivateKey) -> str:
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return base64.b64encode(public_bytes).decode("utf-8")


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    signature = private_key.sign(canonical_bytes(payload))
    return base64.b64encode(signature).decode("utf-8")


def verify_signature(
    public_key_b64: str,
    payload: dict,
    signature_b64: str,
) -> bool:
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64)
        )

        public_key.verify(
            base64.b64decode(signature_b64),
            canonical_bytes(payload),
        )

        return True

    except (InvalidSignature, ValueError, TypeError):
        return False
