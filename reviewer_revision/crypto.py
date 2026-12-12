"""Deterministic integer-only JSON profile and Ed25519 signatures.

This is the RFC 8785 subset used by our signed objects: Unicode strings,
booleans, null, arrays, objects, and exactly representable safe integers.
Floats, non-string object keys, lone surrogates, and duplicate parsed keys
are rejected. It is deliberately not a general floating-point JCS library.
"""

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58btc_encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    chars = []
    while number:
        number, remainder = divmod(number, 58)
        chars.append(BASE58_ALPHABET[remainder])
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + "".join(reversed(chars))


def base58btc_decode(value: str) -> bytes:
    number = 0
    for char in value:
        number = number * 58 + BASE58_ALPHABET.index(char)
    return b"\0" * (len(value) - len(value.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def canonical(value) -> bytes:
    def encode(item):
        if item is None or type(item) is bool:
            return json.dumps(item)
        if type(item) is int:
            if abs(item) > 2**53 - 1:
                raise ValueError("Integer outside the safe JSON range")
            return str(item)
        if isinstance(item, str):
            item.encode("utf-8", errors="strict")
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if isinstance(item, list):
            return "[" + ",".join(encode(element) for element in item) + "]"
        if isinstance(item, dict):
            if any(not isinstance(key, str) for key in item):
                raise ValueError("JSON object keys must be strings")
            keys = sorted(item, key=lambda key: key.encode("utf-16-be"))
            return "{" + ",".join(encode(key) + ":" + encode(item[key]) for key in keys) + "}"
        raise ValueError("Unsupported value in integer-only canonical JSON")

    return encode(value).encode("utf-8")


def strict_json(data):
    def unique(pairs):
        output = {}
        for key, value in pairs:
            if key in output:
                raise ValueError(f"Duplicate JSON property: {key}")
            output[key] = value
        return output

    def reject_number(value):
        raise ValueError("Floating-point/nonfinite numbers are outside the signed profile")

    result = json.loads(data, object_pairs_hook=unique, parse_float=reject_number, parse_constant=reject_number)
    canonical(result)
    return result


def digest(value) -> str:
    data = value if isinstance(value, bytes) else canonical(value)
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str, size: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Expected a base64 string")
    decoded = base64.b64decode(value, validate=True)
    if b64(decoded) != value or (size is not None and len(decoded) != size):
        raise ValueError("Invalid base64 length or noncanonical encoding")
    return decoded


def public_bytes(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_b64(key) -> str:
    return b64(public_bytes(key))


def did_for_key(key) -> str:
    return "did:key:z" + base58btc_encode(b"\xed\x01" + public_bytes(key))


def public_from_b64(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(unb64(value, 32))


def sign(key: Ed25519PrivateKey, payload: dict) -> str:
    return b64(key.sign(canonical(payload)))


def verify(key_b64: str, payload: dict, signature: str) -> bool:
    try:
        public_from_b64(key_b64).verify(unb64(signature, 64), canonical(payload))
        return True
    except (InvalidSignature, ValueError, TypeError, UnicodeError):
        return False


def multibase_signature(value: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("z") or len(value) > 100:
        raise ValueError("Invalid Ed25519 multibase signature")
    payload = base58btc_decode(value[1:])
    if len(payload) != 64 or "z" + base58btc_encode(payload) != value:
        raise ValueError("Noncanonical Ed25519 multibase signature")
    return payload


def new_key(path: Path) -> Ed25519PrivateKey:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = Ed25519PrivateKey.generate()
    encoded = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    return key


def load_key(path: Path) -> Ed25519PrivateKey:
    if path.stat().st_mode & 0o077:
        raise ValueError(f"Private key permissions are too broad: {path.name}")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def ensure_key(path: Path) -> Ed25519PrivateKey:
    return load_key(path) if path.exists() else new_key(path)
