"""Tiny sample service used by examples/quickstart to demonstrate Boab."""

import hashlib

# Safe symmetric hash (symmetric_ok)
def hash_payload(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# Legacy checksum (classically broken -> Tier 1)
def legacy_etag(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

# JWT signing configuration (quantum-vulnerable RSA-2048 -> Tier 1/2/3 depending on system)
JWT_HEADER = {"alg": "RS256", "typ": "JWT"}
KEY_SPEC = "RSA-2048"
CIPHER = "AES-256-GCM"
