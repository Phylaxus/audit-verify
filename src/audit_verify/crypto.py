"""Signature primitives.

Ed25519 always works: the pure-Python implementation in ``_ed25519`` needs
nothing outside the standard library. When the ``cryptography`` package is
installed it is used instead, because it is much faster on large exports.

ML-DSA-65 (FIPS 204) needs ``cryptography`` 47 or later. Without it the
second signature on each checkpoint is reported as present but unverified.
"""

from __future__ import annotations

from . import _ed25519

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover - exercised in the stdlib-only CI job
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # pragma: no cover - depends on the installed cryptography
    MLDSA65PublicKey = None  # type: ignore[assignment,misc]


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if Ed25519PublicKey is None:
        return _ed25519.verify(public_key, message, signature)
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def mldsa65_available() -> bool:
    return MLDSA65PublicKey is not None


def mldsa65_verify(public_key: bytes, message: bytes, signature: bytes) -> bool | None:
    """True or False, or None when this environment cannot check ML-DSA-65."""
    if MLDSA65PublicKey is None:
        return None
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True
