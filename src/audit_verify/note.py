"""Signed notes, checkpoints and cosignatures.

Formats:
  https://c2sp.org/signed-note
  https://c2sp.org/tlog-checkpoint
  https://c2sp.org/tlog-cosignature

Phylaxus adds a second, post-quantum signature line to each checkpoint and
cosignature. It uses the signed-note extension mechanism: algorithm byte
0xFF followed by a scheme identifier inside the key ID hash.
"""

from __future__ import annotations

import base64
import binascii
import enum
import hashlib
from dataclasses import dataclass

from . import crypto
from .errors import VerificationError

SIGNATURE_LINE_PREFIX = "— "  # U+2014 EM DASH and a space, as the format requires

ALG_ED25519 = 0x01
ALG_COSIGNATURE_V1 = 0x04
ALG_EXTENSION = 0xFF

MLDSA_LOG_SCHEME = "phylaxus.com/ml-dsa-65/checkpoint/v1"
MLDSA_COSIGNATURE_SCHEME = "phylaxus.com/ml-dsa-65/cosignature/v1"
MLDSA65_SIGNATURE_BYTES = 3309


@dataclass(frozen=True)
class Signature:
    name: str
    key_id: bytes
    data: bytes


@dataclass(frozen=True)
class Note:
    text: str
    signatures: tuple[Signature, ...]

    @classmethod
    def parse(cls, raw: str) -> Note:
        body, separator, tail = raw.rpartition("\n\n")
        if not separator:
            raise VerificationError("checkpoint_invalid", "not a signed note")
        signatures = []
        for line in filter(None, tail.split("\n")):
            if not line.startswith(SIGNATURE_LINE_PREFIX):
                raise VerificationError("checkpoint_invalid", "malformed signature line")
            name, _, encoded = line[len(SIGNATURE_LINE_PREFIX) :].partition(" ")
            try:
                blob = base64.b64decode(encoded, validate=True)
            except binascii.Error:
                raise VerificationError("checkpoint_invalid", "malformed signature line") from None
            if not name or len(blob) < 5:
                raise VerificationError("checkpoint_invalid", "malformed signature line")
            signatures.append(Signature(name, blob[:4], blob[4:]))
        return cls(body + "\n", tuple(signatures))

    def by(self, name: str, key_id: bytes) -> list[Signature]:
        return [s for s in self.signatures if s.name == name and s.key_id == key_id]


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes

    @classmethod
    def parse(cls, text: str) -> Checkpoint:
        lines = text.split("\n")
        if len(lines) < 4 or not lines[1].isdigit():
            raise VerificationError("checkpoint_invalid", "malformed checkpoint")
        try:
            root = base64.b64decode(lines[2], validate=True)
        except binascii.Error:
            root = b""
        if len(root) != 32:
            raise VerificationError("checkpoint_invalid", "malformed checkpoint root hash")
        return cls(lines[0], int(lines[1]), root)


def key_id(name: str, algorithm: int, public_key: bytes, scheme: str = "") -> bytes:
    """Signed-note key ID: the first four bytes of SHA-256(name, newline, alg, key)."""
    material = name.encode() + b"\n" + bytes([algorithm]) + scheme.encode() + public_key
    return hashlib.sha256(material).digest()[:4]


def cosigned_message(text: str, timestamp: int) -> bytes:
    return f"cosignature/v1\ntime {timestamp}\n".encode() + text.encode()


def verify_log_signature(note: Note, origin: str, public_key: bytes) -> Checkpoint:
    """Check the log's Ed25519 signature and return the checkpoint it covers."""
    for signature in note.by(origin, key_id(origin, ALG_ED25519, public_key)):
        if len(signature.data) == 64:
            if not crypto.ed25519_verify(public_key, note.text.encode(), signature.data):
                raise VerificationError("checkpoint_signature", "the checkpoint signature does not verify")
            return Checkpoint.parse(note.text)
    raise VerificationError("checkpoint_signature", "the checkpoint is not signed by the log key")


def verify_cosignature(note: Note, name: str, public_key: bytes) -> int | None:
    """Timestamp of a valid cosignature by ``name``, or None if it did not cosign."""
    for signature in note.by(name, key_id(name, ALG_COSIGNATURE_V1, public_key)):
        if len(signature.data) == 72:
            timestamp = int.from_bytes(signature.data[:8], "big")
            message = cosigned_message(note.text, timestamp)
            if not crypto.ed25519_verify(public_key, message, signature.data[8:]):
                raise VerificationError("cosignature_invalid", f"the cosignature by {name} does not verify")
            return timestamp
    return None


class PQStatus(enum.Enum):
    MISSING = "missing"
    VERIFIED = "verified"
    UNCHECKED = "present, not verified"  # this environment cannot check ML-DSA-65


def verify_mldsa(note: Note, name: str, scheme: str, public_key: bytes) -> PQStatus:
    """Check the ML-DSA-65 line by ``name``. A line that fails verification raises."""
    cosigning = scheme == MLDSA_COSIGNATURE_SCHEME
    expected = (8 if cosigning else 0) + MLDSA65_SIGNATURE_BYTES
    for signature in note.by(name, key_id(name, ALG_EXTENSION, public_key, scheme)):
        if len(signature.data) != expected:
            continue
        message = note.text.encode()
        if cosigning:
            message = cosigned_message(note.text, int.from_bytes(signature.data[:8], "big"))
        result = crypto.mldsa65_verify(public_key, message, signature.data[-MLDSA65_SIGNATURE_BYTES:])
        if result is False:
            raise VerificationError(
                "pq_signature_invalid", f"the ML-DSA-65 signature by {name} does not verify"
            )
        return PQStatus.UNCHECKED if result is None else PQStatus.VERIFIED
    return PQStatus.MISSING
