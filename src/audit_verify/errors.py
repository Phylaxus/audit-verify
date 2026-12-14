"""Failure types.

Every verification failure carries a stable, machine-readable code so that
scripts and CI pipelines can branch on the reason without parsing prose.
"""

from __future__ import annotations


class VerificationError(Exception):
    """The input was read and a check failed.

    ``code`` is stable across releases. ``seq`` names the entry at fault when
    the failure concerns a single entry.
    """

    def __init__(self, code: str, message: str, *, seq: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.seq = seq


class InputError(Exception):
    """The input could not be read as a ledger directory or an export bundle."""
