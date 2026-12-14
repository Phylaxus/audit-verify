"""Merkle tree hashing as defined in RFC 6962, section 2.1 (and RFC 9162)."""

from __future__ import annotations

import hashlib
from typing import Sequence

EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleTree:
    """Every level of the tree over a list of leaf hashes.

    ``levels[0]`` holds the leaves and ``levels[n][i]`` the root of the
    perfect subtree of height ``n`` that starts at leaf ``i * 2**n``. Keeping
    all levels makes the root of any prefix, and any hash tile, a lookup.
    """

    def __init__(self, leaves: Sequence[bytes]) -> None:
        self.levels: list[list[bytes]] = [list(leaves)]
        while len(self.levels[-1]) > 1:
            below = self.levels[-1]
            self.levels.append([node_hash(below[i], below[i + 1]) for i in range(0, len(below) - 1, 2)])

    @property
    def size(self) -> int:
        return len(self.levels[0])

    def root(self, size: int | None = None) -> bytes:
        """Root of the tree over the first ``size`` leaves."""
        size = self.size if size is None else size
        if not 0 <= size <= self.size:
            raise ValueError(f"size {size} is outside the tree of {self.size} leaves")
        if size == 0:
            return EMPTY_ROOT
        # A tree of `size` leaves is the perfect subtrees of its binary
        # decomposition, largest first, folded together from the right.
        subtrees = []
        start = 0
        for height in range(size.bit_length() - 1, -1, -1):
            if size >> height & 1:
                subtrees.append(self.levels[height][start >> height])
                start += 1 << height
        root = subtrees.pop()
        while subtrees:
            root = node_hash(subtrees.pop(), root)
        return root
