import hashlib
import os

import pytest

from audit_verify import _ed25519
from audit_verify.merkle import EMPTY_ROOT, MerkleTree, leaf_hash, node_hash

# RFC 8032, section 7.1: (public key, message, signature).
RFC8032_VECTORS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize("public, message, signature", RFC8032_VECTORS)
def test_ed25519_accepts_rfc8032_vectors(public, message, signature):
    assert _ed25519.verify(bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature))


@pytest.mark.parametrize("public, message, signature", RFC8032_VECTORS)
def test_ed25519_rejects_altered_inputs(public, message, signature):
    public, message, signature = bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
    flipped = bytes([signature[0] ^ 1]) + signature[1:]
    assert not _ed25519.verify(public, message + b"x", signature)
    assert not _ed25519.verify(public, message, flipped)
    assert not _ed25519.verify(public, message, signature[:63])


def test_ed25519_rejects_non_canonical_scalar():
    public, message, signature = (bytes.fromhex(v) for v in RFC8032_VECTORS[0])
    s = int.from_bytes(signature[32:], "little") + _ed25519._L
    assert not _ed25519.verify(public, message, signature[:32] + s.to_bytes(32, "little"))


def test_ed25519_matches_cryptography_on_random_keys():
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    for _ in range(8):
        key = ed25519.Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        message = os.urandom(64)
        assert _ed25519.verify(public, message, key.sign(message))


def reference_root(leaves):
    """RFC 6962, section 2.1, transcribed directly."""
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(reference_root(leaves[:split]), reference_root(leaves[split:]))


def test_merkle_root_matches_rfc6962_definition_for_every_prefix():
    leaves = [leaf_hash(str(i).encode()) for i in range(70)]
    tree = MerkleTree(leaves)
    for size in range(len(leaves) + 1):
        assert tree.root(size) == reference_root(leaves[:size])


def test_merkle_root_of_empty_tree_is_hash_of_empty_string():
    assert MerkleTree([]).root() == hashlib.sha256(b"").digest()


def test_merkle_root_rejects_sizes_beyond_the_tree():
    with pytest.raises(ValueError):
        MerkleTree([leaf_hash(b"a")]).root(2)
