"""The verification procedure.

Each check either passes, and is recorded in the report, or raises
``VerificationError`` with a stable code. Checks run in dependency order:
nothing about the entries is trusted until they hash to a signed root.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

from . import crypto
from .errors import InputError, VerificationError
from .merkle import MerkleTree, leaf_hash
from .note import (
    MLDSA_COSIGNATURE_SCHEME,
    MLDSA_LOG_SCHEME,
    Checkpoint,
    Note,
    PQStatus,
    verify_cosignature,
    verify_log_signature,
    verify_mldsa,
)
from .source import TILE_HEIGHT, TILE_WIDTH, LedgerSource, Witness, open_source

ORIGIN_PREFIX = "phylaxus.com/log/"
RECEIPT_SCHEMA = "phylaxus-ledger-receipt/1"
PQ_KEY_NAME = "log-ml-dsa-65"


@dataclass
class Options:
    log_key: bytes | None = None
    witness_keys: Sequence[tuple[str, bytes]] = ()
    trusted_checkpoints: Sequence[Path] = ()
    receipts: Sequence[Path] = ()
    require_witness: bool = False


@dataclass
class Check:
    name: str
    detail: str | None = None


@dataclass
class Report:
    input: str
    origin: str
    log_key_sha256: str
    log_key_supplied: bool
    size: int = 0
    root: str = ""
    entries_after_checkpoint: int = 0
    first_entry: str | None = None
    last_entry: str | None = None
    types: dict[str, int] = field(default_factory=dict)
    post_quantum: dict[str, Any] | None = None
    witnesses: list[dict[str, Any]] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)

    def passed(self, name: str, detail: str | None = None) -> None:
        self.checks.append(Check(name, detail))

    def to_dict(self) -> dict[str, Any]:
        return {"ok": True, **asdict(self)}


def verify(path: Path, options: Options | None = None) -> Report:
    """Verify a ledger directory or export bundle. Raises on the first failed check."""
    with open_source(Path(path)) as source:
        return _Verifier(source, options or Options()).run()


def canonical_json(value: Any) -> bytes:
    """The ledger's canonical form: sorted keys, no whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def origin_for_key(public_key: bytes) -> str:
    return ORIGIN_PREFIX + "inst_" + hashlib.sha256(public_key).hexdigest()[:16]


class _Verifier:
    checkpoint: Checkpoint
    checkpoint_text: str

    def __init__(self, source: LedgerSource, options: Options) -> None:
        self.source = source
        self.options = options
        self.public_key = options.log_key or source.log_public_key
        self.origin = source.origin
        self.report = Report(
            input=source.kind,
            origin=source.origin,
            log_key_sha256=hashlib.sha256(self.public_key).hexdigest(),
            log_key_supplied=options.log_key is not None,
        )
        self.raw_entries: list[bytes] = []
        self.entries: list[dict[str, Any]] = []
        self.tree = MerkleTree([])
        self.size = 0

    def run(self) -> Report:
        self._check_origin()
        self._check_latest_checkpoint()
        self._check_entries()
        self._check_root()
        self._check_stored_checkpoints()
        self._check_post_quantum()
        self._check_witnesses()
        self._check_trusted_checkpoints()
        self._check_receipts()
        self._check_payloads()
        if self.source.is_bundle:
            self._check_hash_tiles()
        self._summarize()
        return self.report

    # -- identity and the signed root ---------------------------------------------

    def _check_origin(self) -> None:
        if self.origin != origin_for_key(self.public_key):
            raise VerificationError("origin_mismatch", "the log name is not derived from this log key")
        self.report.passed("log name is derived from the log key")

    def _check_latest_checkpoint(self) -> None:
        if self.source.checkpoint is None:
            raise VerificationError("checkpoint_missing", "there is no checkpoint")
        self.checkpoint_text = self.source.checkpoint
        self.checkpoint = self._signed_checkpoint(self.checkpoint_text, "the latest checkpoint")
        self.size = self.checkpoint.size
        self.report.passed("latest checkpoint is signed by the log key", f"size {self.size}")

    def _check_entries(self) -> None:
        self.raw_entries = self.source.read_entries(self.size)
        if len(self.raw_entries) < self.size:
            raise VerificationError(
                "entries_missing",
                f"the checkpoint covers {self.size} entries, {len(self.raw_entries)} are present",
            )
        for seq, raw in enumerate(self.raw_entries):
            try:
                entry = json.loads(raw.decode("utf-8"))
            except ValueError:
                raise VerificationError("entry_unreadable", f"entry {seq} is not JSON", seq=seq) from None
            if not isinstance(entry, dict) or canonical_json(entry) != raw:
                raise VerificationError(
                    "entry_not_canonical", f"entry {seq} is not in canonical form", seq=seq
                )
            if entry.get("seq") != seq:
                raise VerificationError(
                    "entry_out_of_place", f"position {seq} holds entry {entry.get('seq')!r}", seq=seq
                )
            if ORIGIN_PREFIX + str(entry.get("instance")) != self.origin:
                raise VerificationError("entry_foreign", f"entry {seq} belongs to another log", seq=seq)
            self.entries.append(entry)
        self.report.passed(
            "every entry is canonical and in position", _count(len(self.entries), "entry", "entries")
        )

    def _check_root(self) -> None:
        self.tree = MerkleTree([leaf_hash(raw) for raw in self.raw_entries])
        if self.tree.root(self.size) != self.checkpoint.root:
            raise VerificationError("root_mismatch", "the entries do not hash to the signed root")
        self.report.size = self.size
        self.report.root = self.checkpoint.root.hex()
        self.report.entries_after_checkpoint = len(self.raw_entries) - self.size
        self.report.passed("entries hash to the signed root")

    def _check_stored_checkpoints(self) -> None:
        for label, text in self.source.stored_checkpoints.items():
            stored = self._signed_checkpoint(text, label)
            self._require_prefix(stored, label)
        count = len(self.source.stored_checkpoints)
        self.report.passed("every stored checkpoint matches the entries", _count(count, "checkpoint"))

    # -- second signature ---------------------------------------------------------

    def _check_post_quantum(self) -> None:
        committed = self._committed_pq_key()
        pq_key = self.source.pq_public_key
        if committed and (pq_key is None or hashlib.sha256(pq_key).hexdigest() != committed[1]):
            raise VerificationError(
                "pq_key_mismatch",
                f"entry {committed[0]} names an ML-DSA-65 key other than the one in meta.json",
                seq=committed[0],
            )
        if pq_key is None:
            return

        gaps = self._pq_gaps()
        statuses = set()
        for label, text in self._all_notes().items():
            note = Note.parse(text)
            size = Checkpoint.parse(note.text).size
            if size <= self.source.pq_since or any(lo < size <= hi for lo, hi in gaps):
                continue
            status = verify_mldsa(note, self.origin, MLDSA_LOG_SCHEME, pq_key)
            if status is PQStatus.MISSING:
                raise VerificationError("pq_signature_missing", f"{label} has no ML-DSA-65 signature")
            statuses.add(status)

        verified = statuses == {PQStatus.VERIFIED}
        if verified:
            detail = "verified"
        elif not statuses:
            detail = "no checkpoint requires it yet"
        else:
            detail = "present; install cryptography>=47 to verify it"
        self.report.post_quantum = {
            "algorithm": "ML-DSA-65",
            "key_sha256": hashlib.sha256(pq_key).hexdigest(),
            "since": self.source.pq_since,
            "gaps": [list(gap) for gap in gaps],
            "verified": verified,
        }
        self.report.passed("checkpoints carry the second (ML-DSA-65) signature", detail)

    def _committed_pq_key(self) -> tuple[int, str] | None:
        """The first entry that commits the log to an ML-DSA-65 key, as (seq, sha256)."""
        for entry in self.entries:
            meta = entry.get("meta") or {}
            if entry.get("type") == "key.rotated" and (entry.get("refs") or {}).get("key") == PQ_KEY_NAME:
                return entry["seq"], meta.get("sha256")
            if entry.get("type") == "checkpoint.meta" and meta.get("pq_sha256"):
                return entry["seq"], meta["pq_sha256"]
        return None

    def _pq_gaps(self) -> list[tuple[int, int]]:
        """Tree sizes signed by an older engine during a rollback.

        The engine records each such range when it resumes signing. Only a
        range recorded by an entry written after the range is accepted.
        """
        gaps = []
        for entry in self.entries:
            meta = entry.get("meta") or {}
            low, high = meta.get("from"), meta.get("to")
            if (
                entry.get("type") == "key.rotated"
                and meta.get("action") == "resumed"
                and (entry.get("refs") or {}).get("key") == PQ_KEY_NAME
                and isinstance(low, int)
                and isinstance(high, int)
                and entry["seq"] >= high
            ):
                gaps.append((low, high))
        return gaps

    # -- witnesses ----------------------------------------------------------------

    def _check_witnesses(self) -> None:
        witnesses = self._witnesses()
        stored_notes = {f"witness:{w.name}": w.note for w in self.source.witnesses if w.note}
        for label, text in stored_notes.items():
            self._require_prefix(self._signed_checkpoint(text, label), label)

        notes = {**self._all_notes(), **stored_notes}
        for witness in witnesses:
            self.report.witnesses.append(self._check_witness(witness, notes))

        if self.options.require_witness and not any(w["cosigned"] for w in self.report.witnesses):
            raise VerificationError(
                "not_witnessed", "no checkpoint of this log carries a witness cosignature"
            )

    def _witnesses(self) -> list[Witness]:
        supplied = [Witness(name, key, supplied=True) for name, key in self.options.witness_keys]
        names = {w.name for w in supplied}
        return supplied + [w for w in self.source.witnesses if w.name not in names]

    def _check_witness(self, witness: Witness, notes: dict[str, str]) -> dict[str, Any]:
        cosigned: dict[int, int] = {}
        pq_statuses = set()
        for text in notes.values():
            note = Note.parse(text)
            timestamp = verify_cosignature(note, witness.name, witness.public_key)
            if timestamp is None:
                continue
            cosigned[Checkpoint.parse(note.text).size] = timestamp
            if witness.pq_public_key is not None:
                pq_statuses.add(
                    verify_mldsa(note, witness.name, MLDSA_COSIGNATURE_SCHEME, witness.pq_public_key)
                )

        result: dict[str, Any] = {
            "name": witness.name,
            "key_supplied": witness.supplied,
            "cosigned": [{"size": size, "time": cosigned[size]} for size in sorted(cosigned)],
        }
        if not cosigned:
            return result
        if PQStatus.MISSING in pq_statuses:
            raise VerificationError(
                "pq_cosignature_missing", f"a cosignature by {witness.name} lacks its ML-DSA-65 line"
            )
        if pq_statuses:
            result["post_quantum"] = "verified" if pq_statuses == {PQStatus.VERIFIED} else "present"
        latest = max(cosigned)
        # Entries after the latest cosignature rest on the log's own signature
        # until the next witness round.
        result.update(latest_size=latest, entries_since=len(self.raw_entries) - latest)
        self.report.passed(
            "witness cosignatures verify",
            f"{witness.name}: {len(cosigned)} cosigned, latest at size {latest}",
        )
        return result

    # -- evidence the auditor brings ----------------------------------------------

    def _check_trusted_checkpoints(self) -> None:
        for path in self.options.trusted_checkpoints:
            text = _read_input(path)
            trusted = self._signed_checkpoint(text, str(path)) if "\n\n" in text else Checkpoint.parse(text)
            if trusted.origin != self.origin:
                raise VerificationError("checkpoint_foreign", f"{path} is for another log")
            self._require_prefix(trusted, str(path))
            self.report.passed("log extends the checkpoint you supplied", f"{path}, size {trusted.size}")

    def _check_receipts(self) -> None:
        for path in self.options.receipts:
            for receipt in _receipts_in(_read_input(path), path):
                seq = self._check_receipt(receipt, path)
                self.report.passed("receipt matches its entry", f"{path}, entry {seq}")

    def _check_receipt(self, receipt: dict[str, Any], path: Path) -> int:
        try:
            seq = int(receipt["seq"])
            leaf = bytes.fromhex(receipt["leaf_hash"])
            signature = base64.b64decode(receipt["signature"], validate=True)
            message = f"{RECEIPT_SCHEMA}\n{receipt['origin']}\n{seq}\n{leaf.hex()}\n".encode()
        except (KeyError, ValueError, TypeError, binascii.Error):
            raise VerificationError("receipt_invalid", f"{path} is not a ledger receipt") from None
        if receipt["origin"] != self.origin or not crypto.ed25519_verify(self.public_key, message, signature):
            raise VerificationError("receipt_invalid", f"{path} is not signed by this log")
        if seq >= len(self.raw_entries) or leaf_hash(self.raw_entries[seq]) != leaf:
            raise VerificationError(
                "receipt_entry_missing",
                f"the log signed a receipt for entry {seq}, and that entry is not in this log",
                seq=seq,
            )
        return seq

    # -- payloads and tiles -------------------------------------------------------

    def _check_payloads(self) -> None:
        checked = 0
        for record in self.source.records():
            if "payload" not in record:
                continue
            seq = record["seq"]
            commitment = hashlib.sha256(
                base64.b64decode(record["salt"]) + canonical_json(record["payload"])
            ).hexdigest()
            entry = self.entries[seq] if 0 <= seq < len(self.entries) else {}
            if (
                entry.get("payload_commit") != f"sha256:{commitment}"
                or entry.get("payload_ref") != record["record"]
            ):
                raise VerificationError(
                    "payload_mismatch",
                    f"the exported payload for entry {seq} is not the one that was logged",
                    seq=seq,
                )
            checked += 1
        if checked:
            self.report.passed("exported payloads match their commitments", _count(checked, "payload"))

    def _check_hash_tiles(self) -> None:
        tile_level = 0
        while self.size >> (TILE_HEIGHT * tile_level):
            count = self.size >> (TILE_HEIGHT * tile_level)
            hashes = self.tree.levels[TILE_HEIGHT * tile_level][:count]
            for index in range((count + TILE_WIDTH - 1) // TILE_WIDTH):
                width = min(TILE_WIDTH, count - index * TILE_WIDTH)
                stored = self.source.read_hash_tile(tile_level, index, width)
                if stored is None:
                    raise VerificationError("tile_missing", f"hash tile {tile_level}/{index} is missing")
                if stored != b"".join(hashes[index * TILE_WIDTH : index * TILE_WIDTH + width]):
                    raise VerificationError(
                        "tile_mismatch", f"hash tile {tile_level}/{index} does not match the entries"
                    )
            tile_level += 1
        self.report.passed("hash tiles equal the recomputed tree")

    # -- helpers ------------------------------------------------------------------

    def _signed_checkpoint(self, text: str, label: str) -> Checkpoint:
        checkpoint = verify_log_signature(Note.parse(text), self.origin, self.public_key)
        if checkpoint.origin != self.origin:
            raise VerificationError("checkpoint_foreign", f"{label} is for another log")
        return checkpoint

    def _require_prefix(self, checkpoint: Checkpoint, label: str) -> None:
        """The log must contain, unchanged, the tree that ``checkpoint`` commits to."""
        if checkpoint.size > len(self.raw_entries):
            raise VerificationError(
                "rolled_back",
                f"{label} covers {checkpoint.size} entries; this log has {len(self.raw_entries)}",
            )
        if self.tree.root(checkpoint.size) != checkpoint.root:
            raise VerificationError("history_rewritten", f"{label} does not match the entries")

    def _all_notes(self) -> dict[str, str]:
        return {**self.source.stored_checkpoints, "checkpoint": self.checkpoint_text}

    def _summarize(self) -> None:
        covered = self.entries[: self.size]
        self.report.types = dict(sorted(Counter(str(e.get("type")) for e in covered).items()))
        self.report.first_entry = covered[0].get("ts") if covered else None
        self.report.last_entry = covered[-1].get("ts") if covered else None


def _read_input(path: Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror}") from None


def _receipts_in(text: str, path: Path) -> list[dict[str, Any]]:
    """Accept a bare receipt, a screening response, or an order with ``ledger_receipts``."""
    try:
        document = json.loads(text)
    except ValueError:
        raise VerificationError("receipt_invalid", f"{path} is not JSON") from None
    if isinstance(document, dict):
        if isinstance(document.get("ledger_receipts"), list):
            return document["ledger_receipts"]
        if isinstance(document.get("ledger_receipt"), dict):
            return [document["ledger_receipt"]]
        return [document]
    raise VerificationError("receipt_invalid", f"{path} is not a ledger receipt")


def _count(number: int, singular: str, plural: str = "") -> str:
    return f"{number} {singular if number == 1 else plural or singular + 's'}"
