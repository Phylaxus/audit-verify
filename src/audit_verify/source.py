"""Reading a ledger: an export bundle (directory or .tar.gz) or a live ledger directory.

Export bundle layout (tlog-tiles, https://c2sp.org/tlog-tiles):

    checkpoint                     latest signed checkpoint
    tile/entries/<path>[.p/<w>]    entry bundles, 256 entries each
    tile/<level>/<path>[.p/<w>]    hash tiles of height 8
    phylaxus/meta.json             log key, origin, witnesses
    phylaxus/checkpoints/*.note    checkpoints kept by the ledger
    phylaxus/records.jsonl         exported payloads, when requested

Live ledger directory layout:

    checkpoint, meta.json, checkpoints/*.note
    entries/NNNNNN.jsonl           one canonical JSON entry per line
    witness.json, witnesses/*.json witness state
"""

from __future__ import annotations

import base64
import contextlib
import json
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .errors import InputError, VerificationError

TILE_WIDTH = 256
TILE_HEIGHT = 8


@dataclass(frozen=True)
class Witness:
    name: str
    public_key: bytes
    pq_public_key: bytes | None = None
    note: str | None = None
    supplied: bool = False


@dataclass
class LedgerSource:
    kind: str  # "bundle" or "ledger"
    path: Path
    origin: str
    log_public_key: bytes
    pq_public_key: bytes | None
    pq_since: int
    checkpoint: str | None
    stored_checkpoints: dict[str, str] = field(default_factory=dict)
    witnesses: list[Witness] = field(default_factory=list)

    @property
    def is_bundle(self) -> bool:
        return self.kind == "bundle"

    def read_entries(self, size: int) -> list[bytes]:
        """Raw entry lines. A bundle yields exactly ``size``; a live ledger may hold more."""
        return self._read_bundle_entries(size) if self.is_bundle else self._read_live_entries()

    def read_hash_tile(self, level: int, index: int, width: int) -> bytes | None:
        return _read_bytes(_tile_file(self.path / "tile" / str(level), index, width))

    def records(self) -> Iterator[dict]:
        path = self.path / "phylaxus" / "records.jsonl"
        if not path.is_file():
            return
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)

    def _read_bundle_entries(self, size: int) -> list[bytes]:
        entries: list[bytes] = []
        for index in range((size + TILE_WIDTH - 1) // TILE_WIDTH):
            width = min(TILE_WIDTH, size - index * TILE_WIDTH)
            data = _read_bytes(_tile_file(self.path / "tile" / "entries", index, width))
            if data is None:
                raise VerificationError("entries_missing", f"entry bundle {index} is missing")
            bundle = _split_entry_bundle(data)
            if bundle is None or len(bundle) != width:
                raise VerificationError("entries_missing", f"entry bundle {index} is damaged")
            entries.extend(bundle)
        return entries

    def _read_live_entries(self) -> list[bytes]:
        entries: list[bytes] = []
        for segment in sorted((self.path / "entries").glob("[0-9]*.jsonl")):
            lines = segment.read_bytes().split(b"\n")
            lines.pop()  # anything after the last newline is an unfinished write
            entries.extend(lines)
        return entries


@contextlib.contextmanager
def open_source(path: Path) -> Iterator[LedgerSource]:
    """Open a bundle directory, a .tar.gz bundle, or a live ledger directory."""
    if not path.exists():
        raise InputError(f"{path} does not exist")
    if path.is_file():
        with tempfile.TemporaryDirectory(prefix="audit-verify-") as scratch:
            yield _load(_extract(path, Path(scratch)))
    else:
        yield _load(path)


def _load(path: Path) -> LedgerSource:
    if (path / "phylaxus" / "meta.json").is_file():
        return _load_bundle(path)
    if (path / "meta.json").is_file():
        return _load_live(path)
    raise InputError(f"{path} is neither an export bundle nor a ledger directory")


def _load_bundle(path: Path) -> LedgerSource:
    meta = _read_json(path / "phylaxus" / "meta.json")
    witnesses = meta.get("witnesses") or ([meta["witness"]] if meta.get("witness") else [])
    return LedgerSource(
        kind="bundle",
        path=path,
        origin=meta["origin"],
        log_public_key=_b64(meta["log_public_key"]),
        pq_public_key=_b64(meta["pq_public_key"]) if meta.get("pq_public_key") else None,
        pq_since=int(meta.get("pq_since", 0)),
        checkpoint=_read_text(path / "checkpoint"),
        stored_checkpoints=_read_notes(path / "phylaxus" / "checkpoints"),
        witnesses=[
            Witness(
                name=w["name"],
                public_key=_b64(w["public_key"]),
                pq_public_key=_b64(w["pq_public_key"]) if w.get("pq_public_key") else None,
                note=w.get("note"),
            )
            for w in witnesses
        ],
    )


def _load_live(path: Path) -> LedgerSource:
    meta = _read_json(path / "meta.json")
    state_files = [path / "witness.json"]
    extra = path / "witnesses"
    if extra.is_dir():
        state_files += sorted(
            p for p in extra.glob("*.json") if not p.name.endswith((".conflict.json", ".hint.json"))
        )
    witnesses = []
    for state_file in state_files:
        if state_file.is_file():
            state = _read_json(state_file)
            witnesses.append(
                Witness(
                    name=state["witness"],
                    public_key=_b64(state["witness_key"]),
                    pq_public_key=_b64(state["witness_pq_key"]) if state.get("witness_pq_key") else None,
                    note=state.get("note"),
                )
            )
    return LedgerSource(
        kind="ledger",
        path=path,
        origin=meta["origin"],
        log_public_key=_b64(meta["public_key"]),
        pq_public_key=_b64(meta["pq_public_key"]) if meta.get("pq_public_key") else None,
        pq_since=int(meta.get("pq_since", 0)),
        checkpoint=_read_text(path / "checkpoint"),
        stored_checkpoints=_read_notes(path / "checkpoints"),
        witnesses=witnesses,
    )


def _extract(archive: Path, target: Path) -> Path:
    try:
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                parts = Path(member.name).parts
                if member.name.startswith("/") or ".." in parts or not (member.isfile() or member.isdir()):
                    raise InputError(f"{archive} contains an unsafe path: {member.name}")
            if hasattr(tarfile, "data_filter"):
                tar.extractall(target, filter="data")
            else:  # pragma: no cover - Python without the extraction filters
                tar.extractall(target)
    except tarfile.TarError as error:
        raise InputError(f"{archive} is not a readable archive: {error}") from None
    children = list(target.iterdir())
    return children[0] if len(children) == 1 and children[0].is_dir() else target


def tile_path(index: int) -> str:
    """tlog-tiles path for a tile index: 1234067 becomes x001/x234/067."""
    groups = [f"{index % 1000:03d}"]
    index //= 1000
    while index:
        groups.append(f"{index % 1000:03d}")
        index //= 1000
    groups.reverse()
    return "/".join([f"x{g}" for g in groups[:-1]] + groups[-1:])


def _tile_file(base: Path, index: int, width: int) -> Path:
    path = base / tile_path(index)
    return path if width == TILE_WIDTH else path.with_name(f"{path.name}.p") / str(width)


def _split_entry_bundle(data: bytes) -> list[bytes] | None:
    """Entries of a tlog-tiles entry bundle: each is a big-endian uint16 length, then bytes."""
    entries, position = [], 0
    while position < len(data):
        length = int.from_bytes(data[position : position + 2], "big")
        end = position + 2 + length
        if end > len(data):
            return None
        entries.append(data[position + 2 : end])
        position = end
    return entries


def _read_notes(directory: Path) -> dict[str, str]:
    if not directory.is_dir():
        return {}
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(directory.glob("*.note"))}


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise InputError(f"cannot read {path}: {error}") from None


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _read_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _b64(value: str) -> bytes:
    return base64.b64decode(value)
