import json
import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


class Bundle:
    """A writable copy of the fixture export bundle, with helpers to damage it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        # The fixture holds fewer than 256 entries, so they sit in one partial bundle.
        size = json.loads((path / "phylaxus" / "meta.json").read_text())["size"]
        self.entry_tile = path / "tile" / "entries" / "000.p" / str(size)

    def entries(self) -> list[bytes]:
        data, entries, position = self.entry_tile.read_bytes(), [], 0
        while position < len(data):
            length = int.from_bytes(data[position : position + 2], "big")
            entries.append(data[position + 2 : position + 2 + length])
            position += 2 + length
        return entries

    def write_entries(self, entries: list[bytes]) -> None:
        self.entry_tile.write_bytes(b"".join(len(e).to_bytes(2, "big") + e for e in entries))

    def edit_entry(self, seq: int, edit) -> None:
        entries = self.entries()
        entries[seq] = edit(entries[seq])
        self.write_entries(entries)


@pytest.fixture
def keys() -> dict:
    return json.loads((FIXTURES / "keys.json").read_text())


@pytest.fixture
def bundle(tmp_path) -> Bundle:
    return Bundle(Path(shutil.copytree(FIXTURES / "bundle", tmp_path / "bundle")))


@pytest.fixture
def ledger_dir(tmp_path) -> Path:
    return Path(shutil.copytree(FIXTURES / "ledger", tmp_path / "ledger"))


@pytest.fixture
def receipt_file() -> Path:
    return FIXTURES / "receipt.json"
