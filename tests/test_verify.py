import base64
import json
import tarfile

import pytest

from audit_verify import InputError, Options, VerificationError, verify
from audit_verify.crypto import mldsa65_available


def failure(path, options=None) -> VerificationError:
    with pytest.raises(VerificationError) as caught:
        verify(path, options)
    return caught.value


def log_key(keys) -> bytes:
    return base64.b64decode(keys["log_public_key"])


def witness(keys) -> tuple[str, bytes]:
    return keys["witness"]["name"], base64.b64decode(keys["witness"]["public_key"])


# -- intact input ------------------------------------------------------------------


def test_intact_bundle_verifies(bundle, keys):
    report = verify(bundle.path, Options(log_key=log_key(keys), require_witness=True))

    assert report.origin == keys["origin"]
    assert report.size == 11
    assert report.log_key_supplied
    assert report.types["screening.result"] == 3
    assert report.first_entry < report.last_entry
    assert [w["name"] for w in report.witnesses] == ["witness.example.test"]
    assert "hash tiles equal the recomputed tree" in [c.name for c in report.checks]


def test_intact_live_ledger_verifies(ledger_dir, receipt_file, keys):
    report = verify(ledger_dir, Options(log_key=log_key(keys), receipts=[receipt_file]))

    assert report.input == "ledger"
    assert report.size == 12
    assert "receipt matches its entry" in [c.name for c in report.checks]


def test_tar_gz_bundle_verifies(bundle, tmp_path):
    archive = tmp_path / "export.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(bundle.path, arcname="export")

    assert verify(archive).size == 11


def test_post_quantum_signature_is_reported(bundle):
    report = verify(bundle.path)

    assert report.post_quantum["algorithm"] == "ML-DSA-65"
    assert report.post_quantum["verified"] is mldsa65_available()


def test_trusted_checkpoint_that_the_log_extends_passes(bundle):
    kept = bundle.path / "phylaxus" / "checkpoints" / "000000000009.note"

    report = verify(bundle.path, Options(trusted_checkpoints=[kept]))

    assert "log extends the checkpoint you supplied" in [c.name for c in report.checks]


# -- keys -------------------------------------------------------------------------


def test_wrong_log_key_is_rejected(bundle, keys):
    _, other_key = witness(keys)

    assert failure(bundle.path, Options(log_key=other_key)).code == "origin_mismatch"


def test_require_witness_fails_when_the_supplied_key_never_cosigned(bundle, keys):
    name, _ = witness(keys)
    unrelated = log_key(keys)

    options = Options(witness_keys=[(name, unrelated)], require_witness=True)

    assert failure(bundle.path, options).code == "not_witnessed"


# -- tampering ----------------------------------------------------------------------


def test_edited_entry_breaks_the_root(bundle):
    bundle.edit_entry(4, lambda e: e.replace(b'"CLEAR"', b'"BLOCK"'))

    assert failure(bundle.path).code == "root_mismatch"


def test_non_canonical_entry_is_named(bundle):
    bundle.edit_entry(4, lambda e: e.replace(b'"seq":4', b'"seq": 4'))

    error = failure(bundle.path)
    assert (error.code, error.seq) == ("entry_not_canonical", 4)


def test_reordered_entries_are_detected(bundle):
    entries = bundle.entries()
    entries[4], entries[5] = entries[5], entries[4]
    bundle.write_entries(entries)

    error = failure(bundle.path)
    assert (error.code, error.seq) == ("entry_out_of_place", 4)


def test_deleted_entry_is_detected(bundle):
    bundle.write_entries(bundle.entries()[:-1])

    assert failure(bundle.path).code == "entries_missing"


def test_forged_checkpoint_root_is_rejected(bundle):
    checkpoint = bundle.path / "checkpoint"
    lines = checkpoint.read_text().split("\n")
    lines[2] = base64.b64encode(bytes(32)).decode()
    checkpoint.write_text("\n".join(lines))

    assert failure(bundle.path).code == "checkpoint_signature"


def test_rewritten_history_contradicts_a_trusted_checkpoint(bundle, tmp_path):
    kept = (bundle.path / "phylaxus" / "checkpoints" / "000000000009.note").read_text()
    lines = kept.split("\n\n")[0].split("\n")
    lines[1] = "50"
    claimed = tmp_path / "claimed.checkpoint"
    claimed.write_text("\n".join(lines) + "\n")

    assert failure(bundle.path, Options(trusted_checkpoints=[claimed])).code == "rolled_back"


def test_altered_payload_is_detected(bundle):
    records = bundle.path / "phylaxus" / "records.jsonl"
    lines = records.read_text().splitlines()
    record = json.loads(lines[0])
    record["payload"]["status"] = "rejected"
    lines[0] = json.dumps(record)
    records.write_text("\n".join(lines) + "\n")

    error = failure(bundle.path)
    assert (error.code, error.seq) == ("payload_mismatch", record["seq"])


def test_altered_hash_tile_is_detected(bundle):
    tile = next((bundle.path / "tile" / "0").rglob("*/*"))
    data = bytearray(tile.read_bytes())
    data[0] ^= 1
    tile.write_bytes(bytes(data))

    assert failure(bundle.path).code == "tile_mismatch"


def test_forged_receipt_is_rejected(ledger_dir, receipt_file, tmp_path):
    receipt = json.loads(receipt_file.read_text())
    receipt["seq"] += 1
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(receipt))

    assert failure(ledger_dir, Options(receipts=[forged])).code == "receipt_invalid"


# -- unreadable input ----------------------------------------------------------------


def test_missing_path_is_an_input_error(tmp_path):
    with pytest.raises(InputError):
        verify(tmp_path / "absent")


def test_unrelated_directory_is_an_input_error(tmp_path):
    with pytest.raises(InputError):
        verify(tmp_path)
