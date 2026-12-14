"""Command line interface.

Exit status: 0 when every check passes, 1 when a check fails, 2 when the
input cannot be read or the arguments are wrong.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from pathlib import Path
from typing import Sequence, TextIO

from . import __version__
from .errors import InputError, VerificationError
from .verify import Options, Report, verify

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_INPUT = 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        options = Options(
            log_key=_decode_key(args.log_key, "--log-key") if args.log_key else None,
            witness_keys=[_parse_witness(value) for value in args.witness_key],
            trusted_checkpoints=args.trusted_checkpoint,
            receipts=args.receipt,
            require_witness=args.require_witness,
        )
    except ValueError as error:
        parser.error(str(error))

    try:
        report = verify(args.path, options)
    except VerificationError as failure:
        _emit_failure(failure, as_json=args.json)
        return EXIT_FAILED
    except InputError as error:
        _emit_error("input_unreadable", str(error), as_json=args.json)
        return EXIT_INPUT

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_report(report, sys.stdout)
    return EXIT_OK


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-verify",
        description="Verify a Phylaxus audit ledger or export bundle, offline.",
    )
    parser.add_argument("path", type=Path, help="export bundle (directory or .tar.gz) or ledger directory")
    parser.add_argument(
        "--log-key", metavar="BASE64", help="the log's Ed25519 public key, from your own records"
    )
    parser.add_argument(
        "--witness-key",
        metavar="NAME:BASE64",
        action="append",
        default=[],
        help="a witness public key; repeat for more than one",
    )
    parser.add_argument(
        "--trusted-checkpoint",
        metavar="FILE",
        type=Path,
        action="append",
        default=[],
        help="a checkpoint you kept earlier; the log must extend it",
    )
    parser.add_argument(
        "--receipt",
        metavar="FILE",
        type=Path,
        action="append",
        default=[],
        help="a receipt, screening response or order returned by the API",
    )
    parser.add_argument(
        "--require-witness",
        action="store_true",
        help="fail unless a witness cosigned a checkpoint of this log",
    )
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _decode_key(value: str, flag: str) -> bytes:
    try:
        key = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise ValueError(f"{flag}: not valid base64") from None
    if len(key) != 32:
        raise ValueError(f"{flag}: an Ed25519 public key is 32 bytes, got {len(key)}")
    return key


def _parse_witness(value: str) -> tuple[str, bytes]:
    name, separator, encoded = value.rpartition(":")
    if not separator or not name:
        raise ValueError("--witness-key: expected NAME:BASE64")
    return name, _decode_key(encoded, "--witness-key")


def _print_report(report: Report, out: TextIO) -> None:
    key_note = "supplied" if report.log_key_supplied else "from the input; compare it with the key you hold"
    span = f" ({report.first_entry} to {report.last_entry})" if report.first_entry else ""
    print(f"VERIFIED  {report.origin}", file=out)
    print(file=out)
    print(f"  entries   {report.size}{span}", file=out)
    if report.entries_after_checkpoint:
        print(f"            {report.entries_after_checkpoint} more after the latest checkpoint", file=out)
    print(f"  root      {report.root}", file=out)
    print(f"  log key   sha256:{report.log_key_sha256[:16]}  {key_note}", file=out)
    print(file=out)
    for check in report.checks:
        detail = f"  ({check.detail})" if check.detail else ""
        print(f"  pass  {check.name}{detail}", file=out)


def _emit_failure(failure: VerificationError, *, as_json: bool) -> None:
    if as_json:
        print(
            json.dumps(
                {"ok": False, "error": failure.code, "detail": str(failure), "seq": failure.seq}, indent=2
            )
        )
        return
    where = f" (entry {failure.seq})" if failure.seq is not None else ""
    print(f"FAILED  {failure.code}{where}: {failure}", file=sys.stderr)


def _emit_error(code: str, message: str, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"ok": False, "error": code, "detail": message}, indent=2))
    else:
        print(f"ERROR  {message}", file=sys.stderr)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
