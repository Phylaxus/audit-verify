# audit-verify

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25200117.svg)](https://doi.org/10.5281/zenodo.25200117)
[![PyPI](https://img.shields.io/pypi/v/phylaxus-audit-verify)](https://pypi.org/project/phylaxus-audit-verify/)

Part of the open formats published by [Phylaxus](https://phylaxus.com/open-source/).

Offline verifier for Phylaxus audit ledgers.

A Phylaxus installation writes every screening verdict, order decision and
customer verification event to an append-only ledger on the provider's own
host. `audit-verify` checks an export of that ledger without trusting the
system that produced it. It recomputes the Merkle tree, verifies every
signature, and fails on the first entry that was edited, removed, reordered
or inserted after the fact.

It needs Python 3.10 or later and nothing else. It shares no code with the
Phylaxus engine: hashing, proofs and signature verification are implemented
here from the public specifications listed under [Formats](#formats).

## Install

```bash
pipx install phylaxus-audit-verify
```

Or run it from a checkout without installing anything:

```bash
PYTHONPATH=src python3 -m audit_verify --help
```

`cryptography` 47 or later is optional. With it installed, the verifier also
checks the post-quantum signature on each checkpoint and runs faster on large
exports:

```bash
pipx install "phylaxus-audit-verify[pq]"
```

## Usage

```
audit-verify EXPORT [--log-key BASE64] [--witness-key NAME:BASE64]
                    [--trusted-checkpoint FILE] [--receipt FILE]
                    [--require-witness] [--json]
```

`EXPORT` is an export bundle (a directory or a `.tar.gz`) or a live ledger
directory on the host. Run against the bundled test fixture:

```console
$ audit-verify tests/fixtures/bundle --log-key Qw5ZQbRlPxa0iAoCjzrf+iUIbifdaajTdSaTRHMFiYI= --require-witness
VERIFIED  phylaxus.com/log/inst_a90b7436fc435107

  entries   11 (2027-03-02T14:05:25.482Z to 2027-03-02T14:06:35.482Z)
  root      c5af587445f13c189c86de76be78df852a6e780ace6f17b5b92e7fe8aa0ed118
  log key   sha256:a90b7436fc435107  supplied

  pass  log name is derived from the log key
  pass  latest checkpoint is signed by the log key  (size 11)
  pass  every entry is canonical and in position  (11 entries)
  pass  entries hash to the signed root
  pass  every stored checkpoint matches the entries  (2 checkpoints)
  pass  checkpoints carry the second (ML-DSA-65) signature  (verified)
  pass  witness cosignatures verify  (witness.example.test: 1 cosigned, latest at size 9)
  pass  exported payloads match their commitments  (8 payloads)
  pass  hash tiles equal the recomputed tree
```

`--json` prints the full report, including entry counts by event type and
every witness cosignature found.

### Exit status

| Code | Meaning |
|---|---|
| 0 | Every check passed. |
| 1 | A check failed. The output names the check and, when one is at fault, the entry. |
| 2 | The input could not be read, or the arguments are invalid. |

A failure prints one line with a stable error code:

```console
$ audit-verify export/
FAILED  entry_not_canonical (entry 3): entry 3 is not in canonical form
```

With `--json`, the same failure is printed as
`{"ok": false, "error": "entry_not_canonical", "detail": "...", "seq": 3}`.

## What is checked

| # | Check | Detects |
|---|---|---|
| 1 | The log name is derived from the log key. | A log presented under another installation's name. |
| 2 | The latest checkpoint is signed by the log key. | A forged or altered checkpoint. |
| 3 | Every entry is canonical JSON at the position its `seq` names. | Edited, reordered or reformatted entries. |
| 4 | The entries hash to the root in the signed checkpoint. | Any edit, deletion or insertion inside the signed tree. |
| 5 | Every checkpoint the ledger kept matches the same entries. | A log that was rewritten rather than appended to. |
| 6 | Checkpoints carry the ML-DSA-65 signature once that key exists. | A checkpoint signed with the classical key alone after the switch. |
| 7 | Witness cosignatures verify, and each cosigned tree is a prefix of this log. | A log rolled back or forked after a witness saw it. |
| 8 | Checkpoints you supply are prefixes of this log. | History rewritten since you kept that checkpoint. |
| 9 | Receipts you supply are signed by the log, and their entries are present. | Entries removed after the receipt was issued. |
| 10 | Exported payloads match the salted commitments in their entries. | A payload replaced in the export. |
| 11 | In a bundle, the stored hash tiles equal the recomputed tree. | Tiles and entries that disagree. |

## Trust model

Checks 1 to 6 prove that the export is internally consistent and was signed
by the key named in it. They cannot prove that the key is the right one:
whoever controls the host controls that key. Close the gap with evidence kept
outside the host.

- **The log key.** Record it when the installation is set up and pass it with
  `--log-key`. Without it, the report states that the key came from the input.
- **A witness.** A witness cosigns checkpoints from outside the host, and a
  cosigned checkpoint cannot be taken back without the witness's key. Use
  `--require-witness`, and `--witness-key` for a witness you run yourself.
- **Receipts and checkpoints you kept.** Every API response carries a signed
  receipt. Pass stored receipts with `--receipt` (a bare receipt, a screening
  response, or an order with `ledger_receipts`), and earlier checkpoints with
  `--trusted-checkpoint`.

Entries written after the latest witness cosignature are covered by the log's
own signature only; the JSON report gives their count as `entries_since`.

A ledger never contains a raw sequence. Entries refer to sequences by SHA-256.

## Formats

| Element | Specification |
|---|---|
| Merkle tree hashing | [RFC 6962, section 2.1](https://www.rfc-editor.org/rfc/rfc6962#section-2.1) |
| Signatures | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) (Ed25519), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA-65) |
| Signed notes and checkpoints | [C2SP signed-note](https://c2sp.org/signed-note), [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint) |
| Witness cosignatures | [C2SP tlog-cosignature](https://c2sp.org/tlog-cosignature) |
| Bundle layout | [C2SP tlog-tiles](https://c2sp.org/tlog-tiles) |

The parts specific to Phylaxus (entry fields, receipts, payload commitments
and the second signature line) are described in [docs/FORMAT.md](https://github.com/Phylaxus/audit-verify/blob/main/docs/FORMAT.md).

## Development

```bash
pip install -e ".[test]"
pytest
```

`tests/fixtures` holds a small ledger and its export, written by the Phylaxus
engine with throwaway keys. The tests damage copies of them and assert that
each kind of tampering fails with the expected error code. CI runs the suite
with the standard library alone and again with `cryptography` installed.

## Security

Report vulnerabilities to security@phylaxus.com.

## Citation

Cite this software as:

> Soliman, Z. (2026). *audit-verify* (Version 1.0.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.25200118

`https://doi.org/10.5281/zenodo.25200117` always resolves to the latest release.
The format and its verification are described in:

> Soliman, Z. (2026). *Verifiable Nucleic Acid Synthesis Screening Without Sequence Egress: Offline Synthesis Permits and Tamper-Evident Audit Ledgers*. Technical report, version 1.0. Zenodo. https://doi.org/10.5281/zenodo.25198153

`CITATION.cff` holds the same metadata in machine-readable form.

## License

[MIT](https://github.com/Phylaxus/audit-verify/blob/main/LICENSE)
