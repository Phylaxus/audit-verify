# Ledger format

This document describes what `audit-verify` reads. Where Phylaxus follows a
public specification it links to it and lists only the parameters it uses.

Notation: `||` is concatenation, `H` is SHA-256, `0x0A` is a newline byte.

## Log identity

Each installation has an Ed25519 log key. Its name, the *origin*, is derived
from that key so that a log cannot claim another installation's name:

```
instance = "inst_" || hex(H(log_public_key))[0:16]
origin   = "phylaxus.com/log/" || instance
```

## Entries

One entry per event, serialized as canonical JSON: keys sorted, no
whitespace, UTF-8, non-ASCII characters not escaped. A stored entry that is
not byte-for-byte canonical is rejected.

```json
{"actor":{"id":"engine","kind":"system"},"alg":"sha256-rfc6962+ed25519",
 "instance":"inst_a90b7436fc435107","meta":{"verdict":"CLEAR"},
 "payload_commit":"sha256:9296…","payload_ref":"rec_a7fe22d5bbecffa9da03b31a",
 "refs":{"seq_hash":"4c1d…"},"seq":4,"ts":"2027-03-02T14:05:53.482Z",
 "type":"screening.result","v":1}
```

| Field | Content |
|---|---|
| `v` | Entry format version. Currently `1`. |
| `alg` | Hash and signature suite. Currently `sha256-rfc6962+ed25519`. |
| `seq` | Position in the log, from 0. |
| `ts` | UTC time with milliseconds. |
| `instance` | The installation, as above. Every entry must name its own log. |
| `type` | Event type, such as `screening.result` or `order.disposition`. |
| `actor` | `{"kind", "id"}`: who caused the event. |
| `refs`, `meta` | Flat objects of strings and numbers. Sequences appear only as `seq_hash`, a SHA-256. |
| `payload_commit` | `"sha256:" || hex(H(salt || canonical_json(payload)))`, when the event has a payload. |
| `payload_ref` | Identifier of the encrypted record that holds the payload and its 32-byte salt. |

The salt keeps a payload from being guessed from its commitment. Payloads
stay on the host, encrypted, unless they are exported.

## Tree

Entries are the leaves of an RFC 6962 Merkle tree:

```
leaf = H(0x00 || entry)
node = H(0x01 || left || right)
```

## Checkpoints

A checkpoint is a [signed note](https://c2sp.org/signed-note) whose body
follows [tlog-checkpoint](https://c2sp.org/tlog-checkpoint):

```
<origin>
<tree size>
<base64 root hash>

— <origin> <base64(key_id || signature)>
— <origin> <base64(key_id || ml_dsa_signature)>
```

| Line | Key ID | Signature |
|---|---|---|
| Ed25519 | `H(origin || 0x0A || 0x01 || log_public_key)[0:4]` | Ed25519 over the note body, 64 bytes. |
| ML-DSA-65 | `H(origin || 0x0A || 0xFF || "phylaxus.com/ml-dsa-65/checkpoint/v1" || pq_public_key)[0:4]` | ML-DSA-65 over the note body, 3309 bytes. |

The ML-DSA-65 line uses the signed-note extension mechanism (algorithm byte
`0xFF` plus a scheme identifier), so standard note verifiers ignore it.

Once the log has an ML-DSA-65 key, every checkpoint of a tree larger than
`pq_since` must carry both lines. The log commits to that key in its first
`key.rotated` entry with `refs.key = "log-ml-dsa-65"` (`meta.sha256` is the
key's hash), or in a `checkpoint.meta` entry with `meta.pq_sha256`. If an
update is rolled back, checkpoints made by the older engine carry one line;
the engine records each such range in a later `key.rotated` entry with
`meta.action = "resumed"` and `meta.from` / `meta.to` tree sizes.

## Witness cosignatures

Witnesses cosign checkpoints as defined in
[tlog-cosignature](https://c2sp.org/tlog-cosignature):

```
message = "cosignature/v1" || 0x0A || "time " || <timestamp> || 0x0A || <note body>
key_id  = H(witness_name || 0x0A || 0x04 || witness_public_key)[0:4]
data    = uint64_be(timestamp) || Ed25519(message)
```

A witness with an ML-DSA-65 key adds a second line with scheme
`phylaxus.com/ml-dsa-65/cosignature/v1` and data
`uint64_be(timestamp) || ML-DSA-65(message)`.

## Receipts

Every API call that writes to the ledger returns a receipt:

```json
{
  "schema": "phylaxus-ledger-receipt/1",
  "origin": "phylaxus.com/log/inst_a90b7436fc435107",
  "seq": 8,
  "type": "screening.result",
  "ts": "2027-03-02T14:06:21.482Z",
  "leaf_hash": "<hex leaf hash of the entry>",
  "signature": "<base64 Ed25519 signature by the log key>"
}
```

The signature covers:

```
"phylaxus-ledger-receipt/1" || 0x0A || origin || 0x0A || seq || 0x0A || hex(leaf_hash) || 0x0A
```

`type` and `ts` are informational. They are bound through the leaf hash,
which commits to the whole entry.

## Export bundle

An export bundle is the tree at one checkpoint, laid out as
[tlog-tiles](https://c2sp.org/tlog-tiles) with tile width 256 and height 8,
plus Phylaxus metadata:

```
checkpoint                        the checkpoint the bundle covers
tile/entries/<path>[.p/<width>]   entry bundles (uint16 big-endian length, then the entry)
tile/<level>/<path>[.p/<width>]   hash tiles
phylaxus/meta.json                origin, keys, tree size and root, witnesses
phylaxus/checkpoints/*.note       checkpoints the ledger kept
phylaxus/records.jsonl            exported payloads, when requested
```

`meta.json`:

| Field | Content |
|---|---|
| `schema` | `phylaxus-ledger-export/1` |
| `origin`, `instance` | Log identity. |
| `log_public_key` | Base64 Ed25519 public key. |
| `pq_public_key`, `pq_since` | Base64 ML-DSA-65 public key, and the tree size after which it is required. |
| `size`, `root` | The tree the bundle covers. |
| `witnesses` | `{name, public_key, pq_public_key?, note, size, time}` per witness. `note` is the latest cosigned checkpoint. |

Each line of `records.jsonl` is `{"seq", "record", "salt", "payload"}` with
the salt in base64.

## Live ledger directory

The directory the engine writes to on the host:

```
meta.json                 origin, public_key, pq_public_key, pq_since
checkpoint                latest checkpoint
checkpoints/*.note        kept checkpoints
entries/NNNNNN.jsonl      entries, one per line; a trailing partial line is an unfinished write
witness.json              {witness, witness_key, witness_pq_key?, note} for the primary witness
witnesses/*.json          the same, for additional witnesses
```
