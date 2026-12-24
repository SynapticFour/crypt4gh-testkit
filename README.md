# crypt4gh-testkit

Shared test vectors for the [Crypt4GH](https://samtools.github.io/hts-specs/crypt4gh.pdf) file
encryption format, version 1, and the key file formats its implementations read.

Crypt4GH encrypts a file for one or more recipients with X25519 and ChaCha20-Poly1305 in 64 KiB
segments. Because segments are independent, an encrypted file can be read at any byte offset, and
an edit list lets a file be cut down or re-shared by rewriting only its header. Nothing in the format
is specific to genomics.

The vectors can be used by any implementation, in any language, at any level of abstraction. The
simplest integration decrypts each file, checks that it succeeds only when `expect` is `success`,
and compares the plaintext with the `payload` hash. Vectors for features an implementation does not
offer (ranges, edit lists, OpenSSH keys, a key derivation function) can be skipped.

The design follows the [age test vectors](https://github.com/C2SP/CCTV/tree/main/age) of the
Community Cryptography Test Vectors project: one file per case, a small text header, then the
encrypted file. Credit for the approach goes there.

Current results for the implementations with a runner in this repository are in
[RESULTS.md](RESULTS.md).

## Layout

| Path | Contents |
| --- | --- |
| `testdata/file/` | encrypted files: valid, broken, and the limits of format version 1 |
| `testdata/key/` | Crypt4GH private and public key files, OpenSSH ed25519 keys |
| `extensions/` | vectors for proposed extensions that are **not** format version 1, one directory each |
| `generator/` | the program that writes every vector (`python3 generator/generate.py`) |
| `runners/` | runners for existing implementations and `matrix.py`, which writes `RESULTS.md` |
| `docs/` | the key file format, open questions about the specification, the roadmap |

## Vector format

Each file is one vector. It has two parts: a textual header, an empty line, and then the body (an
encrypted file or a key file). The header is a series of `key: value` lines. Keys may repeat.
Unknown keys must be ignored, so new keys can be added without breaking runners.

### Encrypted files (`testdata/file/`)

- `expect`: what decrypting the file must give.
  - `success`: the file decrypts to the end, and the plaintext matches `payload`.
  - `header failure`: the unencrypted header cannot be parsed (magic number, version, packet
    count or lengths).
  - `no data key`: the header parses, but no `data_encryption_parameters` packet can be decrypted
    with the given secret keys. Packets that do not decrypt are not an error by themselves; they
    may be meant for another reader.
  - `packet failure`: a header packet decrypts, but its content is invalid or not allowed (for
    example two edit lists, or a data encryption method version 1 does not define). The
    specification says such files SHOULD be rejected; this testkit expects them to be.
  - `payload failure`: the header is fine, but a data segment does not authenticate or is too
    short.

  Distinguishing the failures helps find the real cause (a parsing error should not surface as an
  authentication error). If an API cannot tell them apart, treat them all as "failure".

- `payload`: hex SHA-256 of the plaintext.
  - For `success`, the hash of the complete output (after the edit list and the range, if any).
  - For a failure, the hash of all segments before the one that failed. An implementation that
    streams must not release anything from the failing segment or after it. It may release less
    than the hash covers, for example nothing, so a runner accepts either an empty output or one
    that matches the hash.
- `secret key`: hex 32-byte X25519 secret key of the reader. May repeat; the reader holds all of
  them and tries each.
- `range start`, `range span`: decrypt only plaintext bytes `[start, start + span)`, or from
  `start` to the end if there is no `range span`. Implementations without ranged reads skip these
  vectors.
- `edit list`: the lengths of the edit list in the file, for debugging.
- `data key`: hex data key(s) in the header, for debugging.
- `compressed`: `zlib` if the body is zlib-compressed.
- `comment`: what the vector tests.

### Key files (`testdata/key/`)

- `kind`: `crypt4gh private key`, `crypt4gh public key`, `openssh private key` or
  `openssh public key`.
- `expect`: `success`, `wrong passphrase`, or `key failure` (the file must be refused). A bad public
  key may be refused when it is loaded or when it is first used for encryption.
- `passphrase`: the passphrase to use, if any.
- `secret key`, `public key`: the hex X25519 keys a reader must obtain. OpenSSH ed25519 keys are
  converted to X25519 as libsodium does (`crypto_sign_ed25519_sk_to_curve25519` and
  `crypto_sign_ed25519_pk_to_curve25519`).
- `comment`.

The Crypt4GH key file format is not part of the file format specification. It is described in
[docs/key-format.md](docs/key-format.md) as the reference implementation writes it.

## The limits of format version 1

Two vectors, `limitation_truncated_at_boundary` and `limitation_segments_reordered`, expect
`success` on purpose. In version 1, each segment is authenticated on its own and not bound to its
position, so a file cut at a segment boundary, or with segments swapped, still decrypts without an
error. These vectors make the behaviour visible. Applications that need to detect it must check the
length or a digest of the plaintext themselves.

## Extensions

Proposed extensions of the format get their own directory under `extensions/`, with a README that
says what they change and where they come from, and their own results. `testdata/` stays exactly
format version 1.

- [`extensions/aead-draft-pr736/`](extensions/aead-draft-pr736/): AEAD mode, which binds each
  segment to its position and detects files cut at a segment boundary.

## Using the vectors

Copy `testdata/` into your project (the licence allows this without attribution), or add the
repository as a git submodule or subtree. Pin a tag; vectors are only added or corrected in new
tags, never changed silently.

To add your implementation to `RESULTS.md`, add a runner under `runners/<name>/` that prints one
JSON object per line, as `runners/python/run.py` does:

```json
{"implementation": "name version"}
{"vector": "file/empty", "expect": "success", "result": "pass", "detail": ""}
```

## Generating the vectors

```sh
pip install -r generator/requirements.txt
python3 generator/generate.py
```

All randomness comes from the vector's name, so the output is byte-for-byte reproducible. CI
regenerates the vectors and fails if anything differs. Every key in this repository is a test key
and protects nothing.

Each vector is built from the primitives (X25519, BLAKE2b, ChaCha20-Poly1305) in
`generator/testkit.py`, not with a Crypt4GH library, so a bug in one implementation does not end up
in the vectors. The vectors were checked against two independent implementations; every
difference is listed in `RESULTS.md` and was traced to the implementation, not the vector.

## Contributing

New vectors, runners for more implementations and corrections are welcome as issues or pull
requests. Where the specification is unclear, the case goes to
[docs/open-questions.md](docs/open-questions.md) first and gets a vector only once the expected
result is agreed.

Maintained by Synaptic Four.

## Licence

The vectors in `testdata/` and the files in this repository are available under the terms of the
[Zero-Clause BSD](https://opensource.org/licenses/0BSD) licence (see [LICENSE](LICENSE)),
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/), or the
[Unlicense](https://unlicense.org/), at your choice.
