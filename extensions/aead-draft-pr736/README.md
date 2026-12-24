# Extension: AEAD mode (draft)

**Not part of Crypt4GH format version 1.** These vectors follow the AEAD mode proposed in
[hts-specs pull request #736](https://github.com/samtools/hts-specs/pull/736) (2023, not merged).
A version-1 reader is expected to refuse every file here with "unsupported data encryption
method"; that is the correct behaviour for version 1.

What the draft adds:

- `data_encryption_parameters` with data encryption method 1 (`chacha20_ietf_poly1305_with_AEAD`)
  holds the 32-byte key followed by an `le_uint64 sequence_number`.
- The segment at index `i` (0-based, counted in this file) is sealed with additional data
  `le_uint64(sequence_number + i)`, wrapping at 2^64. Swapped, duplicated or misplaced segments no
  longer authenticate.
- If the plaintext ends on a segment boundary (including an empty plaintext), an empty segment
  closes the file. A reader that reaches the end of the file after a full segment reports the file
  as cut. Files cut at a segment boundary are detected, unlike in version 1.
- Several key packets may hold the same key with different sequence numbers. A file cut from a
  longer one keeps authenticating its segments' original positions (`two_runs_same_key`).
- Mixing method 0 and method 1 in one header MUST be refused.

The vector format is the same as in `testdata/` (see the top-level README), with one more header
key, `sequence number`, for debugging. For `payload failure` vectors where the file was cut, the
`payload` hash covers every segment that authenticated, because a streaming reader only notices the
cut at the end.

Results: [RESULTS.md](RESULTS.md). These vectors will change if the draft changes.
