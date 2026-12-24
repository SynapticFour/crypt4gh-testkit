# Changelog

Vectors are only added or corrected in new tags. A corrected vector is listed here with the reason.

## v0.1.0

- `testdata/file/`: 58 vectors for Crypt4GH format version 1 (success, header failure, no data key,
  packet failure, payload failure; ranges; edit lists; two documented limitations of version 1).
- `testdata/key/`: 20 vectors for Crypt4GH and OpenSSH key files.
- `extensions/aead-draft-pr736/file/`: 17 vectors for the AEAD mode drafted in hts-specs PR #736
  (not format version 1).
- Runners for the Python reference and crypt4gh-rs; results in `RESULTS.md`.
