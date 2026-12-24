# Roadmap

## Vectors

- [ ] Ranges at the very end of the file, and spans past the end.
- [ ] Several data keys combined with ranges and edit lists.
- [ ] Larger files (many segments), zlib-compressed where it helps.
- [ ] Re-encryption and rearrangement: given a file and keys, the output must decrypt to a stated
      plaintext (round-trip vectors, since outputs contain random nonces).
- [ ] OpenSSH keys with `aes128/192-ctr` and `aes*-cbc`.
- [ ] Vectors for the open questions, once decided.
- [ ] A separate, clearly marked set for format extensions that are not part of version 1
      (for example an AEAD data mode with sequence numbers), so version 1 stays untouched.

## Runners

- [x] crypt4gh (Python reference)
- [x] crypt4gh-rs (SynapticFour fork of the EGA Rust implementation)
- [ ] htslib-crypt4gh (C), htsjdk (Java), Go and JavaScript implementations
- [ ] Upstream EGA crypt4gh-rust

## Distribution

- [ ] Tagged releases (`v0.N.0`), with a changelog of added and corrected vectors.
- [ ] Packages that embed the vectors: a Go module, an npm package, a Python package, a Rust crate.
