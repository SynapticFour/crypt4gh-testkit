# Crypt4GH key file format

The file format specification covers encrypted files only. The key files below are the format
the reference implementation writes and every implementation in `RESULTS.md` reads. They are
described here so the key vectors have a written basis.

## Public key

PEM with the label `CRYPT4GH PUBLIC KEY`; the base64 body is the 32-byte X25519 public key.

```
-----BEGIN CRYPT4GH PUBLIC KEY-----
<base64 of 32 bytes>
-----END CRYPT4GH PUBLIC KEY-----
```

## Private key

PEM with the label `CRYPT4GH PRIVATE KEY`. Readers strip whitespace from each line and join the
lines between the first and the last. The binary body is:

```
"c4gh-v1"                      7 bytes, no length prefix
string kdfname                 "none", "scrypt", "bcrypt" or "pbkdf2_hmac_sha256"
string kdfoptions              only if kdfname != "none": uint32 rounds (big-endian) || salt
string ciphername              "none" or "chacha20_poly1305"
string private_data            ciphername "none": the 32-byte secret key
                               otherwise: 12-byte nonce || ChaCha20-Poly1305(secret key), no AAD
string comment                 optional
```

`string` is a 2-byte big-endian length followed by that many bytes.

The key that encrypts `private_data` is 32 bytes from the KDF:

| kdfname | Derivation | Rounds written by the reference |
| --- | --- | --- |
| `scrypt` | scrypt, N = 2^14, r = 8, p = 1; `rounds` is ignored | 0 |
| `bcrypt` | bcrypt_pbkdf (as in OpenSSH) with `rounds` | 100 |
| `pbkdf2_hmac_sha256` | PBKDF2-HMAC-SHA256 with `rounds` | 100000 |

A wrong passphrase is detected by the Poly1305 tag. The salt is 16 bytes.

## OpenSSH keys

Implementations also read OpenSSH ed25519 keys (`openssh-key-v1`, unencrypted or with
`bcrypt` + `aes256-ctr` and similar) and convert them to X25519 as libsodium does. The vectors
cover unencrypted keys, `aes256-ctr`, and a wrong passphrase.
