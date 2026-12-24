"""Vectors for key files: Crypt4GH private and public keys, and OpenSSH ed25519 keys.

The Crypt4GH key file format is not part of the file format specification; it is defined by the
reference implementation (crypt4gh/keys/c4gh.py) and documented in docs/key-format.md.
"""

from __future__ import annotations

import base64
import hashlib
import struct

import bcrypt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from testkit import Rng, aead, public_key

VECTORS = []

C4GH_MAGIC = b"c4gh-v1"


class KeyVector:
    def __init__(self, name: str, kind: str, expect: str, comment: str):
        self.name, self.kind, self.expect, self.comment = name, kind, expect, comment
        self.rng = Rng("key/" + name)
        self.headers: list[tuple[str, str]] = []
        self.body = b""

    def header(self, k: str, v: str) -> "KeyVector":
        self.headers.append((k, v))
        return self

    def render(self) -> bytes:
        lines = [f"kind: {self.kind}", f"expect: {self.expect}"]
        lines += [f"{k}: {v}" for k, v in self.headers]
        lines.append(f"comment: {self.comment}")
        return ("\n".join(lines) + "\n\n").encode() + self.body

    def write(self, directory):
        (directory / self.name).write_bytes(self.render())


def vector(kind: str, expect: str, comment: str):
    def wrap(fn):
        def build():
            v = KeyVector(fn.__name__, kind, expect, comment)
            fn(v)
            return v

        build.__name__ = fn.__name__
        VECTORS.append(build)
        return fn

    return wrap


def pem(label: str, data: bytes, width: int | None = None, eol: str = "\n") -> bytes:
    b64 = base64.b64encode(data).decode()
    if width:
        b64 = eol.join(b64[i : i + width] for i in range(0, len(b64), width))
    return f"-----BEGIN {label}-----{eol}{b64}{eol}-----END {label}-----{eol}".encode()


# --- Crypt4GH private keys ---------------------------------------------------------------------


def s2(b: bytes) -> bytes:
    """encode_string: 2-byte big-endian length, then the bytes."""
    return struct.pack(">H", len(b)) + b


def kdf(name: bytes, passphrase: bytes, salt: bytes, rounds: int) -> bytes:
    if name == b"scrypt":
        return hashlib.scrypt(passphrase, salt=salt, n=1 << 14, r=8, p=1, dklen=32)
    if name == b"bcrypt":
        return bcrypt.kdf(passphrase, salt=salt, desired_key_bytes=32, rounds=rounds, ignore_few_rounds=True)
    if name == b"pbkdf2_hmac_sha256":
        return hashlib.pbkdf2_hmac("sha256", passphrase, salt, rounds, dklen=32)
    raise ValueError(name)


ROUNDS = {b"scrypt": 0, b"bcrypt": 100, b"pbkdf2_hmac_sha256": 100000}


def c4gh_private(
    v: KeyVector,
    kdfname: bytes | None,
    passphrase: str | None,
    comment: bytes | None = None,
    cipher: bytes = b"chacha20_poly1305",
    encrypt_with: str | None = None,
) -> bytes:
    """Returns the binary key blob and records the expected secret and public key."""
    sk = v.rng.bytes(32)
    v.header("secret key", sk.hex()).header("public key", public_key(sk).hex())
    if passphrase is not None:
        v.header("passphrase", passphrase)
    if kdfname is None:
        blob = C4GH_MAGIC + s2(b"none") + s2(b"none") + s2(sk)
    else:
        salt = v.rng.bytes(16)
        rounds = ROUNDS[kdfname]
        key = kdf(kdfname, (encrypt_with or passphrase).encode(), salt, rounds)
        nonce = v.rng.bytes(12)
        blob = (
            C4GH_MAGIC
            + s2(kdfname)
            + s2(struct.pack(">I", rounds) + salt)
            + s2(cipher)
            + s2(nonce + aead(key, nonce, sk))
        )
    if comment is not None:
        blob += s2(comment)
    return blob


def c4gh_private_pem(blob: bytes) -> bytes:
    return pem("CRYPT4GH PRIVATE KEY", blob)


@vector("crypt4gh private key", "success", "Unencrypted private key (kdfname and ciphername 'none').")
def c4gh_unencrypted(v):
    v.body = c4gh_private_pem(c4gh_private(v, None, None))


@vector("crypt4gh private key", "success", "Private key encrypted with scrypt (N=2^14, r=8, p=1) and ChaCha20-Poly1305.")
def c4gh_scrypt(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"scrypt", "correct horse battery staple"))


@vector("crypt4gh private key", "success", "Private key encrypted with bcrypt_pbkdf (100 rounds) and ChaCha20-Poly1305.")
def c4gh_bcrypt(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"bcrypt", "correct horse battery staple"))


@vector(
    "crypt4gh private key",
    "success",
    "Private key encrypted with PBKDF2-HMAC-SHA256 (100000 rounds), which the reference implementation reads.",
)
def c4gh_pbkdf2(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"pbkdf2_hmac_sha256", "correct horse battery staple"))


@vector("crypt4gh private key", "success", "Encrypted private key with the optional comment field.")
def c4gh_with_comment(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"scrypt", "passphrase", comment=b"test key, no secret"))


@vector("crypt4gh private key", "success", "Base64 wrapped at 64 columns with CRLF line endings.")
def c4gh_wrapped_crlf(v):
    v.body = pem("CRYPT4GH PRIVATE KEY", c4gh_private(v, b"scrypt", "passphrase"), width=64, eol="\r\n")


@vector("crypt4gh private key", "wrong passphrase", "scrypt key; the given passphrase is wrong, so the tag check fails.")
def c4gh_scrypt_wrong_passphrase(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"scrypt", "wrong passphrase", encrypt_with="right passphrase"))


@vector("crypt4gh private key", "wrong passphrase", "bcrypt key; the given passphrase is wrong, so the tag check fails.")
def c4gh_bcrypt_wrong_passphrase(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"bcrypt", "wrong passphrase", encrypt_with="right passphrase"))


@vector("crypt4gh private key", "key failure", "The magic word is 'c4gh-v2'.")
def c4gh_bad_magic(v):
    blob = c4gh_private(v, None, None)
    v.body = c4gh_private_pem(b"c4gh-v2" + blob[len(C4GH_MAGIC) :])


@vector("crypt4gh private key", "key failure", "Unknown kdfname 'argon2'.")
def c4gh_unknown_kdf(v):
    blob = c4gh_private(v, b"scrypt", "passphrase")
    v.body = c4gh_private_pem(blob.replace(s2(b"scrypt"), s2(b"argon2"), 1))


@vector("crypt4gh private key", "key failure", "Unknown ciphername 'aes256_gcm'.")
def c4gh_unknown_cipher(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"scrypt", "passphrase", cipher=b"aes256_gcm"))


@vector("crypt4gh private key", "key failure", "The key blob ends in the middle of the encrypted key.")
def c4gh_truncated(v):
    v.body = c4gh_private_pem(c4gh_private(v, b"scrypt", "passphrase")[:-20])


@vector("crypt4gh private key", "key failure", "The file is not PEM (no BEGIN line).")
def c4gh_not_pem(v):
    v.body = base64.b64encode(c4gh_private(v, None, None)) + b"\n"


# --- Crypt4GH public keys ----------------------------------------------------------------------


@vector("crypt4gh public key", "success", "Public key file.")
def c4gh_public(v):
    pk = public_key(v.rng.bytes(32))
    v.header("public key", pk.hex())
    v.body = pem("CRYPT4GH PUBLIC KEY", pk)


@vector("crypt4gh public key", "key failure", "The public key is 31 bytes long.")
def c4gh_public_short(v):
    v.body = pem("CRYPT4GH PUBLIC KEY", public_key(v.rng.bytes(32))[:31])


@vector(
    "crypt4gh public key",
    "key failure",
    "The public key is all zeros (a low-order point); encrypting to it would give a shared secret anyone can compute.",
)
def c4gh_public_low_order(v):
    v.body = pem("CRYPT4GH PUBLIC KEY", bytes(32))


# --- OpenSSH ed25519 keys (converted to X25519 as libsodium does) --------------------------------

P = 2**255 - 19


def ed25519_pk_to_x25519(pk: bytes) -> bytes:
    y = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    u = (1 + y) * pow(1 - y, P - 2, P) % P
    return u.to_bytes(32, "little")


def ed25519_seed_to_x25519(seed: bytes) -> bytes:
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return bytes(h)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def sshstr(b: bytes) -> bytes:
    return u32(len(b)) + b


def ed25519(v: KeyVector) -> tuple[bytes, bytes]:
    seed = v.rng.bytes(32)
    pk = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_sk = ed25519_seed_to_x25519(seed)
    assert public_key(x_sk) == ed25519_pk_to_x25519(pk)
    return seed, pk


def openssh_private(v: KeyVector, passphrase: str | None, encrypt_with: str | None = None) -> bytes:
    seed, pk = ed25519(v)
    v.header("secret key", ed25519_seed_to_x25519(seed).hex())
    v.header("public key", ed25519_pk_to_x25519(pk).hex())
    if passphrase is not None:
        v.header("passphrase", passphrase)
    pub_blob = sshstr(b"ssh-ed25519") + sshstr(pk)
    check = v.rng.bytes(4)
    private = check + check + sshstr(b"ssh-ed25519") + sshstr(pk) + sshstr(seed + pk) + sshstr(b"testkit")
    block = 8 if passphrase is None else 16
    i = 1
    while len(private) % block:
        private += bytes([i])
        i += 1
    if passphrase is None:
        cipher, kdfname, kdfopts = b"none", b"none", b""
    else:
        salt, rounds = v.rng.bytes(16), 16
        cipher, kdfname, kdfopts = b"aes256-ctr", b"bcrypt", sshstr(salt) + u32(rounds)
        km = bcrypt.kdf((encrypt_with or passphrase).encode(), salt=salt, desired_key_bytes=48, rounds=rounds, ignore_few_rounds=True)
        enc = Cipher(algorithms.AES(km[:32]), modes.CTR(km[32:])).encryptor()
        private = enc.update(private) + enc.finalize()
    blob = (
        b"openssh-key-v1\x00"
        + sshstr(cipher)
        + sshstr(kdfname)
        + sshstr(kdfopts)
        + u32(1)
        + sshstr(pub_blob)
        + sshstr(private)
    )
    return pem("OPENSSH PRIVATE KEY", blob, width=70)


@vector("openssh private key", "success", "Unencrypted OpenSSH ed25519 private key, converted to X25519.")
def openssh_ed25519(v):
    v.body = openssh_private(v, None)


@vector("openssh private key", "success", "OpenSSH ed25519 private key encrypted with bcrypt_pbkdf and aes256-ctr.")
def openssh_ed25519_aes256ctr(v):
    v.body = openssh_private(v, "correct horse battery staple")


@vector("openssh private key", "wrong passphrase", "Encrypted OpenSSH key; the wrong passphrase makes the check integers differ.")
def openssh_ed25519_wrong_passphrase(v):
    v.body = openssh_private(v, "wrong passphrase", encrypt_with="right passphrase")


@vector("openssh public key", "success", "OpenSSH ed25519 public key line, converted to X25519.")
def openssh_ed25519_public(v):
    _, pk = ed25519(v)
    v.header("public key", ed25519_pk_to_x25519(pk).hex())
    v.body = b"ssh-ed25519 " + base64.b64encode(sshstr(b"ssh-ed25519") + sshstr(pk)) + b" testkit\n"
