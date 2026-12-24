"""Building blocks for Crypt4GH test vectors.

Files are assembled byte by byte from the primitives (X25519, BLAKE2b, ChaCha20-Poly1305), not with
a Crypt4GH library, so that broken files can be built as easily as valid ones.

All randomness is derived from the vector's name, so running the generator twice gives identical
files. Nothing here is secret: every key in this repository is a published test key.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAGIC = b"crypt4gh"
SEGMENT_SIZE = 65536
PACKET_DATA_ENC = 0
PACKET_EDIT_LIST = 1
METHOD_X25519_CHACHA20 = 0
DATA_CHACHA20 = 0


def le32(n: int) -> bytes:
    return struct.pack("<I", n)


def le64(n: int) -> bytes:
    return struct.pack("<Q", n)


class Rng:
    """Deterministic byte stream (SHAKE-256 of a label)."""

    def __init__(self, label: str):
        self._label = b"crypt4gh-testkit/" + label.encode()
        self._offset = 0

    def bytes(self, n: int) -> bytes:
        out = hashlib.shake_256(self._label).digest(self._offset + n)[self._offset :]
        self._offset += n
        return out


def public_key(secret: bytes) -> bytes:
    return (
        X25519PrivateKey.from_private_bytes(secret)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


@dataclass(frozen=True)
class Identity:
    name: str
    secret: bytes

    @property
    def public(self) -> bytes:
        return public_key(self.secret)


def identity(name: str) -> Identity:
    return Identity(name, hashlib.sha256(b"crypt4gh-testkit identity " + name.encode()).digest())


# Readers and writers used across the vectors. Their keys are public on purpose.
ALICE = identity("alice")
BOB = identity("bob")
CAROL = identity("carol")
MALLORY = identity("mallory")


def shared_key(dh: bytes, reader_public: bytes, writer_public: bytes) -> bytes:
    """K_shared = BLAKE2b(K_dh || K_pr || K_pw)[0:32] (spec: X25519_chacha20_ietf_poly1305)."""
    return hashlib.blake2b(dh + reader_public + writer_public, digest_size=64).digest()[:32]


def aead(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad or None)


def flip(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


# --- header packet plaintexts -------------------------------------------------------------


def data_key_packet(key: bytes, method: int = DATA_CHACHA20, padding: int = 0) -> bytes:
    return le32(PACKET_DATA_ENC) + le32(method) + key + bytes(padding)


def edit_list_packet(lengths: list[int], count: int | None = None) -> bytes:
    n = len(lengths) if count is None else count
    return le32(PACKET_EDIT_LIST) + le32(n) + b"".join(le64(x) for x in lengths)


# --- container ------------------------------------------------------------------------------


@dataclass
class Vector:
    name: str
    expect: str
    comment: str
    rng: Rng = field(init=False)
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    payload: bytearray = field(default_factory=bytearray)
    compress: bool = False

    def __post_init__(self):
        self.rng = Rng(self.name)

    # metadata
    def secret_key(self, ident: Identity) -> "Vector":
        self.headers.append(("secret key", ident.secret.hex()))
        return self

    def header(self, key: str, value: str) -> "Vector":
        self.headers.append((key, value))
        return self

    # building
    def data_key(self) -> bytes:
        key = self.rng.bytes(32)
        self.headers.append(("data key", key.hex()))
        return key

    def packet(
        self,
        reader: Identity | bytes,
        plaintext: bytes,
        writer: Identity | None = None,
        method: int = METHOD_X25519_CHACHA20,
        writer_public_override: bytes | None = None,
        dh_override: bytes | None = None,
        tamper: bool = False,
    ) -> bytes:
        """An encrypted header packet for `reader` (an identity or a raw public key)."""
        reader_public = reader.public if isinstance(reader, Identity) else reader
        if writer is None:
            writer = Identity("ephemeral", self.rng.bytes(32))
        writer_public = writer_public_override or writer.public
        if dh_override is not None:
            dh = dh_override
        else:
            dh = X25519PrivateKey.from_private_bytes(writer.secret).exchange(
                X25519PublicKey.from_public_bytes(reader_public)
            )
        nonce = self.rng.bytes(12)
        sealed = aead(shared_key(dh, reader_public, writer_public), nonce, plaintext)
        if tamper:
            sealed = flip(sealed, len(sealed) - 1)
        rest = le32(method) + writer_public + nonce + sealed
        return le32(4 + len(rest)) + rest

    def raw_packet(self, method: int, content: bytes) -> bytes:
        rest = le32(method) + content
        return le32(4 + len(rest)) + rest

    def file_header(self, packets: list[bytes], count: int | None = None, version: int = 1, magic: bytes = MAGIC) -> "Vector":
        n = len(packets) if count is None else count
        self.body += magic + le32(version) + le32(n) + b"".join(packets)
        return self

    def segment(
        self, key: bytes, plaintext: bytes, released: bool = True, tamper: str | None = None, aad: bytes | None = None
    ) -> bytes:
        """Appends one encrypted segment. `released` adds the plaintext to the expected output."""
        nonce = self.rng.bytes(12)
        sealed = aead(key, nonce, plaintext, aad)
        seg = nonce + sealed
        if tamper == "mac":
            seg = flip(seg, len(seg) - 1)
        elif tamper == "ciphertext":
            seg = flip(seg, 12)
        elif tamper == "nonce":
            seg = flip(seg, 0)
        self.body += seg
        if released:
            self.payload += plaintext
        return seg

    def segments(self, key: bytes, plaintext: bytes) -> list[bytes]:
        return [self.segment(key, plaintext[i : i + SEGMENT_SIZE]) for i in range(0, len(plaintext), SEGMENT_SIZE)]

    # output
    def render(self) -> bytes:
        lines = [f"expect: {self.expect}"]
        lines.append(f"payload: {hashlib.sha256(self.payload).hexdigest()}")
        lines += [f"{k}: {v}" for k, v in self.headers]
        body = bytes(self.body)
        if self.compress:
            lines.append("compressed: zlib")
            body = zlib.compress(body, 9)
        lines.append(f"comment: {self.comment}")
        return ("\n".join(lines) + "\n\n").encode() + body

    def write(self, directory: Path) -> None:
        (directory / self.name).write_bytes(self.render())


def plaintext(n: int) -> bytes:
    """Readable, position-dependent plaintext: each 16-byte line holds its own offset."""
    lines = b"".join(f"{i:015d}\n".encode() for i in range(0, n + 16, 16))
    return lines[:n]
