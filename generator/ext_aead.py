"""Extension vectors: AEAD mode (data encryption method 1) as drafted in hts-specs pull request #736.

NOT part of Crypt4GH format version 1. A version-1 reader is expected to refuse these files
(unsupported data encryption method). The draft:

- data_encryption_parameters with method 1 holds the 32-byte key and an le_uint64 sequence_number;
- the segment at index i (0-based, in this file) authenticates le_uint64(sequence_number + i),
  wrapping at 2^64, as additional data;
- if the plaintext ends on a segment boundary (including an empty plaintext), an empty segment
  closes the file; a reader that reaches the end after a full segment treats the file as cut.
"""

from __future__ import annotations

import struct

from testkit import ALICE, BOB, SEGMENT_SIZE, Vector, data_key_packet, le32, plaintext

VECTORS = []
METHOD_AEAD = 1
MASK = (1 << 64) - 1


def vector(expect: str, comment: str):
    def wrap(fn):
        def build() -> Vector:
            v = Vector(fn.__name__, expect, comment)
            fn(v)
            return v

        build.__name__ = fn.__name__
        VECTORS.append(build)
        return fn

    return wrap


def aead_key_packet(key: bytes, sequence: int) -> bytes:
    return le32(0) + le32(METHOD_AEAD) + key + struct.pack("<Q", sequence & MASK)


def aad(sequence: int, index: int) -> bytes:
    return struct.pack("<Q", (sequence + index) & MASK)


def sealed(v: Vector, data: bytes, sequence: int = 0, close: bool = True) -> tuple[bytes, list[bytes]]:
    """Header and segments in AEAD mode. Returns the key and the segment chunks."""
    key = v.data_key()
    v.secret_key(ALICE)
    v.header("sequence number", str(sequence & MASK))
    v.file_header([v.packet(ALICE, aead_key_packet(key, sequence), BOB)])
    chunks = [data[i : i + SEGMENT_SIZE] for i in range(0, len(data), SEGMENT_SIZE)]
    if close and len(data) % SEGMENT_SIZE == 0:
        chunks.append(b"")
    return key, chunks


def write_all(v: Vector, key: bytes, chunks: list[bytes], sequence: int = 0) -> None:
    for i, chunk in enumerate(chunks):
        v.segment(key, chunk, aad=aad(sequence, i))


@vector("success", "Empty plaintext: one empty closing segment.")
def empty(v):
    key, chunks = sealed(v, b"")
    write_all(v, key, chunks)


@vector("success", "A short plaintext in one segment.")
def short_text(v):
    key, chunks = sealed(v, b"AEAD mode: each segment is bound to its position.\n")
    write_all(v, key, chunks)


@vector("success", "Exactly one full segment, then the empty closing segment.")
def one_full_segment(v):
    key, chunks = sealed(v, plaintext(SEGMENT_SIZE))
    write_all(v, key, chunks)


@vector("success", "Three segments, the last one shorter (no closing segment needed).")
def three_segments(v):
    key, chunks = sealed(v, plaintext(2 * SEGMENT_SIZE + 1000))
    write_all(v, key, chunks)


@vector("success", "The sequence number starts at 2^64 - 2, so the additional data wraps around to 0 and 1.")
def sequence_wraps(v):
    seq = (1 << 64) - 2
    key, chunks = sealed(v, plaintext(3 * SEGMENT_SIZE + 5), sequence=seq)
    write_all(v, key, chunks, seq)


@vector(
    "success",
    "A file cut from a longer one: original segments 0, 1, 5 and 6 (the short last one) are kept. "
    "Two key packets hold the same key with sequence numbers 0 and 3, so positions 2 and 3 still "
    "authenticate indexes 5 and 6. Readers try every key and sequence pair for each segment.",
)
def two_runs_same_key(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, aead_key_packet(key, 0), BOB), v.packet(ALICE, aead_key_packet(key, 3), BOB)])
    original = plaintext(6 * SEGMENT_SIZE + 300)
    seg = lambda i: original[i * SEGMENT_SIZE : (i + 1) * SEGMENT_SIZE]  # noqa: E731
    for position, index in enumerate([0, 1, 5, 6]):
        v.segment(key, seg(index), aad=aad(0, index))
    del position


@vector("success", "Range across the boundary between the first and second segment.")
def range_across_segments(v):
    data = plaintext(3 * SEGMENT_SIZE + 9)
    key, chunks = sealed(v, data)
    for i, chunk in enumerate(chunks):
        v.segment(key, chunk, released=False, aad=aad(0, i))
    start = SEGMENT_SIZE - 20
    v.payload = bytearray(data[start : start + 100])
    v.header("range start", str(start)).header("range span", "100")


@vector("success", "Range starting in the third segment, to the end.")
def range_to_end(v):
    data = plaintext(3 * SEGMENT_SIZE + 9)
    key, chunks = sealed(v, data)
    for i, chunk in enumerate(chunks):
        v.segment(key, chunk, released=False, aad=aad(0, i))
    start = 2 * SEGMENT_SIZE + 3
    v.payload = bytearray(data[start:])
    v.header("range start", str(start))


@vector("payload failure", "The file was cut after the second of three full segments: the end is missing.")
def cut_at_boundary(v):
    key, chunks = sealed(v, plaintext(3 * SEGMENT_SIZE + 10))
    write_all(v, key, chunks[:2])


@vector("payload failure", "The empty closing segment is missing.")
def closing_segment_missing(v):
    key, chunks = sealed(v, plaintext(2 * SEGMENT_SIZE))
    write_all(v, key, chunks[:-1])


@vector("payload failure", "An empty plaintext without its closing segment: no segments at all.")
def empty_without_closing_segment(v):
    sealed(v, b"")


@vector("payload failure", "The first two segments are swapped.")
def segments_swapped(v):
    key, chunks = sealed(v, plaintext(3 * SEGMENT_SIZE))
    v.segment(key, chunks[1], released=False, aad=aad(0, 1))
    v.segment(key, chunks[0], released=False, aad=aad(0, 0))
    for i in (2, 3):
        v.segment(key, chunks[i], released=False, aad=aad(0, i))


@vector("payload failure", "The first segment appears twice.")
def segment_duplicated(v):
    key, chunks = sealed(v, plaintext(2 * SEGMENT_SIZE + 10))
    v.segment(key, chunks[0], aad=aad(0, 0))
    v.segment(key, chunks[0], released=False, aad=aad(0, 0))
    v.segment(key, chunks[1], released=False, aad=aad(0, 1))
    v.segment(key, chunks[2], released=False, aad=aad(0, 2))


@vector("payload failure", "The header says sequence number 1, but the segments were sealed starting at 0.")
def wrong_sequence_number(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, aead_key_packet(key, 1), BOB)])
    v.segment(key, b"sealed with index 0", released=False, aad=aad(0, 0))


@vector("payload failure", "A segment sealed without additional data (as in version 1) inside an AEAD file.")
def segment_without_aad(v):
    key, chunks = sealed(v, b"no additional data")
    v.segment(key, chunks[0], released=False)


@vector("packet failure", "A method-1 key packet without the sequence number.")
def missing_sequence_number(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, le32(0) + le32(METHOD_AEAD) + key, BOB)])
    v.segment(key, b"x", released=False, aad=aad(0, 0))


@vector("packet failure", "One version-1 key packet and one AEAD key packet: mixed methods MUST be refused.")
def mixed_methods(v):
    k1, k2 = v.data_key(), v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(k1), BOB), v.packet(ALICE, aead_key_packet(k2, 0), BOB)])
    v.segment(k1, b"x", released=False)
