"""Vectors for encrypted files. Each function builds exactly one vector, named after the function."""

from __future__ import annotations

from testkit import (
    ALICE,
    BOB,
    CAROL,
    MALLORY,
    SEGMENT_SIZE,
    Vector,
    data_key_packet,
    edit_list_packet,
    le32,
    plaintext,
)

VECTORS = []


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


def simple(v: Vector, data: bytes, reader=ALICE, writer=BOB) -> bytes:
    """Header with one data key for `reader`, then `data` in segments. Returns the data key."""
    key = v.data_key()
    v.secret_key(reader)
    v.file_header([v.packet(reader, data_key_packet(key), writer)])
    v.segments(key, data)
    return key


# --- success -----------------------------------------------------------------------------------


@vector("success", "A header and no data segments: the plaintext is empty.")
def empty(v):
    simple(v, b"")


@vector("success", "One byte of plaintext in one segment.")
def one_byte(v):
    simple(v, b"x")


@vector("success", "A short text in one segment.")
def short_text(v):
    simple(v, b"Crypt4GH test vector: a short plaintext in a single segment.\n")


@vector("success", "Exactly one full segment (65536 bytes), no shorter last segment.")
def one_full_segment(v):
    simple(v, plaintext(SEGMENT_SIZE))


@vector("success", "One full segment and a last segment of one byte.")
def full_segment_plus_one(v):
    simple(v, plaintext(SEGMENT_SIZE + 1))


@vector("success", "Three segments, the last one shorter.")
def three_segments(v):
    simple(v, plaintext(2 * SEGMENT_SIZE + 1000))


@vector("success", "The writer used its own long-term key (Bob) instead of an ephemeral one.")
def writer_long_term_key(v):
    simple(v, b"Written with Bob's long-term secret key.\n", writer=BOB)


@vector("success", "Two recipients; the reader's packet is the first one.")
def two_recipients_first(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key)), v.packet(CAROL, data_key_packet(key))])
    v.segments(key, b"For Alice and Carol.\n")


@vector("success", "Two recipients; the reader's packet is the second one. The first one must be skipped.")
def two_recipients_second(v):
    key = v.data_key()
    v.secret_key(CAROL)
    v.file_header([v.packet(ALICE, data_key_packet(key)), v.packet(CAROL, data_key_packet(key))])
    v.segments(key, b"For Alice and Carol.\n")


@vector("success", "The reader holds two secret keys; only the second one opens the header.")
def two_reader_keys(v):
    key = v.data_key()
    v.secret_key(MALLORY).secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    v.segments(key, b"Opened with the second of two keys.\n")


@vector("success", "The data key packet is padded with 64 zero bytes inside the encrypted payload (spec: Header Packets).")
def padded_data_key_packet(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key, padding=64))])
    v.segments(key, b"Padded header packet.\n")


@vector(
    "success",
    "A first packet with an unknown header encryption method (7) must be ignored, "
    "since readers ignore packets they cannot decrypt.",
)
def unknown_packet_method_ignored(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.raw_packet(7, v.rng.bytes(60)), v.packet(ALICE, data_key_packet(key))])
    v.segments(key, b"The unknown packet was skipped.\n")


@vector(
    "success",
    "Two data keys in two packets; segments alternate between them. Readers try each key for each "
    "segment (spec: chacha20_ietf_poly1305 Decryption).",
)
def two_data_keys(v):
    k1, k2 = v.data_key(), v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(k1)), v.packet(ALICE, data_key_packet(k2))])
    data = plaintext(3 * SEGMENT_SIZE + 10)
    for i, start in enumerate(range(0, len(data), SEGMENT_SIZE)):
        v.segment(k1 if i % 2 == 0 else k2, data[start : start + SEGMENT_SIZE])


# --- edit lists (spec: Edit List, ApplyEditList) --------------------------------------------------


def with_edit_list(v: Vector, data: bytes, lengths: list[int], edit_first: bool = False) -> None:
    key = v.data_key()
    v.secret_key(ALICE)
    packets = [v.packet(ALICE, data_key_packet(key)), v.packet(ALICE, edit_list_packet(lengths))]
    if edit_first:
        packets.reverse()
    v.file_header(packets)
    for start in range(0, len(data), SEGMENT_SIZE):
        v.segment(key, data[start : start + SEGMENT_SIZE], released=False)
    v.payload = bytearray(apply_edit_list(lengths, data))
    v.header("edit list", " ".join(str(n) for n in lengths) or "(empty)")


def apply_edit_list(edlist: list[int], data: bytes) -> bytes:
    """ApplyEditList, transcribed from the specification."""
    edlist = list(edlist)
    if not edlist:
        return data
    out, pos = bytearray(), 0
    while edlist:
        pos += edlist.pop(0)
        if not edlist:
            out += data[pos:]
        else:
            keep = edlist.pop(0)
            out += data[pos : pos + keep]
            pos += keep
    return bytes(out)


@vector("success", "Edit list with an even number of lengths: discard, keep, discard, keep.")
def edit_list_even(v):
    with_edit_list(v, plaintext(2 * SEGMENT_SIZE + 500), [100, 200, 70000, 300])


@vector("success", "Edit list with an odd number of lengths: after the last discard, the rest is kept.")
def edit_list_odd(v):
    with_edit_list(v, plaintext(2 * SEGMENT_SIZE + 500), [100, 200, 70000])


@vector("success", "Edit list with a single length: discard it, keep the rest.")
def edit_list_single(v):
    with_edit_list(v, plaintext(SEGMENT_SIZE + 500), [65000])


@vector("success", "An edit list packet with no lengths: the whole plaintext is returned.")
def edit_list_empty(v):
    with_edit_list(v, plaintext(1000), [])


@vector("success", "Zero lengths are allowed: discard 0, keep 5, discard 0, keep 7 (12 bytes).")
def edit_list_zero_lengths(v):
    with_edit_list(v, plaintext(1000), [0, 5, 0, 7])


@vector("success", "Lengths beyond the end of the plaintext: substr returns what is there.")
def edit_list_past_end(v):
    with_edit_list(v, plaintext(1000), [900, 5000, 10, 10])


@vector("success", "Discard everything: the output is empty.")
def edit_list_discard_all(v):
    with_edit_list(v, plaintext(1000), [1000, 0])


@vector("success", "The edit list packet comes before the data key packet.")
def edit_list_first(v):
    with_edit_list(v, plaintext(SEGMENT_SIZE + 500), [10, 65000], edit_first=True)


# --- ranges (spec: chacha20_ietf_poly1305 Decryption) ---------------------------------------------


def ranged(v: Vector, data: bytes, start: int, span: int | None) -> None:
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    for s in range(0, len(data), SEGMENT_SIZE):
        v.segment(key, data[s : s + SEGMENT_SIZE], released=False)
    end = len(data) if span is None else start + span
    v.payload = bytearray(data[start:end])
    v.header("range start", str(start))
    if span is not None:
        v.header("range span", str(span))


@vector("success", "Range inside the first segment.")
def range_within_segment(v):
    ranged(v, plaintext(2 * SEGMENT_SIZE), 100, 50)


@vector("success", "Range across the boundary between the first and second segment.")
def range_across_segments(v):
    ranged(v, plaintext(3 * SEGMENT_SIZE), SEGMENT_SIZE - 36, 100)


@vector("success", "Range starting in the second segment and running to the end.")
def range_to_end(v):
    ranged(v, plaintext(2 * SEGMENT_SIZE + 77), SEGMENT_SIZE + 5, None)


@vector("success", "Range starting exactly at a segment boundary.")
def range_at_boundary(v):
    ranged(v, plaintext(3 * SEGMENT_SIZE), 2 * SEGMENT_SIZE, 10)


# --- documented limitations of format version 1 ---------------------------------------------------


@vector(
    "success",
    "Format version 1 limitation: the last segment was cut off at a segment boundary. "
    "Every remaining segment authenticates, so readers return the shorter plaintext without an error.",
)
def limitation_truncated_at_boundary(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext(3 * SEGMENT_SIZE)
    v.segment(key, data[:SEGMENT_SIZE])
    v.segment(key, data[SEGMENT_SIZE : 2 * SEGMENT_SIZE])
    # The third segment was removed.


@vector(
    "success",
    "Format version 1 limitation: two segments were swapped. Segments are not bound to their "
    "position, so readers return them in file order without an error.",
)
def limitation_segments_reordered(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext(2 * SEGMENT_SIZE)
    v.segment(key, data[SEGMENT_SIZE:])
    v.segment(key, data[:SEGMENT_SIZE])


# --- no data key ------------------------------------------------------------------------------


@vector("no data key", "The only packet is for another reader (Carol).")
def wrong_key(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(CAROL, data_key_packet(key))])
    v.segment(key, b"Not for Alice.\n", released=False)


@vector("no data key", "header_packet_count is 0.")
def no_packets(v):
    v.secret_key(ALICE)
    v.file_header([])


@vector("no data key", "The MAC of the only header packet was changed.")
def packet_mac_tampered(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key), tamper=True)])
    v.segment(key, b"Header packet does not authenticate.\n", released=False)


@vector("no data key", "The writer public key inside the packet was changed, so the shared key differs.")
def packet_writer_key_changed(v):
    key = v.data_key()
    v.secret_key(ALICE)
    pkt = bytearray(v.packet(ALICE, data_key_packet(key)))
    pkt[8] ^= 0x01  # first byte of writer_public_key
    v.file_header([bytes(pkt)])
    v.segment(key, b"Wrong writer key.\n", released=False)


@vector("no data key", "The only packet that decrypts is an edit list; there is no data key (spec: Reading the header).")
def only_edit_list(v):
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, edit_list_packet([0, 10]))])


@vector("no data key", "The only packet uses an unknown header encryption method (7).")
def unknown_packet_method_only(v):
    v.secret_key(ALICE)
    v.file_header([v.raw_packet(7, v.rng.bytes(60))])


@vector(
    "no data key",
    "The writer public key is all zeros (a low-order point), so X25519 gives an all-zero shared "
    "secret that anyone can compute. Readers should refuse such keys, as libsodium does; see "
    "docs/open-questions.md.",
)
def low_order_writer_key(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key), writer_public_override=bytes(32), dh_override=bytes(32))])
    v.segment(key, b"Anyone could read this.\n", released=False)


# --- header failure ---------------------------------------------------------------------------


@vector("header failure", "The file is empty.")
def empty_file(v):
    v.secret_key(ALICE)


@vector("header failure", "The magic number is 'crypt4gH'.")
def bad_magic(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))], magic=b"crypt4gH")


@vector("header failure", "Version 2 is not defined.")
def version_2(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))], version=2)


@vector("header failure", "Version 0 is not defined.")
def version_0(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))], version=0)


@vector("header failure", "The file ends inside the magic number.")
def truncated_magic(v):
    v.secret_key(ALICE)
    v.body += b"crypt"


@vector("header failure", "The file ends before header_packet_count.")
def truncated_before_packet_count(v):
    v.secret_key(ALICE)
    v.body += b"crypt4gh" + le32(1)


@vector("header failure", "header_packet_count is 2, but the file ends after the first packet.")
def missing_packet(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))], count=2)


@vector("header failure", "packet_length is 3, shorter than the packet_length field itself.")
def packet_length_too_small(v):
    v.secret_key(ALICE)
    v.file_header([le32(3)])


@vector("header failure", "packet_length runs past the end of the file.")
def packet_length_past_eof(v):
    key = v.data_key()
    v.secret_key(ALICE)
    pkt = v.packet(ALICE, data_key_packet(key))
    v.file_header([le32(len(pkt) + 1000) + pkt[4:]])


@vector("header failure", "An X25519 packet too short to hold the writer key, nonce and MAC.")
def packet_too_short_for_method(v):
    v.secret_key(ALICE)
    v.file_header([v.raw_packet(0, v.rng.bytes(40))])


# --- packet failure: a packet decrypts, but its content is not allowed ---------------------------


@vector("packet failure", "Two edit list packets; the file SHOULD be rejected (spec: data_edit_list packet).")
def two_edit_lists(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header(
        [
            v.packet(ALICE, data_key_packet(key)),
            v.packet(ALICE, edit_list_packet([0, 5])),
            v.packet(ALICE, edit_list_packet([5, 5])),
        ]
    )
    v.segment(key, plaintext(100), released=False)


@vector("packet failure", "The only data key packet names data encryption method 1, which version 1 does not define.")
def unsupported_data_method(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key, method=1))])
    v.segment(key, plaintext(100), released=False)


@vector(
    "packet failure",
    "Two data key packets with different data encryption methods; the reader SHOULD report an error "
    "(spec: Reading the header).",
)
def mixed_data_methods(v):
    k1, k2 = v.data_key(), v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(k1)), v.packet(ALICE, data_key_packet(k2, method=1))])
    v.segment(k1, plaintext(100), released=False)


@vector("packet failure", "The data key packet holds 16 bytes instead of 32.")
def data_key_too_short(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key)[:-16])])
    v.segment(key, plaintext(100), released=False)


@vector("packet failure", "number_lengths is 3, but the packet holds only 2 lengths.")
def edit_list_truncated(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key)), v.packet(ALICE, edit_list_packet([1, 2], count=3))])
    v.segment(key, plaintext(100), released=False)


# --- payload failure: released plaintext must match `payload` ---------------------------------


def failing(v: Vector, segments: int, bad: int, tamper: str = "mac", last_len: int = SEGMENT_SIZE) -> None:
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext((segments - 1) * SEGMENT_SIZE + last_len)
    for i in range(segments):
        chunk = data[i * SEGMENT_SIZE : (i + 1) * SEGMENT_SIZE]
        if i == bad:
            v.segment(key, chunk, released=False, tamper=tamper)
        else:
            v.segment(key, chunk, released=i < bad)


@vector("payload failure", "The MAC of the first segment was changed. Nothing may be released.")
def segment_mac_first(v):
    failing(v, 3, 0)


@vector("payload failure", "The MAC of the second of three segments was changed. Only the first segment may be released.")
def segment_mac_middle(v):
    failing(v, 3, 1)


@vector("payload failure", "The MAC of the last, shorter segment was changed.")
def segment_mac_last(v):
    failing(v, 3, 2, last_len=1000)


@vector("payload failure", "One ciphertext byte of the second segment was changed.")
def segment_ciphertext_changed(v):
    failing(v, 3, 1, tamper="ciphertext")


@vector("payload failure", "The nonce of the second segment was changed.")
def segment_nonce_changed(v):
    failing(v, 3, 1, tamper="nonce")


@vector("payload failure", "The file was cut inside the second segment.")
def truncated_inside_segment(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext(2 * SEGMENT_SIZE)
    v.segment(key, data[:SEGMENT_SIZE])
    second = v.segment(key, data[SEGMENT_SIZE:], released=False)
    del v.body[len(v.body) - len(second) // 2 :]


@vector("payload failure", "20 bytes follow the last segment: too short for a nonce and a MAC.")
def trailing_bytes(v):
    key = simple(v, plaintext(SEGMENT_SIZE))
    v.body += v.rng.bytes(20)
    del key


@vector("payload failure", "The second segment is encrypted with a key that is not in the header.")
def segment_unknown_key(v):
    key = v.data_key()
    other = v.rng.bytes(32)
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext(2 * SEGMENT_SIZE)
    v.segment(key, data[:SEGMENT_SIZE])
    v.segment(other, data[SEGMENT_SIZE:], released=False)


@vector(
    "payload failure",
    "A segment from another file (same reader, different data key) was inserted after the first segment.",
)
def segment_from_other_file(v):
    key = v.data_key()
    v.secret_key(ALICE)
    v.file_header([v.packet(ALICE, data_key_packet(key))])
    data = plaintext(2 * SEGMENT_SIZE)
    v.segment(key, data[:SEGMENT_SIZE])
    v.segment(v.rng.bytes(32), plaintext(SEGMENT_SIZE), released=False)
    v.segment(key, data[SEGMENT_SIZE:], released=False)
