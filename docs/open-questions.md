# Open questions about the specification

Cases where the Crypt4GH version 1 specification is silent or can be read more than one way.
A case gets a normative vector only once the expected result is agreed. Comments and evidence from
implementers are welcome as issues.

## Decided in this testkit (with reasons)

1. **"SHOULD reject" is treated as "must reject".** Two edit lists, mixed data encryption methods
   and a header without a decryptable data key are `packet failure` / `no data key`. Accepting
   them gains nothing and makes behaviour differ between readers.
2. **Low-order writer public keys are refused** (`file/low_order_writer_key`,
   `key/c4gh_public_low_order`). The specification does not mention them. With such a key the
   X25519 result is all zeros and anyone can derive the shared key. libsodium refuses these points,
   and so do the implementations tested here when encrypting.
3. **Padding after the data key is allowed** (`file/padded_data_key_packet`). The specification
   permits packets longer than needed and asks for the padding to be encrypted; the data key is
   the 32 bytes after the method.
4. **Edit lists follow `ApplyEditList` literally**, including empty lists, zero lengths and lengths
   past the end. Some implementations validate edit lists more strictly than the algorithm.
5. **Truncation at a segment boundary and reordered segments are not errors** in version 1
   (`file/limitation_*`). This is a property of the format, not a choice of this testkit.

## Not decided yet (no vector)

1. **Unknown `packet_type` in a decrypted packet.** Ignore it (forward compatibility) or reject the
   file? Both tested implementations reject it.
2. **An empty final segment** (12-byte nonce and 16-byte MAC around zero bytes of plaintext). Valid
   end of file, or an error? Writers do not produce it, and readers differ: the Python reference
   fails, crypt4gh-rs accepts it.
3. **Ranges together with an edit list.** Does the range apply to the plaintext before or after the
   edit list? The specification describes ranges only without an edit list. Both tested
   implementations apply the range to the edited plaintext.
4. **Key files:** bcrypt with 0 rounds, an empty salt, or a `none` cipher with a KDF. Refuse, or
   follow the bytes?
5. **Edit list lengths near 2^64**, whose sum overflows a 64-bit position.
6. **Several secret keys open several packets with different data keys:** all keys are used for
   segments, which every tested implementation does; to be confirmed with more implementations.
