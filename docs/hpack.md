# HPACK

`priv/muro/http2/hpack.muro` is a checked book for HPACK, the header
compression of HTTP/2 (RFC 7541). It decides, for octets the host
already holds: the prefixed integer (§5.1), the static table (Appendix
A), the Huffman code (§5.2, Appendix B), the five header field
representations (§6), the string literal framing, the dynamic table
size update rules (§4.2, §6.3), and the dynamic table accounting (§4.1,
§4.4). `mix muro.gen` emits it to `c/generated/hpack.{c,h}` (C prefix
`hpack_`), `lib/muro_http/hpack.ex`, and `test/hpack_test.exs`.

It does not read a socket, join `CONTINUATION` frames, or keep the
dynamic table's strings. The host owns that storage. The book tells it
how many octets an entry costs, whether to evict, and which ring slot
holds an index. Framing and stream states are `h2.muro`. On an ALPN
`h2` connection, `c/host_h2.c` calls `parseField`, the static-table
and integer helpers, and `huffOctet` / `huffEnd`, and it stores the
dynamic-table strings for both the decoder and the encoder. The
HTTP/1.1 books do not depend on this book.

## Status words

Every decoder answers with one word. Every nonzero word is the HTTP/2
connection error `COMPRESSION_ERROR` (RFC 7541 §3.1, RFC 9113 §4.3);
`h2Code` gives 0 or 9, and `faultOf` names the word.

| Word | Fault | Meaning |
| --- | --- | --- |
| 0 | `fOk` | decoded |
| 1 | `fTruncated` | the block ends inside a representation |
| 2 | `fOverflow` | integer above 2^32-1, more than 5 continuation octets, or a prefix outside 1..8 |
| 3 | `fIndexNil` | index 0 where an index is required |
| 4 | `fIndexRange` | index past the static and dynamic tables |
| 5 | `fUpdateOver` | size update above `SETTINGS_HEADER_TABLE_SIZE` |
| 6 | `fUpdateLate` | size update after a header field |
| 7 | `fHuffEos` | the EOS symbol inside a Huffman string |
| 8 | `fHuffPadLong` | Huffman padding longer than 7 bits |
| 9 | `fHuffPadBits` | Huffman padding that is not the high bits of EOS (ones) |

## What the host calls

- `decodeInt s off n` is one integer with an `n`-bit prefix. It returns
  the status, the value, and the offset after the last octet. The bits
  of the first octet above the prefix belong to the representation and
  are not read. `intLen` and `intOctet` write one: octet `i` of the
  encoding of `v` under representation bits `tag`.
- `parseField s off dyn limit seen` reads one representation at `off`.
  `dyn` is the number of entries in the host's dynamic table, `limit`
  is its `SETTINGS_HEADER_TABLE_SIZE`, and `seen` says a header field
  came earlier in this block (`seenAfter` gives the next value). The
  result (`Fld`) holds the status, the representation (`repCode`: 0
  indexed, 1 incremental, 2 size update, 3 never indexed, 4 without
  indexing), the index (or the new maximum for a size update), where a
  literal name and value lie in the block and whether each is Huffman
  coded, and the next offset. `fldSt`, `fldRep`, `fldIdx`, and
  `fldNext` read those words. `fldName` and `fldValueOf` are the
  literal name and value as a view of the block; `fldNameOff`,
  `fldNameLen`, `fldNameHuff`, `fldValueOff`, `fldValueLen`, and
  `fldValueHuff` are the offset, length, and Huffman flag (0 or 1) of
  each. A Huffman string is checked whole before `parseField` accepts
  it.
- `huffOctet` decodes one octet of a Huffman string into at most two
  symbols (`hdCount`, `hdSym1`, `hdSym2`), and `huffEnd` judges the
  padding. `huffPush` and `huffFlush` encode one octet at a time into at
  most four octets (`heCount`, `heOctet`). `huffLen` is the encoded
  length and `huffShorter` says whether Huffman pays.
- `staticName`, `staticValue`, `staticFull`, and `staticNameIx` are the
  61-entry static table, by index and by name or name and value.
- `defaultHeaderTable` (4096, RFC 9113 §6.5.2) and
  `advertisedHeaderTable` (4096) are the `SETTINGS_HEADER_TABLE_SIZE`
  the endpoint advertises for decoding and its maximum encoder dynamic
  table size (RFC 7541 §4.2). `encoderTableCap peer` returns
  `min(peer, advertisedHeaderTable)` (via `encoderTableCapAt peer
  limit`), keeping the encoder dynamic table within both the peer's
  `SETTINGS_HEADER_TABLE_SIZE` and the server's own cap.
- `entryOctets` is `len(name) + len(value) + 32`. `mustEvict`,
  `entryFits`, `overCap`, and `evictOne` are the §4.3 and §4.4 rules,
  and `ringSlots`, `ringNext`, `ringSlot`, and `ringOldest` size and
  index a ring of entries (a table of `cap` octets holds at most
  `cap / 32` entries, since each costs at least 32).

None of these allocate in C. `huffDecode`, `huffEncode`, and
`intBytes` build `Bytes` for the closed equations and the ExUnit
suite, and do allocate.

Shifts are `muli` and `divi` by powers of two, from lookup tables, as
in `h2.muro`: a shift amount is a `Nat`, which the C backend builds by
allocation on every call.

## Evidence

`mix muro.check` proves, for every representation, that the pattern
bits classify as it (`tag-partition`, `tag-payload-partition`), that
the pattern and the prefix share no bit and fit one octet
(`tag-prefix-fits`, `tag-octet`), that only a size update is not a
field (`update-is-not-field`), and that only a field adds
(`adds-is-field`). It also proves that the status words and the
representation codes round-trip, four lemmas on `Nat`
(`entry-overhead`, `evict-shrinks`, `encoder-cap-le-peer`, and
`encoder-cap-le-limit`), and word proofs on `encoderTableCapAt` /
`encoderTableCap` (`encoder-cap-within`, `encoder-cap-clamped`,
`encoder-cap-default-within`, `encoder-cap-default-clamped`,
`encoder-cap-clamped-update-ok`, and `encoder-cap-default-update-ok`,
which connect the clamped cap directly to `fldUpdate`).
The rest is closed equations: the RFC 7541 Appendix C.1 integers, the
C.2 literals, every Huffman string of C.4 and C.6 (decode, encode, and
length), all 61 static entries, the advertised table size and encoder
cap boundaries, and each status word.

There is no proof that `decodeInt` inverts `intOctet` for every word;
`c/test_hpack.c` checks that on exhaustive and random values.

## C check

`make c-hpack-check` builds and runs `c/test_hpack`, part of `make
c-check` and `make c-sanitize`. It needs no host, socket, or OpenSSL.
The test keeps its own copy of the Appendix A table and the Appendix B
code, and a second statement of RFC 7541 in plain C: a trie Huffman
decoder, a bit-packing Huffman encoder, and a prefixed-integer codec.
It checks:

- the 61 static entries and the 257 Huffman codes against the RFC;
- integers on every prefix 1..8, exhaustively to 70,000 and at the
  edges of every power of two, `intMax`, and a 64-bit word, then
  1.5 million random octet strings against the reference decoder (status,
  value, and next offset), including overflow past 2^32-1, a sixth
  continuation octet, truncation, and a prefix outside 1..8;
- Huffman encode and decode of each of the 256 octets, of all 256 in
  a run, and of random strings, plus random and padding-mutated octets
  against the reference (EOS, padding over 7 bits, padding that is not
  ones);
- every header block of RFC 7541 Appendix C.2 and C.3 to C.6, raw and
  Huffman, each walked representation by representation via
  `parseField` with a ring dynamic table kept in the test from the
  book's accounting words, against
  the RFC's decoded header list, table size, and table entries after
  each block, including the C.5 and C.6 evictions at a 256-octet table;
  the Huffman strings of C.4 and C.6 are the encoder's output; every
  strict prefix of the first block of each example is either a cut at a
  representation boundary or a truncation; and 200,000 mutated blocks
  decode to a status in 0..9;
- the §6.3 and §4.2 errors by hand, `defaultHeaderTable` /
  `advertisedHeaderTable` / `encoderTableCap` / `encoderTableCapAt`
  across boundary words and 100,000 random pairs (including verifying
  each capped size update decodes cleanly under `parseField`), and
  `muro_http_allocs()` equal to zero after all of the above.
