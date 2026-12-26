# HTTP/3 frame header

`priv/muro/http3/h3.muro` is the frame-header layer of HTTP/3
(`h3_`, `MuroHttp.H3`). It is not an HTTP/3 endpoint. It does not
open a socket, speak TLS, decode QPACK, or interpret a request.
No QUIC library is linked. `c/host.c`, `c/host_h2.c`,
`c/host_stream.c`, and `c/client.c` do not call it.
`c/generated/h3.c` is its own object. It is not in `HOST_COMMON`.
`c/test_h3` links that object and `c/shim.o` only.

## Variable-length integer

`varint s` reads one QUIC variable-length integer from the start
of `s` (RFC 9000 section 16). The top two bits of the first byte
select a width of 1, 2, 4, or 8 bytes. The remaining bits are the
value, in network byte order. The result is `vi ok value n`.
`ok` is 1 when the selected width is present and 0 when the slice
ends first, including an empty slice. `value` is the integer and
`n` is the width in bytes. Both are 0 when `ok` is 0. Bytes after
those `n` bytes are not consumed.

A longer encoding of a small value is accepted. RFC 9000 section
16 gives the byte `0x25` and the bytes `0x40 0x25` as two encodings
of 37. The prefix selects the width.

## Frame header

`frameHeader s` reads one HTTP/3 frame header (RFC 9114 section
7.1): a variable-length type, then a variable-length length. The
result is `fh ok ty len n`. `ty` is the type, `len` is the payload
length, and `n` is the number of header bytes. A truncated type or
a truncated length is `ok` 0, and the other fields are 0. The
payload does not have to be in the slice. `n` counts the header
only, so payload bytes that are present stay outside the header.

The book does not name frame types, does not check that a payload
matches `len`, and does not apply stream roles.
