/* Test the HPACK object emitted from priv/muro/http2/hpack.muro
   (c/generated/hpack.c).

   The book's own equations are closed cases. This file checks the same
   object against a second statement of RFC 7541 written here in plain C:
   the Appendix A static table and the Appendix B Huffman code as the RFC
   prints them (REF_STATIC, REF_HUFF), a binary-trie Huffman decoder, a
   bit-packing Huffman encoder, and a prefixed-integer codec (ref_*). It
   then decodes every Appendix C header block (C.2 and C.3 to C.6, raw and
   Huffman) with a ring-buffer dynamic table kept here, using only the
   book's parseField, huffOctet, and the table accounting words, and
   compares the headers, the table size, and the table contents with the
   RFC. Sweeps are seeded and deterministic. Nothing here calls the book's
   own rule functions to make an expected value, and every call on the
   decode and encode paths must leave muro_http_allocs() at zero. */
#include "hpack.h"
#include "shim.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
static int failures;

#define CHECK(cond, ...)                                                  \
  do {                                                                    \
    checks++;                                                             \
    if (!(cond)) {                                                        \
      failures++;                                                         \
      if (failures <= 40) {                                               \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
        fprintf(stderr, __VA_ARGS__);                                     \
        fputc('\n', stderr);                                              \
      }                                                                   \
    }                                                                     \
  } while (0)

/* RFC 7541 Appendix A (static table) and Appendix B (Huffman code) as
   written in the RFC text, and the Appendix C examples. Generated once from
   the RFC; the tables here are independent of priv/muro/http2/hpack.muro. */
static const char *const REF_STATIC[62][2] = {
  {"", ""},
  {":authority", ""},
  {":method", "GET"},
  {":method", "POST"},
  {":path", "/"},
  {":path", "/index.html"},
  {":scheme", "http"},
  {":scheme", "https"},
  {":status", "200"},
  {":status", "204"},
  {":status", "206"},
  {":status", "304"},
  {":status", "400"},
  {":status", "404"},
  {":status", "500"},
  {"accept-charset", ""},
  {"accept-encoding", "gzip, deflate"},
  {"accept-language", ""},
  {"accept-ranges", ""},
  {"accept", ""},
  {"access-control-allow-origin", ""},
  {"age", ""},
  {"allow", ""},
  {"authorization", ""},
  {"cache-control", ""},
  {"content-disposition", ""},
  {"content-encoding", ""},
  {"content-language", ""},
  {"content-length", ""},
  {"content-location", ""},
  {"content-range", ""},
  {"content-type", ""},
  {"cookie", ""},
  {"date", ""},
  {"etag", ""},
  {"expect", ""},
  {"expires", ""},
  {"from", ""},
  {"host", ""},
  {"if-match", ""},
  {"if-modified-since", ""},
  {"if-none-match", ""},
  {"if-range", ""},
  {"if-unmodified-since", ""},
  {"last-modified", ""},
  {"link", ""},
  {"location", ""},
  {"max-forwards", ""},
  {"proxy-authenticate", ""},
  {"proxy-authorization", ""},
  {"range", ""},
  {"referer", ""},
  {"refresh", ""},
  {"retry-after", ""},
  {"server", ""},
  {"set-cookie", ""},
  {"strict-transport-security", ""},
  {"transfer-encoding", ""},
  {"user-agent", ""},
  {"vary", ""},
  {"via", ""},
  {"www-authenticate", ""},
};
static const struct { uint32_t code; uint8_t bits; } REF_HUFF[257] = {
  {0x00001ff8u, 13},
  {0x007fffd8u, 23},
  {0x0fffffe2u, 28},
  {0x0fffffe3u, 28},
  {0x0fffffe4u, 28},
  {0x0fffffe5u, 28},
  {0x0fffffe6u, 28},
  {0x0fffffe7u, 28},
  {0x0fffffe8u, 28},
  {0x00ffffeau, 24},
  {0x3ffffffcu, 30},
  {0x0fffffe9u, 28},
  {0x0fffffeau, 28},
  {0x3ffffffdu, 30},
  {0x0fffffebu, 28},
  {0x0fffffecu, 28},
  {0x0fffffedu, 28},
  {0x0fffffeeu, 28},
  {0x0fffffefu, 28},
  {0x0ffffff0u, 28},
  {0x0ffffff1u, 28},
  {0x0ffffff2u, 28},
  {0x3ffffffeu, 30},
  {0x0ffffff3u, 28},
  {0x0ffffff4u, 28},
  {0x0ffffff5u, 28},
  {0x0ffffff6u, 28},
  {0x0ffffff7u, 28},
  {0x0ffffff8u, 28},
  {0x0ffffff9u, 28},
  {0x0ffffffau, 28},
  {0x0ffffffbu, 28},
  {0x00000014u, 6},
  {0x000003f8u, 10},
  {0x000003f9u, 10},
  {0x00000ffau, 12},
  {0x00001ff9u, 13},
  {0x00000015u, 6},
  {0x000000f8u, 8},
  {0x000007fau, 11},
  {0x000003fau, 10},
  {0x000003fbu, 10},
  {0x000000f9u, 8},
  {0x000007fbu, 11},
  {0x000000fau, 8},
  {0x00000016u, 6},
  {0x00000017u, 6},
  {0x00000018u, 6},
  {0x00000000u, 5},
  {0x00000001u, 5},
  {0x00000002u, 5},
  {0x00000019u, 6},
  {0x0000001au, 6},
  {0x0000001bu, 6},
  {0x0000001cu, 6},
  {0x0000001du, 6},
  {0x0000001eu, 6},
  {0x0000001fu, 6},
  {0x0000005cu, 7},
  {0x000000fbu, 8},
  {0x00007ffcu, 15},
  {0x00000020u, 6},
  {0x00000ffbu, 12},
  {0x000003fcu, 10},
  {0x00001ffau, 13},
  {0x00000021u, 6},
  {0x0000005du, 7},
  {0x0000005eu, 7},
  {0x0000005fu, 7},
  {0x00000060u, 7},
  {0x00000061u, 7},
  {0x00000062u, 7},
  {0x00000063u, 7},
  {0x00000064u, 7},
  {0x00000065u, 7},
  {0x00000066u, 7},
  {0x00000067u, 7},
  {0x00000068u, 7},
  {0x00000069u, 7},
  {0x0000006au, 7},
  {0x0000006bu, 7},
  {0x0000006cu, 7},
  {0x0000006du, 7},
  {0x0000006eu, 7},
  {0x0000006fu, 7},
  {0x00000070u, 7},
  {0x00000071u, 7},
  {0x00000072u, 7},
  {0x000000fcu, 8},
  {0x00000073u, 7},
  {0x000000fdu, 8},
  {0x00001ffbu, 13},
  {0x0007fff0u, 19},
  {0x00001ffcu, 13},
  {0x00003ffcu, 14},
  {0x00000022u, 6},
  {0x00007ffdu, 15},
  {0x00000003u, 5},
  {0x00000023u, 6},
  {0x00000004u, 5},
  {0x00000024u, 6},
  {0x00000005u, 5},
  {0x00000025u, 6},
  {0x00000026u, 6},
  {0x00000027u, 6},
  {0x00000006u, 5},
  {0x00000074u, 7},
  {0x00000075u, 7},
  {0x00000028u, 6},
  {0x00000029u, 6},
  {0x0000002au, 6},
  {0x00000007u, 5},
  {0x0000002bu, 6},
  {0x00000076u, 7},
  {0x0000002cu, 6},
  {0x00000008u, 5},
  {0x00000009u, 5},
  {0x0000002du, 6},
  {0x00000077u, 7},
  {0x00000078u, 7},
  {0x00000079u, 7},
  {0x0000007au, 7},
  {0x0000007bu, 7},
  {0x00007ffeu, 15},
  {0x000007fcu, 11},
  {0x00003ffdu, 14},
  {0x00001ffdu, 13},
  {0x0ffffffcu, 28},
  {0x000fffe6u, 20},
  {0x003fffd2u, 22},
  {0x000fffe7u, 20},
  {0x000fffe8u, 20},
  {0x003fffd3u, 22},
  {0x003fffd4u, 22},
  {0x003fffd5u, 22},
  {0x007fffd9u, 23},
  {0x003fffd6u, 22},
  {0x007fffdau, 23},
  {0x007fffdbu, 23},
  {0x007fffdcu, 23},
  {0x007fffddu, 23},
  {0x007fffdeu, 23},
  {0x00ffffebu, 24},
  {0x007fffdfu, 23},
  {0x00ffffecu, 24},
  {0x00ffffedu, 24},
  {0x003fffd7u, 22},
  {0x007fffe0u, 23},
  {0x00ffffeeu, 24},
  {0x007fffe1u, 23},
  {0x007fffe2u, 23},
  {0x007fffe3u, 23},
  {0x007fffe4u, 23},
  {0x001fffdcu, 21},
  {0x003fffd8u, 22},
  {0x007fffe5u, 23},
  {0x003fffd9u, 22},
  {0x007fffe6u, 23},
  {0x007fffe7u, 23},
  {0x00ffffefu, 24},
  {0x003fffdau, 22},
  {0x001fffddu, 21},
  {0x000fffe9u, 20},
  {0x003fffdbu, 22},
  {0x003fffdcu, 22},
  {0x007fffe8u, 23},
  {0x007fffe9u, 23},
  {0x001fffdeu, 21},
  {0x007fffeau, 23},
  {0x003fffddu, 22},
  {0x003fffdeu, 22},
  {0x00fffff0u, 24},
  {0x001fffdfu, 21},
  {0x003fffdfu, 22},
  {0x007fffebu, 23},
  {0x007fffecu, 23},
  {0x001fffe0u, 21},
  {0x001fffe1u, 21},
  {0x003fffe0u, 22},
  {0x001fffe2u, 21},
  {0x007fffedu, 23},
  {0x003fffe1u, 22},
  {0x007fffeeu, 23},
  {0x007fffefu, 23},
  {0x000fffeau, 20},
  {0x003fffe2u, 22},
  {0x003fffe3u, 22},
  {0x003fffe4u, 22},
  {0x007ffff0u, 23},
  {0x003fffe5u, 22},
  {0x003fffe6u, 22},
  {0x007ffff1u, 23},
  {0x03ffffe0u, 26},
  {0x03ffffe1u, 26},
  {0x000fffebu, 20},
  {0x0007fff1u, 19},
  {0x003fffe7u, 22},
  {0x007ffff2u, 23},
  {0x003fffe8u, 22},
  {0x01ffffecu, 25},
  {0x03ffffe2u, 26},
  {0x03ffffe3u, 26},
  {0x03ffffe4u, 26},
  {0x07ffffdeu, 27},
  {0x07ffffdfu, 27},
  {0x03ffffe5u, 26},
  {0x00fffff1u, 24},
  {0x01ffffedu, 25},
  {0x0007fff2u, 19},
  {0x001fffe3u, 21},
  {0x03ffffe6u, 26},
  {0x07ffffe0u, 27},
  {0x07ffffe1u, 27},
  {0x03ffffe7u, 26},
  {0x07ffffe2u, 27},
  {0x00fffff2u, 24},
  {0x001fffe4u, 21},
  {0x001fffe5u, 21},
  {0x03ffffe8u, 26},
  {0x03ffffe9u, 26},
  {0x0ffffffdu, 28},
  {0x07ffffe3u, 27},
  {0x07ffffe4u, 27},
  {0x07ffffe5u, 27},
  {0x000fffecu, 20},
  {0x00fffff3u, 24},
  {0x000fffedu, 20},
  {0x001fffe6u, 21},
  {0x003fffe9u, 22},
  {0x001fffe7u, 21},
  {0x001fffe8u, 21},
  {0x007ffff3u, 23},
  {0x003fffeau, 22},
  {0x003fffebu, 22},
  {0x01ffffeeu, 25},
  {0x01ffffefu, 25},
  {0x00fffff4u, 24},
  {0x00fffff5u, 24},
  {0x03ffffeau, 26},
  {0x007ffff4u, 23},
  {0x03ffffebu, 26},
  {0x07ffffe6u, 27},
  {0x03ffffecu, 26},
  {0x03ffffedu, 26},
  {0x07ffffe7u, 27},
  {0x07ffffe8u, 27},
  {0x07ffffe9u, 27},
  {0x07ffffeau, 27},
  {0x07ffffebu, 27},
  {0x0ffffffeu, 28},
  {0x07ffffecu, 27},
  {0x07ffffedu, 27},
  {0x07ffffeeu, 27},
  {0x07ffffefu, 27},
  {0x07fffff0u, 27},
  {0x03ffffeeu, 26},
  {0x3fffffffu, 30},
};
typedef struct {
  const char *id;
  unsigned fresh;            /* new decoder with this table limit, or 0 to continue */
  const uint8_t *blk; size_t n;
  int nh; const char *const *hdrs;   /* name, value pairs */
  int ne; const char *const *ents;   /* name, value pairs, newest first */
  unsigned size;             /* table size after the block */
} Vec;
static const uint8_t blk0[] = {0x40,0x0a,0x63,0x75,0x73,0x74,0x6f,0x6d,0x2d,0x6b,0x65,0x79,0x0d,0x63,0x75,0x73,0x74,0x6f,0x6d,0x2d,0x68,0x65,0x61,0x64,0x65,0x72};
static const char *const hd0[] = {"custom-key","custom-header"};
static const char *const en0[] = {"custom-key","custom-header"};
static const uint8_t blk1[] = {0x04,0x0c,0x2f,0x73,0x61,0x6d,0x70,0x6c,0x65,0x2f,0x70,0x61,0x74,0x68};
static const char *const hd1[] = {":path","/sample/path"};
static const char *const en1[] = {0};
static const uint8_t blk2[] = {0x10,0x08,0x70,0x61,0x73,0x73,0x77,0x6f,0x72,0x64,0x06,0x73,0x65,0x63,0x72,0x65,0x74};
static const char *const hd2[] = {"password","secret"};
static const char *const en2[] = {0};
static const uint8_t blk3[] = {0x82};
static const char *const hd3[] = {":method","GET"};
static const char *const en3[] = {0};
static const uint8_t blk4[] = {0x82,0x86,0x84,0x41,0x0f,0x77,0x77,0x77,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,0x63,0x6f,0x6d};
static const char *const hd4[] = {":method","GET",":scheme","http",":path","/",":authority","www.example.com"};
static const char *const en4[] = {":authority","www.example.com"};
static const uint8_t blk5[] = {0x82,0x86,0x84,0xbe,0x58,0x08,0x6e,0x6f,0x2d,0x63,0x61,0x63,0x68,0x65};
static const char *const hd5[] = {":method","GET",":scheme","http",":path","/",":authority","www.example.com","cache-control","no-cache"};
static const char *const en5[] = {"cache-control","no-cache",":authority","www.example.com"};
static const uint8_t blk6[] = {0x82,0x87,0x85,0xbf,0x40,0x0a,0x63,0x75,0x73,0x74,0x6f,0x6d,0x2d,0x6b,0x65,0x79,0x0c,0x63,0x75,0x73,0x74,0x6f,0x6d,0x2d,0x76,0x61,0x6c,0x75,0x65};
static const char *const hd6[] = {":method","GET",":scheme","https",":path","/index.html",":authority","www.example.com","custom-key","custom-value"};
static const char *const en6[] = {"custom-key","custom-value","cache-control","no-cache",":authority","www.example.com"};
static const uint8_t blk7[] = {0x82,0x86,0x84,0x41,0x8c,0xf1,0xe3,0xc2,0xe5,0xf2,0x3a,0x6b,0xa0,0xab,0x90,0xf4,0xff};
static const char *const hd7[] = {":method","GET",":scheme","http",":path","/",":authority","www.example.com"};
static const char *const en7[] = {":authority","www.example.com"};
static const uint8_t blk8[] = {0x82,0x86,0x84,0xbe,0x58,0x86,0xa8,0xeb,0x10,0x64,0x9c,0xbf};
static const char *const hd8[] = {":method","GET",":scheme","http",":path","/",":authority","www.example.com","cache-control","no-cache"};
static const char *const en8[] = {"cache-control","no-cache",":authority","www.example.com"};
static const uint8_t blk9[] = {0x82,0x87,0x85,0xbf,0x40,0x88,0x25,0xa8,0x49,0xe9,0x5b,0xa9,0x7d,0x7f,0x89,0x25,0xa8,0x49,0xe9,0x5b,0xb8,0xe8,0xb4,0xbf};
static const char *const hd9[] = {":method","GET",":scheme","https",":path","/index.html",":authority","www.example.com","custom-key","custom-value"};
static const char *const en9[] = {"custom-key","custom-value","cache-control","no-cache",":authority","www.example.com"};
static const uint8_t blk10[] = {0x48,0x03,0x33,0x30,0x32,0x58,0x07,0x70,0x72,0x69,0x76,0x61,0x74,0x65,0x61,0x1d,0x4d,0x6f,0x6e,0x2c,0x20,0x32,0x31,0x20,0x4f,0x63,0x74,0x20,0x32,0x30,0x31,0x33,0x20,0x32,0x30,0x3a,0x31,0x33,0x3a,0x32,0x31,0x20,0x47,0x4d,0x54,0x6e,0x17,0x68,0x74,0x74,0x70,0x73,0x3a,0x2f,0x2f,0x77,0x77,0x77,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,0x63,0x6f,0x6d};
static const char *const hd10[] = {":status","302","cache-control","private","date","Mon, 21 Oct 2013 20:13:21 GMT","location","https://www.example.com"};
static const char *const en10[] = {"location","https://www.example.com","date","Mon, 21 Oct 2013 20:13:21 GMT","cache-control","private",":status","302"};
static const uint8_t blk11[] = {0x48,0x03,0x33,0x30,0x37,0xc1,0xc0,0xbf};
static const char *const hd11[] = {":status","307","cache-control","private","date","Mon, 21 Oct 2013 20:13:21 GMT","location","https://www.example.com"};
static const char *const en11[] = {":status","307","location","https://www.example.com","date","Mon, 21 Oct 2013 20:13:21 GMT","cache-control","private"};
static const uint8_t blk12[] = {0x88,0xc1,0x61,0x1d,0x4d,0x6f,0x6e,0x2c,0x20,0x32,0x31,0x20,0x4f,0x63,0x74,0x20,0x32,0x30,0x31,0x33,0x20,0x32,0x30,0x3a,0x31,0x33,0x3a,0x32,0x32,0x20,0x47,0x4d,0x54,0xc0,0x5a,0x04,0x67,0x7a,0x69,0x70,0x77,0x38,0x66,0x6f,0x6f,0x3d,0x41,0x53,0x44,0x4a,0x4b,0x48,0x51,0x4b,0x42,0x5a,0x58,0x4f,0x51,0x57,0x45,0x4f,0x50,0x49,0x55,0x41,0x58,0x51,0x57,0x45,0x4f,0x49,0x55,0x3b,0x20,0x6d,0x61,0x78,0x2d,0x61,0x67,0x65,0x3d,0x33,0x36,0x30,0x30,0x3b,0x20,0x76,0x65,0x72,0x73,0x69,0x6f,0x6e,0x3d,0x31};
static const char *const hd12[] = {":status","200","cache-control","private","date","Mon, 21 Oct 2013 20:13:22 GMT","location","https://www.example.com","content-encoding","gzip","set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"};
static const char *const en12[] = {"set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1","content-encoding","gzip","date","Mon, 21 Oct 2013 20:13:22 GMT"};
static const uint8_t blk13[] = {0x48,0x82,0x64,0x02,0x58,0x85,0xae,0xc3,0x77,0x1a,0x4b,0x61,0x96,0xd0,0x7a,0xbe,0x94,0x10,0x54,0xd4,0x44,0xa8,0x20,0x05,0x95,0x04,0x0b,0x81,0x66,0xe0,0x82,0xa6,0x2d,0x1b,0xff,0x6e,0x91,0x9d,0x29,0xad,0x17,0x18,0x63,0xc7,0x8f,0x0b,0x97,0xc8,0xe9,0xae,0x82,0xae,0x43,0xd3};
static const char *const hd13[] = {":status","302","cache-control","private","date","Mon, 21 Oct 2013 20:13:21 GMT","location","https://www.example.com"};
static const char *const en13[] = {"location","https://www.example.com","date","Mon, 21 Oct 2013 20:13:21 GMT","cache-control","private",":status","302"};
static const uint8_t blk14[] = {0x48,0x83,0x64,0x0e,0xff,0xc1,0xc0,0xbf};
static const char *const hd14[] = {":status","307","cache-control","private","date","Mon, 21 Oct 2013 20:13:21 GMT","location","https://www.example.com"};
static const char *const en14[] = {":status","307","location","https://www.example.com","date","Mon, 21 Oct 2013 20:13:21 GMT","cache-control","private"};
static const uint8_t blk15[] = {0x88,0xc1,0x61,0x96,0xd0,0x7a,0xbe,0x94,0x10,0x54,0xd4,0x44,0xa8,0x20,0x05,0x95,0x04,0x0b,0x81,0x66,0xe0,0x84,0xa6,0x2d,0x1b,0xff,0xc0,0x5a,0x83,0x9b,0xd9,0xab,0x77,0xad,0x94,0xe7,0x82,0x1d,0xd7,0xf2,0xe6,0xc7,0xb3,0x35,0xdf,0xdf,0xcd,0x5b,0x39,0x60,0xd5,0xaf,0x27,0x08,0x7f,0x36,0x72,0xc1,0xab,0x27,0x0f,0xb5,0x29,0x1f,0x95,0x87,0x31,0x60,0x65,0xc0,0x03,0xed,0x4e,0xe5,0xb1,0x06,0x3d,0x50,0x07};
static const char *const hd15[] = {":status","200","cache-control","private","date","Mon, 21 Oct 2013 20:13:22 GMT","location","https://www.example.com","content-encoding","gzip","set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"};
static const char *const en15[] = {"set-cookie","foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1","content-encoding","gzip","date","Mon, 21 Oct 2013 20:13:22 GMT"};
static const Vec VECS[] = {
  {"C.2.1", 4096, blk0, 26, 1, hd0, 1, en0, 55},
  {"C.2.2", 4096, blk1, 14, 1, hd1, 0, en1, 0},
  {"C.2.3", 4096, blk2, 17, 1, hd2, 0, en2, 0},
  {"C.2.4", 4096, blk3, 1, 1, hd3, 0, en3, 0},
  {"C.3.1", 4096, blk4, 20, 4, hd4, 1, en4, 57},
  {"C.3.2", 0, blk5, 14, 5, hd5, 2, en5, 110},
  {"C.3.3", 0, blk6, 29, 5, hd6, 3, en6, 164},
  {"C.4.1", 4096, blk7, 17, 4, hd7, 1, en7, 57},
  {"C.4.2", 0, blk8, 12, 5, hd8, 2, en8, 110},
  {"C.4.3", 0, blk9, 24, 5, hd9, 3, en9, 164},
  {"C.5.1", 256, blk10, 70, 4, hd10, 4, en10, 222},
  {"C.5.2", 0, blk11, 8, 4, hd11, 4, en11, 222},
  {"C.5.3", 0, blk12, 98, 6, hd12, 3, en12, 215},
  {"C.6.1", 256, blk13, 54, 4, hd13, 4, en13, 222},
  {"C.6.2", 0, blk14, 8, 4, hd14, 4, en14, 222},
  {"C.6.3", 0, blk15, 79, 6, hd15, 3, en15, 215},
};


static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static muro__slice sl(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }
static int slice_is(muro__slice s, const uint8_t *p, size_t n) {
  return s.n == n && (n == 0 || memcmp(s.p, p, n) == 0);
}
static int slice_is_str(muro__slice s, const char *z) { return slice_is(s, (const uint8_t *)z, strlen(z)); }

/* ---- reference: prefixed integers (§5.1) ----------------------------- */

#define INT_MAX_REF 4294967295ull

static size_t ref_enc_int(uint64_t v, unsigned n, uint8_t tag, uint8_t *out) {
  uint64_t m = (1ull << n) - 1;
  size_t o = 0;
  if (v < m) { out[o++] = (uint8_t)(tag | v); return o; }
  out[o++] = (uint8_t)(tag | m);
  v -= m;
  while (v >= 128) { out[o++] = (uint8_t)(v % 128 + 128); v /= 128; }
  out[o++] = (uint8_t)v;
  return o;
}

/* 0 ok, 1 truncated, 2 overflow. At most 5 continuation octets and a value
   of at most 2^32-1. A prefix outside 1..8 is 2 once there is an octet. */
static int ref_dec_int(const uint8_t *b, size_t len, size_t off, unsigned n, uint64_t *val, size_t *next) {
  *val = 0; *next = off;
  if (off >= len) return 1;
  if (n < 1 || n > 8) return 2;
  uint64_t m = (1ull << n) - 1;
  uint64_t v = b[off] & m;
  if (v < m) { *val = v; *next = off + 1; return 0; }
  uint64_t mul = 1;
  size_t p = off + 1;
  for (int k = 1; k <= 5; k++) {
    if (p >= len) return 1;
    uint8_t x = b[p++];
    v += (uint64_t)(x & 127) * mul;
    mul *= 128;
    if (v > INT_MAX_REF) return 2;
    if (!(x & 128)) { *val = v; *next = p; return 0; }
    if (k == 5) return 2;
  }
  return 2;
}

static void check_int_encoding(uint64_t v, unsigned n, uint8_t tag) {
  uint8_t e[16];
  size_t len = ref_enc_int(v, n, tag, e);
  CHECK(hpack_intLen(v, n) == len, "intLen(%llu,%u)=%llu want %zu", (unsigned long long)v, n, (unsigned long long)hpack_intLen(v, n), len);
  for (size_t i = 0; i < len; i++) {
    CHECK(hpack_intOctet(v, n, tag, i) == e[i], "intOctet(%llu,%u,%02x,%zu)", (unsigned long long)v, n, tag, i);
  }
  CHECK(hpack_intOctet(v, n, tag, len) == 0, "intOctet past the end (%llu,%u)", (unsigned long long)v, n);
  hpack_IntRes r = hpack_decodeInt(sl(e, len), 0, n);
  if (v <= INT_MAX_REF) {
    CHECK(hpack_intSt(r) == 0 && hpack_intVal(r) == v && hpack_intNext(r) == len,
          "decode(%llu,%u): st %llu val %llu next %llu", (unsigned long long)v, n,
          (unsigned long long)hpack_intSt(r), (unsigned long long)hpack_intVal(r), (unsigned long long)hpack_intNext(r));
    for (size_t k = 0; k + 1 < len; k++) {   /* every strict prefix of a multi-octet value */
      hpack_IntRes t = hpack_decodeInt(sl(e, k + 1), 0, n);
      CHECK(hpack_intSt(t) == 1, "truncated %zu of %zu (%llu,%u): st %llu", k + 1, len, (unsigned long long)v, n, (unsigned long long)hpack_intSt(t));
    }
    uint8_t g[20];
    memcpy(g, e, len); memset(g + len, 0xff, 4);   /* trailing octets are not read */
    hpack_IntRes u = hpack_decodeInt(sl(g, len + 4), 0, n);
    CHECK(hpack_intSt(u) == 0 && hpack_intNext(u) == len, "tail ignored (%llu,%u)", (unsigned long long)v, n);
  } else {
    CHECK(hpack_intSt(r) == 2, "value %llu above intMax with prefix %u: st %llu", (unsigned long long)v, n, (unsigned long long)hpack_intSt(r));
  }
}

static void test_integers(void) {
  /* C.1.1, C.1.2, C.1.3 by hand. */
  { uint8_t b[] = {0x0a}; hpack_IntRes r = hpack_decodeInt(sl(b, 1), 0, 5);
    CHECK(hpack_intSt(r) == 0 && hpack_intVal(r) == 10 && hpack_intNext(r) == 1, "C.1.1"); }
  { uint8_t b[] = {0x1f, 0x9a, 0x0a}; hpack_IntRes r = hpack_decodeInt(sl(b, 3), 0, 5);
    CHECK(hpack_intSt(r) == 0 && hpack_intVal(r) == 1337 && hpack_intNext(r) == 3, "C.1.2");
    CHECK(hpack_intOctet(1337, 5, 0, 0) == 0x1f && hpack_intOctet(1337, 5, 0, 1) == 0x9a && hpack_intOctet(1337, 5, 0, 2) == 0x0a, "C.1.2 encode"); }
  { uint8_t b[] = {0x2a}; hpack_IntRes r = hpack_decodeInt(sl(b, 1), 0, 8);
    CHECK(hpack_intSt(r) == 0 && hpack_intVal(r) == 42 && hpack_intNext(r) == 1, "C.1.3");
    CHECK(hpack_intOctet(42, 8, 0, 0) == 0x2a, "C.1.3 encode"); }
  /* Exhaustive small values on every prefix, with the representation bits
     of each tag above the prefix. */
  for (unsigned n = 1; n <= 8; n++)
    for (uint64_t v = 0; v <= 70000; v++)
      check_int_encoding(v, n, (uint8_t)((rnd() << n) & 0xff));
  /* Edges: around every power of two, around intMax, and random words. */
  for (unsigned n = 1; n <= 8; n++) {
    uint64_t m = (1ull << n) - 1;
    uint64_t edge[] = {m - 1, m, m + 1, m + 127, m + 128, m + 129, INT_MAX_REF - 1, INT_MAX_REF, INT_MAX_REF + 1,
                       INT_MAX_REF + m, 1ull << 35, (1ull << 35) + m, ~0ull, ~0ull - 1};
    for (size_t i = 0; i < sizeof edge / sizeof edge[0]; i++) check_int_encoding(edge[i], n, 0);
    for (unsigned k = 0; k < 64; k++) {
      check_int_encoding((1ull << k) - 1, n, 0);
      check_int_encoding(1ull << k, n, 0);
      check_int_encoding((1ull << k) + 1, n, 0);
    }
    for (int i = 0; i < 4000; i++) check_int_encoding(rnd() >> (rnd() % 64), n, 0);
  }
  /* Continuation length cap: five groups of padding are a value, six are not. */
  { uint8_t b[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x00};
    hpack_IntRes r = hpack_decodeInt(sl(b, 6), 0, 5);
    CHECK(hpack_intSt(r) == 0 && hpack_intVal(r) == 31 && hpack_intNext(r) == 6, "five padding groups"); }
  { uint8_t b[] = {0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    CHECK(hpack_intSt(hpack_decodeInt(sl(b, 7), 0, 5)) == 2, "six padding groups");
    CHECK(hpack_intSt(hpack_decodeInt(sl(b, 6), 0, 5)) == 2, "six groups cut short of the end"); }
  /* A whole sweep against the reference on random octets, any prefix 0..9,
     any offset: status, value, and next must all agree. */
  for (int i = 0; i < 1500000; i++) {
    uint8_t b[12];
    size_t len = rnd() % 10;
    for (size_t k = 0; k < len; k++) { b[k] = (uint8_t)rnd(); if (rnd() % 3) b[k] |= 0x80; if (rnd() % 8 == 0) b[k] = 0xff; }
    unsigned n = (unsigned)(rnd() % 10);
    size_t off = len ? rnd() % (len + 1) : 0;
    uint64_t v; size_t nx;
    int st = ref_dec_int(b, len, off, n, &v, &nx);
    hpack_IntRes r = hpack_decodeInt(sl(b, len), off, n);
    CHECK(hpack_intSt(r) == (uint64_t)st && hpack_intVal(r) == v && hpack_intNext(r) == nx,
          "random int len %zu off %zu n %u: st %llu/%d val %llu/%llu next %llu/%zu", len, off, n,
          (unsigned long long)hpack_intSt(r), st, (unsigned long long)hpack_intVal(r), (unsigned long long)v,
          (unsigned long long)hpack_intNext(r), nx);
  }
  for (unsigned n = 0; n < 12; n++) CHECK(hpack_prefixMax(n) == ((n >= 1 && n <= 8) ? (1u << n) - 1 : 0), "prefixMax %u", n);
}

/* ---- reference: Huffman (§5.2, Appendix B) ---------------------------- */

static int trie[1024][2];
static int trie_n;

static void trie_build(void) {
  trie_n = 1;
  for (int s = 0; s < 257; s++) {
    int node = 0;
    for (int i = REF_HUFF[s].bits - 1; i >= 0; i--) {
      int bit = (int)((REF_HUFF[s].code >> i) & 1);
      if (i == 0) { trie[node][bit] = -(s + 1); break; }
      if (trie[node][bit] == 0) trie[node][bit] = trie_n++;
      node = trie[node][bit];
    }
  }
}

/* 0 ok, 7 EOS, 8 padding over 7 bits, 9 padding that is not ones. */
static int ref_huff_decode(const uint8_t *in, size_t n, uint8_t *out, size_t *olen) {
  int node = 0, depth = 0, ones = 1;
  size_t o = 0;
  for (size_t i = 0; i < n; i++)
    for (int k = 7; k >= 0; k--) {
      int bit = (in[i] >> k) & 1;
      int c = trie[node][bit];
      if (c < 0) {
        if (c == -257) return 7;
        out[o++] = (uint8_t)(-c - 1);
        node = 0; depth = 0; ones = 1;
      } else {
        node = c; depth++; ones &= bit;
      }
    }
  *olen = o;
  if (depth > 7) return 8;
  if (!ones) return 9;
  return 0;
}

static size_t ref_huff_encode(const uint8_t *in, size_t n, uint8_t *out) {
  uint64_t acc = 0; unsigned nb = 0; size_t o = 0;
  for (size_t i = 0; i < n; i++) {
    acc = (acc << REF_HUFF[in[i]].bits) | REF_HUFF[in[i]].code;
    nb += REF_HUFF[in[i]].bits;
    while (nb >= 8) { out[o++] = (uint8_t)(acc >> (nb - 8)); nb -= 8; acc &= (1ull << nb) - 1; }
  }
  if (nb) out[o++] = (uint8_t)((acc << (8 - nb)) | ((1u << (8 - nb)) - 1));
  return o;
}

/* The book's streaming encoder: huffPush once per octet, then huffFlush. */
static size_t book_huff_encode(const uint8_t *in, size_t n, uint8_t *out) {
  hpack_He st = hpack_heStart();
  size_t o = 0;
  for (size_t i = 0; i < n; i++) {
    st = hpack_huffPush(st, in[i]);
    uint64_t c = hpack_heCount(st);
    for (uint64_t k = 0; k < c; k++) out[o++] = (uint8_t)hpack_heOctet(st, k);
  }
  uint64_t f = hpack_huffFlush(st);
  if (f != 256) out[o++] = (uint8_t)f;
  return o;
}

/* The book's streaming decoder: huffOctet once per octet, then huffEnd. */
static int book_huff_decode(const uint8_t *in, size_t n, uint8_t *out, size_t *olen) {
  hpack_Hd st = hpack_hdStart();
  size_t o = 0;
  for (size_t i = 0; i < n; i++) {
    st = hpack_huffOctet(st, in[i]);
    uint64_t c = hpack_hdCount(st);
    if (c >= 1) out[o++] = (uint8_t)hpack_hdSym1(st);
    if (c >= 2) out[o++] = (uint8_t)hpack_hdSym2(st);
  }
  *olen = o;
  return (int)hpack_huffEnd(st);
}

static void test_huffman(void) {
  trie_build();
  for (int s = 0; s < 257; s++) {
    CHECK(hpack_huffCode((uint64_t)s) == REF_HUFF[s].code, "huffCode %d", s);
    CHECK(hpack_huffBits((uint64_t)s) == REF_HUFF[s].bits, "huffBits %d", s);
  }
  CHECK(hpack_huffBits(257) == 0 && hpack_huffBits(1000) == 0, "huffBits past EOS");
  CHECK(hpack_eosSym() == 256, "eosSym");
  uint8_t in[4096], e1[8192], e2[8192], d1[8192], d2[8192];
  /* Every byte value alone, and as a run of all 256. */
  for (int b = 0; b < 256; b++) {
    uint8_t x = (uint8_t)b;
    size_t n1 = book_huff_encode(&x, 1, e1), n2 = ref_huff_encode(&x, 1, e2);
    CHECK(n1 == n2 && memcmp(e1, e2, n1) == 0, "encode of byte %d", b);
    size_t dl; int st = book_huff_decode(e1, n1, d1, &dl);
    CHECK(st == 0 && dl == 1 && d1[0] == x, "round trip of byte %d (st %d)", b, st);
    CHECK(hpack_huffCheck(sl(e1, n1)) == 0 && hpack_huffDecodedLen(sl(e1, n1)) == 1, "huffCheck of byte %d", b);
    CHECK(hpack_huffLen(sl(&x, 1)) == n1, "huffLen of byte %d", b);
  }
  for (int b = 0; b < 256; b++) in[b] = (uint8_t)b;
  for (int pass = 0; pass < 2; pass++) {
    if (pass) for (int b = 0; b < 256; b++) in[b] = (uint8_t)(255 - b);
    size_t n1 = book_huff_encode(in, 256, e1), n2 = ref_huff_encode(in, 256, e2);
    CHECK(n1 == n2 && memcmp(e1, e2, n1) == 0, "encode of all 256");
    size_t dl; int st = book_huff_decode(e1, n1, d1, &dl);
    CHECK(st == 0 && dl == 256 && memcmp(d1, in, 256) == 0, "round trip of all 256");
  }
  /* Random strings: encode with both, decode with both. */
  for (int i = 0; i < 60000; i++) {
    size_t n = rnd() % 64;
    for (size_t k = 0; k < n; k++) in[k] = (rnd() % 4) ? (uint8_t)(32 + rnd() % 95) : (uint8_t)rnd();
    size_t n1 = book_huff_encode(in, n, e1), n2 = ref_huff_encode(in, n, e2);
    CHECK(n1 == n2 && memcmp(e1, e2, n1) == 0, "encode of random string %d", i);
    CHECK(hpack_huffLen(sl(in, n)) == n1, "huffLen of random string");
    CHECK((hpack_huffLen(sl(in, n)) < n) == (hpack_huffShorter(sl(in, n)) != 0), "huffShorter");
    size_t dl; int st = book_huff_decode(e1, n1, d1, &dl);
    CHECK(st == 0 && dl == n && memcmp(d1, in, n) == 0, "round trip of random string %d", i);
    CHECK(hpack_huffCheck(sl(e1, n1)) == 0 && hpack_huffDecodedLen(sl(e1, n1)) == n, "huffCheck of random string");
  }
  /* Random octets, mostly not Huffman: status and output must match the
     reference decoder, which reads the RFC's table. */
  for (int i = 0; i < 400000; i++) {
    size_t n = rnd() % 12;
    for (size_t k = 0; k < n; k++) { in[k] = (uint8_t)rnd(); if (rnd() % 4 == 0) in[k] = 0xff; }
    size_t l1 = 0, l2 = 0;
    int s1 = ref_huff_decode(in, n, d1, &l1);
    int s2 = book_huff_decode(in, n, d2, &l2);
    CHECK(s1 == s2, "random octets: ref %d book %d (n %zu)", s1, s2, n);
    CHECK(hpack_huffCheck(sl(in, n)) == (uint64_t)s1, "huffCheck %d", s1);
    if (s1 == 0) CHECK(l1 == l2 && memcmp(d1, d2, l1) == 0, "random octets: decoded output");
  }
  /* Valid encodings with the last octet's padding changed. */
  for (int i = 0; i < 100000; i++) {
    size_t n = 1 + rnd() % 8;
    for (size_t k = 0; k < n; k++) in[k] = (uint8_t)(32 + rnd() % 95);
    size_t en = ref_huff_encode(in, n, e1);
    e1[en - 1] ^= (uint8_t)(1u << (rnd() % 8));
    if (rnd() % 3 == 0) e1[en++] = (uint8_t)rnd();
    size_t l1 = 0, l2 = 0;
    int s1 = ref_huff_decode(e1, en, d1, &l1);
    int s2 = book_huff_decode(e1, en, d2, &l2);
    CHECK(s1 == s2, "mutated padding: ref %d book %d", s1, s2);
  }
  /* Strict §5.2 cases by hand. */
  { uint8_t b[] = {0xff, 0xff, 0xff, 0xff};  /* EOS (30 ones) and two ones of padding */
    CHECK(hpack_huffCheck(sl(b, 4)) == 7, "explicit EOS"); }
  { uint8_t b[] = {0x1f, 0xff, 0xff, 0xff, 0xfc};  /* "a", then EOS */
    CHECK(hpack_huffCheck(sl(b, 5)) == 7, "EOS after a symbol"); }
  { uint8_t b[] = {0xff};   CHECK(hpack_huffCheck(sl(b, 1)) == 8, "8 bits of padding"); }
  { uint8_t b[] = {0x1f, 0xff};  CHECK(hpack_huffCheck(sl(b, 2)) == 8, "8 bits of padding after a symbol"); }
  { uint8_t b[] = {0x1f};   CHECK(hpack_huffCheck(sl(b, 1)) == 0, "a, three ones of padding"); }
  { uint8_t b[] = {0x18};   CHECK(hpack_huffCheck(sl(b, 1)) == 9, "a, zero padding bits"); }
  { uint8_t b[] = {0x1d};   CHECK(hpack_huffCheck(sl(b, 1)) == 9, "a, mixed padding bits"); }
  { uint8_t b[] = {0x00, 0x7f}; CHECK(hpack_huffCheck(sl(b, 2)) == 0 && hpack_huffDecodedLen(sl(b, 2)) == 2, "seven bits of padding"); }
  CHECK(hpack_huffCheck(sl(0, 0)) == 0, "empty string");
}

/* ---- static table (Appendix A) ---------------------------------------- */

static void test_static(void) {
  CHECK(hpack_staticCount() == 61, "staticCount");
  for (unsigned i = 0; i < 80; i++) {
    int in = i >= 1 && i <= 61;
    CHECK((hpack_staticValid(i) != 0) == in, "staticValid %u", i);
    muro__slice nm = hpack_staticName(i), vl = hpack_staticValue(i);
    if (in) {
      CHECK(slice_is_str(nm, REF_STATIC[i][0]), "static name %u", i);
      CHECK(slice_is_str(vl, REF_STATIC[i][1]), "static value %u", i);
    } else {
      CHECK(nm.n == 0 && vl.n == 0, "static %u out of range is empty", i);
    }
  }
  CHECK(hpack_staticName(1ull << 40).n == 0 && hpack_staticName(~0ull).n == 0, "static far out of range");
  for (unsigned i = 1; i <= 61; i++) {
    const char *nm = REF_STATIC[i][0], *vl = REF_STATIC[i][1];
    unsigned full = 0, byname = 0;
    for (unsigned j = 1; j <= 61 && !(full && byname); j++) {
      if (!byname && strcmp(REF_STATIC[j][0], nm) == 0) byname = j;
      if (!full && strcmp(REF_STATIC[j][0], nm) == 0 && strcmp(REF_STATIC[j][1], vl) == 0) full = j;
    }
    CHECK(hpack_staticFull(sl((const uint8_t *)nm, strlen(nm)), sl((const uint8_t *)vl, strlen(vl))) == full, "staticFull %u", i);
    CHECK(hpack_staticNameIx(sl((const uint8_t *)nm, strlen(nm))) == byname, "staticNameIx %u", i);
    CHECK(hpack_staticFull(sl((const uint8_t *)nm, strlen(nm)), sl((const uint8_t *)"zz", 2)) == 0, "staticFull wrong value %u", i);
  }
  CHECK(hpack_staticFull(sl((const uint8_t *)":method", 7), sl((const uint8_t *)"PUT", 3)) == 0, "staticFull PUT");
  CHECK(hpack_staticFull(sl(0, 0), sl(0, 0)) == 0 && hpack_staticNameIx(sl(0, 0)) == 0, "staticFull of nothing");
  CHECK(hpack_staticNameIx(sl((const uint8_t *)"Accept", 6)) == 0, "names are lower case");
  CHECK(hpack_staticNameIx(sl((const uint8_t *)":metho", 6)) == 0 && hpack_staticNameIx(sl((const uint8_t *)":methods", 8)) == 0, "name prefix and extension");
}

/* ---- representations, indices, accounting ----------------------------- */

static void test_classes(void) {
  for (unsigned b = 0; b < 256; b++) {
    unsigned want = (b & 0x80) ? 0 : (b & 0x40) ? 1 : (b & 0x20) ? 2 : (b & 0x10) ? 3 : 4;
    unsigned pfx = want == 0 ? 7 : want == 1 ? 6 : want == 2 ? 5 : 4;
    unsigned tag = want == 0 ? 0x80 : want == 1 ? 0x40 : want == 2 ? 0x20 : want == 3 ? 0x10 : 0;
    hpack_Rep r = hpack_repOf(b);
    CHECK(hpack_repCode(r) == want, "repOf %02x", b);
    CHECK(hpack_repPrefix(r) == pfx && hpack_repTag(r) == tag, "rep prefix/tag %02x", b);
    CHECK((hpack_repIsField(r) != 0) == (want != 2), "repIsField %02x", b);
    CHECK((hpack_repAdds(r) != 0) == (want == 1), "repAdds %02x", b);
    CHECK(hpack_repCode(hpack_repOfCode(want)) == want, "repOfCode %u", want);
    CHECK(((tag | ((1u << pfx) - 1)) & 0xff) == (tag | ((1u << pfx) - 1)) && (tag & ((1u << pfx) - 1)) == 0, "pattern and prefix share no bit");
  }
  for (uint64_t i = 0; i < 260; i++)
    for (uint64_t dyn = 0; dyn < 140; dyn++) {
      int want = i == 0 ? 0 : i <= 61 ? 1 : (i - 62 < dyn) ? 2 : 0;
      CHECK((int)hpack_indexClass(i, dyn) == want, "indexClass %llu %llu", (unsigned long long)i, (unsigned long long)dyn);
      CHECK((hpack_indexOk(i, dyn) != 0) == (want != 0), "indexOk %llu %llu", (unsigned long long)i, (unsigned long long)dyn);
      uint64_t st = want ? 0 : (i == 0 ? 3 : 4);
      CHECK(hpack_indexSt(i, dyn) == st, "indexSt %llu %llu", (unsigned long long)i, (unsigned long long)dyn);
    }
  CHECK(hpack_dynPos(62) == 0 && hpack_dynPos(100) == 38, "dynPos");
  CHECK(hpack_entryOverhead() == 32, "entryOverhead");
  for (int i = 0; i < 200000; i++) {
    uint64_t nl = rnd() % 5000, vl = rnd() % 5000, used = rnd() % 9000, cap = rnd() % 9000, e = nl + vl + 32;
    CHECK(hpack_entryOctets(nl, vl) == e && e >= 32, "entryOctets");
    CHECK((hpack_mustEvict(used, e, cap) != 0) == (used != 0 && used + e > cap), "mustEvict");
    CHECK((hpack_entryFits(e, cap) != 0) == (e <= cap), "entryFits");
    CHECK((hpack_overCap(used, cap) != 0) == (used > cap), "overCap");
    CHECK(hpack_evictOne(used, e) == (used < e ? 0 : used - e), "evictOne");
    CHECK(hpack_evictOne(used, e) <= used, "eviction does not grow the table");
    uint64_t slots = 1 + rnd() % 300, top = rnd() % slots, k = rnd() % 1000;
    CHECK(hpack_ringSlots(cap) == cap / 32, "ringSlots");
    CHECK(hpack_ringNext(top, slots) == (top + 1) % slots, "ringNext");
    CHECK(hpack_ringSlot(top, k, slots) == (top + slots - k % slots) % slots, "ringSlot");
    CHECK(hpack_ringSlot(top, k, slots) < slots, "ringSlot in range");
    uint64_t cnt = 1 + rnd() % slots;
    CHECK(hpack_ringOldest(top, cnt, slots) == (top + slots - (cnt - 1) % slots) % slots, "ringOldest");
  }
}

/* ---- a decoder over the book's parseField, with a ring table ---------- */

typedef struct { uint8_t name[256]; uint8_t value[256]; size_t nl, vl, size; } Ent;
typedef struct {
  Ent ent[300];
  uint64_t slots, top, count, used, cap, limit;
} Dyn;

typedef struct { uint8_t name[256]; uint8_t value[256]; size_t nl, vl; } Hdr;

static void dyn_init(Dyn *d, uint64_t limit) {
  d->limit = limit; d->cap = limit;
  d->slots = hpack_ringSlots(limit);
  if (d->slots > 300) d->slots = 300;
  d->top = d->slots ? d->slots - 1 : 0;
  d->count = 0; d->used = 0;
}

static void dyn_evict_oldest(Dyn *d) {
  uint64_t o = hpack_ringOldest(d->top, d->count, d->slots);
  d->used = hpack_evictOne(d->used, d->ent[o].size);
  d->count--;
}

static void dyn_add(Dyn *d, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  uint64_t e = hpack_entryOctets(nl, vl);
  while (d->count > 0 && hpack_mustEvict(d->used, e, d->cap)) dyn_evict_oldest(d);
  if (!hpack_entryFits(e, d->cap) || d->slots == 0) return;
  d->top = hpack_ringNext(d->top, d->slots);
  Ent *x = &d->ent[d->top];
  x->nl = nl; x->vl = vl; x->size = e;
  memcpy(x->name, n, nl < 256 ? nl : 255);
  memcpy(x->value, v, vl < 256 ? vl : 255);
  d->count++;
  d->used += e;
}

/* One string literal's octets, decoded if Huffman. true_len is the
   decoded length; the copy keeps at most 255. Huffman is the book's
   huffOctet loop. */
static size_t get_str(const uint8_t *b, uint64_t off, uint64_t len, uint64_t huff, uint8_t *out) {
  if (!huff) { memcpy(out, b + off, len < 256 ? len : 255); return len; }
  hpack_Hd st = hpack_hdStart();
  size_t t = 0;
  for (uint64_t i = 0; i < len; i++) {
    st = hpack_huffOctet(st, b[off + i]);
    uint64_t c = hpack_hdCount(st);
    if (c >= 1) { if (t < 255) out[t] = (uint8_t)hpack_hdSym1(st); t++; }
    if (c >= 2) { if (t < 255) out[t] = (uint8_t)hpack_hdSym2(st); t++; }
  }
  return t;
}

/* Decode one header block. Returns the status word of the first failing
   representation, or 0. bounds gets the offset after each representation. */
static int decode_block(Dyn *d, const uint8_t *b, size_t n, Hdr *out, int *nout, size_t *bounds, int *nb) {
  muro__slice s = sl(b, n);
  uint64_t off = 0;
  uint8_t seen = 0;
  *nout = 0; *nb = 0;
  while (off < n) {
    hpack_Fld f = hpack_parseField(s, off, d->count, d->limit, seen);
    uint64_t st = hpack_fldSt(f);
    if (st) {
      CHECK(hpack_fldNext(f) == off, "next is off on error");
      return (int)st;
    }
    uint64_t rep = hpack_fldRep(f), idx = hpack_fldIdx(f);
    uint64_t nOff = hpack_fldNameOff(f), nLen = hpack_fldNameLen(f), nHuff = hpack_fldNameHuff(f);
    uint64_t vOff = hpack_fldValueOff(f), vLen = hpack_fldValueLen(f), vHuff = hpack_fldValueHuff(f);
    if (rep == 2) {
      d->cap = idx;
      while (hpack_overCap(d->used, d->cap)) dyn_evict_oldest(d);
    } else {
      Hdr h;
      memset(&h, 0, sizeof h);
      if (rep == 0 || idx != 0) {
        if (idx <= 61) {
          muro__slice nm = hpack_staticName(idx), vl = hpack_staticValue(idx);
          h.nl = nm.n; memcpy(h.name, nm.p, nm.n);
          h.vl = vl.n; memcpy(h.value, vl.p, vl.n);
        } else {
          uint64_t sl_ = hpack_ringSlot(d->top, hpack_dynPos(idx), d->slots);
          h.nl = d->ent[sl_].nl; memcpy(h.name, d->ent[sl_].name, 256);
          h.vl = d->ent[sl_].vl; memcpy(h.value, d->ent[sl_].value, 256);
        }
      }
      if (rep != 0) {
        if (idx == 0) h.nl = get_str(b, nOff, nLen, nHuff, h.name);
        h.vl = get_str(b, vOff, vLen, vHuff, h.value);
        if (rep == 1) dyn_add(d, h.name, h.nl, h.value, h.vl);
      }
      if (*nout < 64) out[(*nout)++] = h;
    }
    seen = hpack_seenAfter(seen, f);
    CHECK(hpack_fldNext(f) > off && hpack_fldNext(f) <= n, "next moves forward inside the block");
    off = hpack_fldNext(f);
    if (*nb < 64) bounds[(*nb)++] = (size_t)off;
  }
  return 0;
}

static int hdr_is(const Hdr *h, const char *nm, const char *vl) {
  return h->nl == strlen(nm) && h->vl == strlen(vl) && memcmp(h->name, nm, h->nl) == 0 && memcmp(h->value, vl, h->vl) == 0;
}

/* Every strict prefix of a block that starts with a fresh table is either
   a cut at a representation boundary (ok) or a truncation (status 1). */
static void truncation_sweep(unsigned limit, const uint8_t *b, size_t n, const size_t *bounds, int nb) {
  for (size_t k = 0; k < n; k++) {
    Dyn d; Hdr h[64]; int nh, nbb; size_t bd[64];
    dyn_init(&d, limit);
    int st = decode_block(&d, b, k, h, &nh, bd, &nbb);
    int boundary = k == 0;
    for (int i = 0; i < nb; i++) if (bounds[i] == k) boundary = 1;
    CHECK(boundary ? st == 0 : st == 1, "prefix %zu of %zu: status %d, boundary %d", k, n, st, boundary);
  }
}

static void test_appendix_c(void) {
  Dyn d;
  dyn_init(&d, 4096);
  for (size_t v = 0; v < sizeof VECS / sizeof VECS[0]; v++) {
    const Vec *x = &VECS[v];
    if (x->fresh) dyn_init(&d, x->fresh);
    Hdr h[64]; int nh, nb; size_t bd[64];
    int st = decode_block(&d, x->blk, x->n, h, &nh, bd, &nb);
    CHECK(st == 0, "%s: status %d", x->id, st);
    CHECK(nh == x->nh, "%s: %d headers, want %d", x->id, nh, x->nh);
    for (int i = 0; i < nh && i < x->nh; i++)
      CHECK(hdr_is(&h[i], x->hdrs[2 * i], x->hdrs[2 * i + 1]), "%s: header %d is %.*s: %.*s", x->id, i,
            (int)h[i].nl, h[i].name, (int)h[i].vl, h[i].value);
    CHECK(d.used == x->size, "%s: table size %llu, want %u", x->id, (unsigned long long)d.used, x->size);
    CHECK(d.count == (uint64_t)x->ne, "%s: %llu entries, want %d", x->id, (unsigned long long)d.count, x->ne);
    for (int k = 0; k < x->ne && (uint64_t)k < d.count; k++) {
      const Ent *e = &d.ent[hpack_ringSlot(d.top, (uint64_t)k, d.slots)];
      const char *en = x->ents[2 * k], *ev = x->ents[2 * k + 1];
      CHECK(e->nl == strlen(en) && e->vl == strlen(ev) && memcmp(e->name, en, e->nl) == 0 && memcmp(e->value, ev, e->vl) == 0 &&
            e->size == e->nl + e->vl + 32, "%s: dynamic entry %d", x->id, k);
    }
    if (x->fresh) truncation_sweep(x->fresh, x->blk, x->n, bd, nb);
  }
  /* The Huffman strings of C.4 and C.6 are the encoder's output for the
     decoded text. Walk each sequence with a live dynamic table so later
     blocks that use dynamic indices still parse, and re-encode every
     Huffman literal. */
  Dyn t4, t6;
  dyn_init(&t4, 4096);
  dyn_init(&t6, 256);
  int huff_reenc = 0;
  for (size_t v = 0; v < sizeof VECS / sizeof VECS[0]; v++) {
    const Vec *x = &VECS[v];
    int is4 = x->id[2] == '4';
    int is6 = x->id[2] == '6';
    if (!is4 && !is6) continue;
    Dyn *t = is4 ? &t4 : &t6;
    muro__slice slc = sl(x->blk, x->n);
    uint64_t off = 0;
    uint8_t seen = 0;
    while (off < x->n) {
      hpack_Fld f = hpack_parseField(slc, off, t->count, t->limit, seen);
      CHECK(hpack_fldSt(f) == 0, "%s: re-encode walk status %llu at %llu", x->id,
            (unsigned long long)hpack_fldSt(f), (unsigned long long)off);
      uint64_t rep = hpack_fldRep(f), idx = hpack_fldIdx(f);
      uint64_t nOff = hpack_fldNameOff(f), nLen = hpack_fldNameLen(f), nHuff = hpack_fldNameHuff(f);
      uint64_t vOff = hpack_fldValueOff(f), vLen = hpack_fldValueLen(f), vHuff = hpack_fldValueHuff(f);
      uint8_t name[256], value[256], enc[300];
      size_t nl = 0, vl = 0;
      if (rep == 2) {
        t->cap = idx;
        while (hpack_overCap(t->used, t->cap)) dyn_evict_oldest(t);
      } else if (rep != 0) {
        if (idx == 0) {
          nl = get_str(x->blk, nOff, nLen, nHuff, name);
          if (nHuff) {
            CHECK(book_huff_encode(name, nl, enc) == nLen && memcmp(enc, x->blk + nOff, (size_t)nLen) == 0,
                  "%s: name re-encodes", x->id);
            huff_reenc++;
          }
        } else if (idx <= 61) {
          muro__slice nm = hpack_staticName(idx);
          nl = nm.n; memcpy(name, nm.p, nm.n < 256 ? nm.n : 255);
        } else {
          uint64_t slot = hpack_ringSlot(t->top, hpack_dynPos(idx), t->slots);
          nl = t->ent[slot].nl; memcpy(name, t->ent[slot].name, 256);
        }
        vl = get_str(x->blk, vOff, vLen, vHuff, value);
        if (vHuff) {
          CHECK(book_huff_encode(value, vl, enc) == vLen && memcmp(enc, x->blk + vOff, (size_t)vLen) == 0,
                "%s: value re-encodes", x->id);
          huff_reenc++;
        }
        if (rep == 1) dyn_add(t, name, nl, value, vl);
      }
      seen = hpack_seenAfter(seen, f);
      off = hpack_fldNext(f);
    }
  }
  CHECK(huff_reenc > 0, "C.4 and C.6 re-encoded %d Huffman strings, want a positive count", huff_reenc);
  /* Mutating bytes of the blocks: any status 0..9, and an ok block reads
     only inside the slice (checked under ASan). */
  for (int i = 0; i < 200000; i++) {
    const Vec *x = &VECS[rnd() % (sizeof VECS / sizeof VECS[0])];
    uint8_t b[128];
    size_t n = x->n < 128 ? x->n : 128;
    memcpy(b, x->blk, n);
    for (int m = 1 + (int)(rnd() % 3); m > 0; m--) b[rnd() % n] = (uint8_t)rnd();
    Dyn t; Hdr h[64]; int nh, nb; size_t bd[64];
    dyn_init(&t, x->fresh ? x->fresh : 4096);
    int st = decode_block(&t, b, rnd() % (n + 1), h, &nh, bd, &nb);
    CHECK(st >= 0 && st <= 9, "mutated block status %d", st);
  }
}

/* ---- errors from §6 and §4.2 ------------------------------------------ */

static int status_of(const uint8_t *b, size_t n, uint64_t dyn, uint64_t limit, int seen) {
  return (int)hpack_fldSt(hpack_parseField(sl(b, n), 0, dyn, limit, (uint8_t)seen));
}

static void test_errors(void) {
  { uint8_t b[] = {0x80};                         CHECK(status_of(b, 1, 0, 4096, 0) == 3, "indexed 0"); }
  { uint8_t b[] = {0xbe};                         CHECK(status_of(b, 1, 0, 4096, 0) == 4, "62 with an empty table"); }
  { uint8_t b[] = {0xbe};                         CHECK(status_of(b, 1, 1, 4096, 0) == 0, "62 with one entry"); }
  { uint8_t b[] = {0xbf};                         CHECK(status_of(b, 1, 1, 4096, 0) == 4, "63 with one entry"); }
  { uint8_t b[] = {0x7e, 0x01, 0x61};             CHECK(status_of(b, 3, 0, 4096, 0) == 4, "literal name index 62 with no table"); }
  { uint8_t b[] = {0x7f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}; CHECK(status_of(b, 7, 0, 4096, 0) == 2, "name index past 5 groups"); }
  { uint8_t b[] = {0x40, 0x0a, 0x63};             CHECK(status_of(b, 3, 0, 4096, 0) == 1, "literal name cut short"); }
  { uint8_t b[] = {0x04};                         CHECK(status_of(b, 1, 0, 4096, 0) == 1, "literal with no value"); }
  { uint8_t b[] = {0x82};                         CHECK(status_of(b, 1, 0, 4096, 0) == 0, "indexed 2"); }
  { uint8_t b[] = {0x3f, 0xe1, 0x1f};
    CHECK(status_of(b, 3, 0, 4096, 0) == 0, "size update 4096 at the limit");
    CHECK(status_of(b, 3, 0, 4095, 0) == 5, "size update over the limit");
    CHECK(status_of(b, 3, 0, 4096, 1) == 6, "size update after a field");
    CHECK(status_of(b, 2, 0, 4096, 0) == 1, "size update cut short"); }
  { uint8_t b[] = {0x20};                         CHECK(status_of(b, 1, 0, 0, 0) == 0, "size update to 0 with limit 0");
                                                  CHECK(status_of(b, 1, 0, 0, 1) == 6, "size update after a field, even to 0"); }
  { uint8_t b[] = {0x21};                         CHECK(status_of(b, 1, 0, 0, 0) == 5, "size update 1 above limit 0"); }
  { uint8_t b[] = {0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00}; CHECK(status_of(b, 7, 0, 4096, 0) == 7, "literal name with EOS"); }
  { uint8_t b[] = {0x00, 0x81, 0x18, 0x00};       CHECK(status_of(b, 4, 0, 4096, 0) == 9, "literal name with bad padding"); }
  { uint8_t b[] = {0x00, 0x81, 0x1f, 0x81, 0xff}; CHECK(status_of(b, 5, 0, 4096, 0) == 8, "literal value with long padding"); }
  { uint8_t b[] = {0x00, 0x01, 0x61, 0x84, 0xff, 0xff, 0xff, 0xff}; CHECK(status_of(b, 8, 0, 4096, 0) == 7, "literal value with EOS"); }
  CHECK(status_of((const uint8_t *)"", 0, 0, 4096, 0) == 1, "an empty block at an offset past the end");
  /* A block with updates, then fields: updates before the first field are
     all allowed, and a later one is refused. */
  { Dyn d; Hdr h[64]; int nh, nb; size_t bd[64];
    uint8_t ok[] = {0x20, 0x3f, 0xe1, 0x1f, 0x82};
    dyn_init(&d, 4096); CHECK(decode_block(&d, ok, 5, h, &nh, bd, &nb) == 0 && nh == 1 && d.cap == 4096, "two updates then a field");
    uint8_t late[] = {0x82, 0x20};
    dyn_init(&d, 4096); CHECK(decode_block(&d, late, 2, h, &nh, bd, &nb) == 6, "an update after a field"); }
  /* A zero-size table drops every entry; an entry bigger than the table
     empties it and is not added (§4.4). */
  { Dyn d; dyn_init(&d, 256);
    dyn_add(&d, (const uint8_t *)"a", 1, (const uint8_t *)"b", 1);
    CHECK(d.count == 1 && d.used == 34, "one entry");
    uint8_t big[300]; memset(big, 'x', sizeof big);
    dyn_add(&d, big, 255, big, 10);
    CHECK(d.count == 0 && d.used == 0, "an oversized entry empties the table and is not added"); }
}

/* ---- advertised SETTINGS_HEADER_TABLE_SIZE and encoder table cap (§4.2) */

static void test_table_cap(void) {
  static const uint64_t edges[] = {
    0, 1, 31, 32, 255, 256, 4095, 4096, 4097, 8192,
    65535, 65536, 0xffffffffu, UINT64_MAX - 1, UINT64_MAX
  };
  size_t ne = sizeof edges / sizeof edges[0];
  CHECK(hpack_defaultHeaderTable() == 4096, "defaultHeaderTable == 4096");
  CHECK(hpack_advertisedHeaderTable() == 4096, "advertisedHeaderTable == 4096");
  CHECK(hpack_ringSlots(hpack_advertisedHeaderTable()) == 128, "ringSlots(advertisedHeaderTable) == 128");
  for (size_t i = 0; i < ne; i++) {
    uint64_t peer = edges[i];
    uint64_t want = peer < 4096 ? peer : 4096;
    uint64_t got = hpack_encoderTableCap(peer);
    CHECK(got == want, "encoderTableCap(%llu) == %llu want %llu",
          (unsigned long long)peer, (unsigned long long)got, (unsigned long long)want);
    uint8_t buf[16];
    size_t bn = ref_enc_int(got, 5, 0x20, buf);
    hpack_Fld f = hpack_parseField(sl(buf, bn), 0, 0, peer, 0);
    CHECK(hpack_fldSt(f) == 0 && hpack_fldRep(f) == 2 && hpack_fldIdx(f) == got && hpack_fldNext(f) == bn,
          "encoderTableCap(%llu) update accepted by peer", (unsigned long long)peer);
    for (size_t j = 0; j < ne; j++) {
      uint64_t lim = edges[j];
      uint64_t want_at = peer < lim ? peer : lim;
      uint64_t got_at = hpack_encoderTableCapAt(peer, lim);
      CHECK(got_at == want_at, "encoderTableCapAt(%llu, %llu) == %llu want %llu",
            (unsigned long long)peer, (unsigned long long)lim,
            (unsigned long long)got_at, (unsigned long long)want_at);
    }
  }
  for (int i = 0; i < 100000; i++) {
    uint64_t peer = (i & 3) == 0 ? (rnd() % 8192) : ((i & 3) == 1 ? (rnd() & 0xffffffffu) : rnd());
    uint64_t lim = (i & 1) ? (rnd() % 8192) : rnd();
    uint64_t want = peer < 4096 ? peer : 4096;
    uint64_t got = hpack_encoderTableCap(peer);
    uint64_t want_at = peer < lim ? peer : lim;
    CHECK(got == want, "rand encoderTableCap");
    CHECK(hpack_encoderTableCapAt(peer, lim) == want_at, "rand encoderTableCapAt");
    uint8_t buf[16];
    size_t bn = ref_enc_int(got, 5, 0x20, buf);
    hpack_Fld f = hpack_parseField(sl(buf, bn), 0, 0, peer, 0);
    CHECK(hpack_fldSt(f) == 0 && hpack_fldRep(f) == 2 && hpack_fldIdx(f) == got,
          "rand encoderTableCap update ok");
  }
}

/* ---- Bytes builders (these allocate; kept out of the zero-allocation run) */

static void test_bytes_builders(void) {
  uint8_t in[256], e[600];
  for (int b = 0; b < 256; b++) in[b] = (uint8_t)b;
  muro__slice enc = hpack_huffEncode(sl(in, 256));
  size_t en = ref_huff_encode(in, 256, e);
  CHECK(slice_is(enc, e, en), "huffEncode of all 256");
  muro__slice dec = hpack_huffDecode(enc);
  CHECK(slice_is(dec, in, 256), "huffDecode of that");
  muro__slice bad = hpack_huffDecode(sl((const uint8_t *)"\xff", 1));
  CHECK(bad.n == 0, "huffDecode of a bad string is empty");
}

int main(void) {
  muro_http_reset();
  test_classes();
  test_static();
  test_integers();
  test_huffman();
  test_appendix_c();
  test_errors();
  test_table_cap();
  unsigned long allocs = muro_http_allocs();
  CHECK(allocs == 0, "the decode and encode paths allocated %lu times", allocs);
  test_bytes_builders();
  printf("test_hpack: %lu checks, %d failures, %lu allocations on the zero-allocation paths\n", checks, failures, allocs);
  return failures ? 1 : 0;
}
