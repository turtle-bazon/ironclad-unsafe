;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; slh-dsa.lisp -- SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205)
;;;;
;;;; Direct translation of the reference implementation for the
;;;; SHA2-128s parameter set: n=16, d=7, h=63, a=12, k=14, w=16,
;;;; SHA-256 for every hash.  Sizes: sk 64, pk 32, signature 7856.
;;;;
;;;;   (generate-key-pair :slh-dsa-sha2-128s) => private, public
;;;;   (sign-message private-key message) => signature bytes
;;;;   (verify-signature public-key message signature) => boolean

(in-package :crypto-unsafe)

#+(and ecl (not ecl-bytecmp))
(ffi:clines "#ifndef IRONCLAD_SLH_NATIVE
#define IRONCLAD_SLH_NATIVE
#include <string.h>
#include <stdint.h>

static const uint32_t ir_slh_k256[64] = {
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
  0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
  0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
  0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
  0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
  0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
  0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};
static const uint32_t ir_slh_iv256[8] = { 0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U };
static const uint64_t ir_slh_k512[80] = {
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};
static const uint64_t ir_slh_iv512[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };

static uint32_t ir_slh_ror32(uint32_t x, int n)
{
  return (x >> n) | (x << (32 - n));
}
static uint64_t ir_slh_ror64(uint64_t x, int n)
{
  return (x >> n) | (x << (64 - n));
}
static uint64_t ir_slh_load64be(const uint8_t *p)
{
  uint64_t v = 0;
  int i;
  for (i = 0; i < 8; i++)
    v = (v << 8) | (uint64_t) p[i];
  return v;
}
static uint64_t ir_slh_load64le(const uint8_t *p)
{
  uint64_t v = 0;
  int i;
  for (i = 7; i >= 0; i--)
    v = (v << 8) | (uint64_t) p[i];
  return v;
}
static void ir_slh_sha256_compress(uint32_t h[8], const uint8_t block[64])
{
  uint32_t w[64];
  uint32_t a, b, c, d, e, f, g, hh, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    {
      const uint8_t *p = block + 4 * i;
      w[i] = ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16)
        | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
    }
  for (i = 16; i < 64; i++)
    {
      uint32_t s0 = ir_slh_ror32(w[i-15], 7) ^ ir_slh_ror32(w[i-15], 18) ^ (w[i-15] >> 3);
      uint32_t s1 = ir_slh_ror32(w[i-2], 17) ^ ir_slh_ror32(w[i-2], 19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
  a = h[0]; b = h[1]; c = h[2]; d = h[3];
  e = h[4]; f = h[5]; g = h[6]; hh = h[7];
  for (i = 0; i < 64; i++)
    {
      uint32_t s1 = ir_slh_ror32(e, 6) ^ ir_slh_ror32(e, 11) ^ ir_slh_ror32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t s0 = ir_slh_ror32(a, 2) ^ ir_slh_ror32(a, 13) ^ ir_slh_ror32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      t1 = hh + s1 + ch + ir_slh_k256[i] + w[i];
      t2 = s0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
static void ir_slh_sha256_update(uint32_t h[8], uint8_t *buf, size_t *buflen,
                                 uint64_t *total, const uint8_t *data, size_t len)
{
  size_t need = 64 - *buflen;
  *total += (uint64_t) len;
  if (*buflen > 0 && len >= need)
    {
      memcpy(buf + *buflen, data, need);
      ir_slh_sha256_compress(h, buf);
      data += need;
      len -= need;
      *buflen = 0;
    }
  while (len >= 64)
    {
      ir_slh_sha256_compress(h, data);
      data += 64;
      len -= 64;
    }
  if (len > 0)
    {
      memcpy(buf + *buflen, data, len);
      *buflen += len;
    }
}
static void ir_slh_sha256_final(uint32_t h[8], uint8_t *buf, size_t buflen,
                                uint64_t total, uint8_t *out, int outlen)
{
  uint64_t bits = total * 8;
  int i;
  buf[buflen++] = 0x80;
  if (buflen > 56)
    {
      while (buflen < 64)
        buf[buflen++] = 0;
      ir_slh_sha256_compress(h, buf);
      buflen = 0;
    }
  while (buflen < 56)
    buf[buflen++] = 0;
  for (i = 0; i < 8; i++)
    buf[56 + i] = (uint8_t) (bits >> (56 - 8 * i));
  ir_slh_sha256_compress(h, buf);
  for (i = 0; i < outlen && i < 32; i++)
    out[i] = (uint8_t) (h[i >> 2] >> (24 - 8 * (i & 3)));
}
static void ir_slh_sha256_hash(uint8_t *out, int outlen,
                               const uint8_t *pub, size_t publen,
                               const uint8_t *addr, size_t addrlen,
                               const uint8_t *data, size_t datalen)
{
  uint32_t h[8];
  uint8_t buf[64];
  uint8_t oblock[64];
  size_t buflen = 0;
  uint64_t total = 64;
  int i;
  memset(oblock, 0, sizeof(oblock));
  if (publen > sizeof(oblock))
    publen = sizeof(oblock);
  memcpy(oblock, pub, publen);
  for (i = 0; i < 8; i++)
    h[i] = ir_slh_iv256[i];
  ir_slh_sha256_compress(h, oblock);
  ir_slh_sha256_update(h, buf, &buflen, &total, addr, addrlen);
  ir_slh_sha256_update(h, buf, &buflen, &total, data, datalen);
  ir_slh_sha256_final(h, buf, buflen, total, out, outlen);
}
static void ir_slh_sha512_compress(uint64_t h[8], const uint8_t block[128])
{
  uint64_t w[80];
  uint64_t a, b, c, d, e, f, g, hh, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = ir_slh_load64be(block + 8 * i);
  for (i = 16; i < 80; i++)
    {
      uint64_t s0 = ir_slh_ror64(w[i-15], 1) ^ ir_slh_ror64(w[i-15], 8) ^ (w[i-15] >> 7);
      uint64_t s1 = ir_slh_ror64(w[i-2], 19) ^ ir_slh_ror64(w[i-2], 61) ^ (w[i-2] >> 6);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
  a = h[0]; b = h[1]; c = h[2]; d = h[3];
  e = h[4]; f = h[5]; g = h[6]; hh = h[7];
  for (i = 0; i < 80; i++)
    {
      uint64_t s1 = ir_slh_ror64(e, 14) ^ ir_slh_ror64(e, 18) ^ ir_slh_ror64(e, 41);
      uint64_t ch = (e & f) ^ ((~e) & g);
      uint64_t s0 = ir_slh_ror64(a, 28) ^ ir_slh_ror64(a, 34) ^ ir_slh_ror64(a, 39);
      uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      t1 = hh + s1 + ch + ir_slh_k512[i] + w[i];
      t2 = s0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
static void ir_slh_sha512_update(uint64_t h[8], uint8_t *buf, size_t *buflen,
                                 uint64_t *total, const uint8_t *data, size_t len)
{
  size_t need = 128 - *buflen;
  *total += (uint64_t) len;
  if (*buflen > 0 && len >= need)
    {
      memcpy(buf + *buflen, data, need);
      ir_slh_sha512_compress(h, buf);
      data += need;
      len -= need;
      *buflen = 0;
    }
  while (len >= 128)
    {
      ir_slh_sha512_compress(h, data);
      data += 128;
      len -= 128;
    }
  if (len > 0)
    {
      memcpy(buf + *buflen, data, len);
      *buflen += len;
    }
}
static void ir_slh_sha512_final(uint64_t h[8], uint8_t *buf, size_t buflen,
                                uint64_t total, uint8_t *out, int outlen)
{
  uint64_t bits = total * 8;
  int i;
  buf[buflen++] = 0x80;
  if (buflen > 112)
    {
      while (buflen < 128)
        buf[buflen++] = 0;
      ir_slh_sha512_compress(h, buf);
      buflen = 0;
    }
  while (buflen < 112)
    buf[buflen++] = 0;
  for (i = 0; i < 8; i++)
    buf[112 + i] = 0;
  for (i = 0; i < 8; i++)
    buf[120 + i] = (uint8_t) (bits >> (56 - 8 * i));
  ir_slh_sha512_compress(h, buf);
  for (i = 0; i < outlen && i < 64; i++)
    out[i] = (uint8_t) (h[i >> 3] >> (56 - 8 * (i & 7)));
}
static void ir_slh_sha512_hash(uint8_t *out, int outlen,
                               const uint8_t *pub, size_t publen,
                               const uint8_t *addr, size_t addrlen,
                               const uint8_t *data, size_t datalen)
{
  uint64_t h[8];
  uint8_t buf[128];
  uint8_t oblock[128];
  size_t buflen = 0;
  uint64_t total = 128;
  int i;
  memset(oblock, 0, sizeof(oblock));
  if (publen > sizeof(oblock))
    publen = sizeof(oblock);
  memcpy(oblock, pub, publen);
  for (i = 0; i < 8; i++)
    h[i] = ir_slh_iv512[i];
  ir_slh_sha512_compress(h, oblock);
  ir_slh_sha512_update(h, buf, &buflen, &total, addr, addrlen);
  ir_slh_sha512_update(h, buf, &buflen, &total, data, datalen);
  ir_slh_sha512_final(h, buf, buflen, total, out, outlen);
}

static uint64_t ir_slh_rotl64(uint64_t x, int n)
{
  if (n == 0)
    return x;
  return (x << n) | (x >> (64 - n));
}
static void ir_slh_keccak_f1600(uint64_t *st)
{
  static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
  };
  static const uint8_t rot[25] = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
  };
  uint64_t c[5], d[5], b[25];
  int r, x, y;
  for (r = 0; r < 24; r++)
    {
      for (x = 0; x < 5; x++)
        c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
      for (x = 0; x < 5; x++)
        d[x] = c[(x + 4) % 5] ^ ir_slh_rotl64(c[(x + 1) % 5], 1);
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          st[x + 5 * y] ^= d[x];
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          {
            int nx = y;
            int ny = (2 * x + 3 * y) % 5;
            b[nx + 5 * ny] = ir_slh_rotl64(st[x + 5 * y], rot[x + 5 * y]);
          }
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          st[x + 5 * y] = b[x + 5 * y]
            ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
      st[0] ^= rc[r];
    }
}
static void ir_slh_shake256_absorb_block(uint64_t st[25], uint8_t blk[136])
{
  int i;
  for (i = 0; i < 17; i++)
    st[i] ^= ir_slh_load64le(blk + 8 * i);
  ir_slh_keccak_f1600(st);
}
static void ir_slh_shake256_hash(uint8_t *out, int outlen,
                                 const uint8_t *pub, size_t publen,
                                 const uint8_t *addr, size_t addrlen,
                                 const uint8_t *data, size_t datalen)
{
  uint64_t st[25];
  uint8_t blk[136];
  size_t pos = 0;
  int i;
  const uint8_t *parts[3];
  size_t lens[3];
  int pi;
  for (i = 0; i < 25; i++)
    st[i] = 0;
  memset(blk, 0, sizeof(blk));
  parts[0] = pub; lens[0] = publen;
  parts[1] = addr; lens[1] = addrlen;
  parts[2] = data; lens[2] = datalen;
  for (pi = 0; pi < 3; pi++)
    {
      size_t off = 0;
      size_t len = lens[pi];
      const uint8_t *p = parts[pi];
      while (off < len)
        {
          size_t take = 136 - pos;
          if (take > len - off)
            take = len - off;
          memcpy(blk + pos, p + off, take);
          pos += take;
          off += take;
          if (pos == 136)
            {
              ir_slh_shake256_absorb_block(st, blk);
              memset(blk, 0, sizeof(blk));
              pos = 0;
            }
        }
    }
  blk[pos] ^= 0x1f;
  blk[135] ^= 0x80;
  ir_slh_shake256_absorb_block(st, blk);
  for (i = 0; i < outlen && i < 136; i++)
    out[i] = (uint8_t) (st[i >> 3] >> (8 * (i & 7)));
}
static void ir_slh_hash_seeded(uint8_t *out, int outlen,
                               const uint8_t *pub, size_t publen,
                               const uint8_t *addr, size_t addrlen,
                               const uint8_t *data, size_t datalen,
                               int family, int use512)
{
  if (family == 0)
    ir_slh_shake256_hash(out, outlen, pub, publen, addr, addrlen, data, datalen);
  else if (use512 && datalen > (size_t) outlen)
    ir_slh_sha512_hash(out, outlen, pub, publen, addr, addrlen, data, datalen);
  else
    ir_slh_sha256_hash(out, outlen, pub, publen, addr, addrlen, data, datalen);
}
#endif
")

#+(and ecl (not ecl-bytecmp))
(defun slh-hash-seeded-native (out data datalen addr addrlen pub n family use512)
  (ffi:c-inline (out data datalen addr addrlen pub n family use512)
                (t t :unsigned-int t :unsigned-int t :unsigned-int :unsigned-int :unsigned-int)
                :void
                "ir_slh_hash_seeded((#0)->array.self.b8, #6, (#5)->array.self.b8, #6, (#3)->array.self.b8, #4, (#1)->array.self.b8, #2, #7, #8);"
                :side-effects t)
  (values))


;;;
;;; Parameters.  All numeric per-set values live in a SLH-PARAMS struct
;;; bound to *SLH-PARAMS* by the entry points; inline accessors below
;;; preserve the call-site shape.  Address layout constants are for the
;;; SHA-2 family (22-byte addresses); the SHAKE family overrides them.
;;;

(defstruct slh-params
  kind family n d fors-height fors-trees wots-w wots-logw tree-height
  wots-len1 wots-len2 wots-len fors-msg-bytes
  tree-bits tree-bytes leaf-bits leaf-bytes dgst-bytes
  sk-bytes pk-bytes sig-bytes)

(defvar *slh-params* nil)

(defun slh-make-params (kind family n d fors-height fors-trees
                        wots-w wots-logw tree-height
                        wots-len1 wots-len2 fors-msg-bytes)
  (let* ((wots-len (+ wots-len1 wots-len2))
         (tree-bits (* tree-height (1- d)))
         (tree-bytes (ceiling tree-bits 8))
         (leaf-bits tree-height)
         (leaf-bytes (ceiling leaf-bits 8))
         (dgst-bytes (+ fors-msg-bytes tree-bytes leaf-bytes))
         (sk-bytes (* 4 n))
         (pk-bytes (* 2 n))
         (sig-bytes (+ n
                       (* (1+ fors-height) fors-trees n)
                       (* d (+ (* wots-len n)
                               (* tree-height n))))))
    (make-slh-params :kind kind :family family :n n :d d
                     :fors-height fors-height :fors-trees fors-trees
                     :wots-w wots-w :wots-logw wots-logw
                     :tree-height tree-height
                     :wots-len1 wots-len1 :wots-len2 wots-len2
                     :wots-len wots-len :fors-msg-bytes fors-msg-bytes
                     :tree-bits tree-bits :tree-bytes tree-bytes
                     :leaf-bits leaf-bits :leaf-bytes leaf-bytes
                     :dgst-bytes dgst-bytes
                     :sk-bytes sk-bytes :pk-bytes pk-bytes
                     :sig-bytes sig-bytes)))

(defparameter +slh-sha2-128s-params+
  (slh-make-params :slh-dsa-sha2-128s :sha2 16 7 12 14 16 4 9 32 3 21))

(defparameter +slh-sha2-128f-params+
  (slh-make-params :slh-dsa-sha2-128f :sha2 16 22 6 33 16 4 3 32 3 25))

(defparameter +slh-sha2-192s-params+
  (slh-make-params :slh-dsa-sha2-192s :sha2-512 24 7 14 17 16 4 9 48 3 30))

(defparameter +slh-sha2-192f-params+
  (slh-make-params :slh-dsa-sha2-192f :sha2-512 24 22 8 33 16 4 3 48 3 33))

(defparameter +slh-sha2-256s-params+
  (slh-make-params :slh-dsa-sha2-256s :sha2-512 32 8 14 22 16 4 8 64 3 39))

(defparameter +slh-sha2-256f-params+
  (slh-make-params :slh-dsa-sha2-256f :sha2-512 32 17 9 35 16 4 4 64 3 40))

(defparameter +slh-shake-128s-params+
  (slh-make-params :slh-dsa-shake-128s :shake 16 7 12 14 16 4 9 32 3 21))

(defparameter +slh-shake-128f-params+
  (slh-make-params :slh-dsa-shake-128f :shake 16 22 6 33 16 4 3 32 3 25))

(defparameter +slh-shake-192s-params+
  (slh-make-params :slh-dsa-shake-192s :shake 24 7 14 17 16 4 9 48 3 30))

(defparameter +slh-shake-192f-params+
  (slh-make-params :slh-dsa-shake-192f :shake 24 22 8 33 16 4 3 48 3 33))

(defparameter +slh-shake-256s-params+
  (slh-make-params :slh-dsa-shake-256s :shake 32 8 14 22 16 4 8 64 3 39))

(defparameter +slh-shake-256f-params+
  (slh-make-params :slh-dsa-shake-256f :shake 32 17 9 35 16 4 4 64 3 40))

(defun slh-params-for-kind (kind)
  (ecase kind
    (:slh-dsa-sha2-128s +slh-sha2-128s-params+)
    (:slh-dsa-sha2-128f +slh-sha2-128f-params+)
    (:slh-dsa-sha2-192s +slh-sha2-192s-params+)
    (:slh-dsa-sha2-192f +slh-sha2-192f-params+)
    (:slh-dsa-sha2-256s +slh-sha2-256s-params+)
    (:slh-dsa-sha2-256f +slh-sha2-256f-params+)
    (:slh-dsa-shake-128s +slh-shake-128s-params+)
    (:slh-dsa-shake-128f +slh-shake-128f-params+)
    (:slh-dsa-shake-192s +slh-shake-192s-params+)
    (:slh-dsa-shake-192f +slh-shake-192f-params+)
    (:slh-dsa-shake-256s +slh-shake-256s-params+)
    (:slh-dsa-shake-256f +slh-shake-256f-params+)))

(declaim (inline slh-n slh-d slh-fors-height slh-fors-trees
                 slh-wots-w slh-wots-logw slh-tree-height
                 slh-wots-len1 slh-wots-len2 slh-wots-len
                 slh-fors-msg-bytes slh-sig-bytes slh-sk-bytes
                 slh-pk-bytes slh-dgst-bytes slh-tree-bytes
                 slh-leaf-bytes slh-tree-bits slh-leaf-bits))
(defun slh-n () (slh-params-n *slh-params*))
(defun slh-d () (slh-params-d *slh-params*))
(defun slh-fors-height () (slh-params-fors-height *slh-params*))
(defun slh-fors-trees () (slh-params-fors-trees *slh-params*))
(defun slh-wots-w () (slh-params-wots-w *slh-params*))
(defun slh-wots-logw () (slh-params-wots-logw *slh-params*))
(defun slh-tree-height () (slh-params-tree-height *slh-params*))
(defun slh-wots-len1 () (slh-params-wots-len1 *slh-params*))
(defun slh-wots-len2 () (slh-params-wots-len2 *slh-params*))
(defun slh-wots-len () (slh-params-wots-len *slh-params*))
(defun slh-fors-msg-bytes () (slh-params-fors-msg-bytes *slh-params*))
(defun slh-sig-bytes () (slh-params-sig-bytes *slh-params*))
(defun slh-sk-bytes () (slh-params-sk-bytes *slh-params*))
(defun slh-pk-bytes () (slh-params-pk-bytes *slh-params*))
(defun slh-dgst-bytes () (slh-params-dgst-bytes *slh-params*))
(defun slh-tree-bytes () (slh-params-tree-bytes *slh-params*))
(defun slh-leaf-bytes () (slh-params-leaf-bytes *slh-params*))
(defun slh-tree-bits () (slh-params-tree-bits *slh-params*))
(defun slh-leaf-bits () (slh-params-leaf-bits *slh-params*))

;;; Address field offsets (SHA2 instantiation).
(defconstant +slh-offset-layer+ 0)
(defconstant +slh-offset-tree+ 1)
(defconstant +slh-offset-type+ 9)
(defconstant +slh-offset-kp-addr+ 10)
(defconstant +slh-offset-chain-addr+ 17)
(defconstant +slh-offset-hash-addr+ 21)
(defconstant +slh-offset-tree-hgt+ 17)
(defconstant +slh-offset-tree-index+ 18)

(defconstant +slh-addr-type-wots+ 0)
(defconstant +slh-addr-type-wots-pk+ 1)
(defconstant +slh-addr-type-hashtree+ 2)
(defconstant +slh-addr-type-forstree+ 3)
(defconstant +slh-addr-type-fors-pk+ 4)
(defconstant +slh-addr-type-wots-prf+ 5)
(defconstant +slh-addr-type-fors-prf+ 6)


;;;
;;; Address helpers.  Addresses are 32-byte byte arrays manipulated
;;; exactly like the uint32_t[8] of the reference (little endian).
;;;

(declaim (inline slh-shake-addr-p))
(defun slh-shake-addr-p ()
  "True when the bound parameter set uses 32-byte SHAKE addresses."
  (and *slh-params* (eq (slh-params-family *slh-params*) :shake)))

(declaim (inline slh-shake-squeeze))
(defun slh-shake-squeeze (state digest)
  "Squeeze STATE into DIGEST in place and return DIGEST.  STATE must not
be used again.  PRODUCE-DIGEST copies the whole Keccak state and buffer
before squeezing, which made that copy dominate every small hash here
(SLH-DSA makes hundreds of thousands of them per key generation)."
  (sha3-finalize state digest 0)
  digest)

(defun slh-make-addr ()
  (make-array (if (slh-shake-addr-p) 32 22)
              :element-type '(unsigned-byte 8) :initial-element 0))

(defparameter *slh-current-ctx* nil)

(defun slh-thash (ctx out data addr)
  "Reference thash, first n bytes of output. SHAKE family: SHAKE256
over pub_seed || addr || data. SHA2 families: continue from the
cached seeded prefix (no per-call prefix absorb or consing)."
  (let* ((n (slh-n))
         (family (slh-params-family *slh-params*))
         (scratch (slh-ctx-out64 ctx)))
    #+(and ecl (not ecl-bytecmp))
    (progn
      (slh-hash-seeded-native out data (length data) addr (length addr)
                              (slh-ctx-pub-seed ctx) n
                              (if (eq family :shake) 0 1)
                              (if (eq family :sha2-512) 1 0))
      (return-from slh-thash out))
    #+allegro
    (progn
      (ecase family
        (:shake
         (slh-shake-seeded-hash ctx out n addr data))
        (:sha2
         (slh-sha256-seeded-hash ctx out n addr data))
        (:sha2-512
         (if (> (length data) n)
             (slh-sha512-seeded-hash ctx out n addr data)
             (slh-sha256-seeded-hash ctx out n addr data))))
      (return-from slh-thash out))
    (cond ((eq family :shake)
           (let ((d (slh-ctx-work-shake ctx)))
             (slh-shake-reset ctx d)
             (update-digest d addr)
             (update-digest d data)
             (slh-shake-squeeze d scratch)
             (replace out scratch :end2 n)))
          ((and (eq family :sha2-512) (> (length data) n))
           (let ((d (slh-ctx-work-512 ctx)))
             (slh-sha512-reset ctx d)
             (update-digest d addr)
             (update-digest d data)
             (produce-digest d :digest scratch)
             (replace out scratch :end2 n)))
          (t
           (let ((d (slh-ctx-work-256 ctx)))
             (slh-sha256-reset ctx d)
             (update-digest d addr)
             (update-digest d data)
             (produce-digest d :digest scratch)
             (replace out scratch :end2 n))))
    out))

(defun slh-prf-addr (ctx addr)
  "Reference prf_addr. SHAKE family: SHAKE256 over pub_seed || addr ||
sk_seed. SHA2 families: SHA-256 continuing from the cached prefix."
  (let* ((n (slh-n))
         (out (make-array n :element-type '(unsigned-byte 8))))
    #+(and ecl (not ecl-bytecmp))
    (progn
      (let ((family (slh-params-family *slh-params*)))
        (slh-hash-seeded-native out (slh-ctx-sk-seed ctx) n
                                addr (length addr)
                                (slh-ctx-pub-seed ctx) n
                                (if (eq family :shake) 0 1)
                                (if (eq family :sha2-512) 1 0)))
      (return-from slh-prf-addr out))
    #+allegro
    (progn
      (if (eq (slh-params-family *slh-params*) :shake)
          (slh-shake-seeded-hash ctx out n addr (slh-ctx-sk-seed ctx))
          (slh-sha256-seeded-hash ctx out n addr (slh-ctx-sk-seed ctx)))
      (return-from slh-prf-addr out))
    (if (eq (slh-params-family *slh-params*) :shake)
        (let ((d (slh-ctx-work-shake ctx)))
          (slh-shake-reset ctx d)
          (update-digest d addr)
          (update-digest d (slh-ctx-sk-seed ctx))
          (slh-shake-squeeze d out))
        (let ((d (slh-ctx-work-256 ctx))
              (scratch (slh-ctx-out64 ctx)))
          (slh-sha256-reset ctx d)
          (update-digest d addr)
          (update-digest d (slh-ctx-sk-seed ctx))
          (produce-digest d :digest scratch)
          (replace out scratch :end2 n)))
    out))

;;; The reference address integers are stored big-endian (u32_to_bytes,
;;; ull_to_bytes).
(defun slh-u32-to-bytes (out out-start n)
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type (integer 0 #xFFFFFFFF) n))
  (dotimes (i 4)
    (setf (aref out (+ out-start i)) (ldb (byte 8 (* 8 (- 3 i))) n)))
  (values))

(defun slh-ull-to-bytes (out out-start n)
  (dotimes (i 8)
    (setf (aref out (+ out-start i)) (ldb (byte 8 (* 8 (- 7 i))) n)))
  (values))

;;; Big-endian, matching the reference bytes_to_ull.
(defun slh-bytes-to-ull (data start len)
  (let ((n 0))
    (dotimes (i len n)
      (setf n (logior n (ash (aref data (+ start i)) (* 8 (- len 1 i))))))))

(defun slh-set-layer (addr layer)
  (setf (aref addr (if (slh-shake-addr-p) 3 +slh-offset-layer+)) layer)
  (values))

(defun slh-set-tree (addr tree)
  (slh-ull-to-bytes addr (if (slh-shake-addr-p) 8 +slh-offset-tree+) tree)
  (values))

(defun slh-set-type (addr type)
  (setf (aref addr (if (slh-shake-addr-p) 19 +slh-offset-type+)) type)
  (values))

(defun slh-copy-subtree (out in)
  (replace out in :end2 (if (slh-shake-addr-p) 16 (+ +slh-offset-tree+ 8)))
  (values))

(defun slh-set-keypair (addr keypair)
  (slh-u32-to-bytes addr (if (slh-shake-addr-p) 20 +slh-offset-kp-addr+) keypair)
  (values))

(defun slh-copy-keypair (out in)
  (let ((kp-off (if (slh-shake-addr-p) 20 +slh-offset-kp-addr+)))
    (replace out in :end2 (if (slh-shake-addr-p) 16 (+ +slh-offset-tree+ 8)))
    (slh-u32-to-bytes out kp-off (slh-bytes-to-ull in kp-off 4)))
  (values))

(defun slh-set-chain (addr chain)
  (setf (aref addr (if (slh-shake-addr-p) 27 +slh-offset-chain-addr+)) chain)
  (values))

(defun slh-set-hash (addr hash)
  (setf (aref addr (if (slh-shake-addr-p) 31 +slh-offset-hash-addr+)) hash)
  (values))

(defun slh-set-tree-height (addr h)
  (setf (aref addr (if (slh-shake-addr-p) 27 +slh-offset-tree-hgt+)) h)
  (values))

(defun slh-set-tree-index (addr idx)
  (slh-u32-to-bytes addr (if (slh-shake-addr-p) 28 +slh-offset-tree-index+) idx)
  (values))


;;;
;;; Hash context: carries sk_seed and pub_seed like spx_ctx.
;;;

(defstruct slh-ctx
  (sk-seed (make-array (slh-n) :element-type '(unsigned-byte 8) :initial-element 0)
           :type (simple-array (unsigned-byte 8) (*)))
  (pub-seed (make-array (slh-n) :element-type '(unsigned-byte 8) :initial-element 0)
            :type (simple-array (unsigned-byte 8) (*)))
  ;; Performance: prefix-absorbed digest templates (like the reference
  ;; state_seeded) plus reusable working objects and scratch space, all
  ;; lazily initialized so direct low-level use keeps working.
  (t256 nil) (t512 nil)
  (w256 nil) (w512 nil) (wshake nil)
  (shake-buf nil)
  (nettle256 nil) (nettle256-hdr nil)
  (out64 (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)
         :type (simple-array (unsigned-byte 8) (*)))
  (ctr4 (make-array 4 :element-type '(unsigned-byte 8) :initial-element 0)
        :type (simple-array (unsigned-byte 8) (*))))

(defun slh-ctx-prefix-block (ctx block-bytes)
  "pub_seed padded with zeros to one BLOCK-BYTES block."
  (let ((block (make-array block-bytes :element-type '(unsigned-byte 8)
                                       :initial-element 0)))
    (replace block (slh-ctx-pub-seed ctx))
    block))

(defun slh-shake-reset (ctx d)
  "Reset D to a fresh SHAKE256 state with PUB-SEED already in the
buffer.  The seeded prefix is shorter than the rate, so no permutation
has happened yet: the state is all zeros and the buffer holds N bytes.
COPY-DIGEST copied 200 bytes of state and 200 bytes of buffer to
achieve the same thing, on every one of the thousands of hashes in an
SLH-DSA operation."
  (declare (type sha3 d))
  (let ((buffer (sha3-buffer d))
        (n (slh-n)))
    (sha3-reset-state d)
    (replace buffer (slh-ctx-pub-seed ctx) :end2 n)
    (setf (sha3-buffer-index d) n))
  d)

(defun slh-ctx-work-shake (ctx)
  (or (slh-ctx-wshake ctx)
      (setf (slh-ctx-wshake ctx)
            (make-digest :shake256 :output-length (slh-n)))))

(defun slh-ctx-template-256 (ctx)
  (or (slh-ctx-t256 ctx)
      (setf (slh-ctx-t256 ctx)
            (let ((d (make-digest :sha256)))
              (update-digest d (slh-ctx-prefix-block ctx 64))
              d))))

(defun slh-ctx-template-512 (ctx)
  (or (slh-ctx-t512 ctx)
      (setf (slh-ctx-t512 ctx)
            (let ((d (make-digest :sha512)))
              (update-digest d (slh-ctx-prefix-block ctx 128))
              d))))

(defun slh-ctx-work-256 (ctx)
  (or (slh-ctx-w256 ctx)
      (setf (slh-ctx-w256 ctx) (make-digest :sha256))))

(defun slh-ctx-work-512 (ctx)
  (or (slh-ctx-w512 ctx)
      (setf (slh-ctx-w512 ctx) (make-digest :sha512))))

#+allegro
(progn
  ;; On Allegro CL the generic digest protocol is much slower than the
  ;; compression functions themselves, and SLH-DSA hashes millions of
  ;; short (address || data) messages per signature.  These helpers feed
  ;; the already-seeded SHA-256/SHA-512/SHAKE256 states directly.
  (defun slh-ctx-nettle-256-work (ctx)
    "Return CTX's Nettle sha256_ctx work buffer, or NIL if unusable.
The buffer is 108 bytes: state (32), block count (8), buffer index (4),
block (64).  The template state is cached separately and restored on
each call because Nettle's digest finalization mutates the context."
    (declare (type slh-ctx ctx))
    (let ((work (slh-ctx-nettle256 ctx)))
      (unless work
        (let* ((tmpl (slh-ctx-template-256 ctx))
               (regs (sha256-regs tmpl))
               (hdr (make-array 40 :element-type '(unsigned-byte 8)
                                   :initial-element 0))
               (new (make-array 108 :element-type '(unsigned-byte 8)
                                    :initial-element 0)))
          (loop for i from 0 below 8
                for base = (* i 4)
                for r of-type (unsigned-byte 32) = (aref regs i)
                do (setf (aref hdr base) (ldb (byte 8 0) r)
                         (aref hdr (+ base 1)) (ldb (byte 8 8) r)
                         (aref hdr (+ base 2)) (ldb (byte 8 16) r)
                         (aref hdr (+ base 3)) (ldb (byte 8 24) r)))
          ;; The 64-byte public-seed prefix was one compressed block.
          (setf (aref hdr 32) 1)
          (when (and (zerop (logand (allegro-native-array-address new) 7))
                     (zerop (logand (allegro-native-array-address hdr) 7)))
            (replace new hdr)
            (setf (slh-ctx-nettle256-hdr ctx) hdr
                  (slh-ctx-nettle256 ctx) new
                  work new))))
      work))

  (defun slh-sha256-seeded-hash (ctx out outlen addr data)
    "Write OUTLEN bytes of SHA-256(seeded-prefix || ADDR || DATA) to OUT."
    (declare (type slh-ctx ctx)
             (type (simple-array (unsigned-byte 8) (*)) out addr data)
             (type fixnum outlen)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((tmpl (slh-ctx-template-256 ctx))
           (addrlen (length addr))
           (datalen (length data))
           (short-len (+ addrlen datalen))
           (nett (when (and *allegro-native-sha2-p*
                            *allegro-native-nettle-sha256-p*
                            (<= short-len 55))
                   (slh-ctx-nettle-256-work ctx))))
      (declare (type fixnum addrlen datalen short-len)
               (type (or null (simple-array (unsigned-byte 8) (108))) nett))
      (when nett
        ;; The Nettle context already contains the compressed 64-byte
        ;; prefix block (state and block count); only the 44-byte header
        ;; has to be restored, then the short suffix goes in the buffer
        ;; and Nettle pads and digests it in one call.
        (let ((hdr (slh-ctx-nettle256-hdr ctx)))
          (declare (type (simple-array (unsigned-byte 8) (40)) hdr))
          (replace nett hdr :end2 40))
        (setf (aref nett 40) short-len
              (aref nett 41) 0
              (aref nett 42) 0
              (aref nett 43) 0)
        (replace nett addr :start1 44 :end1 (+ 44 addrlen))
        (replace nett data :start1 (+ 44 addrlen)
                             :end1 (+ 44 addrlen datalen))
        (allegro-native-nettle-sha256-digest nett outlen out)
        (return-from slh-sha256-seeded-hash out))
    (let* ((dst (slh-ctx-work-256 ctx))
           (regs (sha256-regs dst))
           (tmpl-regs (sha256-regs tmpl))
           (block (sha256-block dst))
           (buf (sha256-buffer dst))
           (scratch (slh-ctx-out64 ctx))
           (addrlen (length addr))
           (datalen (length data))
           (total (+ 64 addrlen datalen))
           (pos 0)
           (start 0))
      (declare (type sha256 tmpl dst)
               (type sha256-regs regs tmpl-regs)
               (type (simple-array (unsigned-byte 32) (64)) block)
               (type (simple-array (unsigned-byte 8) (64)) buf)
               (type fixnum addrlen datalen total pos start))
      (dotimes (i 8)
        (setf (aref regs i) (aref tmpl-regs i)))
      (replace buf addr :end2 addrlen)
      (setf pos addrlen)
      (loop while (< start datalen)
            for take of-type fixnum = (min (- 64 pos) (- datalen start))
            do (replace buf data :start1 pos :end1 (+ pos take)
                        :start2 start :end2 (+ start take))
               (incf pos take)
               (incf start take)
               (when (= pos 64)
                 (if *allegro-native-sha2-p*
                     (allegro-native-sha256-transform regs buf 0)
                     (progn
                       (fill-block-ub8-be block buf 0)
                       (sha256-compress-word-block regs block)))
                 (setf pos 0)))
      (setf (aref buf pos) #x80)
      (incf pos)
      (when (> pos 56)
        (loop for i of-type fixnum from pos below 64
              do (setf (aref buf i) 0))
        (if *allegro-native-sha2-p*
            (allegro-native-sha256-transform regs buf 0)
            (progn
              (fill-block-ub8-be block buf 0)
              (sha256-compress-word-block regs block)))
        (setf pos 0))
      (loop for i of-type fixnum from pos below 56
            do (setf (aref buf i) 0))
      (let ((bits (* 8 total)))
        (declare (type fixnum bits))
        (loop for i of-type fixnum from 0 below 8
              for shift of-type fixnum from 56 by -8
              do (setf (aref buf (+ 56 i)) (ldb (byte 8 shift) bits))))
      (if *allegro-native-sha2-p*
          (allegro-native-sha256-transform regs buf 0)
          (progn
            (fill-block-ub8-be block buf 0)
            (sha256-compress-word-block regs block)))
      (sha256-regs-digest regs scratch 0)
      (replace out scratch :end2 outlen)
      out)))

  (defun slh-sha512-seeded-hash (ctx out outlen addr data)
    "Write OUTLEN bytes of SHA-512(seeded-prefix || ADDR || DATA) to OUT."
    (declare (type slh-ctx ctx)
             (type (simple-array (unsigned-byte 8) (*)) out addr data)
             (type fixnum outlen)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((tmpl (slh-ctx-template-512 ctx))
           (dst (slh-ctx-work-512 ctx))
           (buf (sha512-buffer dst))
           (scratch (slh-ctx-out64 ctx))
           (addrlen (length addr))
           (datalen (length data))
           (total (+ 128 addrlen datalen)))
      (declare (type sha512 tmpl dst)
               (type (simple-array (unsigned-byte 8) (128)) buf)
               (type fixnum addrlen datalen total))
      (if *allegro-native-sha2-p*
          (let ((regs (sha512-regs dst))
                (tmpl-regs (sha512-regs tmpl))
                (pos 0)
                (start 0))
            (declare (type sha512-regs regs tmpl-regs)
                     (type fixnum pos start))
            (replace regs tmpl-regs)
            (replace buf addr :end2 addrlen)
            (setf pos addrlen)
            (loop while (< start datalen)
                  for take of-type fixnum = (min (- 128 pos) (- datalen start))
                  do (replace buf data :start1 pos :end1 (+ pos take)
                                           :start2 start :end2 (+ start take))
                     (incf pos take)
                     (incf start take)
                     (when (= pos 128)
                       (allegro-native-sha512-transform regs buf 0)
                       (setf pos 0)))
            (setf (aref buf pos) #x80)
            (incf pos)
            (when (> pos 112)
              (loop for i of-type fixnum from pos below 128
                    do (setf (aref buf i) 0))
              (allegro-native-sha512-transform regs buf 0)
              (fill buf 0 :start 0 :end 128)
              (setf pos 0))
            (loop for i of-type fixnum from pos below 120
                  do (setf (aref buf i) 0))
            (let ((bits (* 8 total)))
              (declare (type fixnum bits))
              (loop for i of-type fixnum from 0 below 8
                    for shift of-type fixnum from 56 by -8
                    do (setf (aref buf (+ 120 i)) (ldb (byte 8 shift) bits))))
            (allegro-native-sha512-transform regs buf 0)
            (sha512-regs-digest regs scratch 0))
          (let ((r-lo (sha512-pair-lo dst))
                (r-hi (sha512-pair-hi dst))
                (tmpl-lo (sha512-pair-lo tmpl))
                (tmpl-hi (sha512-pair-hi tmpl))
                (w-lo (sha512-schedule-lo dst))
                (w-hi (sha512-schedule-hi dst))
                (pos 0)
                (start 0))
            (declare (type (simple-array (unsigned-byte 32) (8))
                           r-lo r-hi tmpl-lo tmpl-hi)
                     (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
                     (type fixnum pos start))
            (replace r-lo tmpl-lo)
            (replace r-hi tmpl-hi)
            (replace buf addr :end2 addrlen)
            (setf pos addrlen)
            (loop while (< start datalen)
                  for take of-type fixnum = (min (- 128 pos) (- datalen start))
                  do (replace buf data :start1 pos :end1 (+ pos take)
                                           :start2 start :end2 (+ start take))
                     (incf pos take)
                     (incf start take)
                     (when (= pos 128)
                       (fill-block-ub8-be/64-pairs w-lo w-hi buf 0)
                       (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
                       (setf pos 0)))
            (setf (aref buf pos) #x80)
            (incf pos)
            (when (> pos 112)
              (loop for i of-type fixnum from pos below 128
                    do (setf (aref buf i) 0))
              (fill-block-ub8-be/64-pairs w-lo w-hi buf 0)
              (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
              (setf pos 0))
            (loop for i of-type fixnum from pos below 112
                  do (setf (aref buf i) 0))
            (loop for i of-type fixnum from 112 below 120
                  do (setf (aref buf i) 0))
            (let ((bits (* 8 total)))
              (declare (type fixnum bits))
              (loop for i of-type fixnum from 0 below 8
                    for shift of-type fixnum from 56 by -8
                    do (setf (aref buf (+ 120 i)) (ldb (byte 8 shift) bits))))
            (fill-block-ub8-be/64-pairs w-lo w-hi buf 0)
            (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
            (sha512-write-digest-pairs r-lo r-hi scratch 0 8)))
      (replace out scratch :end2 outlen)
      out))

  #+allegro
  (defun slh-shake-work-buffer (ctx)
    "Return CTX's reusable Nettle sha3_256 context, with PUB-SEED
preloaded in its block.  That seed prefix is re-read on every call
because it lies before the block index and SHAKE256 padding never
touches it."
    (or (slh-ctx-shake-buf ctx)
        (let ((work (make-array 340 :element-type '(unsigned-byte 8)
                                    :initial-element 0))
              (n (slh-n)))
          (replace work (slh-ctx-pub-seed ctx) :start1 204 :end1 (+ 204 n))
          (setf (slh-ctx-shake-buf ctx) work))))

  (defun slh-shake-seeded-hash (ctx out outlen addr data)
    "Write OUTLEN bytes of SHAKE256(pub_seed || ADDR || DATA) to OUT."
    (declare (type slh-ctx ctx)
             (type (simple-array (unsigned-byte 8) (*)) out addr data)
             (type fixnum outlen)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((d (slh-ctx-work-shake ctx))
           (n (slh-n))
           (addrlen (length addr))
           (datalen (length data))
           (rate-bytes 136)
           (end (+ n addrlen datalen))
           (scratch (slh-ctx-out64 ctx)))
      (declare (type sha3 d)
               (type fixnum n addrlen datalen end))
      (when (and *allegro-native-shake256-p* *allegro-native-keccak-p*
                 (<= end rate-bytes))
        ;; Single native call for a short message; two native calls when
        ;; the message fills the rate exactly and needs a separate pad
        ;; block.
        (let ((work (slh-shake-work-buffer ctx)))
          (declare (type (simple-array (unsigned-byte 8) (*)) work))
          (if (< end rate-bytes)
              (progn
                (setf (aref work 200) end)
                (replace work addr :start1 (+ 204 n)
                                  :end1 (+ 204 n addrlen))
                (replace work data :start1 (+ 204 n addrlen)
                                  :end1 (+ 204 n addrlen datalen))
                (allegro-native-shake256-finalize work out outlen))
              (progn
                (replace work (slh-ctx-pub-seed ctx) :end2 n)
                (replace work addr :start1 n
                                  :end1 (+ n addrlen))
                (replace work data :start1 (+ n addrlen)
                                  :end1 end)
                (setf (aref work 200) 0)
                (allegro-native-shake256-finalize-full work out outlen)
                ;; Restore the cached seed prefix for subsequent short calls.
                (replace work (slh-ctx-pub-seed ctx)
                         :start1 204 :end1 (+ 204 n))))
          (return-from slh-shake-seeded-hash out)))
      (if (< end rate-bytes)
          (let ((buf (sha3-buffer d))
                (pos (+ n addrlen)))
            (declare (type (simple-array (unsigned-byte 8) (200)) buf)
                     (type fixnum pos))
            (sha3-reset-state d)
            (replace buf (slh-ctx-pub-seed ctx) :end2 n)
            (replace buf addr :start1 n :end1 (+ n addrlen))
            (replace buf data :start1 (+ n addrlen) :end2 (+ n addrlen datalen))
            (setf (sha3-buffer-index d) end)
            (sha3-finalize d scratch 0))
          (progn
            (slh-shake-reset ctx d)
            (sha3-update d addr 0 addrlen)
            (sha3-update d data 0 datalen)
            (sha3-finalize d scratch 0)))
      (replace out scratch :end2 outlen)
      out)))

(defun slh-sha256-reset (ctx d)
  "Reset D to the seeded SHA-256 template state.  The template has just
compressed its 64-byte prefix block, so its buffer is empty and only the
register state and message length have to be copied."
  (declare (type sha256 d))
  (let ((tmpl (slh-ctx-template-256 ctx)))
    (replace (sha256-regs d) (sha256-regs tmpl))
    (setf (mdx-amount d) (mdx-amount tmpl)
          (mdx-buffer-index d) 0))
  d)

(defun slh-sha512-reset (ctx d)
  "Reset D to the seeded SHA-512 template state, as SLH-SHA256-RESET."
  (declare (type sha512 d))
  (let ((tmpl (slh-ctx-template-512 ctx)))
    (replace (sha512-regs d) (sha512-regs tmpl))
    #+allegro
    (progn
      (replace (sha512-pair-lo d) (sha512-pair-lo tmpl))
      (replace (sha512-pair-hi d) (sha512-pair-hi tmpl)))
    (setf (mdx-amount d) (mdx-amount tmpl)
          (mdx-buffer-index d) 0))
  d)

(defun slh-mgf1-512 (out outlen in)
  "MGF1-SHA-512 (reference: mgf1_512). No input consing."
  (declare (type (simple-array (unsigned-byte 8) (*)) out in)
           (type fixnum outlen))
  (let ((count 0)
        (pos 0)
        (d (make-digest :sha512))
        (ctr (make-array 4 :element-type '(unsigned-byte 8) :initial-element 0))
        (blk (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))
    (loop while (< (* (1+ count) 64) outlen)
          do (reinitialize-instance d)
             (update-digest d in)
             (slh-u32-to-bytes ctr 0 count)
             (update-digest d ctr)
             (produce-digest d :digest blk)
             (replace out blk :start1 pos)
             (incf pos 64)
             (incf count))
    (when (> outlen (* count 64))
      (reinitialize-instance d)
      (update-digest d in)
      (slh-u32-to-bytes ctr 0 count)
      (update-digest d ctr)
      (produce-digest d :digest blk)
      (replace out blk :start1 pos :end2 (- outlen pos)))
    out))

(defun slh-mgf1-256 (out outlen in)
  "MGF1-SHA-256 (reference: mgf1_256). No input consing: the counter
is written into a 4-byte scratch and hashed via updates."
  (declare (type (simple-array (unsigned-byte 8) (*)) out in)
           (type fixnum outlen))
  (let ((count 0)
        (pos 0)
        (d (make-digest :sha256))
        (ctr (make-array 4 :element-type '(unsigned-byte 8) :initial-element 0))
        (blk (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
    (loop while (< (* (1+ count) 32) outlen)
          do (reinitialize-instance d)
             (update-digest d in)
             (slh-u32-to-bytes ctr 0 count)
             (update-digest d ctr)
             (produce-digest d :digest blk)
             (replace out blk :start1 pos)
             (incf pos 32)
             (incf count))
    (when (> outlen (* count 32))
      (reinitialize-instance d)
      (update-digest d in)
      (slh-u32-to-bytes ctr 0 count)
      (update-digest d ctr)
      (produce-digest d :digest blk)
      (replace out blk :start1 pos :end2 (- outlen pos)))
    out))

(defun slh-gen-message-random (sk-prf optrand m)
  "Reference gen_message_random: HMAC(sk_prf, optrand||m)[0,n).
SHA-256/64-byte block for the SHA2 family, SHA-512/128-byte block
for the SHA2-512 (N=24/32) family."
  (let* ((family (slh-params-family *slh-params*))
         (n (slh-n))
         (out (make-array n :element-type '(unsigned-byte 8))))
    (if (eq family :shake)
        (let ((d (make-digest :shake256 :output-length n)))
          (update-digest d sk-prf)
          (update-digest d optrand)
          (update-digest d m)
          (slh-shake-squeeze d out))
        (let* ((use-512 (eq family :sha2-512))
               (block-bytes (if use-512 128 64))
               (key1 (make-array block-bytes :element-type '(unsigned-byte 8)
                                              :initial-element #x36))
               (key2 (make-array block-bytes :element-type '(unsigned-byte 8)
                                              :initial-element #x5c))
               (d (if use-512 (make-digest :sha512) (make-digest :sha256)))
               (inner (make-array 64 :element-type '(unsigned-byte 8)
                                        :initial-element 0)))
          (dotimes (i n)
            (setf (aref key1 i) (logxor #x36 (aref sk-prf i))
                  (aref key2 i) (logxor #x5c (aref sk-prf i))))
          (reinitialize-instance d)
          (update-digest d key1)
          (update-digest d optrand)
          (update-digest d m)
          (produce-digest d :digest inner)
          (reinitialize-instance d)
          (update-digest d key2)
          (update-digest d inner :start 0 :end (if use-512 64 32))
          (produce-digest d :digest inner)
          (replace out inner :end2 n)))
    out))

(defun slh-hash-message (r pk-seed pk-root m)
  "Reference hash_message: returns (mhash tree leaf-idx).
Plain SHA-X (fresh state, no pub_seed prefix) of R || pk.seed ||
pk.root || M, then MGF1-SHA-X(R || pk.seed || digest). SHA-256 for
the SHA2 family, SHA-512 for the SHA2-512 (N=24/32) family. The SHAKE
family squeezes the digest directly with SHAKE256 (no MGF1)."
  (let* ((family (slh-params-family *slh-params*))
         (use-512 (eq family :sha2-512))
         (hash-out (if use-512 64 32))
         (buf (make-array (slh-dgst-bytes) :element-type '(unsigned-byte 8)))
         (seed (make-array (+ (* 2 (slh-n)) hash-out) :element-type '(unsigned-byte 8))))
    (if (eq family :shake)
        (let ((d (make-digest :shake256 :output-length (slh-dgst-bytes))))
          (update-digest d r)
          (update-digest d pk-seed)
          (update-digest d pk-root)
          (update-digest d m)
          (slh-shake-squeeze d buf))
        (let ((digest (make-array hash-out :element-type '(unsigned-byte 8)
                                             :initial-element 0))
              (d (if use-512 (make-digest :sha512) (make-digest :sha256))))
          (update-digest d r)
          (update-digest d pk-seed)
          (update-digest d pk-root)
          (update-digest d m)
          (produce-digest d :digest digest)
          (replace seed r)
          (replace seed pk-seed :start1 (slh-n))
          (replace seed digest :start1 (* 2 (slh-n)))
          (if use-512
              (slh-mgf1-512 buf (slh-dgst-bytes) seed)
              (slh-mgf1-256 buf (slh-dgst-bytes) seed))))
    (values (subseq buf 0 (slh-fors-msg-bytes))
            (logand (slh-bytes-to-ull buf (slh-fors-msg-bytes) (slh-tree-bytes))
                    (1- (ash 1 (slh-tree-bits))))
            (logand (slh-bytes-to-ull buf (+ (slh-fors-msg-bytes) (slh-tree-bytes))
                                     (slh-leaf-bytes))
                    (1- (ash 1 (slh-leaf-bits)))))))

(defun slh-chain-lengths (msg)
  "Reference chain_lengths: LEN1 message digits plus LEN2 checksum digits."
  (let ((digits (make-array (slh-wots-len) :element-type 'fixnum :initial-element 0))
        (csum 0))
    (replace digits (slh-base-w-digits msg (slh-wots-len1)))
    (dotimes (i (slh-wots-len1))
      (incf csum (- (1- (slh-wots-w)) (aref digits i))))
    (setf csum (ash csum (mod (- 8 (mod (* (slh-wots-len2) (slh-wots-logw)) 8)) 8)))
    (let* ((nbytes (ceiling (* (slh-wots-len2) (slh-wots-logw)) 8))
           (csum-bytes (make-array nbytes :element-type '(unsigned-byte 8)
                                          :initial-element 0)))
      (dotimes (j nbytes)
        (setf (aref csum-bytes j)
              (ldb (byte 8 (* 8 (- nbytes 1 j))) csum)))
      (replace digits (slh-base-w-digits csum-bytes (slh-wots-len2))
               :start1 (slh-wots-len1))
      digits)))

(defun slh-base-w-digits (input count)
  "Read COUNT w-bit digits out of INPUT (reference base_w, MSB first)."
  (let ((digits (make-array count :element-type 'fixnum))
        (in 0)
        (total 0)
        (bits 0))
    (dotimes (i count digits)
      (when (zerop bits)
        (setf total (if (< in (length input)) (aref input in) 0))
        (incf in)
        (incf bits 8))
      (decf bits (slh-wots-logw))
      (setf (aref digits i)
            (logand (ash total (- bits)) (1- (slh-wots-w)))))))

(defun slh-wots-gen-chain (out out-start in start steps ctx addr)
  "Reference gen_chain: iterate thash(STEP) times starting at START.
Writes the 16-byte result at OUT[OUT-START] (subseq of a simple-array
is a copy, so an explicit offset is required for write-through)."
  (let ((x (copy-seq in)))
    (loop for i from start below (+ start steps)
          do (slh-set-hash addr i)
             (slh-thash ctx x x addr))
    (replace out x :start1 out-start)
    (values)))


;;;
;;; Generic Merkle treehash (reference treehashx1).  GEN-LEAF is
;;; called as (GEN-LEAF OUT CTX IDX INFO) and must fill OUT with the
;;; leaf for the index IDX + idx-offset.
;;;

(defun slh-treehash (root auth-path ctx leaf-idx offset height gen-leaf tree-addr
                    &optional info)
  "Reference treehashx1: fill ROOT (n bytes) and AUTH-PATH (height*n).
GEN-LEAF is called as (GEN-LEAF OUT OUT-START CTX IDX TREE-ADDR) and
must fill OUT[OUT-START, OUT-START+n)."
  (declare (type fixnum leaf-idx offset height))
  (let* ((stack (make-array (* height (slh-n)) :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (current (make-array (* 2 (slh-n)) :element-type '(unsigned-byte 8)
                              :initial-element 0))
         (node (make-array (* 2 (slh-n)) :element-type '(unsigned-byte 8)
                           :initial-element 0))
         (hash-out (make-array (slh-n) :element-type '(unsigned-byte 8)
                                :initial-element 0))
         (max-idx (1- (ash 1 height)))
         (internal-idx-offset offset)
         (internal-idx 0)
         (internal-leaf leaf-idx)
         (idx 0)
         (h 0))
    (flet ((write-stack ()
             (replace stack current :start1 (* h (slh-n))
                      :start2 (slh-n) :end2 (* 2 (slh-n)))))
      (block outer
        (loop
          ;; current[n, 2n) = freshly generated leaf
          (funcall gen-leaf current (slh-n) ctx (+ idx offset) tree-addr info)
          (setf internal-idx-offset offset
                internal-idx idx
                internal-leaf leaf-idx
                h 0)
          (block inner
            (loop
              (when (= h height)
                ;; top of the tree: copy the logical node into ROOT
                (replace root current :start2 (slh-n) :end2 (* 2 (slh-n)))
                (return-from outer))
              ;; authentication path element
              (when (= (logxor internal-idx internal-leaf) 1)
                (replace auth-path current
                         :start1 (* h (slh-n))
                         :start2 (slh-n) :end2 (* 2 (slh-n))))
              ;; left child (and not the final leaf): stop ascending
              (when (and (evenp internal-idx) (< idx max-idx))
                (return-from inner))
              ;; combine with the left sibling from the stack
              (setf internal-idx-offset (ash internal-idx-offset -1))
              (slh-set-tree-height tree-addr (1+ h))
              (slh-set-tree-index tree-addr
                                  (+ (ash internal-idx -1) internal-idx-offset))
              (replace node stack :start2 (* h (slh-n))
                       :end2 (+ (* h (slh-n)) (slh-n)))
              (replace node current
                       :start1 (slh-n) :start2 (slh-n) :end2 (* 2 (slh-n)))
              (slh-thash ctx hash-out node tree-addr)
              (replace current hash-out :start1 (slh-n))
              (incf h)
              (setf internal-idx (ash internal-idx -1)
                    internal-leaf (ash internal-leaf -1))))
          ;; hit a left child: remember it for the matching right child
          (write-stack)
          (incf idx)))))
  (values))


;;;
;;; compute_root: fold a FORS/XMSS authentication path into a root
;;; (reference utils.c).
;;;


;;; compute_root needs the final node after the loop; recompute it by
;;; restructuring: emit the final thash outside the loop instead.


;;;
;;; compute_root: fold a FORS/XMSS authentication path into a root
;;; (reference utils.c).
;;;

(defun slh-compute-root (root root-start leaf leaf-idx idx-offset auth-path height ctx addr)
  "Reference compute_root: fold AUTH-PATH into ROOT[root-start] from LEAF."
  (declare (type fixnum leaf-idx idx-offset height)
           (type (simple-array (unsigned-byte 8) (*)) leaf auth-path))
  (let ((buffer (make-array (* 2 (slh-n)) :element-type '(unsigned-byte 8)
                            :initial-element 0))
        (li leaf-idx)
        (off idx-offset)
        (auth-pos 0))
    (labels ((take-auth ()
               (let ((chunk (make-array (slh-n) :element-type '(unsigned-byte 8))))
                 (replace chunk auth-path :start2 auth-pos)
                 (incf auth-pos (slh-n))
                 chunk)))
      (cond
        ((oddp li)
         (replace buffer leaf :start1 (slh-n))
         (replace buffer (take-auth) :start1 0))
        (t
         (replace buffer leaf :start1 0)
         (replace buffer (take-auth) :start1 (slh-n))))
      (dotimes (i (1- height))
        (setf li (ash li -1)
              off (ash off -1))
        (slh-set-tree-height addr (1+ i))
        (slh-set-tree-index addr (+ li off))
        (let ((node (make-array (slh-n) :element-type '(unsigned-byte 8))))
          (slh-thash ctx node buffer addr)
          (if (oddp li)
              (progn
                (replace buffer node :start1 (slh-n))
                (replace buffer (take-auth) :start1 0))
              (progn
                (replace buffer node :start1 0)
                (replace buffer (take-auth) :start1 (slh-n))))))
      (setf li (ash li -1)
            off (ash off -1))
      (slh-set-tree-height addr height)
      (slh-set-tree-index addr (+ li off))
      (let ((out (make-array (slh-n) :element-type '(unsigned-byte 8))))
        (slh-thash ctx out buffer addr)
        (replace root out :start1 root-start))))
  (values))


;;;
;;; FORS: forest of random subtrees
;;;

(defun slh-message-to-indices (m)
  "Reference message_to_indices: take a=12 bits from M per tree."
  (let ((indices (make-array (slh-fors-trees) :element-type 'fixnum :initial-element 0))
        (offset 0))
    (declare (type fixnum offset))
    (dotimes (i (slh-fors-trees) indices)
      (dotimes (j (slh-fors-height))
        (let ((byte (aref m (truncate offset 8))))
          (setf (aref indices i)
                (logior (aref indices i)
                        (ash (ldb (byte 1 (mod offset 8)) byte) j))))
        (incf offset)))))

(defun slh-fors-sk-to-leaf (leaf sk ctx leaf-addr)
  "Reference fors_sk_to_leaf: thash(leaf, sk) with FORSTREE address type.
SK is used as given (from prf_addr during signing, from the signature
during verification); it is NOT recomputed here."
  (let ((addr (copy-seq leaf-addr)))
    (slh-set-type addr +slh-addr-type-forstree+)
    (let ((node (make-array (slh-n) :element-type '(unsigned-byte 8))))
      (slh-thash ctx node sk addr)
      (replace leaf node))))

(defun slh-fors-sign (sig sig-start pk ctx fors-addr m roots)
  "Reference fors_sign.  Fills SIG from SIG-START and ROOTS (k * n)."
  (let ((indices (slh-message-to-indices m)))
    (dotimes (i (slh-fors-trees))
      (let* ((idx-offset (* i (ash 1 (slh-fors-height))))
             (tree-addr (copy-seq fors-addr))
             (sk-buf (make-array (slh-n) :element-type '(unsigned-byte 8)))
             (auth-path (make-array (* (slh-fors-height) (slh-n))
                                    :element-type '(unsigned-byte 8)
                                    :initial-element 0))
             (leaf (make-array (slh-n) :element-type '(unsigned-byte 8))))
        (slh-set-type tree-addr +slh-addr-type-fors-prf+)
        (slh-set-tree-height tree-addr 0)
        (slh-set-tree-index tree-addr (+ (aref indices i) idx-offset))
        (replace sk-buf (slh-prf-addr ctx tree-addr))
        (replace sig sk-buf :start1 sig-start)
        (incf sig-start (slh-n))
        (slh-set-type tree-addr +slh-addr-type-forstree+)
        (flet ((gen-leaf (out out-start ctx2 idx local-addr tree-addr2)
                 (declare (ignore tree-addr2))
                 ;; Use a private copy: the reference keeps a separate
                 ;; fors_leaf_addr, while tree-addr must retain FORSTREE type.
                 (let ((la (copy-seq local-addr))
                       (tmp (make-array (slh-n) :element-type '(unsigned-byte 8))))
                   (slh-set-tree-height la 0)
                   (slh-set-tree-index la idx)
                   (slh-set-type la +slh-addr-type-fors-prf+)
                   (slh-fors-sk-to-leaf tmp (slh-prf-addr ctx2 la) ctx2 la)
                   (replace out tmp :start1 out-start)))
               (gen-leaf-tree (out out-start ctx2 idx local-addr tree-addr2)
                 (declare (ignore tree-addr2))
                 (let ((la (copy-seq local-addr))
                       (tmp (make-array (slh-n) :element-type '(unsigned-byte 8))))
                   (slh-set-tree-height la 0)
                   (slh-set-tree-index la idx)
                   (slh-set-type la +slh-addr-type-fors-prf+)
                   (slh-fors-sk-to-leaf tmp (slh-prf-addr ctx2 la) ctx2 la)
                   (replace out tmp :start1 out-start))))
          (slh-treehash leaf auth-path ctx (aref indices i) idx-offset
                        (slh-fors-height) #'gen-leaf tree-addr))
        (replace sig auth-path :start1 sig-start)
        (incf sig-start (* (slh-fors-height) (slh-n)))
        (replace roots leaf :start1 (* i (slh-n)))))
    (slh-set-type (copy-seq fors-addr) +slh-addr-type-fors-pk+)
    (let ((fors-pk-addr (copy-seq fors-addr)))
      (slh-set-type fors-pk-addr +slh-addr-type-fors-pk+)
      (slh-thash ctx pk roots fors-pk-addr))
    (values)))

(defun slh-fors-pk-from-sig (pk sig sig-start m ctx fors-addr roots)
  "Reference fors_pk_from_sig: recompute the FORS public key."
  (let ((indices (slh-message-to-indices m)))
    (dotimes (i (slh-fors-trees))
      (let* ((idx-offset (* i (ash 1 (slh-fors-height))))
             (tree-addr (copy-seq fors-addr))
             (leaf (make-array (slh-n) :element-type '(unsigned-byte 8)))
             (auth-path (make-array (* (slh-fors-height) (slh-n))
                                    :element-type '(unsigned-byte 8)
                                    :initial-element 0))
             (sk-buf (make-array (slh-n) :element-type '(unsigned-byte 8))))
        (slh-set-type tree-addr +slh-addr-type-forstree+)
        (slh-set-tree-height tree-addr 0)
        (slh-set-tree-index tree-addr (+ (aref indices i) idx-offset))
        (replace sk-buf sig :start2 sig-start)
        (incf sig-start (slh-n))
        (slh-fors-sk-to-leaf leaf sk-buf ctx tree-addr)
        (replace auth-path sig :start2 sig-start)
        (incf sig-start (* (slh-fors-height) (slh-n)))
        (slh-compute-root roots (* i (slh-n)) leaf (aref indices i) idx-offset
                          auth-path (slh-fors-height) ctx
                          (copy-seq tree-addr))))
    (let ((fors-pk-addr (copy-seq fors-addr)))
      (slh-set-type fors-pk-addr +slh-addr-type-fors-pk+)
      (slh-thash ctx pk roots fors-pk-addr))
  (values)))


;;;
;;; XMSS: hypertrees over WOTS+ (reference merkle.c / wotsx1.c)
;;;

(defstruct slh-wots-info
  (leaf-addr nil)
  (pk-addr nil)
  (wots-steps nil)
  (wots-sig nil)
  (wots-sig-start 0)
  ;; -1 means "emit no WOTS signature".  It has to be a fixnum on every
  ;; implementation: slh-treehash declares its leaf index FIXNUM, and
  ;; ABCL's fixnums are 31 bits, so the reference's 0xFFFFFFFF sentinel
  ;; is a type error there.
  (wots-sign-leaf -1))

(defun slh-wots-gen-leaf (dest dest-start ctx idx info)
  "Reference wots_gen_leafx1: build one XMSS leaf (WOTS+ pk)."
  (let* ((leaf-addr (slh-wots-info-leaf-addr info))
         (pk-addr (slh-wots-info-pk-addr info))
         (steps (slh-wots-info-wots-steps info))
         (sign-leaf (slh-wots-info-wots-sign-leaf info))
         (pk-buffer (make-array (* (slh-wots-len) (slh-n))
                                :element-type '(unsigned-byte 8)
                                :initial-element 0))
         (out (make-array (slh-n) :element-type '(unsigned-byte 8))))
    (slh-set-keypair leaf-addr idx)
    (slh-set-keypair pk-addr idx)
    (let ((wots-k-mask (if (= idx sign-leaf) 0 #xFFFFFFFF)))
      (dotimes (i (slh-wots-len))
        (let ((buf (make-array (slh-n) :element-type '(unsigned-byte 8) :initial-element 0))
              (wots-k (logior (aref steps i) wots-k-mask)))
          (slh-set-chain leaf-addr i)
          (slh-set-hash leaf-addr 0)
          (slh-set-type leaf-addr +slh-addr-type-wots-prf+)
          (replace buf (slh-prf-addr ctx leaf-addr))
          (slh-set-type leaf-addr +slh-addr-type-wots+)
          (loop for k from 0
                do (when (= k wots-k)
                     (let ((slot (+ (* i (slh-n)) (slh-wots-info-wots-sig-start info))))
                       (replace (slh-wots-info-wots-sig info) buf :start1 slot)))
                   (when (= k (1- (slh-wots-w)))
                     (return))
                   (slh-set-hash leaf-addr k)
                   (slh-thash ctx buf buf leaf-addr))
          (replace pk-buffer buf :start1 (* i (slh-n))))))
    (slh-thash ctx out pk-buffer pk-addr)
    (replace dest out :start1 dest-start)
    (values)))

(defun slh-wots-pk-from-sig-into (pk sig sig-start m ctx wots-addr)
  "Reference wots_pk_from_sig + thash leaf for XMSS verification.
Returns the WOTS leaf (thash of the WOTS pk buffer)."
  (let ((lengths (slh-chain-lengths m))
        (leaf-addr (copy-seq wots-addr))
        (out (make-array (* (slh-wots-len) (slh-n)) :element-type '(unsigned-byte 8)
                         :initial-element 0)))
    (dotimes (i (slh-wots-len))
      (slh-set-chain leaf-addr i)
      (slh-wots-gen-chain out (* i (slh-n))
                          (subseq sig sig-start (+ sig-start (slh-n)))
                          (aref lengths i)
                          (- (1- (slh-wots-w)) (aref lengths i))
                          ctx leaf-addr)
      (incf sig-start (slh-n)))
    ;; The WOTS-pk hash uses a fresh address (chain/height/index zeroed),
    ;; matching the reference wots_pk_addr. NOT leaf-addr (chain=34).
    (let ((pk-addr (copy-seq wots-addr)))
      (slh-set-type pk-addr +slh-addr-type-wots-pk+)
      (slh-thash ctx pk out pk-addr)))
  (values))

(defun slh-merkle-sign (sig sig-start root ctx wots-addr tree-addr idx-leaf)
  "Reference merkle_sign for one XMSS layer."
  (let* ((steps (slh-chain-lengths root))
         (auth-path (make-array (* (slh-tree-height) (slh-n))
                                :element-type '(unsigned-byte 8)
                                :initial-element 0))
         (info (make-slh-wots-info
                :leaf-addr (slh-copy-subtree-addr wots-addr)
                :pk-addr (slh-copy-subtree-addr wots-addr)
                :wots-steps steps
                :wots-sig sig
                :wots-sig-start sig-start
                :wots-sign-leaf idx-leaf)))
    (slh-set-type tree-addr +slh-addr-type-hashtree+)
    (slh-set-type (slh-wots-info-pk-addr info) +slh-addr-type-wots-pk+)
    (slh-treehash root auth-path ctx idx-leaf 0 (slh-tree-height)
                  (lambda (out out-start ctx2 idx inf tree-addr)
                    (declare (ignore inf))
                    (slh-wots-gen-leaf out out-start ctx2 idx tree-addr))
                  tree-addr info)
    (values auth-path sig-start)))

(defun slh-copy-subtree-addr (in)
  (let ((out (slh-make-addr)))
    (replace out in :end2 (if (slh-shake-addr-p) 16 (+ +slh-offset-tree+ 8)))
    out))

(defun slh-keygen-with-seed (sk-seed sk-prf pub-seed
                             &optional (params +slh-sha2-128s-params+))
  "Deterministic keygen from 48 seed bytes; returns (pk sk root)."
  (let ((*slh-params* params))
   (let* ((sk (make-array (slh-sk-bytes) :element-type '(unsigned-byte 8)))
         (ctx (make-slh-ctx :sk-seed sk-seed :pub-seed pub-seed))
         (root (make-array (slh-n) :element-type '(unsigned-byte 8) :initial-element 0)))
    ;; top layer addresses: compute the root of the topmost subtree
    (let* ((top-tree-addr (slh-make-addr))
           (wots-addr (slh-make-addr))
           (sig-dummy (make-array (* (slh-wots-len) (slh-n))
                                  :element-type '(unsigned-byte 8)
                                  :initial-element 0))
           (auth-dummy (make-array (* (slh-tree-height) (slh-n))
                                   :element-type '(unsigned-byte 8)
                                   :initial-element 0)))
      (slh-set-layer top-tree-addr (1- (slh-d)))
      (slh-set-layer wots-addr (1- (slh-d)))
      ;; sign-leaf -1: no WOTS signature is emitted
      (slh-merkle-sign sig-dummy 0 root ctx wots-addr top-tree-addr -1))
    (setf sk (concatenate '(simple-array (unsigned-byte 8) (*))
                          sk-seed sk-prf pub-seed root))
    (let ((pk (concatenate '(simple-array (unsigned-byte 8) (*))
                           pub-seed root)))
      (values pk sk root)))))

(defun slh-sign (m sk &optional (params +slh-sha2-128s-params+))
  "Deterministic signature over M with 64-byte SK; returns the sig bytes."
  (let ((*slh-params* params))
  (let* ((sk-seed (subseq sk 0 (slh-n)))
         (sk-prf (subseq sk (slh-n) (* 2 (slh-n))))
         (pub-seed (subseq sk (* 2 (slh-n)) (* 3 (slh-n))))
         (pk-root (subseq sk (* 3 (slh-n)) (* 4 (slh-n))))
         (ctx (make-slh-ctx :sk-seed sk-seed :pub-seed pub-seed))
         (optrand (make-array (slh-n) :element-type '(unsigned-byte 8) :initial-element 0))
         (sig (make-array (slh-sig-bytes) :element-type '(unsigned-byte 8)))
         (mhash (make-array (slh-fors-msg-bytes) :element-type '(unsigned-byte 8)))
         (tree 0)
         (idx-leaf 0)
         (pos (slh-n)))
    ;; R = PRF(sk_prf, optrand, m)
    (replace sig (slh-gen-message-random sk-prf optrand m) :end2 (slh-n))
    ;; mhash, tree, idx_leaf
    (multiple-value-setq (mhash tree idx-leaf)
      (slh-hash-message (subseq sig 0 (slh-n)) pub-seed pk-root m))
    (let* ((roots (make-array (* (slh-fors-trees) (slh-n))
                              :element-type '(unsigned-byte 8)))
           (fors-pk (make-array (slh-n) :element-type '(unsigned-byte 8)))
           (wots-addr (slh-make-addr)))
      (slh-set-type wots-addr +slh-addr-type-wots+)
      (slh-set-tree wots-addr tree)
      (slh-set-keypair wots-addr idx-leaf)
      (slh-fors-sign sig pos fors-pk ctx wots-addr mhash roots)
      (incf pos (* (1+ (slh-fors-height)) (slh-fors-trees) (slh-n)))
      (let ((root fors-pk))
        (dotimes (i (slh-d))
          (let* ((tree-addr (slh-make-addr))
                 (layer-wots-addr (slh-make-addr)))
            (slh-set-layer tree-addr i)
            (slh-set-tree tree-addr tree)
            (slh-copy-subtree layer-wots-addr tree-addr)
            (slh-set-keypair layer-wots-addr idx-leaf)
            (multiple-value-bind (auth-path sig-start)
                (slh-merkle-sign sig pos root ctx layer-wots-addr tree-addr idx-leaf)
              (declare (ignore sig-start))
              ;; merkle_sign layout: WOTS sig at pos, auth path after it.
              (replace sig auth-path
                       :start1 (+ pos (* (slh-wots-len) (slh-n))))
              (incf pos (+ (* (slh-wots-len) (slh-n))
                           (* (slh-tree-height) (slh-n)))))
          (setf idx-leaf (logand tree (1- (ash 1 (slh-tree-height))))
                tree (ash tree (- (slh-tree-height))))))))
    sig)))

(defun slh-verify (m sig pk &optional (params +slh-sha2-128s-params+))
  "Verify SIG over M under PK; returns T/nil."
  (let ((*slh-params* params))
  (unless (and (typep sig '(simple-array (unsigned-byte 8) (*)))
               (= (length sig) (slh-sig-bytes)))
    (return-from slh-verify nil))
  (let* ((pub-seed (subseq pk 0 (slh-n)))
         (pk-root (subseq pk (slh-n) (* 2 (slh-n))))
         (ctx (make-slh-ctx :sk-seed (make-array (slh-n) :element-type '(unsigned-byte 8)
                                                 :initial-element 0)
                            :pub-seed pub-seed))
         (mhash (make-array (slh-fors-msg-bytes) :element-type '(unsigned-byte 8)))
         (tree 0)
         (idx-leaf 0))
    (multiple-value-bind (mhash-val tree-val leaf-val)
        (slh-hash-message (subseq sig 0 (slh-n)) pub-seed pk-root m)
      (setf mhash mhash-val
            tree tree-val
            idx-leaf leaf-val))
    (let ((pos (slh-n))
          (roots (make-array (* (slh-fors-trees) (slh-n))
                             :element-type '(unsigned-byte 8)))
          (root (make-array (slh-n) :element-type '(unsigned-byte 8))))
      (let* ((fors-addr (slh-make-addr)))
        (slh-set-type fors-addr +slh-addr-type-wots+)
        (slh-set-tree fors-addr tree)
        (slh-set-keypair fors-addr idx-leaf)
        (slh-fors-pk-from-sig root sig pos mhash ctx fors-addr roots)
        (incf pos (* (1+ (slh-fors-height)) (slh-fors-trees) (slh-n))))
      (dotimes (i (slh-d))
        (let* ((tree-addr (slh-make-addr))
               (layer-wots-addr (slh-make-addr))
               (leaf (make-array (slh-n) :element-type '(unsigned-byte 8)))
               (auth-path (make-array (* (slh-tree-height) (slh-n))
                                      :element-type '(unsigned-byte 8)
                                      :initial-element 0)))
          (slh-set-layer tree-addr i)
          (slh-set-tree tree-addr tree)
          (slh-copy-subtree layer-wots-addr tree-addr)
          (slh-set-keypair layer-wots-addr idx-leaf)
          (slh-set-type tree-addr +slh-addr-type-hashtree+)
          (slh-wots-pk-from-sig-into leaf sig pos root ctx layer-wots-addr)
          (incf pos (* (slh-wots-len) (slh-n)))
          (replace auth-path sig :start2 pos)
          (incf pos (* (slh-tree-height) (slh-n)))
          (slh-compute-root root 0 leaf idx-leaf 0 auth-path
                            (slh-tree-height) ctx (copy-seq tree-addr))
          (setf idx-leaf (logand tree (1- (ash 1 (slh-tree-height))))
                tree (ash tree (- (slh-tree-height))))))
      (constant-time-equal root pk-root)))))


;;;
;;; Public API.  One key class pair + method suite per parameter set,
;;; generated by DEFINE-SLH-DSA-KIND so the 12 FIPS 205 sets share code.

(defmacro define-slh-dsa-kind (kind priv-class pub-class params doc-sk doc-pk)
  `(progn
     (defclass ,priv-class ()
       ((bytes :initarg :bytes :reader slh-dsa-key-bytes
               :type (simple-array (unsigned-byte 8) (*))))
       (:documentation ,doc-sk))
     (defclass ,pub-class ()
       ((bytes :initarg :bytes :reader slh-dsa-key-bytes
               :type (simple-array (unsigned-byte 8) (*))))
       (:documentation ,doc-pk))
     (defmethod make-private-key ((kind (eql ,kind))
                                  &key bytes &allow-other-keys)
       (let ((*slh-params* ,params))
         (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
                      (= (length bytes) (slh-sk-bytes)))
           (error 'missing-key-parameter
                  :kind ,kind :parameter 'bytes
                  :description "SLH-DSA secret key bytes"))
         (make-instance ',priv-class :bytes (copy-seq bytes))))
     (defmethod make-public-key ((kind (eql ,kind))
                                 &key bytes &allow-other-keys)
       (let ((*slh-params* ,params))
         (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
                      (= (length bytes) (slh-pk-bytes)))
           (error 'missing-key-parameter
                  :kind ,kind :parameter 'bytes
                  :description "SLH-DSA public key bytes"))
         (make-instance ',pub-class :bytes (copy-seq bytes))))
     (defmethod destructure-private-key ((key ,priv-class))
       (list :bytes (copy-seq (slh-dsa-key-bytes key))))
     (defmethod destructure-public-key ((key ,pub-class))
       (list :bytes (copy-seq (slh-dsa-key-bytes key))))
     (defmethod generate-key-pair ((kind (eql ,kind)) &key &allow-other-keys)
       (let* ((*slh-params* ,params)
              (n (slh-n))
              (seed (random-data (* 3 n))))
         (multiple-value-bind (pk sk root)
             (slh-keygen-with-seed (subseq seed 0 n) (subseq seed n (* 2 n))
                                   (subseq seed (* 2 n) (* 3 n))
                                   *slh-params*)
           (declare (ignore root))
           (values (make-instance ',priv-class :bytes sk)
                   (make-instance ',pub-class :bytes pk)))))
     (defmethod sign-message ((key ,priv-class) message
                              &key (start 0) end &allow-other-keys)
       (slh-sign (subseq message start (or end (length message)))
                 (slh-dsa-key-bytes key)
                 ,params))
     (defmethod verify-signature ((key ,pub-class) message signature
                                  &key (start 0) end &allow-other-keys)
       (slh-verify (subseq message start (or end (length message)))
                   signature
                   (slh-dsa-key-bytes key)
                   ,params))))

(define-slh-dsa-kind :slh-dsa-sha2-128s
  slh-dsa-sha2-128s-private-key slh-dsa-sha2-128s-public-key
  +slh-sha2-128s-params+
  "64-byte SLH-DSA-SHA2-128s secret key."
  "32-byte SLH-DSA-SHA2-128s public key.")

(define-slh-dsa-kind :slh-dsa-sha2-128f
  slh-dsa-sha2-128f-private-key slh-dsa-sha2-128f-public-key
  +slh-sha2-128f-params+
  "64-byte SLH-DSA-SHA2-128f secret key."
  "32-byte SLH-DSA-SHA2-128f public key.")

(define-slh-dsa-kind :slh-dsa-sha2-192s
  slh-dsa-sha2-192s-private-key slh-dsa-sha2-192s-public-key
  +slh-sha2-192s-params+
  "96-byte SLH-DSA-SHA2-192s secret key."
  "48-byte SLH-DSA-SHA2-192s public key.")

(define-slh-dsa-kind :slh-dsa-sha2-192f
  slh-dsa-sha2-192f-private-key slh-dsa-sha2-192f-public-key
  +slh-sha2-192f-params+
  "96-byte SLH-DSA-SHA2-192f secret key."
  "48-byte SLH-DSA-SHA2-192f public key.")

(define-slh-dsa-kind :slh-dsa-sha2-256s
  slh-dsa-sha2-256s-private-key slh-dsa-sha2-256s-public-key
  +slh-sha2-256s-params+
  "128-byte SLH-DSA-SHA2-256s secret key."
  "64-byte SLH-DSA-SHA2-256s public key.")

(define-slh-dsa-kind :slh-dsa-sha2-256f
  slh-dsa-sha2-256f-private-key slh-dsa-sha2-256f-public-key
  +slh-sha2-256f-params+
  "128-byte SLH-DSA-SHA2-256f secret key."
  "64-byte SLH-DSA-SHA2-256f public key.")

(define-slh-dsa-kind :slh-dsa-shake-128s
  slh-dsa-shake-128s-private-key slh-dsa-shake-128s-public-key
  +slh-shake-128s-params+
  "64-byte SLH-DSA-SHAKE-128s secret key."
  "32-byte SLH-DSA-SHAKE-128s public key.")

(define-slh-dsa-kind :slh-dsa-shake-128f
  slh-dsa-shake-128f-private-key slh-dsa-shake-128f-public-key
  +slh-shake-128f-params+
  "64-byte SLH-DSA-SHAKE-128f secret key."
  "32-byte SLH-DSA-SHAKE-128f public key.")

(define-slh-dsa-kind :slh-dsa-shake-192s
  slh-dsa-shake-192s-private-key slh-dsa-shake-192s-public-key
  +slh-shake-192s-params+
  "96-byte SLH-DSA-SHAKE-192s secret key."
  "48-byte SLH-DSA-SHAKE-192s public key.")

(define-slh-dsa-kind :slh-dsa-shake-192f
  slh-dsa-shake-192f-private-key slh-dsa-shake-192f-public-key
  +slh-shake-192f-params+
  "96-byte SLH-DSA-SHAKE-192f secret key."
  "48-byte SLH-DSA-SHAKE-192f public key.")

(define-slh-dsa-kind :slh-dsa-shake-256s
  slh-dsa-shake-256s-private-key slh-dsa-shake-256s-public-key
  +slh-shake-256s-params+
  "128-byte SLH-DSA-SHAKE-256s secret key."
  "64-byte SLH-DSA-SHAKE-256s public key.")

(define-slh-dsa-kind :slh-dsa-shake-256f
  slh-dsa-shake-256f-private-key slh-dsa-shake-256f-public-key
  +slh-shake-256f-params+
  "128-byte SLH-DSA-SHAKE-256f secret key."
  "64-byte SLH-DSA-SHAKE-256f public key.")
