#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Bounded DEFLATE/zlib decompressor used by compressed debug sections.    */

typedef struct {
    const uint8_t *in;
    size_t len, pos;
    uint32_t bits;
    unsigned nbits;
    int error;
} ZipBits;

static inline uint32_t zip_getbits(ZipBits *z, unsigned n)
{
    while (z->nbits < n && z->pos < z->len) {
        z->bits |= (uint32_t)z->in[z->pos++] << z->nbits;
        z->nbits += 8;
    }
    if (z->nbits < n) {
        z->error = 1;
        return 0;
    }
    uint32_t v = n == 32 ? z->bits : (z->bits & ((1u << n) - 1u));
    z->bits = n == 32 ? 0 : (z->bits >> n);
    z->nbits -= n;
    return v;
}

typedef struct {
    uint16_t count[16];
    uint16_t sym[320];
} ZipHuff;

static int zip_huff_build(ZipHuff *h, const uint8_t *lens, unsigned n)
{
    memset(h, 0, sizeof *h);
    for (unsigned i = 0; i < n; ++i) {
        if (lens[i] > 15) return 0;
        h->count[lens[i]]++;
    }
    h->count[0] = 0;
    int left = 1;
    for (int len = 1; len <= 15; ++len) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return 0;
    }
    uint16_t offs[16];
    unsigned sum = 0;
    for (int len = 1; len <= 15; ++len) {
        offs[len] = (uint16_t)sum;
        sum += h->count[len];
    }
    for (unsigned i = 0; i < n; ++i)
        if (lens[i])
            h->sym[offs[lens[i]]++] = (uint16_t)i;
    return 1;
}

static int zip_huff_decode(ZipBits *z, const ZipHuff *h)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; ++len) {
        code |= (int)zip_getbits(z, 1);
        if (z->error) return -1;
        int count = h->count[len];
        if (code - first < count)
            return h->sym[index + (code - first)];
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    z->error = 1;
    return -1;
}

static int zip_out_byte(uint8_t **out, size_t *cap, size_t *len, uint8_t b,
                        size_t max_out)
{
    if (*len >= max_out)
        return 0;
    if (*len == *cap) {
        size_t nc = *cap ? *cap * 2 : 4096;
        if (nc > max_out) nc = max_out;
        if (nc <= *cap) return 0;
        uint8_t *next = realloc(*out, nc);
        if (!next) return 0;
        *out = next;
        *cap = nc;
    }
    (*out)[(*len)++] = b;
    return 1;
}

static int zip_inflate_raw(const uint8_t *src, size_t srclen,
                           uint8_t **out, size_t *out_len, size_t expected,
                           size_t max_out)
{
    ZipBits z = {0};
    z.in = src;
    z.len = srclen;
    uint8_t *dst = NULL;
    size_t cap = 0, len = 0;
    int final = 0;
    while (!final && !z.error) {
        final = (int)zip_getbits(&z, 1);
        unsigned btype = zip_getbits(&z, 2);
        if (z.error) break;
        if (btype == 0) {
            z.bits = 0;
            z.nbits = 0;
            if (z.pos + 4 > z.len) { z.error = 1; break; }
            uint16_t blen = (uint16_t)(z.in[z.pos] | (z.in[z.pos + 1] << 8));
            uint16_t nlen = (uint16_t)(z.in[z.pos + 2] | (z.in[z.pos + 3] << 8));
            z.pos += 4;
            if ((uint16_t)~blen != nlen || z.pos + blen > z.len) {
                z.error = 1; break;
            }
            for (unsigned i = 0; i < blen; ++i)
                if (!zip_out_byte(&dst, &cap, &len, z.in[z.pos++], max_out)) {
                    z.error = 1; break;
                }
            continue;
        }
        if (btype != 1 && btype != 2) { z.error = 1; break; }
        ZipHuff lit, dist;
        if (btype == 1) {
            uint8_t ll[288], dl[32];
            for (int i = 0; i <= 143; ++i) ll[i] = 8;
            for (int i = 144; i <= 255; ++i) ll[i] = 9;
            for (int i = 256; i <= 279; ++i) ll[i] = 7;
            for (int i = 280; i <= 287; ++i) ll[i] = 8;
            memset(dl, 5, sizeof dl);
            if (!zip_huff_build(&lit, ll, 288) || !zip_huff_build(&dist, dl, 32)) {
                z.error = 1; break;
            }
        } else {
            unsigned nlit = zip_getbits(&z, 5) + 257;
            unsigned ndist = zip_getbits(&z, 5) + 1;
            unsigned ncode = zip_getbits(&z, 4) + 4;
            if (z.error || nlit > 286 || ndist > 30) { z.error = 1; break; }
            static const uint8_t order[19] = {
                16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
            };
            uint8_t clens[19];
            memset(clens, 0, sizeof clens);
            for (unsigned i = 0; i < ncode; ++i)
                clens[order[i]] = (uint8_t)zip_getbits(&z, 3);
            ZipHuff ch;
            if (!zip_huff_build(&ch, clens, 19)) { z.error = 1; break; }
            uint8_t lens[320];
            memset(lens, 0, sizeof lens);
            unsigned n = 0;
            while (n < nlit + ndist) {
                int sym = zip_huff_decode(&z, &ch);
                if (sym < 0) { z.error = 1; break; }
                if (sym < 16) {
                    lens[n++] = (uint8_t)sym;
                } else {
                    int rep = 0;
                    uint8_t val = 0;
                    if (sym == 16) {
                        if (n == 0) { z.error = 1; break; }
                        val = lens[n - 1];
                        rep = 3 + (int)zip_getbits(&z, 2);
                    } else if (sym == 17) {
                        rep = 3 + (int)zip_getbits(&z, 3);
                    } else if (sym == 18) {
                        rep = 11 + (int)zip_getbits(&z, 7);
                    } else {
                        z.error = 1; break;
                    }
                    if (z.error || n + (unsigned)rep > nlit + ndist) {
                        z.error = 1; break;
                    }
                    while (rep-- > 0) lens[n++] = val;
                }
            }
            if (z.error || lens[256] == 0) { z.error = 1; break; }
            if (!zip_huff_build(&lit, lens, nlit)
                || !zip_huff_build(&dist, lens + nlit, ndist)) {
                z.error = 1; break;
            }
        }
        static const uint16_t len_base[29] = {
            3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,
            67,83,99,115,131,163,195,227,258
        };
        static const uint8_t len_extra[29] = {
            0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
        };
        static const uint16_t dist_base[30] = {
            1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
            1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
        };
        static const uint8_t dist_extra[30] = {
            0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
        };
        for (;;) {
            int sym = zip_huff_decode(&z, &lit);
            if (sym < 0 || z.error) { z.error = 1; break; }
            if (sym < 256) {
                if (!zip_out_byte(&dst, &cap, &len, (uint8_t)sym, max_out)) {
                    z.error = 1; break;
                }
            } else if (sym == 256) {
                break;
            } else if (sym <= 285) {
                int li = sym - 257;
                unsigned l = len_base[li] + zip_getbits(&z, len_extra[li]);
                int dsym = zip_huff_decode(&z, &dist);
                if (dsym < 0 || dsym > 29 || z.error) { z.error = 1; break; }
                unsigned d = dist_base[dsym] + zip_getbits(&z, dist_extra[dsym]);
                if (z.error || d == 0 || d > len) { z.error = 1; break; }
                for (unsigned i = 0; i < l; ++i) {
                    uint8_t b = dst[len - d];
                    if (!zip_out_byte(&dst, &cap, &len, b, max_out)) {
                        z.error = 1; break;
                    }
                }
                if (z.error) break;
            } else {
                z.error = 1; break;
            }
        }
    }
    if (z.error || !final || (expected && len != expected)) {
        free(dst);
        return 0;
    }
    *out = dst;
    *out_len = len;
    return 1;
}

static uint32_t zip_adler32(const uint8_t *p, size_t n)
{
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < n; ++i) {
        a = (a + p[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

static int zlib_decompress(const uint8_t *src, size_t srclen,
                           size_t expected, size_t max_out,
                           uint8_t **out, size_t *out_len)
{
    if (!src || srclen < 6)
        return 0;
    uint8_t cmf = src[0], flg = src[1];
    if ((cmf & 0x0f) != 8 || (cmf >> 4) > 7)
        return 0;
    if ((((unsigned)cmf << 8) | flg) % 31 != 0 || (flg & 0x20))
        return 0;
    size_t dlen = srclen - 6;
    const uint8_t *defl = src + 2;
    uint8_t *buf = NULL;
    size_t blen = 0;
    if (!zip_inflate_raw(defl, dlen, &buf, &blen, expected, max_out))
        return 0;
    const uint8_t *tail = src + srclen - 4;
    uint32_t want = ((uint32_t)tail[0] << 24) | ((uint32_t)tail[1] << 16)
                  | ((uint32_t)tail[2] << 8) | tail[3];
    if (zip_adler32(buf, blen) != want) {
        free(buf);
        return 0;
    }
    *out = buf;
    *out_len = blen;
    return 1;
}
