#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static inline char *put_lit(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    return p;
}

static inline char *put_hex(char *p, uint64_t v)
{
    static const char digits[] = "0123456789abcdef";
    char tmp[16];
    int n = 0;
    do { tmp[n++] = digits[v & 15]; v >>= 4; } while (v);
    *p++ = '0'; *p++ = 'x';
    while (n > 0) *p++ = tmp[--n];
    return p;
}

static inline char *put_dec(char *p, uint64_t v)
{
    char tmp[20];
    int n = 0;
    do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n > 0) *p++ = tmp[--n];
    return p;
}

/* Returns the number of safe UTF-8 bytes in s[0..len), setting *valid.
   Hex-encoded invalid names are handled by the caller. */
static size_t utf8_len(const uint8_t *s, size_t len, int *valid)
{
    size_t i = 0;
    *valid = 1;
    while (i < len) {
        uint8_t b = s[i];
        uint32_t cp;
        size_t n;
        if (b < 0x80) { i++; continue; }
        else if ((b & 0xe0) == 0xc0) { cp = b & 0x1f; n = 1; }
        else if ((b & 0xf0) == 0xe0) { cp = b & 0x0f; n = 2; }
        else if ((b & 0xf8) == 0xf0) { cp = b & 0x07; n = 3; }
        else { *valid = 0; return i; }
        if (i + n >= len) { *valid = 0; return i; }
        for (size_t k = 1; k <= n; ++k) {
            uint8_t c = s[i + k];
            if ((c & 0xc0) != 0x80) { *valid = 0; return i; }
            cp = (cp << 6) | (c & 0x3f);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) ||
            cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) { *valid = 0; return i; }
        i += n + 1;
    }
    return i;
}

static int name_matches(const uint8_t *name, size_t len, const uint8_t *want, size_t want_len)
{
    return len == want_len && (want_len == 0 || memcmp(name, want, want_len) == 0);
}

static char *emit_symbol(char *p, const char *table, uint64_t sec, uint64_t index,
                         uint8_t info, uint8_t ty, uint16_t shndx,
                         const uint8_t *name, size_t name_len, int valid_utf8, int truncated,
                         uint64_t value, uint64_t size)
{
    p = put_lit(p, "{\"name\":");
    *p++ = '"';
    if (valid_utf8) {
        for (size_t i = 0; i < name_len; ++i) {
            uint8_t b = name[i];
            if (b == 34 || b == 92) *p++ = '\\';
            if (b == 8) { *p++ = '\\'; *p++ = 'b'; continue; }
            if (b == 12) { *p++ = '\\'; *p++ = 'f'; continue; }
            if (b == 10) { *p++ = '\\'; *p++ = 'n'; continue; }
            if (b == 13) { *p++ = '\\'; *p++ = 'r'; continue; }
            if (b == 9) { *p++ = '\\'; *p++ = 't'; continue; }
            if (b < 32) {
                *p++ = '\\'; *p++ = 'u'; *p++ = '0'; *p++ = '0';
                static const char hx[] = "0123456789abcdef";
                *p++ = hx[b >> 4]; *p++ = hx[b & 15];
                continue;
            }
            *p++ = (char)b;
        }
    } else {
        static const char hx[] = "0123456789abcdef";
        for (size_t i = 0; i < name_len; ++i) {
            *p++ = hx[name[i] >> 4];
            *p++ = hx[name[i] & 15];
        }
    }
    *p++ = '"';
    if (!valid_utf8) p = put_lit(p, ",\"name_encoding\":\"hex\"");
    if (truncated) p = put_lit(p, ",\"name_truncated\":true");
    p = put_lit(p, ",\"table\":\"");
    p = put_lit(p, table);
    *p++ = '"';
    p = put_lit(p, ",\"table_section\":");
    p = put_dec(p, sec);
    p = put_lit(p, ",\"index\":");
    p = put_dec(p, index);
    p = put_lit(p, ",\"binding\":");
    p = put_dec(p, info >> 4);
    p = put_lit(p, ",\"symbol_type\":");
    p = put_dec(p, ty);
    p = put_lit(p, ",\"section\":");
    p = put_dec(p, shndx);
    p = put_lit(p, ",\"value\":\"");
    p = put_hex(p, value);
    *p++ = '"';
    p = put_lit(p, ",\"size\":\"");
    p = put_hex(p, size);
    *p++ = '"';
    *p++ = '}';
    return p;
}

/* stats: [rows, stop_code, next_cursor, error_code, used_bytes]
   view: 0=symbols, 1=functions, 2=imports
   stop: 0=end, 1=page_limit, 2=scan_limit, 3=no_symbol_table, 4=no_match
   error: 0=ok, 1=io, 2=invalid_cursor, 3=invalid_symbols, 4=invalid_name, 5=buffer */
int32_t rex_scan_symbols_json(const uint8_t *path, size_t path_len, uint64_t size,
                              uint64_t view, uint64_t cursor, uint64_t limit,
                              const uint8_t *want, size_t want_len,
                              uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0 || want_len > 256)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { stats[3] = 1; return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size != size) {
        close(fd); stats[3] = 1; return -1;
    }
    if (size < 64) { close(fd); stats[3] = 3; return -1; }
    const uint8_t *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) { stats[3] = 1; return -1; }

    const uint8_t *h = map;
    uint64_t shoff = rd64(h + 40);
    uint64_t shentsize = rd16(h + 58);
    uint64_t shnum = rd16(h + 60);
    if (shnum == 0 || shentsize != 64 || shoff > size || shnum * 64 > size - shoff) {
        munmap((void *)map, size); stats[3] = 3; return -1;
    }
    const uint8_t *sh = map + shoff;
    uint64_t first = cursor >> 32;
    uint64_t start_row = cursor & 0xffffffffu;
    uint64_t sec_start = cursor == 0 ? 0 : first;
    if (sec_start >= shnum) { munmap((void *)map, size); stats[3] = 2; return -1; }

    static const char prefix[] = "{\"schema_version\":1,\"items\":[";
    if (out_cap < sizeof prefix + 4096) { munmap((void *)map, size); stats[3] = 5; return -1; }
    memcpy(out, prefix, sizeof prefix - 1);
    size_t used = sizeof prefix - 1;
    uint64_t rows = 0;
    uint64_t inspected = 0;
    int found_table = 0;
    uint64_t stop = 0;
    uint64_t next_cursor = 0;

    for (uint64_t sec = sec_start; sec < shnum; ++sec) {
        const uint8_t *s = sh + sec * 64;
        uint32_t kind = rd32(s + 4);
        int accepted = view == 2 ? kind == 11 : (kind == 2 || kind == 11);
        if (!accepted) continue;
        found_table = 1;
        uint64_t off = rd64(s + 24), len = rd64(s + 32);
        uint64_t rows_total = len / 24;
        if (off > size || len > size - off || len % 24 != 0 || rd64(s + 56) != 24 || rows_total > 0xffffffffu) {
            munmap((void *)map, size); stats[3] = 3; return -1;
        }
        uint32_t link = rd32(s + 40);
        if (link >= shnum) { munmap((void *)map, size); stats[3] = 3; return -1; }
        const uint8_t *ss = sh + (uint64_t)link * 64;
        uint64_t stroff = rd64(ss + 24), strlen = rd64(ss + 32);
        if (rd32(ss + 4) != 3 || stroff > size || strlen > size - stroff) {
            munmap((void *)map, size); stats[3] = 3; return -1;
        }
        const uint8_t *strtab = map + stroff;
        uint64_t row = sec == sec_start ? start_row : 0;
        if (row > rows_total) { munmap((void *)map, size); stats[3] = 2; return -1; }
        const char *table = kind == 11 ? "dynsym" : "symtab";
        while (row < rows_total) {
            if (rows == limit || inspected == 16384) {
                next_cursor = (sec << 32) | row;
                stop = inspected == 16384 ? 2 : 1;
                goto finish;
            }
            inspected++;
            const uint8_t *e = map + off + row * 24;
            uint32_t st_name = rd32(e);
            uint8_t info = e[4];
            uint8_t ty = info & 15;
            uint16_t shndx = rd16(e + 6);
            uint64_t value = rd64(e + 8), sz = rd64(e + 16);
            row++;
            if (st_name == 0) continue;
            if (view == 2 && (shndx != 0 || (info >> 4) == 0)) continue;
            if (view == 1 && (ty != 2 || shndx == 0)) continue;
            if (st_name >= strlen) { munmap((void *)map, size); stats[3] = 4; return -1; }
            const uint8_t *np = strtab + st_name;
            uint64_t rest = strlen - st_name;
            uint64_t scan = rest < 257 ? rest : 257;
            const uint8_t *nul = memchr(np, 0, (size_t)scan);
            int truncated = 0;
            size_t nlen;
            if (nul) nlen = (size_t)(nul - np);
            else if (rest >= 257) { truncated = 1; nlen = 256; }
            else { munmap((void *)map, size); stats[3] = 4; return -1; }
            if (want_len && (truncated || !name_matches(np, nlen, want, want_len))) continue;
            int valid;
            size_t valid_len = utf8_len(np, nlen, &valid);
            (void)valid_len;
            // Reserve worst-case escape/metadata space for one row.
            if (used + nlen * 6 + 240 + 128 > out_cap) {
                next_cursor = ((sec << 32) | (row - 1));
                stop = 1;
                goto finish;
            }
            if (rows > 0) out[used++] = ',';
            char *p = (char *)(out + used);
            p = emit_symbol(p, table, sec, row - 1, info, ty, shndx,
                            np, nlen, valid, truncated, value, sz);
            used = (size_t)(p - (char *)out);
            rows++;
        }
    }
    if (!found_table && cursor == 0) stop = want_len ? 4 : 3;
    else if (want_len && rows == 0) stop = 4;

finish:
    {
        const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit" : stop == 2 ? "scan_limit"
                           : stop == 3 ? "no_symbol_table" : "no_match";
        char *p = (char *)(out + used);
        p = put_lit(p, "],\"stop_reason\":\"");
        p = put_lit(p, reason);
        *p++ = '"';
        if (next_cursor) {
            p = put_lit(p, ",\"next_cursor\":\"");
            p = put_hex(p, next_cursor);
            *p++ = '"';
        }
        *p++ = '}';
        used = (size_t)(p - (char *)out);
    }
    munmap((void *)map, size);
    stats[0] = rows;
    stats[1] = stop;
    stats[2] = next_cursor;
    stats[4] = used;
    return 0;
}
