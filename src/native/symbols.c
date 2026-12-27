#define _GNU_SOURCE
#include "rex_common.h"
#include <stdlib.h>

static int name_matches(const uint8_t *name, size_t len, const uint8_t *want, size_t want_len)
{
    return len == want_len && (want_len == 0 || memcmp(name, want, want_len) == 0);
}

static inline char *emit_symbol(char *p, const char *table, uint64_t sec, uint64_t index,
                                uint8_t info, uint8_t ty, uint16_t shndx,
                                const uint8_t *name, size_t name_len, int valid_utf8,
                                int truncated, uint64_t value, uint64_t size)
{
    REX_LIT(p, "{\"name\":");
    if (valid_utf8) {
        p = rex_put_json_string(p, name, name_len);
    } else {
        *p++ = '"';
        p = rex_put_hex_bytes(p, name, name_len);
        *p++ = '"';
    }
    if (!valid_utf8)
        REX_LIT(p, ",\"name_encoding\":\"hex\"");
    if (truncated)
        REX_LIT(p, ",\"name_truncated\":true");
    REX_LIT(p, ",\"table\":\"");
    p = rex_put_lit(p, table);
    *p++ = '"';
    REX_LIT(p, ",\"table_section\":");
    p = rex_put_dec(p, sec);
    REX_LIT(p, ",\"index\":");
    p = rex_put_dec(p, index);
    REX_LIT(p, ",\"binding\":");
    p = rex_put_dec(p, info >> 4);
    REX_LIT(p, ",\"symbol_type\":");
    p = rex_put_dec(p, ty);
    REX_LIT(p, ",\"section\":");
    p = rex_put_dec(p, shndx);
    REX_LIT(p, ",\"value\":\"");
    p = rex_put_hex(p, value);
    *p++ = '"';
    REX_LIT(p, ",\"size\":\"");
    p = rex_put_hex(p, size);
    *p++ = '"';
    *p++ = '}';
    return p;
}

static RexMapCache symbols_cache = { .active = 0, .fd = -1 };

typedef struct {
    int spec_valid;
    int ready;
    uint8_t path[4096];
    size_t path_len;
    uint64_t size;
    uint64_t view;
    uint64_t cursor;
    uint64_t limit;
    uint8_t want[256];
    size_t want_len;
    uint64_t used;
    uint8_t *buf;
    size_t cap;
    uint64_t stats[5];
} SymbolsPrefetch;

static void symbols_set_spec(const uint8_t *path, size_t path_len,
                             uint64_t view, uint64_t cursor, uint64_t limit,
                             const uint8_t *want, size_t want_len);

static SymbolsPrefetch symbols_pref;

/* stats: [rows, stop_code, next_cursor, error_code, used_bytes]
   view: 0=symbols, 1=functions, 2=imports
   stop: 0=end, 1=page_limit, 2=scan_limit, 3=no_symbol_table, 4=no_match
   error: 0=ok, 1=io, 2=invalid_cursor, 3=invalid_symbols, 4=invalid_name, 5=buffer */
static int32_t symbols_scan_impl(const uint8_t *path, size_t path_len,
                                 uint64_t view, uint64_t cursor, uint64_t limit,
                                 const uint8_t *want, size_t want_len,
                                 uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0 || want_len > 256)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    uint64_t size = 0;
    const uint8_t *map = NULL;
    int detail = 0;
    if (rex_map_file_cached(&symbols_cache, path, path_len, UINT64_MAX, &size, &map, &detail) != 0) {
        stats[3] = detail == REX_MAP_DETAIL_NOT_REGULAR ? 7 : 1;
        return -1;
    }
    int header = rex_validate_elf_header(map, size);
    if (header < 0) {
        stats[3] = (uint64_t)(-header + 4);
        return -1;
    }

    const uint8_t *h = map;
    RexElfHdr eh;
    if (rex_parse_elf_header(map, size, &eh) != 0) {
        stats[3] = 3;
        return -1;
    }
    int cls = eh.elf_class;
    size_t shent = cls == 2 ? 64 : 40;
    size_t syment = cls == 2 ? 24 : 16;
    uint64_t shoff = eh.shoff;
    uint64_t shentsize = eh.shentsize;
    uint64_t shnum = eh.shnum;
    if (shnum == 0 || shentsize != shent || shoff > size || shnum * shent > size - shoff) {
        stats[3] = 3;
        return -1;
    }
    const uint8_t *sh = map + shoff;
    uint64_t first = cursor >> 32;
    uint64_t start_row = cursor & 0xffffffffu;
    uint64_t sec_start = cursor == 0 ? 0 : first;
    if (sec_start >= shnum) {
        stats[3] = 2;
        return -1;
    }

    static const char prefix[] = "{\"schema_version\":1,\"items\":[";
    if (out_cap < sizeof prefix + 4096) {
        stats[3] = 5;
        return -1;
    }
    memcpy(out, prefix, sizeof prefix - 1);
    size_t used = sizeof prefix - 1;
    uint64_t rows = 0;
    uint64_t inspected = 0;
    int found_table = 0;
    uint64_t stop = 0;
    uint64_t next_cursor = 0;

    for (uint64_t sec = sec_start; sec < shnum; ++sec) {
        const uint8_t *s = sh + sec * shent;
        uint32_t kind = rex_rd32(s + 4);
        int accepted = view == 2 ? kind == 11 : (kind == 2 || kind == 11);
        if (!accepted)
            continue;
        found_table = 1;
        uint64_t off = cls == 2 ? rex_rd64(s + 24) : rex_rd32(s + 16);
        uint64_t len = cls == 2 ? rex_rd64(s + 32) : rex_rd32(s + 20);
        uint64_t entsz = cls == 2 ? rex_rd64(s + 56) : rex_rd32(s + 36);
        uint64_t rows_total = len / syment;
        if (off > size || len > size - off || len % syment != 0 || entsz != syment
            || rows_total > 0xffffffffu) {
            stats[3] = 3;
            return -1;
        }
        uint32_t link = cls == 2 ? rex_rd32(s + 40) : rex_rd32(s + 24);
        if (link >= shnum) {
            stats[3] = 3;
            return -1;
        }
        const uint8_t *ss = sh + (uint64_t)link * shent;
        uint64_t stroff = cls == 2 ? rex_rd64(ss + 24) : rex_rd32(ss + 16);
        uint64_t strlen = cls == 2 ? rex_rd64(ss + 32) : rex_rd32(ss + 20);
        if (rex_rd32(ss + 4) != 3 || stroff > size || strlen > size - stroff) {
            stats[3] = 3;
            return -1;
        }
        const uint8_t *strtab = map + stroff;
        uint64_t row = sec == sec_start ? start_row : 0;
        if (row > rows_total) {
            stats[3] = 2;
            return -1;
        }
        const char *table = kind == 11 ? "dynsym" : "symtab";
        while (row < rows_total) {
            if (rows == limit || inspected == 16384) {
                next_cursor = (sec << 32) | row;
                stop = inspected == 16384 ? 2 : 1;
                goto finish;
            }
            inspected++;
            const uint8_t *e = map + off + row * syment;
            uint32_t st_name = rex_rd32(e);
            uint8_t info, ty;
            uint16_t shndx;
            uint64_t value, sz;
            if (cls == 2) {
                info = e[4];
                shndx = rex_rd16(e + 6);
                value = rex_rd64(e + 8);
                sz = rex_rd64(e + 16);
            } else {
                value = rex_rd32(e + 4);
                sz = rex_rd32(e + 8);
                info = e[12];
                shndx = rex_rd16(e + 14);
            }
            ty = info & 15;
            row++;
            if (st_name == 0)
                continue;
            if (view == 2 && (shndx != 0 || (info >> 4) == 0))
                continue;
            if (view == 1 && (ty != 2 || shndx == 0))
                continue;
            if (st_name >= strlen) {
                stats[3] = 4;
                return -1;
            }
            const uint8_t *np = strtab + st_name;
            uint64_t rest = strlen - st_name;
            uint64_t scan = rest < 257 ? rest : 257;
            const uint8_t *nul = memchr(np, 0, (size_t)scan);
            int truncated = 0;
            size_t nlen;
            if (nul)
                nlen = (size_t)(nul - np);
            else if (rest >= 257) {
                truncated = 1;
                nlen = 256;
            } else {
                stats[3] = 4;
                return -1;
            }
            if (want_len && (truncated || !name_matches(np, nlen, want, want_len)))
                continue;
            int valid = rex_utf8_valid(np, nlen);
            if (used + nlen * 6 + 768 > out_cap) {
                next_cursor = ((sec << 32) | (row - 1));
                stop = 1;
                goto finish;
            }
            if (rows > 0)
                out[used++] = ',';
            char *p = (char *)(out + used);
            p = emit_symbol(p, table, sec, row - 1, info, ty, shndx,
                            np, nlen, valid, truncated, value, sz);
            used = (size_t)(p - (char *)out);
            rows++;
        }
    }
    if (!found_table && cursor == 0)
        stop = want_len ? 4 : 3;
    else if (want_len && rows == 0)
        stop = 4;

finish:
    {
        if (used + 512 > out_cap) {
            stats[3] = 5;
            return -1;
        }
        const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit" : stop == 2 ? "scan_limit"
                           : stop == 3 ? "no_symbol_table" : "no_match";
        char *p = (char *)(out + used);
        REX_LIT(p, "],\"stop_reason\":\"");
        p = rex_put_lit(p, reason);
        *p++ = '"';
        if (next_cursor) {
            REX_LIT(p, ",\"next_cursor\":\"");
            p = rex_put_hex(p, next_cursor);
            *p++ = '"';
        }
        p = rex_put_fast_meta(p, "symbols");
        used = (size_t)(p - (char *)out);
    }
    stats[0] = rows;
    stats[1] = stop;
    stats[2] = next_cursor;
    stats[4] = used;
    return 0;
}

static void symbols_set_spec(const uint8_t *path, size_t path_len,
                             uint64_t view, uint64_t cursor, uint64_t limit,
                             const uint8_t *want, size_t want_len)
{
    if (path_len == 0 || path_len >= sizeof symbols_pref.path || want_len > 256) {
        symbols_pref.spec_valid = 0;
        symbols_pref.ready = 0;
        return;
    }
    memcpy(symbols_pref.path, path, path_len);
    symbols_pref.path_len = path_len;
    symbols_pref.size = symbols_cache.size;
    symbols_pref.view = view;
    symbols_pref.cursor = cursor;
    symbols_pref.limit = limit;
    if (want_len)
        memcpy(symbols_pref.want, want, want_len);
    symbols_pref.want_len = want_len;
    symbols_pref.spec_valid = 1;
    symbols_pref.ready = 0;
}

int32_t rex_scan_symbols_json(const uint8_t *path, size_t path_len,
                              uint64_t view, uint64_t cursor, uint64_t limit,
                              const uint8_t *want, size_t want_len,
                              uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0 || want_len > 256)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    int native = out_cap == 0;
    if (native) {
        size_t need = (size_t)limit * 256 + 4096;
        if (symbols_pref.cap < need) {
            uint8_t *next = realloc(symbols_pref.buf, need);
            if (!next) {
                rex_native_ptr = NULL;
                rex_native_len = 0;
                stats[3] = 5;
                return -1;
            }
            symbols_pref.buf = next;
            symbols_pref.cap = need;
        }
    }
    if (symbols_pref.ready
        && symbols_pref.path_len == path_len
        && symbols_pref.view == view && symbols_pref.cursor == cursor
        && symbols_pref.limit == limit && symbols_pref.want_len == want_len
        && (want_len == 0 || memcmp(symbols_pref.want, want, want_len) == 0)
        && memcmp(symbols_pref.path, path, path_len) == 0) {
        uint64_t mapped_size = 0;
        const uint8_t *map = NULL;
        int detail = 0;
        int unchanged = rex_map_file_cached(&symbols_cache, path, path_len, UINT64_MAX,
                                            &mapped_size, &map, &detail) == 0
                        && mapped_size == symbols_pref.size;
        if (unchanged && (native || out_cap >= symbols_pref.used)) {
            if (!native)
                memcpy(out, symbols_pref.buf, symbols_pref.used);
            for (size_t i = 0; i < 5; ++i)
                stats[i] = symbols_pref.stats[i];
            uint64_t next = stats[2];
            symbols_pref.ready = 0;
            if (next)
                symbols_set_spec(path, path_len, view, next, limit, want, want_len);
            else
                symbols_pref.spec_valid = 0;
            if (native) {
                rex_native_ptr = symbols_pref.buf;
                rex_native_len = symbols_pref.used;
            }
            return 0;
        }
    }
    symbols_pref.ready = 0;
    uint8_t *dst = native ? symbols_pref.buf : out;
    size_t dst_cap = native ? symbols_pref.cap : out_cap;
    int32_t rc = symbols_scan_impl(path, path_len, view, cursor, limit,
                                   want, want_len, dst, dst_cap, stats, stats_len);
    if (rc == 0) {
        if (native) {
            symbols_pref.used = stats[4];
            rex_native_ptr = symbols_pref.buf;
            rex_native_len = stats[4];
        }
        if (stats[2])
            symbols_set_spec(path, path_len, view, stats[2], limit, want, want_len);
        else
            symbols_pref.spec_valid = 0;
    } else {
        symbols_pref.spec_valid = 0;
        if (native) {
            rex_native_ptr = NULL;
            rex_native_len = 0;
        }
    }
    return rc;
}

void rex_prefetch_symbols(void)
{
    if (!symbols_pref.spec_valid || symbols_pref.ready)
        return;
    size_t cap = (size_t)symbols_pref.limit * 256 + 4096;
    if (symbols_pref.cap < cap) {
        uint8_t *next = realloc(symbols_pref.buf, cap);
        if (!next) {
            symbols_pref.spec_valid = 0;
            return;
        }
        symbols_pref.buf = next;
        symbols_pref.cap = cap;
    }
    uint64_t stats[5];
    int32_t rc = symbols_scan_impl(symbols_pref.path, symbols_pref.path_len,
                                   symbols_pref.view, symbols_pref.cursor, symbols_pref.limit,
                                   symbols_pref.want, symbols_pref.want_len,
                                   symbols_pref.buf, symbols_pref.cap, stats, 5);
    if (rc == 0) {
        for (size_t i = 0; i < 5; ++i)
            symbols_pref.stats[i] = stats[i];
        symbols_pref.used = stats[4];
        symbols_pref.ready = 1;
    } else {
        symbols_pref.spec_valid = 0;
    }
}
