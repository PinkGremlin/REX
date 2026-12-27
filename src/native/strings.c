#define _GNU_SOURCE
#include "rex_common.h"
#include <stdlib.h>

#define PREVIEW 160u
#define MAX_STRING 1048576u
#define SCAN_BUDGET 4194304u

static inline int printable_byte(uint8_t b)
{
    return b >= 32 && b <= 126;
}

static inline char *emit_text(char *p, const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = s[i];
        if (b == 34 || b == 92)
            *p++ = '\\';
        *p++ = (char)b;
    }
    return p;
}

typedef struct {
    uint64_t off;
    uint64_t size;
    uint64_t va;
    int has_va;
    char name[32];
    size_t name_len;
} StrRegion;

typedef struct {
    StrRegion *regs;
    size_t nregs, capregs;
    int have_exec;
} StrRegionList;

static int region_cmp(const void *a, const void *b)
{
    const StrRegion *x = a, *y = b;
    if (x->off < y->off) return -1;
    if (x->off > y->off) return 1;
    return 0;
}

static void regions_add(StrRegionList *l, uint64_t off, uint64_t size,
                        uint64_t va, const uint8_t *name, size_t name_len)
{
    if (!size || l->nregs >= 1024)
        return;
    if (l->nregs == l->capregs) {
        size_t nc = l->capregs ? l->capregs * 2 : 16;
        if (nc > 1024) nc = 1024;
        StrRegion *next = realloc(l->regs, nc * sizeof *next);
        if (!next)
            return;
        l->regs = next;
        l->capregs = nc;
    }
    StrRegion *r = &l->regs[l->nregs++];
    memset(r, 0, sizeof *r);
    r->off = off;
    r->size = size;
    r->va = va;
    r->has_va = va != 0;
    if (name && name_len) {
        size_t n = name_len < sizeof r->name - 1 ? name_len : sizeof r->name - 1;
        memcpy(r->name, name, n);
        r->name[n] = 0;
        r->name_len = n;
    }
}

static void regions_free(StrRegionList *l)
{
    free(l->regs);
    memset(l, 0, sizeof *l);
}

/* Detect file-backed non-executable sections for ELF/PE/Mach-O. Raw and
   unrecognized files fall back to one whole-file region. */
static void strings_detect_regions(const uint8_t *map, uint64_t size,
                                   StrRegionList *out)
{
    memset(out, 0, sizeof *out);
    if (map && size >= 64 && map[0] == 0x7f && map[1] == 'E'
        && map[2] == 'L' && map[3] == 'F') {
        RexElfHdr eh;
        if (rex_parse_elf_header(map, size, &eh) == 0 && eh.shoff
            && eh.shentsize && eh.shnum && eh.shnum <= 4096
            && eh.shoff <= size
            && (uint64_t)eh.shnum * eh.shentsize <= size - eh.shoff) {
            size_t ent = eh.elf_class == 2 ? 64 : 40;
            const uint8_t *shdrs = map + eh.shoff;
            const uint8_t *shstr = NULL;
            uint64_t shstr_len = 0;
            if (eh.shstrndx < eh.shnum) {
                const uint8_t *ss = shdrs + (uint64_t)eh.shstrndx * ent;
                uint64_t so = eh.elf_class == 2 ? rex_rd64(ss + 24)
                                                : rex_rd32(ss + 16);
                uint64_t sl = eh.elf_class == 2 ? rex_rd64(ss + 32)
                                                : rex_rd32(ss + 20);
                if (so <= size && sl <= size - so) {
                    shstr = map + so;
                    shstr_len = sl;
                }
            }
            StrRegionList tmp;
            memset(&tmp, 0, sizeof tmp);
            for (uint64_t i = 0; i < eh.shnum; ++i) {
                const uint8_t *sh = shdrs + i * ent;
                uint32_t noff = rex_rd32(sh);
                uint32_t type = rex_rd32(sh + 4);
                uint64_t flags, addr, off, sz;
                if (eh.elf_class == 2) {
                    flags = rex_rd64(sh + 8);
                    addr = rex_rd64(sh + 16);
                    off = rex_rd64(sh + 24);
                    sz = rex_rd64(sh + 32);
                } else {
                    flags = rex_rd32(sh + 8);
                    addr = rex_rd32(sh + 12);
                    off = rex_rd32(sh + 16);
                    sz = rex_rd32(sh + 20);
                }
                if (sz && off <= size && sz <= size - off
                    && type != 8 && (flags & 4)) {
                    tmp.have_exec = 1;
                    continue;
                }
                if (!sz || type == 8 || off > size || sz > size - off)
                    continue;
                const uint8_t *nm = NULL;
                size_t nl = 0;
                if (shstr && noff < shstr_len) {
                    nm = shstr + noff;
                    uint64_t rem = shstr_len - noff;
                    const uint8_t *z = memchr(nm, 0, (size_t)rem);
                    nl = z ? (size_t)(z - nm) : (size_t)rem;
                }
                regions_add(&tmp, off, sz, addr, nm, nl);
            }
            if (tmp.have_exec) {
                if (tmp.nregs > 1)
                    qsort(tmp.regs, tmp.nregs, sizeof *tmp.regs, region_cmp);
                *out = tmp;
                return;
            }
            regions_free(&tmp);
        }
    }
    if (map && size >= 64 && map[0] == 'M' && map[1] == 'Z') {
        uint32_t peoff = rex_rd32(map + 60);
        if ((uint64_t)peoff + 24 <= size && memcmp(map + peoff, "PE\0\0", 4) == 0) {
            uint16_t machine = rex_rd16(map + peoff + 4);
            uint16_t nsecs = rex_rd16(map + peoff + 6);
            uint16_t optsz = rex_rd16(map + peoff + 20);
            uint64_t optoff = (uint64_t)peoff + 24;
            if (nsecs && nsecs <= 512 && optsz >= 96
                && optoff + optsz <= size) {
                uint16_t magic = rex_rd16(map + optoff);
                int plus = magic == 0x20b;
                int valid = (plus && optsz >= 112) || magic == 0x10b;
                uint64_t ibase = plus ? rex_rd64(map + optoff + 24)
                                      : rex_rd32(map + optoff + 28);
                if (valid && (machine == 0x8664 || machine == 0x14c)) {
                    uint64_t secoff = optoff + optsz;
                    if ((uint64_t)nsecs * 40 <= size - secoff) {
                        StrRegionList tmp;
                        memset(&tmp, 0, sizeof tmp);
                        for (uint16_t i = 0; i < nsecs; ++i) {
                            const uint8_t *sh = map + secoff + (uint64_t)i * 40;
                            uint32_t rva = rex_rd32(sh + 12);
                            uint32_t rawsz = rex_rd32(sh + 16);
                            uint32_t rawoff = rex_rd32(sh + 20);
                            uint32_t chars = rex_rd32(sh + 36);
                            int is_exec = (chars & 0x20000000u) != 0;
                            if (!rawsz)
                                continue;
                            if (rawoff > size || rawsz > size - rawoff)
                                continue;
                            if (is_exec) { tmp.have_exec = 1; continue; }
                            size_t nl = 0;
                            while (nl < 8 && sh[nl]) nl++;
                            regions_add(&tmp, rawoff, rawsz, ibase + rva,
                                        sh, nl);
                        }
                        if (tmp.have_exec) {
                            if (tmp.nregs > 1)
                                qsort(tmp.regs, tmp.nregs, sizeof *tmp.regs,
                                      region_cmp);
                            *out = tmp;
                            return;
                        }
                        regions_free(&tmp);
                    }
                }
            }
        }
    }
    if (map && size >= 32 && rex_rd32(map) == 0xfeedfacf) {
        uint32_t ncmds = rex_rd32(map + 16);
        uint64_t end = 32ull + rex_rd32(map + 20);
        if (ncmds <= 65536 && end <= size) {
            StrRegionList tmp;
            memset(&tmp, 0, sizeof tmp);
            uint64_t pos = 32;
            int ok = 1;
            for (uint32_t ci = 0; ci < ncmds && ok; ++ci) {
                if (end - pos < 8) { ok = 0; break; }
                const uint8_t *cp = map + pos;
                uint32_t cmd = rex_rd32(cp), cmdsz = rex_rd32(cp + 4);
                if (cmdsz < 8 || pos + cmdsz > end) { ok = 0; break; }
                if (cmd == 0x19 && cmdsz >= 72) {
                    uint32_t nsects = rex_rd32(cp + 64);
                    if (72ull + (uint64_t)nsects * 80ull > cmdsz) {
                        ok = 0;
                        break;
                    }
                    for (uint32_t si = 0; si < nsects; ++si) {
                        const uint8_t *sp = cp + 72 + (uint64_t)si * 80;
                        uint64_t saddr = rex_rd64(sp + 32);
                        uint64_t ssize = rex_rd64(sp + 40);
                        uint32_t soff = rex_rd32(sp + 48);
                        uint32_t sflags = rex_rd32(sp + 64);
                        unsigned stype = sflags & 0xffu;
                        if (stype == 1 || stype == 0x0c || stype == 0x12)
                            continue;
                        if (ssize && (soff > size || ssize > size - soff))
                            continue;
                        int is_code = (sflags & 0x80000400u) != 0 || stype == 8;
                        if (!ssize)
                            continue;
                        if (is_code) { tmp.have_exec = 1; continue; }
                        size_t nl = 0;
                        while (nl < 16 && sp[nl]) nl++;
                        regions_add(&tmp, soff, ssize, saddr, sp, nl);
                    }
                }
                pos += cmdsz;
            }
            if (ok && tmp.have_exec) {
                if (tmp.nregs > 1)
                    qsort(tmp.regs, tmp.nregs, sizeof *tmp.regs, region_cmp);
                *out = tmp;
                return;
            }
            regions_free(&tmp);
        }
    }
    regions_add(out, 0, size, 0, NULL, 0);
}

static RexMapCache strings_cache = { .active = 0, .fd = -1 };

/* stats: [rows, stop_code, next_cursor, error_code, used_bytes]
   stop_code: 0=end, 1=page_limit, 2=scan_limit, 3=string_limit
   error_code: 0=ok, 1=bad_path/io, 2=invalid_cursor, 3=short_read/size,
               4=buffer_overflow, 5=not_regular_file, 6=invalid_query */
static int32_t strings_scan_impl(const char *path, size_t path_len,
                                 uint64_t cursor, uint64_t limit,
                                 uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    if (limit == 0 || limit > 4096) {
        stats[3] = 6;
        return -1;
    }
    uint64_t size = 0;
    const uint8_t *base = NULL;
    int detail = 0;
    if (rex_map_file_cached(&strings_cache, (const uint8_t *)path, path_len,
                            UINT64_MAX, &size, &base, &detail) != 0) {
        stats[3] = detail == REX_MAP_DETAIL_NOT_REGULAR ? 5
                  : detail == REX_MAP_DETAIL_SIZE ? 3 : 1;
        return -1;
    }
    if (cursor > size) {
        stats[3] = 2;
        return -1;
    }
    static const char prefix[] = "{\"schema_version\":1,\"items\":[";
    if (out_cap < sizeof prefix + 512) {
        stats[3] = 4;
        return -1;
    }
    memcpy(out, prefix, sizeof prefix - 1);
    char *p = (char *)out + sizeof prefix - 1;
    char *end = (char *)out + out_cap;

    StrRegionList regions;
    strings_detect_regions(base, size, &regions);
    uint64_t rows = 0;
    uint64_t scanned = 0;
    uint64_t next_cursor = 0;
    uint64_t stop = 0;

    for (size_t ri = 0; ri < regions.nregs && !stop; ++ri) {
        const StrRegion *r = &regions.regs[ri];
        uint64_t rend = r->off + r->size;
        if (rend <= cursor)
            continue;
        uint64_t pos = cursor > r->off ? cursor : r->off;
        int ascii_before = pos > r->off && printable_byte(base[pos - 1]);
        int utf_before = pos >= r->off + 2 && printable_byte(base[pos - 2])
            && base[pos - 1] == 0;
        while (pos < rend) {
            if (scanned >= SCAN_BUDGET) {
                stop = 2;
                next_cursor = pos;
                break;
            }
            uint8_t b0 = base[pos];
            uint64_t run_start = pos;
            uint64_t chars = 0;
            int is_utf16 = 0;
            if (printable_byte(b0) && pos + 1 < rend && base[pos + 1] == 0) {
                while (pos + chars * 2 + 1 < rend && chars < MAX_STRING
                       && printable_byte(base[pos + chars * 2])
                       && base[pos + chars * 2 + 1] == 0)
                    chars++;
                if (chars >= 4) {
                    is_utf16 = 1;
                } else {
                    chars = 0;
                }
            }
            if (!is_utf16) {
                if (printable_byte(b0)) {
                    while (pos + chars < rend && chars < MAX_STRING
                           && printable_byte(base[pos + chars]))
                        chars++;
                    if (chars < 4) {
                        uint64_t adv = chars ? chars : 1;
                        pos += adv;
                        scanned += adv;
                        continue;
                    }
                } else {
                    pos++;
                    scanned++;
                    continue;
                }
            }
            uint64_t byte_len = is_utf16 ? chars * 2 : chars;
            int truncated = chars > PREVIEW;
            size_t shown = truncated ? PREVIEW : (size_t)chars;
            uint8_t preview[PREVIEW];
            for (size_t k = 0; k < shown; ++k)
                preview[k] = base[run_start + (is_utf16 ? k * 2 : k)];
            int run_before = (run_start == cursor)
                && (is_utf16 ? utf_before : ascii_before);
            uint64_t end_byte = run_start + byte_len;
            int at_max = (chars >= MAX_STRING) && end_byte < rend
                && (is_utf16 ? (end_byte + 1 < rend
                                && printable_byte(base[end_byte])
                                && base[end_byte + 1] == 0)
                             : printable_byte(base[end_byte]));
            size_t need = shown * 2 + 512;
            if ((size_t)(end - p) < need) {
                stop = 1;
                next_cursor = run_start;
                break;
            }
            if (rows) *p++ = ',';
            REX_LIT(p, "{\"file_offset\":\"");
            p = rex_put_hex(p, run_start);
            *p++ = '"';
            if (r->has_va) {
                REX_LIT(p, ",\"va\":\"");
                p = rex_put_hex(p, r->va + (run_start - r->off));
                *p++ = '"';
            }
            if (r->name_len) {
                REX_LIT(p, ",\"section\":\"");
                p = emit_text(p, (const uint8_t *)r->name, r->name_len);
                *p++ = '"';
            }
            REX_LIT(p, ",\"encoding\":\"");
            p = rex_put_lit(p, is_utf16 ? "utf16le" : "ascii");
            *p++ = '"';
            REX_LIT(p, ",\"length\":");
            p = rex_put_dec(p, chars);
            REX_LIT(p, ",\"text\":\"");
            p = emit_text(p, preview, shown);
            REX_LIT(p, "\",\"preview\":\"");
            p = emit_text(p, preview, shown);
            *p++ = '"';
            if (truncated)
                REX_LIT(p, ",\"preview_truncated\":true");
            if (run_before)
                REX_LIT(p, ",\"continues_before\":true");
            if (at_max)
                REX_LIT(p, ",\"continues_after\":true");
            *p++ = '}';
            rows++;
            pos = end_byte;
            scanned += byte_len;
            if (at_max) {
                stop = 3;
                next_cursor = pos < size ? pos : 0;
                break;
            }
            if (rows >= limit) {
                uint64_t skip = is_utf16 ? 2 : 1;
                uint64_t nx = end_byte + skip;
                if (nx < size) {
                    stop = 1;
                    next_cursor = nx;
                } else {
                    stop = 0;
                    next_cursor = 0;
                }
                break;
            }
        }
    }
    if (!stop && rows == 0 && cursor > 0 && cursor < size) {
        /* Nothing left after cursor. */
    }
    regions_free(&regions);
    if ((size_t)(end - p) < 512) {
        stats[3] = 4;
        return -1;
    }
    const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit"
                       : stop == 2 ? "scan_limit" : "string_limit";
    REX_LIT(p, "],\"stop_reason\":\"");
    p = rex_put_lit(p, reason);
    *p++ = '"';
    if (next_cursor) {
        REX_LIT(p, ",\"next_cursor\":\"");
        p = rex_put_hex(p, next_cursor);
        *p++ = '"';
    }
    p = rex_put_fast_meta(p, "strings");
    size_t used = (size_t)(p - (char *)out);
    if (used > out_cap) {
        stats[3] = 4;
        return -1;
    }
    stats[0] = rows;
    stats[1] = stop;
    stats[2] = next_cursor;
    stats[4] = used;
    return 0;
}

typedef struct {
    int spec_valid;
    int ready;
    char path[4096];
    size_t path_len;
    uint64_t cursor;
    uint64_t limit;
    uint64_t size;
    uint64_t used;
    uint8_t *buf;
    size_t cap;
    uint64_t stats[5];
} StringsPrefetch;

static StringsPrefetch strings_pref;

static void strings_set_spec(const char *path, size_t path_len, uint64_t cursor, uint64_t limit)
{
    if (path_len == 0 || path_len >= sizeof strings_pref.path) {
        strings_pref.spec_valid = 0;
        strings_pref.ready = 0;
        return;
    }
    memcpy(strings_pref.path, path, path_len);
    strings_pref.path_len = path_len;
    strings_pref.cursor = cursor;
    strings_pref.limit = limit;
    strings_pref.spec_valid = 1;
    strings_pref.ready = 0;
}

int32_t rex_scan_strings_json(const char *path, size_t path_len,
                              uint64_t cursor, uint64_t limit,
                              uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    if (limit == 0 || limit > 4096) {
        stats[3] = 6;
        return -1;
    }
    int native = out_cap == 0;
    if (native) {
        size_t need = (size_t)limit * 512 + 2048;
        if (strings_pref.cap < need) {
            uint8_t *next = realloc(strings_pref.buf, need);
            if (!next) {
                rex_native_ptr = NULL;
                rex_native_len = 0;
                stats[3] = 4;
                return -1;
            }
            strings_pref.buf = next;
            strings_pref.cap = need;
        }
    }
    if (strings_pref.ready
        && strings_pref.path_len == path_len
        && memcmp(strings_pref.path, path, path_len) == 0
        && strings_pref.cursor == cursor && strings_pref.limit == limit) {
        uint64_t size = 0;
        const uint8_t *base = NULL;
        int detail = 0;
        int unchanged = rex_map_file_cached(&strings_cache, (const uint8_t *)path, path_len,
                                            UINT64_MAX, &size, &base, &detail) == 0
                        && size == strings_pref.size;
        if (unchanged && (native || out_cap >= strings_pref.used)) {
            if (!native)
                memcpy(out, strings_pref.buf, strings_pref.used);
            for (size_t i = 0; i < 5; ++i)
                stats[i] = strings_pref.stats[i];
            uint64_t next = stats[2];
            strings_pref.ready = 0;
            if (next)
                strings_set_spec(path, path_len, next, limit);
            else
                strings_pref.spec_valid = 0;
            if (native) {
                rex_native_ptr = strings_pref.buf;
                rex_native_len = strings_pref.used;
            }
            return 0;
        }
    }
    strings_pref.ready = 0;
    uint8_t *dst = native ? strings_pref.buf : out;
    size_t dst_cap = native ? strings_pref.cap : out_cap;
    int32_t rc = strings_scan_impl(path, path_len, cursor, limit, dst, dst_cap, stats, stats_len);
    if (rc == 0) {
        if (native) {
            strings_pref.used = stats[4];
            rex_native_ptr = strings_pref.buf;
            rex_native_len = stats[4];
        }
        if (stats[2])
            strings_set_spec(path, path_len, stats[2], limit);
        else
            strings_pref.spec_valid = 0;
    } else {
        strings_pref.spec_valid = 0;
        if (native) {
            rex_native_ptr = NULL;
            rex_native_len = 0;
        }
    }
    return rc;
}

void rex_prefetch_strings(void)
{
    if (!strings_pref.spec_valid || strings_pref.ready)
        return;
    size_t cap = (size_t)strings_pref.limit * 512 + 2048;
    if (strings_pref.cap < cap) {
        uint8_t *next = realloc(strings_pref.buf, cap);
        if (!next) {
            strings_pref.spec_valid = 0;
            return;
        }
        strings_pref.buf = next;
        strings_pref.cap = cap;
    }
    uint64_t stats[5];
    int32_t rc = strings_scan_impl(strings_pref.path, strings_pref.path_len,
                                   strings_pref.cursor, strings_pref.limit,
                                   strings_pref.buf, strings_pref.cap, stats, 5);
    if (rc == 0) {
        for (size_t i = 0; i < 5; ++i)
            strings_pref.stats[i] = stats[i];
        strings_pref.used = stats[4];
        strings_pref.size = strings_cache.size;
        strings_pref.ready = 1;
    } else {
        strings_pref.spec_valid = 0;
    }
}
