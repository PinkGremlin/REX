#define _GNU_SOURCE
#include "rex_common.h"
#include <errno.h>
#include <stdlib.h>

const uint8_t *rex_native_ptr = NULL;
size_t rex_native_len = 0;

int32_t rex_native_copy(uint8_t *out, size_t out_cap)
{
    if (!rex_native_ptr || out_cap < rex_native_len || rex_native_len > 0x7fffffffu)
        return -1;
    if (rex_native_len > 0)
        memcpy(out, rex_native_ptr, rex_native_len);
    return (int32_t)rex_native_len;
}

static int write_all_fd(int fd, const uint8_t *p, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

int32_t rex_native_write(void)
{
    return write_all_fd(STDOUT_FILENO, rex_native_ptr, rex_native_len);
}

int32_t rex_native_write_escaped(void)
{
    static const char hx[] = "0123456789abcdef";
    uint8_t buf[4096];
    size_t used = 0;
    size_t off = 0;
    buf[used++] = '"';
    while (off < rex_native_len) {
        if (used + 8 > sizeof buf) {
            if (write_all_fd(STDOUT_FILENO, buf, used) != 0)
                return -1;
            used = 0;
        }
        uint8_t b = rex_native_ptr[off++];
        if (b == 34 || b == 92) {
            buf[used++] = '\\';
            buf[used++] = b;
        } else if (b == 8) {
            buf[used++] = '\\';
            buf[used++] = 'b';
        } else if (b == 12) {
            buf[used++] = '\\';
            buf[used++] = 'f';
        } else if (b == 10) {
            buf[used++] = '\\';
            buf[used++] = 'n';
        } else if (b == 13) {
            buf[used++] = '\\';
            buf[used++] = 'r';
        } else if (b == 9) {
            buf[used++] = '\\';
            buf[used++] = 't';
        } else if (b < 32) {
            buf[used++] = '\\';
            buf[used++] = 'u';
            buf[used++] = '0';
            buf[used++] = '0';
            buf[used++] = (uint8_t)hx[b >> 4];
            buf[used++] = (uint8_t)hx[b & 15];
        } else {
            buf[used++] = b;
        }
    }
    buf[used++] = '"';
    return write_all_fd(STDOUT_FILENO, buf, used);
}

int32_t rex_mcp_read_line(uint8_t *out, size_t out_cap)
{
    static uint8_t buf[65536];
    static size_t start = 0, end = 0;
    static int discarding = 0;
    for (;;) {
        size_t i = start;
        while (i < end) {
            if (buf[i] == '\n') {
                if (discarding) {
                    discarding = 0;
                    start = i + 1;
                    i = start;
                    continue;
                }
                size_t n = i - start;
                if (n > out_cap) {
                    start = i + 1;
                    return -2;
                }
                memcpy(out, buf + start, n);
                start = i + 1;
                return (int32_t)n;
            }
            i++;
        }
        if (start > 0) {
            if (end > start)
                memmove(buf, buf + start, end - start);
            end -= start;
            start = 0;
        }
        if (end == sizeof buf) {
            discarding = 1;
            start = end = 0;
        }
        ssize_t n = read(STDIN_FILENO, buf + end, sizeof buf - end);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            if (discarding)
                return 0;
            if (end > 0) {
                if (end > out_cap) {
                    end = 0;
                    return -2;
                }
                memcpy(out, buf, end);
                size_t len = end;
                start = end = 0;
                return (int32_t)len;
            }
            return 0;
        }
        end += (size_t)n;
    }
}

void rex_prefetch_tick(void)
{
    rex_prefetch_strings();
    rex_prefetch_symbols();
    rex_prefetch_sections();
}

enum {
    SEC_ERR_IO = 1,
    SEC_ERR_CURSOR = 2,
    SEC_ERR_SECTIONS = 3,
    SEC_ERR_SECTION = 4,
    SEC_ERR_NAME = 5,
    SEC_ERR_UNSUPPORTED = 6,
    SEC_ERR_BUFFER = 7,
    SEC_ERR_NOT_REGULAR = 8,
};

static RexMapCache sections_cache = { .active = 0, .fd = -1 };

typedef struct {
    int spec_valid;
    int ready;
    uint8_t path[4096];
    size_t path_len;
    uint64_t size;
    uint64_t cursor;
    uint64_t limit;
    uint64_t used;
    uint8_t *buf;
    size_t cap;
    uint64_t stats[6];
} SectionsPrefetch;

static SectionsPrefetch sections_pref;

static void sections_set_spec(const uint8_t *path, size_t path_len,
                              uint64_t cursor, uint64_t limit);

/* stats: [rows, stop_code, next_cursor, error_code, used_bytes, detail]
   stop_code: 0=end, 1=page_limit, 2=no_section_table */
static int32_t sections_scan_impl(const uint8_t *path, size_t path_len,
                                  uint64_t cursor, uint64_t limit,
                                  uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0)
        return -1;
    for (size_t i = 0; i < stats_len && i < 6; ++i)
        stats[i] = 0;
    uint64_t size = 0;
    const uint8_t *map = NULL;
    int detail = 0;
    if (rex_map_file_cached(&sections_cache, path, path_len, UINT64_MAX, &size, &map, &detail) != 0) {
        stats[3] = detail == REX_MAP_DETAIL_NOT_REGULAR ? SEC_ERR_NOT_REGULAR : SEC_ERR_IO;
        return -1;
    }
    int header = rex_validate_elf_header(map, size);
    if (header < 0) {
        stats[3] = (uint64_t)(-header + 5);
        return -1;
    }
    const uint8_t *h = map;
    RexElfHdr eh;
    if (rex_parse_elf_header(map, size, &eh) != 0) {
        stats[3] = SEC_ERR_SECTIONS;
        return -1;
    }
    int cls = eh.elf_class;
    size_t eh_ent = cls == 2 ? 64 : 40;
    uint64_t shoff = eh.shoff;
    uint64_t shentsize = eh.shentsize;
    uint64_t shnum = eh.shnum;
    uint64_t shstrndx = eh.shstrndx;

    static const char prefix[] = "{\"schema_version\":1,\"items\":[";
    if (out_cap < sizeof prefix + 128) {
        stats[3] = SEC_ERR_BUFFER;
        return -1;
    }
    memcpy(out, prefix, sizeof prefix - 1);
    char *p = (char *)out + sizeof prefix - 1;
    char *end = (char *)out + out_cap;
    uint64_t rows = 0;
    uint64_t stop = 0;
    uint64_t next_cursor = 0;

    if (shnum == 0) {
        if (shoff != 0) {
            stats[3] = SEC_ERR_UNSUPPORTED;
            if (stats_len > 5)
                stats[5] = 1;
            return -1;
        }
        stop = 2;
        goto finish;
    }
    if (shoff < eh.ehsize || shentsize != eh_ent || shoff > size || shnum * eh_ent > size - shoff) {
        stats[3] = SEC_ERR_SECTIONS;
        if (stats_len > 5)
            stats[5] = 1;
        return -1;
    }
    const uint8_t *headers = map + shoff;
    if (shstrndx == 0xffff) {
        stats[3] = SEC_ERR_UNSUPPORTED;
        if (stats_len > 5)
            stats[5] = 2;
        return -1;
    }
    uint64_t str_off = 0, str_len = 0;
    if (shstrndx != 0) {
        if (shstrndx >= shnum) {
            stats[3] = SEC_ERR_SECTIONS;
            if (stats_len > 5)
                stats[5] = 2;
            return -1;
        }
        const uint8_t *ss = headers + shstrndx * eh_ent;
        str_off = cls == 2 ? rex_rd64(ss + 24) : rex_rd32(ss + 16);
        str_len = cls == 2 ? rex_rd64(ss + 32) : rex_rd32(ss + 20);
        if (rex_rd32(ss + 4) != 3 || str_off > size || str_len > size - str_off) {
            stats[3] = SEC_ERR_SECTIONS;
            if (stats_len > 5)
                stats[5] = 2;
            return -1;
        }
    }
    if (cursor > shnum) {
        stats[3] = SEC_ERR_CURSOR;
        return -1;
    }
    uint64_t last = shnum;
    if (cursor + limit < last)
        last = cursor + limit;
    int etrel = rex_rd16(h + 16) == 1;
    uint64_t etrel_cur = 0x10000000ull;
    if (etrel) {
        for (uint64_t pre = 0; pre < cursor; ++pre) {
            const uint8_t *sh = headers + pre * eh_ent;
            uint32_t pk = rex_rd32(sh + 4);
            uint64_t pf = cls == 2 ? rex_rd64(sh + 8) : rex_rd32(sh + 8);
            uint64_t pl = cls == 2 ? rex_rd64(sh + 32) : rex_rd32(sh + 20);
            uint64_t pa = cls == 2 ? rex_rd64(sh + 48) : rex_rd32(sh + 32);
            if (!(pf & 2) || pk == 0) continue;
            if (pa < 16) pa = 16;
            if (pa > 0x100000) pa = 0x100000;
            etrel_cur = (etrel_cur + pa - 1) & ~(pa - 1);
            if (etrel_cur >= 0x70000000ull) { etrel_cur = 0x70000000ull; break; }
            if (pl <= 0x70000000ull - etrel_cur) etrel_cur += pl;
        }
    }

    for (uint64_t i = cursor; i < last; ++i) {
        const uint8_t *sh = headers + i * eh_ent;
        uint32_t kind = rex_rd32(sh + 4);
        uint64_t flags = cls == 2 ? rex_rd64(sh + 8) : rex_rd32(sh + 8);
        uint64_t addr = cls == 2 ? rex_rd64(sh + 16) : rex_rd32(sh + 12);
        uint64_t off = cls == 2 ? rex_rd64(sh + 24) : rex_rd32(sh + 16);
        uint64_t len = cls == 2 ? rex_rd64(sh + 32) : rex_rd32(sh + 20);
        if (etrel) {
            addr = 0;
            if ((flags & 2) && kind != 0 && etrel_cur < 0x70000000ull) {
                uint64_t align = cls == 2 ? rex_rd64(sh + 48) : rex_rd32(sh + 32);
                if (align < 16) align = 16;
                if (align > 0x100000) align = 0x100000;
                etrel_cur = (etrel_cur + align - 1) & ~(align - 1);
                if (etrel_cur < 0x70000000ull) {
                    addr = etrel_cur;
                    if (len <= 0x70000000ull - etrel_cur) etrel_cur += len;
                } else {
                    etrel_cur = 0x70000000ull;
                }
            }
        }
        if (kind != 0 && kind != 8 && (off > size || len > size - off)) {
            stats[3] = SEC_ERR_SECTION;
            return -1;
        }
        uint32_t name_idx = rex_rd32(sh);
        const uint8_t *name = (const uint8_t *)"";
        size_t nlen = 0;
        int truncated = 0;
        int valid = 1;
        if (name_idx != 0) {
            if ((uint64_t)name_idx >= str_len) {
                stats[3] = SEC_ERR_NAME;
                if (stats_len > 5)
                    stats[5] = 1;
                return -1;
            }
            const uint8_t *np = map + str_off + name_idx;
            uint64_t rest = str_len - name_idx;
            uint64_t scan = rest < 257 ? rest : 257;
            const uint8_t *nul = memchr(np, 0, (size_t)scan);
            if (nul) {
                nlen = (size_t)(nul - np);
            } else if (rest >= 257) {
                nlen = 256;
                truncated = 1;
            } else {
                stats[3] = SEC_ERR_NAME;
                if (stats_len > 5)
                    stats[5] = 2;
                return -1;
            }
            name = np;
            valid = rex_utf8_valid(name, nlen);
        }
        if ((size_t)(end - p) < nlen * 6 + 800) {
            next_cursor = i;
            stop = 1;
            goto finish;
        }
        if (rows > 0)
            *p++ = ',';
        REX_LIT(p, "{\"index\":");
        p = rex_put_dec(p, i);
        REX_LIT(p, ",\"name\":");
        if (valid) {
            p = rex_put_json_string(p, name, nlen);
        } else {
            *p++ = '"';
            p = rex_put_hex_bytes(p, name, nlen);
            *p++ = '"';
            REX_LIT(p, ",\"name_encoding\":\"hex\"");
        }
        if (truncated)
            REX_LIT(p, ",\"name_truncated\":true");
        REX_LIT(p, ",\"section_type\":");
        p = rex_put_dec(p, kind);
        REX_LIT(p, ",\"flags\":\"");
        p = rex_put_hex(p, flags);
        *p++ = '"';
        REX_LIT(p, ",\"size\":\"");
        p = rex_put_hex(p, len);
        *p++ = '"';
        if (kind != 0 && kind != 8) {
            REX_LIT(p, ",\"file_offset\":\"");
            p = rex_put_hex(p, off);
            *p++ = '"';
        }
        if (flags & 2) {
            REX_LIT(p, ",\"va\":\"");
            p = rex_put_hex(p, addr);
            *p++ = '"';
        }
        *p++ = '}';
        rows++;
    }
    if (last < shnum) {
        next_cursor = last;
        stop = 1;
    }

finish:
    if ((size_t)(end - p) < 512) {
        stats[3] = SEC_ERR_BUFFER;
        return -1;
    }
    const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit" : "no_section_table";
    REX_LIT(p, "],\"stop_reason\":\"");
    p = rex_put_lit(p, reason);
    *p++ = '"';
    if (next_cursor) {
        REX_LIT(p, ",\"next_cursor\":\"");
        p = rex_put_hex(p, next_cursor);
        *p++ = '"';
    }
    p = rex_put_fast_meta(p, "sections");
    stats[0] = rows;
    stats[1] = stop;
    stats[2] = next_cursor;
    stats[4] = (uint64_t)(p - (char *)out);
    return 0;
}

static void sections_set_spec(const uint8_t *path, size_t path_len,
                              uint64_t cursor, uint64_t limit)
{
    if (path_len == 0 || path_len >= sizeof sections_pref.path) {
        sections_pref.spec_valid = 0;
        sections_pref.ready = 0;
        return;
    }
    memcpy(sections_pref.path, path, path_len);
    sections_pref.path_len = path_len;
    sections_pref.size = sections_cache.size;
    sections_pref.cursor = cursor;
    sections_pref.limit = limit;
    sections_pref.spec_valid = 1;
    sections_pref.ready = 0;
}

int32_t rex_scan_sections_json(const uint8_t *path, size_t path_len,
                               uint64_t cursor, uint64_t limit,
                               uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0)
        return -1;
    for (size_t i = 0; i < stats_len && i < 6; ++i)
        stats[i] = 0;
    int native = out_cap == 0;
    if (native) {
        size_t need = (size_t)limit * 1860 + 1024;
        if (sections_pref.cap < need) {
            uint8_t *next = realloc(sections_pref.buf, need);
            if (!next) {
                rex_native_ptr = NULL;
                rex_native_len = 0;
                stats[3] = SEC_ERR_BUFFER;
                return -1;
            }
            sections_pref.buf = next;
            sections_pref.cap = need;
        }
    }
    if (sections_pref.ready
        && sections_pref.path_len == path_len
        && sections_pref.cursor == cursor && sections_pref.limit == limit
        && memcmp(sections_pref.path, path, path_len) == 0) {
        uint64_t mapped_size = 0;
        const uint8_t *map = NULL;
        int detail = 0;
        int unchanged = rex_map_file_cached(&sections_cache, path, path_len, UINT64_MAX,
                                            &mapped_size, &map, &detail) == 0
                        && mapped_size == sections_pref.size;
        if (unchanged && (native || out_cap >= sections_pref.used)) {
            if (!native)
                memcpy(out, sections_pref.buf, sections_pref.used);
            for (size_t i = 0; i < 6 && i < stats_len; ++i)
                stats[i] = sections_pref.stats[i];
            uint64_t next = stats[2];
            sections_pref.ready = 0;
            if (next)
                sections_set_spec(path, path_len, next, limit);
            else
                sections_pref.spec_valid = 0;
            if (native) {
                rex_native_ptr = sections_pref.buf;
                rex_native_len = sections_pref.used;
            }
            return 0;
        }
    }
    sections_pref.ready = 0;
    uint8_t *dst = native ? sections_pref.buf : out;
    size_t dst_cap = native ? sections_pref.cap : out_cap;
    int32_t rc = sections_scan_impl(path, path_len, cursor, limit,
                                    dst, dst_cap, stats, stats_len);
    if (rc == 0) {
        if (native) {
            sections_pref.used = stats[4];
            rex_native_ptr = sections_pref.buf;
            rex_native_len = stats[4];
        }
        if (stats[2])
            sections_set_spec(path, path_len, stats[2], limit);
        else
            sections_pref.spec_valid = 0;
    } else {
        sections_pref.spec_valid = 0;
        if (native) {
            rex_native_ptr = NULL;
            rex_native_len = 0;
        }
    }
    return rc;
}

void rex_prefetch_sections(void)
{
    if (!sections_pref.spec_valid || sections_pref.ready)
        return;
    size_t cap = (size_t)sections_pref.limit * 1860 + 1024;
    if (sections_pref.cap < cap) {
        uint8_t *next = realloc(sections_pref.buf, cap);
        if (!next) {
            sections_pref.spec_valid = 0;
            return;
        }
        sections_pref.buf = next;
        sections_pref.cap = cap;
    }
    uint64_t stats[6];
    int32_t rc = sections_scan_impl(sections_pref.path, sections_pref.path_len,
                                    sections_pref.cursor, sections_pref.limit,
                                    sections_pref.buf, sections_pref.cap, stats, 6);
    if (rc == 0) {
        for (size_t i = 0; i < 6; ++i)
            sections_pref.stats[i] = stats[i];
        sections_pref.used = stats[4];
        sections_pref.ready = 1;
    } else {
        sections_pref.spec_valid = 0;
    }
}

/* Returns encoded length, or a negative rejection code:
   -1 open, -2 read/stat, -3 not regular, -4 truncated, -5 not ELF,
   -6 unsupported class/endian/machine, -7 invalid header, -8 unsupported type,
   -9 output buffer. */
static uint8_t inspect_native_buf[1024];

int32_t rex_inspect_json(const uint8_t *path, size_t path_len, uint8_t *out, size_t out_cap)
{
    int native = out_cap == 0;
    if (native) {
        out = inspect_native_buf;
        out_cap = sizeof inspect_native_buf;
    }
    if (!path || path_len == 0 || path_len >= 4096)
        return -1;
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -2;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -3;
    }
    uint8_t h[64];
    uint64_t fsz = (uint64_t)st.st_size;
    size_t want = fsz < sizeof h ? (size_t)fsz : sizeof h;
    size_t got = 0;
    while (got < want) {
        ssize_t n = pread(fd, h + got, want - got, (off_t)got);
        if (n < 0) {
            close(fd);
            return -2;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (got < 16)
        return -4;
    if (h[0] != 0x7f || h[1] != 0x45 || h[2] != 0x4c || h[3] != 0x46)
        return -5;
    RexElfHdr eh;
    int pr = rex_parse_elf_header(h, fsz, &eh);
    if (pr == -4) return -4;
    if (pr == -5) return -5;
    if (pr == -6) return -6;
    if (pr == -7) return -7;
    if (pr == -8) return -8;
    if (pr != 0)
        return -7;
    uint16_t kind = eh.type;
    if (out_cap < 768)
        return -9;
    char *p = (char *)out;
    REX_LIT(p, "{\"schema_version\":1,\"format\":");
    p = rex_put_json_string(p, (const uint8_t *)(eh.elf_class == 2 ? "ELF64" : "ELF32"),
                            eh.elf_class == 2 ? 5 : 5);
    REX_LIT(p, ",\"arch\":");
    const char *aname = rex_arch_name(eh.arch);
    p = rex_put_json_string(p, (const uint8_t *)aname, strlen(aname));
    REX_LIT(p, ",\"byte_order\":\"little\",\"elf_type\":");
    const char *tname = kind == 1 ? "ET_REL" : kind == 2 ? "ET_EXEC"
                      : kind == 3 ? "ET_DYN" : "ET_CORE";
    p = rex_put_json_string(p, (const uint8_t *)tname, strlen(tname));
    REX_LIT(p, ",\"entry_va\":\"");
    p = rex_put_hex(p, eh.entry);
    REX_LIT(p, "\",\"header_bytes\":");
    p = rex_put_dec(p, eh.ehsize);
    p = rex_put_fast_meta(p, "inspect");
    int32_t used = (int32_t)(p - (char *)out);
    if (native) {
        rex_native_ptr = out;
        rex_native_len = (size_t)used;
    }
    return used;
}
