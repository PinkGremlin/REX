#ifndef REX_COMMON_H
#define REX_COMMON_H

#include <fcntl.h>
#include <immintrin.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

void rex_prefetch_strings(void);
void rex_prefetch_symbols(void);
void rex_prefetch_sections(void);

extern const uint8_t *rex_native_ptr;
extern size_t rex_native_len;
int32_t rex_native_copy(uint8_t *out, size_t out_cap);
int32_t rex_native_write(void);
int32_t rex_native_write_escaped(void);
int32_t rex_mcp_read_line(uint8_t *out, size_t out_cap);

enum {
    REX_MAP_DETAIL_OPEN = 1,
    REX_MAP_DETAIL_STAT = 2,
    REX_MAP_DETAIL_NOT_REGULAR = 3,
    REX_MAP_DETAIL_SIZE = 4,
    REX_MAP_DETAIL_MMAP = 5,
    REX_MAP_DETAIL_PATH = 6,
};

typedef struct RexMapCache {
    int active;
    int fd;
    const uint8_t *map;
    uint64_t size;
    dev_t dev;
    ino_t ino;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    size_t path_len;
    char path[4096];
} RexMapCache;

static inline void rex_map_cache_release(RexMapCache *cache)
{
    if (!cache->active)
        return;
    if (cache->map)
        munmap((void *)cache->map, (size_t)cache->size);
    if (cache->fd >= 0)
        close(cache->fd);
    cache->active = 0;
    cache->fd = -1;
    cache->map = NULL;
    cache->size = 0;
    cache->path_len = 0;
}

/* Opens and maps a regular file, keeping the mapping alive for the next page
   request when the same untouched path is queried again. */
static inline int rex_map_file_cached(RexMapCache *cache,
                                      const uint8_t *path, size_t path_len,
                                      uint64_t expected_size, uint64_t *out_size,
                                      const uint8_t **out_map, int *detail)
{
    *out_map = NULL;
    if (path_len == 0 || path_len >= sizeof cache->path) {
        *detail = REX_MAP_DETAIL_PATH;
        return -1;
    }
    if (cache->active && cache->path_len == path_len
        && memcmp(cache->path, path, path_len) == 0) {
        struct stat st;
        if (fstat(cache->fd, &st) == 0 && S_ISREG(st.st_mode)
            && (uint64_t)st.st_size == cache->size
            && st.st_dev == cache->dev && st.st_ino == cache->ino
            && (int64_t)st.st_mtim.tv_sec == cache->mtime_sec
            && (int64_t)st.st_mtim.tv_nsec == cache->mtime_nsec
            && (int64_t)st.st_ctim.tv_sec == cache->ctime_sec
            && (int64_t)st.st_ctim.tv_nsec == cache->ctime_nsec
            && (expected_size == UINT64_MAX || expected_size == cache->size)) {
            *out_map = cache->map;
            *out_size = cache->size;
            return 0;
        }
    }

    rex_map_cache_release(cache);
    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        *detail = REX_MAP_DETAIL_OPEN;
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        *detail = REX_MAP_DETAIL_STAT;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        *detail = REX_MAP_DETAIL_NOT_REGULAR;
        return -1;
    }
    if (expected_size != UINT64_MAX && (uint64_t)st.st_size != expected_size) {
        close(fd);
        *detail = REX_MAP_DETAIL_SIZE;
        return -1;
    }
    uint64_t size = (uint64_t)st.st_size;
    const uint8_t *map = NULL;
    if (size > 0) {
        void *m = mmap(NULL, (size_t)size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) {
            close(fd);
            *detail = REX_MAP_DETAIL_MMAP;
            return -1;
        }
        map = (const uint8_t *)m;
    }
    cache->active = 1;
    cache->fd = fd;
    cache->map = map;
    cache->size = size;
    cache->dev = st.st_dev;
    cache->ino = st.st_ino;
    cache->mtime_sec = (int64_t)st.st_mtim.tv_sec;
    cache->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    cache->ctime_sec = (int64_t)st.st_ctim.tv_sec;
    cache->ctime_nsec = (int64_t)st.st_ctim.tv_nsec;
    cache->path_len = path_len;
    memcpy(cache->path, path, path_len);
    *out_map = map;
    *out_size = size;
    return 0;
}

/* Fast-path writers share the same answer metadata vocabulary as the full
   analysis dispatcher. The caller has written the opening object and its
   fields; this appends metadata and the closing brace. */
static inline char *rex_put_fast_meta(char *p, const char *query)
{
    static const char a[] =
        ",\"status\":\"complete\",\"partial\":false,\"partial_reasons\":[],"
        "\"observed\":[\"file_bytes\"],\"inferred\":[],\"provenance\":{"
        "\"engine\":\"rex\",\"version\":\"0.2.0\",\"mode\":\"static_readonly\","
        "\"query\":\"";
    static const char b[] =
        "\"},\"confidence\":{\"min\":1.000,\"abi_assumed_calls\":0,"
        "\"heuristic_arity_calls\":0,\"live_unknown_values\":0,"
        "\"unstructured_edges\":0}}";
    size_t n = sizeof a - 1;
    memcpy(p, a, n);
    p += n;
    n = strlen(query);
    memcpy(p, query, n);
    p += n;
    n = sizeof b - 1;
    memcpy(p, b, n);
    p += n;
    return p;
}

static inline uint16_t rex_rd16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

static inline uint32_t rex_rd32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static inline uint64_t rex_rd64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

enum {
    REX_ARCH_UNKNOWN = 0,
    REX_ARCH_X86_64 = 1,
    REX_ARCH_X86_32 = 2,
    REX_ARCH_ARM = 3,
    REX_ARCH_AARCH64 = 4,
};

typedef struct {
    int elf_class;
    int arch;
    uint16_t type;
    uint16_t machine;
    uint32_t flags;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint16_t ehsize;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
} RexElfHdr;

static inline const char *rex_arch_name(int arch)
{
    switch (arch) {
    case REX_ARCH_X86_64: return "x86_64";
    case REX_ARCH_X86_32: return "x86";
    case REX_ARCH_ARM: return "arm";
    case REX_ARCH_AARCH64: return "aarch64";
    default: return "unknown";
    }
}

static inline int rex_arch_ptr_size(int arch)
{
    return arch == REX_ARCH_X86_64 || arch == REX_ARCH_AARCH64 ? 8 : 4;
}

static inline int rex_arch_from_machine(uint16_t machine)
{
    switch (machine) {
    case 62: return REX_ARCH_X86_64;
    case 3: return REX_ARCH_X86_32;
    case 40: return REX_ARCH_ARM;
    case 183: return REX_ARCH_AARCH64;
    default: return REX_ARCH_UNKNOWN;
    }
}

static inline int rex_parse_elf_header(const uint8_t *h, uint64_t size, RexElfHdr *o)
{
    if (!h || !o)
        return -4;
    memset(o, 0, sizeof *o);
    if (size < 16)
        return -4;
    if (h[0] != 0x7f || h[1] != 0x45 || h[2] != 0x4c || h[3] != 0x46)
        return -5;
    int cls = h[4];
    if ((cls != 1 && cls != 2) || h[5] != 1)
        return -6;
    uint64_t need = cls == 2 ? 64 : 52;
    if (size < need)
        return -4;
    uint16_t machine = rex_rd16(h + 18);
    int arch = rex_arch_from_machine(machine);
    if (!arch)
        return -6;
    if ((cls == 2) != (arch == REX_ARCH_X86_64 || arch == REX_ARCH_AARCH64))
        return -6;
    uint16_t ehsize = cls == 2 ? rex_rd16(h + 52) : rex_rd16(h + 40);
    if (h[6] != 1 || rex_rd32(h + 20) != 1 || ehsize != need)
        return -7;
    uint16_t phentsize = cls == 2 ? rex_rd16(h + 54) : rex_rd16(h + 42);
    uint16_t shentsize = cls == 2 ? rex_rd16(h + 58) : rex_rd16(h + 46);
    if ((phentsize && phentsize != (cls == 2 ? 56 : 32))
        || (shentsize && shentsize != (cls == 2 ? 64 : 40)))
        return -7;
    uint16_t kind = rex_rd16(h + 16);
    if (kind != 1 && kind != 2 && kind != 3 && kind != 4)
        return -8;
    o->elf_class = cls;
    o->arch = arch;
    o->type = kind;
    o->machine = machine;
    o->ehsize = ehsize;
    o->phentsize = phentsize;
    o->shentsize = shentsize;
    if (cls == 2) {
        o->entry = rex_rd64(h + 24);
        o->phoff = rex_rd64(h + 32);
        o->shoff = rex_rd64(h + 40);
        o->flags = rex_rd32(h + 48);
        o->phnum = rex_rd16(h + 56);
        o->shnum = rex_rd16(h + 60);
        o->shstrndx = rex_rd16(h + 62);
    } else {
        o->entry = rex_rd32(h + 24);
        o->phoff = rex_rd32(h + 28);
        o->shoff = rex_rd32(h + 32);
        o->flags = rex_rd32(h + 36);
        o->phnum = rex_rd16(h + 44);
        o->shnum = rex_rd16(h + 48);
        o->shstrndx = rex_rd16(h + 50);
    }
    return 0;
}

static inline int rex_validate_elf_header(const uint8_t *h, uint64_t size)
{
    RexElfHdr eh;
    return rex_parse_elf_header(h, size, &eh);
}

static inline char *rex_put_lit(char *p, const char *s)
{
    while (*s)
        *p++ = *s++;
    return p;
}

#define REX_LIT(p, s) do { memcpy((p), (s), sizeof(s) - 1); (p) += sizeof(s) - 1; } while (0)

static inline char *rex_put_hex(char *p, uint64_t v)
{
    static const char digits[] = "0123456789abcdef";
    unsigned top = v ? (63u - (unsigned)__builtin_clzll(v)) >> 2 : 0;
    p[0] = '0';
    p[1] = 'x';
    p += 2;
    for (unsigned k = top + 1; k-- > 0;)
        *p++ = digits[(v >> (k * 4)) & 15];
    return p;
}

static inline char *rex_put_dec(char *p, uint64_t v)
{
    char tmp[20];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n > 0)
        *p++ = tmp[--n];
    return p;
}

static inline int rex_utf8_valid(const uint8_t *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        while (i + 8 <= len) {
            uint64_t w;
            memcpy(&w, s + i, 8);
            if (w & 0x8080808080808080ull)
                break;
            i += 8;
        }
        while (i < len && s[i] < 0x80)
            ++i;
        if (i >= len)
            break;
        uint8_t b = s[i];
        uint32_t cp;
        size_t n;
        if ((b & 0xe0) == 0xc0) {
            cp = b & 0x1f;
            n = 1;
        } else if ((b & 0xf0) == 0xe0) {
            cp = b & 0x0f;
            n = 2;
        } else if ((b & 0xf8) == 0xf0) {
            cp = b & 0x07;
            n = 3;
        } else {
            return 0;
        }
        if (i + n >= len)
            return 0;
        for (size_t k = 1; k <= n; ++k) {
            uint8_t c = s[i + k];
            if ((c & 0xc0) != 0x80)
                return 0;
            cp = (cp << 6) | (c & 0x3f);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000)
            || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return 0;
        i += n + 1;
    }
    return 1;
}

static inline int rex_json_needs_escape(const uint8_t *s, size_t n)
{
    const __m128i quote = _mm_set1_epi8(34);
    const __m128i slash = _mm_set1_epi8(92);
    const __m128i ctl = _mm_set1_epi8(31);
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(s + i));
        __m128i bad = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, quote),
                                                _mm_cmpeq_epi8(v, slash)),
                                   _mm_cmpeq_epi8(_mm_min_epu8(v, ctl), v));
        if (_mm_movemask_epi8(bad))
            return 1;
    }
    for (; i < n; ++i) {
        uint8_t b = s[i];
        if (b < 32 || b == 34 || b == 92)
            return 1;
    }
    return 0;
}

/* Writes a JSON string. Bytes at or above 0x80 are copied verbatim because
   callers either validated UTF-8 or are emitting raw printable ASCII. */
static inline char *rex_put_json_string(char *p, const uint8_t *s, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    *p++ = '"';
    if (!rex_json_needs_escape(s, n)) {
        memcpy(p, s, n);
        p += n;
    } else {
        for (size_t i = 0; i < n; ++i) {
            uint8_t b = s[i];
            if (b == 34 || b == 92) {
                *p++ = '\\';
                *p++ = (char)b;
            } else if (b == 8) {
                *p++ = '\\';
                *p++ = 'b';
            } else if (b == 12) {
                *p++ = '\\';
                *p++ = 'f';
            } else if (b == 10) {
                *p++ = '\\';
                *p++ = 'n';
            } else if (b == 13) {
                *p++ = '\\';
                *p++ = 'r';
            } else if (b == 9) {
                *p++ = '\\';
                *p++ = 't';
            } else if (b < 32) {
                *p++ = '\\';
                *p++ = 'u';
                *p++ = '0';
                *p++ = '0';
                *p++ = hx[b >> 4];
                *p++ = hx[b & 15];
            } else {
                *p++ = (char)b;
            }
        }
    }
    *p++ = '"';
    return p;
}

static inline char *rex_put_hex_bytes(char *p, const uint8_t *s, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        *p++ = hx[s[i] >> 4];
        *p++ = hx[s[i] & 15];
    }
    return p;
}

#endif
