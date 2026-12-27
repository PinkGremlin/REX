#define _GNU_SOURCE
#include "rex_common.h"
#include <stdlib.h>

#define CHUNK 65536u
#define SUBSPAN 8192u
#define SCAN_BUDGET 4194304u
#define PREVIEW 160u
#define MAX_STRING 1048576u
#define MAX_BATCH 1700u
#define RUN_BEFORE 1u
#define RUN_AFTER 2u

static inline uint32_t mask32(const uint8_t *p)
{
    __m256i v = _mm256_loadu_si256((const __m256i *)p);
    __m256i shifted = _mm256_sub_epi8(v, _mm256_set1_epi8(32));
    __m256i ok = _mm256_cmpeq_epi8(_mm256_min_epu8(shifted, _mm256_set1_epi8(94)), shifted);
    return (uint32_t)_mm256_movemask_epi8(ok);
}

static inline uint64_t mask64(const uint8_t *p)
{
    return (uint64_t)mask32(p) | ((uint64_t)mask32(p + 32) << 32);
}

static inline char *emit_text(char *p, const uint8_t *s, size_t n)
{
    size_t i = 0;
    const __m128i quote = _mm_set1_epi8(34);
    const __m128i slash = _mm_set1_epi8(92);
    while (i + 16 <= n) {
        __m128i v = _mm_loadu_si128((const __m128i *)(s + i));
        __m128i bad = _mm_or_si128(_mm_cmpeq_epi8(v, quote), _mm_cmpeq_epi8(v, slash));
        if (!_mm_movemask_epi8(bad)) {
            _mm_storeu_si128((__m128i *)p, v);
            p += 16;
            i += 16;
        } else {
            for (size_t k = 0; k < 16; ++k) {
                uint8_t b = s[i + k];
                if (b == 34 || b == 92)
                    *p++ = '\\';
                *p++ = (char)b;
            }
            i += 16;
        }
    }
    for (; i < n; ++i) {
        uint8_t b = s[i];
        if (b == 34 || b == 92)
            *p++ = '\\';
        *p++ = (char)b;
    }
    return p;
}

/* Returns NULL when the output page cannot fit the worst-case row. */
static inline char *emit_row(char *p, char *end, int comma,
                             uint64_t offset, uint64_t length, const uint8_t *text,
                             size_t text_len, int truncated, int before, int after)
{
    if ((size_t)(end - p) < text_len * 2 + 300)
        return NULL;
    if (comma)
        *p++ = ',';
    REX_LIT(p, "{\"file_offset\":\"");
    p = rex_put_hex(p, offset);
    REX_LIT(p, "\",\"text\":\"");
    p = emit_text(p, text, text_len);
    *p++ = '"';
    if (truncated) {
        REX_LIT(p, ",\"length\":");
        p = rex_put_dec(p, length);
        REX_LIT(p, ",\"preview_truncated\":true");
    }
    if (before)
        REX_LIT(p, ",\"continues_before\":true");
    if (after)
        REX_LIT(p, ",\"continues_after\":true");
    *p++ = '}';
    return p;
}

typedef struct {
    uint64_t start;
    uint64_t len;
    uint8_t flags;
} RunEntry;

typedef struct {
    uint64_t start;
    uint64_t len;
    uint8_t active;
    uint8_t before;
} OpenRun;

enum {
    EVENT_NONE = 0,
    EVENT_LIMIT_PAGE = 1,
    EVENT_LIMIT_END = 2,
    EVENT_STRING_LIMIT = 3,
};

static inline void append_run(RunEntry *batch, size_t *count, uint64_t start,
                              uint64_t len, uint8_t flags)
{
    RunEntry *e = &batch[*count];
    e->start = start;
    e->len = len;
    e->flags = flags;
    (*count)++;
}

/* Scans one subspan without emitting rows, so the block loop keeps its state
   in registers. Short printable runs are filtered out with bit operations
   before they can reach the slower append path. */
static int scan_subspan(const uint8_t *buf, uint64_t pos, size_t want, uint64_t cursor,
                        int cursor_before, OpenRun *open, RunEntry *batch, size_t *count,
                        uint64_t rows, uint64_t limit, uint64_t *next_cursor)
{
    size_t i = 0;
    while (i + 64 <= want) {
        uint64_t m = mask64(buf + i);
        unsigned bit = 0;
        if (open->active) {
            uint64_t inv = ~m;
            unsigned zeros = inv ? (unsigned)__builtin_ctzll(inv) : 64;
            unsigned take = zeros < 64 ? zeros : 64;
            open->len += take;
            if (open->len > MAX_STRING) {
                append_run(batch, count, open->start, open->len, open->before | RUN_AFTER);
                *next_cursor = pos + i + take;
                open->active = 0;
                return EVENT_STRING_LIMIT;
            }
            if (take == 64) {
                i += 64;
                continue;
            }
            if (open->len >= 4) {
                append_run(batch, count, open->start, open->len, open->before);
                if (rows + *count == limit) {
                    *next_cursor = pos + i + take + 1;
                    open->active = 0;
                    return EVENT_LIMIT_PAGE;
                }
            }
            open->active = 0;
            bit = take + 1;
        }

        if (bit < 64) {
            uint64_t s = m >> bit;
            if (s) {
                uint64_t starts = s & ~(s << 1);
                uint64_t long_starts = starts & (s >> 1) & (s >> 2) & (s >> 3);
                unsigned avail = 64 - bit;
                while (long_starts) {
                    unsigned off = (unsigned)__builtin_ctzll(long_starts);
                    uint64_t shifted = s >> off;
                    uint64_t inv = ~shifted;
                    unsigned zeros = inv ? (unsigned)__builtin_ctzll(inv) : 64;
                    unsigned rem = avail - off;
                    unsigned take = zeros < rem ? zeros : rem;
                    uint64_t start = pos + i + bit + off;
                    if (off + take == avail) {
                        open->active = 1;
                        open->start = start;
                        open->len = take;
                        open->before = (start == cursor) && cursor_before;
                        goto next_block;
                    }
                    append_run(batch, count, start, take,
                               ((start == cursor) && cursor_before) ? RUN_BEFORE : 0);
                    if (rows + *count == limit) {
                        *next_cursor = pos + i + bit + off + take + 1;
                        open->active = 0;
                        return EVENT_LIMIT_PAGE;
                    }
                    long_starts &= long_starts - 1;
                }
                /* A short printable run may still leave the block open. */
                if (~m == 0) {
                    open->active = 1;
                    open->start = pos + i + bit;
                    open->len = 64 - bit;
                    open->before = (open->start == cursor) && cursor_before;
                } else if ((m >> 63) & 1) {
                    unsigned tail = (unsigned)__builtin_clzll(~m);
                    if (64 - tail >= bit) {
                        uint64_t start = pos + i + (64 - tail);
                        open->active = 1;
                        open->start = start;
                        open->len = tail;
                        open->before = (start == cursor) && cursor_before;
                    }
                }
            }
        }
    next_block:
        i += 64;
    }
    for (; i < want; ++i) {
        uint8_t b = buf[i];
        if (b >= 32 && b <= 126) {
            if (!open->active) {
                open->active = 1;
                open->start = pos + i;
                open->len = 0;
                open->before = (open->start == cursor) && cursor_before;
            }
            open->len++;
        } else if (open->active) {
            if (open->len >= 4) {
                append_run(batch, count, open->start, open->len, open->before);
                if (rows + *count == limit) {
                    open->active = 0;
                    *next_cursor = pos + i + 1;
                    return EVENT_LIMIT_PAGE;
                }
            }
            open->active = 0;
        }
    }
    return EVENT_NONE;
}

static RexMapCache strings_cache = { .active = 0, .fd = -1 };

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
    if (rex_map_file_cached(&strings_cache, (const uint8_t *)path, path_len, UINT64_MAX,
                            &size, &base, &detail) != 0) {
        stats[3] = detail == REX_MAP_DETAIL_NOT_REGULAR ? 5 : detail == REX_MAP_DETAIL_SIZE ? 3 : 1;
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

    int cursor_before = 0;
    if (cursor > 0) {
        uint8_t prev = base[cursor - 1];
        cursor_before = prev >= 32 && prev <= 126;
    }
    uint64_t pos = cursor;
    uint64_t scanned = 0;
    uint64_t rows = 0;
    uint64_t next_cursor = 0;
    uint64_t stop = 0;
    OpenRun open = { .start = 0, .len = 0, .active = 0, .before = 0 };
    RunEntry batch[MAX_BATCH];

    while (pos < size && (scanned < SCAN_BUDGET || open.active)) {
        uint64_t budget = scanned < SCAN_BUDGET ? SCAN_BUDGET - scanned : CHUNK;
        uint64_t want = size - pos;
        if (want > budget)
            want = budget;
        if (want > CHUNK)
            want = CHUNK;
        for (uint64_t sub = 0; sub < want; ) {
            size_t span = (size_t)((want - sub) < SUBSPAN ? (want - sub) : SUBSPAN);
            size_t count = 0;
            int event = scan_subspan(base + pos + sub, pos + sub, span, cursor, cursor_before,
                                     &open, batch, &count, rows, limit, &next_cursor);
            for (size_t k = 0; k < count; ++k) {
                RunEntry e = batch[k];
                int truncated = e.len > PREVIEW;
                size_t shown = truncated ? PREVIEW : (size_t)e.len;
                char *next = emit_row(p, end, rows != 0, e.start, e.len,
                                      base + e.start, shown, truncated,
                                      (e.flags & RUN_BEFORE) != 0, (e.flags & RUN_AFTER) != 0);
                if (!next) {
                    next_cursor = e.start;
                    stop = 1;
                    goto done;
                }
                p = next;
                rows++;
            }
            if (event == EVENT_LIMIT_PAGE) {
                stop = next_cursor < size ? 1 : 0;
                if (stop == 0)
                    next_cursor = 0;
                goto done;
            }
            if (event == EVENT_LIMIT_END) {
                stop = 0;
                next_cursor = 0;
                goto done;
            }
            if (event == EVENT_STRING_LIMIT) {
                stop = 3;
                goto done;
            }
            sub += span;
        }
        scanned += want;
        pos += want;
    }
    if (stop == 0) {
        if (open.active && open.len >= 4) {
            int truncated = open.len > PREVIEW;
            size_t shown = truncated ? PREVIEW : (size_t)open.len;
            char *next = emit_row(p, end, rows != 0, open.start, open.len,
                                  base + open.start, shown, truncated, open.before, 0);
            if (!next) {
                next_cursor = open.start;
                stop = 1;
                goto done;
            }
            p = next;
            rows++;
        }
        if (pos < size) {
            next_cursor = pos;
            stop = scanned >= SCAN_BUDGET ? 2 : 1;
        }
    }
done:
    {
        if ((size_t)(end - p) < 512) {
            stats[3] = 4;
            return -1;
        }
        const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit" : stop == 2 ? "scan_limit" : "string_limit";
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
        if ((size_t)used > out_cap) {
            stats[3] = 4;
            return -1;
        }
        stats[0] = rows;
        stats[1] = stop;
        stats[2] = next_cursor;
        stats[4] = used;
        return 0;
    }
}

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
        size_t need = (size_t)limit * 160 + 1024;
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
    size_t cap = (size_t)strings_pref.limit * 160 + 1024;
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
