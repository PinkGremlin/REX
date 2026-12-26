#define _GNU_SOURCE
#include <emmintrin.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHUNK 65536u
#define SCAN_BUDGET 1048576u
#define PREVIEW 160u
#define MAX_STRING 1048576u

static inline uint32_t mask32(const uint8_t *p)
{
    const __m128i lo = _mm_set1_epi8(32);
    const __m128i hi = _mm_set1_epi8(126);
    __m128i a = _mm_loadu_si128((const __m128i *)p);
    __m128i b = _mm_loadu_si128((const __m128i *)(p + 16));
    uint32_t ma = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(a, _mm_min_epu8(_mm_max_epu8(a, lo), hi)));
    uint32_t mb = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(b, _mm_min_epu8(_mm_max_epu8(b, lo), hi)));
    return (ma & 0xffffu) | (mb << 16);
}

static inline int printable(uint8_t b) { return b >= 32 && b <= 126; }

static inline char *write_dec(char *p, uint64_t v)
{
    char tmp[20];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n > 0) *p++ = tmp[--n];
    return p;
}

static inline char *write_hex(char *p, uint64_t v)
{
    static const char digits[] = "0123456789abcdef";
    char tmp[16];
    int n = 0;
    do {
        tmp[n++] = digits[v & 15];
        v >>= 4;
    } while (v);
    *p++ = '0';
    *p++ = 'x';
    while (n > 0) *p++ = tmp[--n];
    return p;
}

#define APPEND_LIT(p, s) do { const char *_s = s; while (*_s) *p++ = *_s++; } while (0)

static int emit_row(uint8_t *out, size_t cap, size_t *at, int comma,
                    uint64_t offset, uint64_t length, const uint8_t *text, size_t text_len,
                    int truncated, int before, int after)
{
    // Worst case escaping doubles the preview; leave room for the suffix.
    if (*at + text_len * 2 + 260 > cap)
        return 0;
    char *p = (char *)(out + *at);
    if (comma) *p++ = ',';
    APPEND_LIT(p, "{\"file_offset\":\"");
    p = write_hex(p, offset);
    APPEND_LIT(p, "\",\"text\":\"");
    for (size_t i = 0; i < text_len; ++i) {
        uint8_t b = text[i];
        if (b == 34 || b == 92) *p++ = '\\';
        *p++ = (char)b;
    }
    *p++ = '"';
    if (truncated) {
        APPEND_LIT(p, ",\"length\":");
        p = write_dec(p, length);
        APPEND_LIT(p, ",\"preview_truncated\":true");
    }
    if (before) APPEND_LIT(p, ",\"continues_before\":true");
    if (after) APPEND_LIT(p, ",\"continues_after\":true");
    *p++ = '}';
    *at = (size_t)(p - (char *)out);
    return 1;
}

/* stats: [rows, stop_code, next_cursor, error_code, used_bytes]
   stop_code: 0=end, 1=page_limit, 2=scan_limit, 3=string_limit
   error_code: 0=ok, 1=bad_path, 2=invalid_cursor, 3=short_read, 4=buffer_overflow */
int32_t rex_scan_strings_json(const char *path, size_t path_len, uint64_t size,
                              uint64_t cursor, uint64_t limit,
                              uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 5 || path_len == 0 || path_len >= 4096 || limit == 0)
        return -1;
    stats[0] = stats[1] = stats[2] = stats[3] = stats[4] = 0;
    if (cursor > size) { stats[3] = 2; return -1; }

    char name[4096];
    memcpy(name, path, path_len);
    name[path_len] = 0;
    int fd = open(name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { stats[3] = 1; return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size != size) {
        close(fd);
        stats[3] = 3;
        return -1;
    }

    static const char prefix[] = "{\"schema_version\":1,\"items\":[";
    if (out_cap < sizeof prefix + 128) { close(fd); stats[3] = 4; return -1; }
    memcpy(out, prefix, sizeof prefix - 1);

    uint64_t pos = cursor;
    uint64_t scanned = 0;
    uint64_t rows = 0;
    size_t used = sizeof prefix - 1;
    int before = 0;
    if (cursor > 0) {
        uint8_t prev;
        if (pread(fd, &prev, 1, (off_t)(cursor - 1)) != 1) { close(fd); stats[3] = 3; return -1; }
        before = printable(prev);
    }
    int open_run = 0;
    uint64_t open_start = 0, open_len = 0;
    int run_before = 0;
    uint8_t preview[PREVIEW];
    size_t preview_len = 0;
    uint8_t buf[CHUNK];
    uint64_t next_cursor = 0;
    uint64_t stop = 0;

    while (pos < size && (scanned < SCAN_BUDGET || open_run)) {
        uint64_t budget = scanned < SCAN_BUDGET ? SCAN_BUDGET - scanned : CHUNK;
        uint64_t want = size - pos;
        if (want > budget) want = budget;
        if (want > CHUNK) want = CHUNK;
        size_t got = 0;
        while (got < want) {
            ssize_t r = pread(fd, buf + got, (size_t)(want - got), (off_t)(pos + got));
            if (r <= 0) { close(fd); stats[3] = 3; return -1; }
            got += (size_t)r;
        }
        size_t i = 0;
        while (i + 32 <= want) {
            uint32_t mask = mask32(buf + i);
            unsigned bit = 0;
            while (bit < 32) {
                if (!open_run) {
                    uint32_t rem = mask >> bit;
                    if (!rem) break;
                    bit += (unsigned)__builtin_ctz(rem);
                    if (bit >= 32) break;
                    open_run = 1;
                    open_start = pos + i + bit;
                    open_len = 0;
                    run_before = (open_start == cursor) && before;
                    preview_len = 0;
                }
                uint32_t shifted = mask >> bit;
                uint32_t inv = shifted ^ 0xffffffffu;
                unsigned remaining = 32 - bit;
                unsigned zeros = inv ? (unsigned)__builtin_ctz(inv) : remaining;
                unsigned take = zeros < remaining ? zeros : remaining;
                size_t room = PREVIEW - preview_len;
                size_t kept = take < room ? take : room;
                if (kept) {
                    for (size_t k = 0; k < kept; ++k)
                        preview[preview_len + k] = buf[i + bit + k];
                    preview_len += kept;
                }
                open_len += take;
                if (open_len > MAX_STRING) {
                    if (!emit_row(out, out_cap, &used, rows != 0, open_start, open_len,
                                  preview, preview_len, 1, run_before, 1)) {
                        next_cursor = open_start; stop = 1; goto done;
                    }
                    rows++;
                    next_cursor = pos + i + bit + take;
                    stop = 3;
                    goto done;
                }
                if (take == remaining) { bit = 32; break; }
                if (open_len >= 4) {
                    if (!emit_row(out, out_cap, &used, rows != 0, open_start, open_len,
                                  preview, preview_len, open_len > PREVIEW, run_before, 0)) {
                        next_cursor = open_start; stop = 1; goto done;
                    }
                    rows++;
                    if (rows == limit) {
                        uint64_t next = pos + i + bit + take + 1;
                        if (next < size) { next_cursor = next; stop = 1; }
                        goto done;
                    }
                }
                open_run = 0;
                before = 0;
                bit += take + 1;
            }
            i += 32;
        }
        while (i < want) {
            uint8_t b = buf[i];
            if (printable(b)) {
                if (!open_run) {
                    open_run = 1;
                    open_start = pos + i;
                    open_len = 0;
                    run_before = (open_start == cursor) && before;
                    preview_len = 0;
                }
                open_len++;
                if (preview_len < PREVIEW) preview[preview_len++] = b;
                before = 1;
            } else if (open_run) {
                if (open_len >= 4) {
                    if (!emit_row(out, out_cap, &used, rows != 0, open_start, open_len,
                                  preview, preview_len, open_len > PREVIEW, run_before, 0)) {
                        next_cursor = open_start; stop = 1; goto done;
                    }
                    rows++;
                    if (rows == limit) {
                        uint64_t next = pos + i + 1;
                        if (next < size) { next_cursor = next; stop = 1; }
                        goto done;
                    }
                }
                open_run = 0;
                before = 0;
            }
            i++;
        }
        scanned += want;
        pos += want;
    }
    if (open_run && open_len >= 4) {
        if (!emit_row(out, out_cap, &used, rows != 0, open_start, open_len,
                      preview, preview_len, open_len > PREVIEW, run_before, 0)) {
            next_cursor = open_start; stop = 1; goto done;
        }
        rows++;
    }
    if (pos < size) {
        next_cursor = pos;
        stop = scanned >= SCAN_BUDGET ? 2 : 1;
    }
done:
    close(fd);
    {
        const char *reason = stop == 0 ? "end" : stop == 1 ? "page_limit" : stop == 2 ? "scan_limit" : "string_limit";
        char tail[128];
        char *q = tail;
        APPEND_LIT(q, "],\"stop_reason\":\"");
        APPEND_LIT(q, reason);
        *q++ = '"';
        if (next_cursor) {
            APPEND_LIT(q, ",\"next_cursor\":\"");
            q = write_hex(q, next_cursor);
            *q++ = '"';
        }
        *q++ = '}';
        size_t n = (size_t)(q - tail);
        if (used + n > out_cap) { stats[3] = 4; return -1; }
        memcpy(out + used, tail, n);
        used += n;
    }
    stats[0] = rows;
    stats[1] = stop;
    stats[2] = next_cursor;
    stats[4] = used;
    return 0;
}
