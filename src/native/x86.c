#define _GNU_SOURCE
#include "rex_common.h"
#include <capstone/capstone.h>
#include <errno.h>
#include <stdlib.h>

enum { max_count = 128, max_row = 3 + 32 + 160 };

static csh decode_handle;
static cs_insn *decode_insn;
static int decode_ready;

static int decode_init(void)
{
    if (decode_ready)
        return 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &decode_handle) != CS_ERR_OK)
        return -1;
    cs_option(decode_handle, CS_OPT_DETAIL, CS_OPT_OFF);
    decode_insn = cs_malloc(decode_handle);
    if (!decode_insn) {
        cs_close(&decode_handle);
        return -1;
    }
    decode_ready = 1;
    return 0;
}

static void decode_reset(void)
{
    if (!decode_ready)
        return;
    if (decode_insn)
        cs_free(decode_insn, 1);
    cs_close(&decode_handle);
    decode_insn = NULL;
    decode_ready = 0;
}

/* Each row starts with the instruction width and its two text lengths. */
int32_t rex_decode_x86_64(const uint8_t *code, size_t len, uint64_t va,
                          uint8_t *out, size_t cap, uint64_t count)
{
    if (!count || count > max_count || count > cap / max_row)
        return -1;
    if (decode_init() != 0)
        return -1;

    int32_t used = 0;
    for (uint64_t i = 0; i < count && len; ++i) {
        if (!cs_disasm_iter(decode_handle, &code, &len, &va, decode_insn)) {
            if (cs_errno(decode_handle) != CS_ERR_OK) {
                used = -1;
                decode_reset();
            }
            break;
        }

        const char *mn_end = memchr(decode_insn->mnemonic, 0, sizeof decode_insn->mnemonic);
        const char *op_end = memchr(decode_insn->op_str, 0, sizeof decode_insn->op_str);
        if (!mn_end || !op_end || !decode_insn->size || decode_insn->size > 15) {
            used = -1;
            break;
        }
        size_t mn = (size_t)(mn_end - decode_insn->mnemonic);
        size_t op = (size_t)(op_end - decode_insn->op_str);
        if (!mn || mn > 32 || op > 160) {
            used = -1;
            break;
        }

        uint8_t *row = out + used;
        row[0] = (uint8_t)decode_insn->size;
        row[1] = (uint8_t)mn;
        row[2] = (uint8_t)op;
        memcpy(row + 3, decode_insn->mnemonic, mn);
        memcpy(row + 3 + mn, decode_insn->op_str, op);
        used += (int32_t)(3 + mn + op);
    }
    return used;
}

/* Packed row: rel32, size, kind, mnemonic length, operands length, texts. */
#define XREF_ROW 200

static int xref_kind(const cs_insn *insn, uint64_t target, uint8_t *kind)
{
    if (!insn->detail)
        return 0;
    const cs_x86 *x = &insn->detail->x86;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type == X86_OP_MEM) {
            if (op->mem.base == X86_REG_RIP &&
                (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp) == target) {
                *kind = 1; /* rip_relative */
                return 1;
            }
            if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID &&
                (uint64_t)op->mem.disp == target) {
                *kind = 3; /* absolute_memory */
                return 1;
            }
        } else if (op->type == X86_OP_IMM && (uint64_t)op->imm == target) {
            *kind = 2; /* immediate or resolved branch target */
            return 1;
        }
    }
    return 0;
}

/* stats[0]=consumed, stats[1]=0 boundary/1 count_limit/2 undecodable,
   stats[2]=rows written. limit excludes lookahead beyond the chunk boundary. */
int32_t rex_find_xrefs(const uint8_t *code, size_t buf_len, size_t limit,
                       uint64_t va, uint64_t target, uint64_t max_refs,
                       uint8_t *out, size_t out_cap, uint64_t *stats, size_t stats_len)
{
    if (!stats || stats_len < 3 || limit > buf_len || max_refs > out_cap / XREF_ROW)
        return -1;
    stats[0] = stats[1] = stats[2] = 0;

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return -1;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *insn = cs_malloc(handle);
    if (!insn) {
        cs_close(&handle);
        return -1;
    }

    const uint8_t *ptr = code;
    size_t left = buf_len;
    uint64_t addr = va;
    size_t consumed = 0;
    uint64_t written = 0;
    while (consumed < limit) {
        if (!cs_disasm_iter(handle, &ptr, &left, &addr, insn)) {
            stats[1] = 2;
            break;
        }
        if (!insn->size || insn->size > 15) {
            stats[1] = 2;
            break;
        }
        if (consumed + insn->size > limit)
            break; /* instruction crosses this chunk; caller retries from here */
        uint8_t kind = 0;
        if (xref_kind(insn, target, &kind)) {
            if (written == max_refs) {
                stats[1] = 1;
                break;
            }
            const char *mn_end = memchr(insn->mnemonic, 0, sizeof insn->mnemonic);
            const char *op_end = memchr(insn->op_str, 0, sizeof insn->op_str);
            if (!mn_end || !op_end) {
                stats[1] = 2;
                break;
            }
            size_t mn = (size_t)(mn_end - insn->mnemonic);
            size_t op = (size_t)(op_end - insn->op_str);
            if (!mn || mn > 32 || op > 160) {
                stats[1] = 2;
                break;
            }
            uint8_t *row = out + written * XREF_ROW;
            memset(row, 0, XREF_ROW);
            uint32_t rel = (uint32_t)consumed;
            memcpy(row, &rel, 4);
            row[4] = (uint8_t)insn->size;
            row[5] = kind;
            row[6] = (uint8_t)mn;
            row[7] = (uint8_t)op;
            memcpy(row + 8, insn->mnemonic, mn);
            memcpy(row + 40, insn->op_str, op);
            written++;
        }
        consumed += insn->size;
    }
    stats[0] = consumed;
    stats[2] = written;
    cs_free(insn, 1);
    cs_close(&handle);
    return (int32_t)written;
}

static ssize_t read_full_at(int fd, void *dst, size_t len, uint64_t off)
{
    size_t got = 0;
    uint8_t *p = dst;
    while (got < len) {
        ssize_t n = pread(fd, p + got, len - got, (off_t)(off + got));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    return (ssize_t)got;
}

static int find_etrel_section_va(int fd, const uint8_t *h, uint64_t size,
                                  uint64_t va, uint64_t *off_out,
                                  uint64_t *span_out)
{
    uint64_t shoff = rex_rd64(h + 40);
    uint64_t shentsize = rex_rd16(h + 58);
    uint64_t shnum = rex_rd16(h + 60);
    if (shnum == 0 || shentsize != 64 || shoff < 64 || shoff > size)
        return 0;
    uint64_t table_len = shnum * 64;
    if (table_len > size - shoff)
        return 0;
    uint8_t stack[32 * 64];
    uint8_t *table = stack;
    if (table_len > sizeof stack) {
        table = malloc((size_t)table_len);
        if (!table)
            return 0;
    }
    if (read_full_at(fd, table, (size_t)table_len, shoff) != (ssize_t)table_len) {
        if (table != stack)
            free(table);
        return 0;
    }
    uint64_t cur = 0x10000000ull;
    int found = 0;
    uint64_t out_off = 0, out_span = 0;
    for (uint64_t i = 0; i < shnum; ++i) {
        const uint8_t *sh = table + i * 64;
        uint32_t type = rex_rd32(sh + 4);
        uint64_t flags = rex_rd64(sh + 8);
        uint64_t off = rex_rd64(sh + 24);
        uint64_t len = rex_rd64(sh + 32);
        uint64_t align = rex_rd64(sh + 48);
        if (!(flags & 2) || type == 0)
            continue;
        if (align < 16) align = 16;
        if (align > 0x100000) align = 0x100000;
        cur = (cur + align - 1) & ~(align - 1);
        if (cur >= 0x70000000ull)
            break;
        uint64_t addr = cur;
        if (len <= 0x70000000ull - cur)
            cur += len;
        if (type == 8 || len == 0)
            continue;
        if (va < addr || va - addr >= len)
            continue;
        if (off > size || len > size - off)
            continue;
        uint64_t rel = va - addr;
        if (off + rel > size || rel > len)
            continue;
        uint64_t avail = len - rel;
        if (avail > size - (off + rel))
            avail = size - (off + rel);
        out_off = off + rel;
        out_span = avail;
        found = 1;
        break;
    }
    if (table != stack)
        free(table);
    if (!found)
        return 0;
    *off_out = out_off;
    *span_out = out_span;
    return 1;
}

/* Error codes are shared with the Blood wrapper in image.blood:
   -1 open, -2 read, -3 not regular, -4 truncated ELF, -5 not ELF,
   -6 unsupported ELF, -7 invalid header, -8 unsupported type,
   -10 invalid count, -11/-12/-13 program headers,
   -14 invalid load, -15 decoder, -20 zero_fill, -21 unmapped,
   -22 ambiguous, -23 short read, -24 output too small. */
static uint8_t disasm_native_buf[128 * 1200 + 512];

int32_t rex_disassemble_json(const uint8_t *path, size_t path_len, uint64_t va,
                             uint64_t count, uint8_t *out, size_t out_cap)
{
    int native = out_cap == 0;
    if (native) {
        out = disasm_native_buf;
        out_cap = sizeof disasm_native_buf;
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
    uint64_t size = (uint64_t)st.st_size;
    uint8_t h[64];
    if (size < 64 || read_full_at(fd, h, 64, 0) != 64) {
        close(fd);
        return -4;
    }
    if (h[0] != 0x7f || h[1] != 0x45 || h[2] != 0x4c || h[3] != 0x46) {
        close(fd);
        return -5;
    }
    if (h[4] != 2 || h[5] != 1 || rex_rd16(h + 18) != 62) {
        close(fd);
        return -6;
    }
    if (h[6] != 1 || rex_rd32(h + 20) != 1 || rex_rd16(h + 52) != 64) {
        close(fd);
        return -7;
    }
    uint16_t kind = rex_rd16(h + 16);
    if (kind != 1 && kind != 2 && kind != 3 && kind != 4) {
        close(fd);
        return -8;
    }
    if (count == 0 || count > 128) {
        close(fd);
        return -10;
    }

    uint64_t phnum = rex_rd16(h + 56);
    uint64_t ph_len = 0;
    uint8_t table_stack[64 * 56];
    uint8_t *table = table_stack;
    if (phnum == 0xffff) {
        close(fd);
        return -11;
    }
    if (phnum != 0) {
        uint64_t phoff = rex_rd64(h + 32);
        ph_len = phnum * 56;
        if (rex_rd16(h + 54) != 56 || phoff < 64 || phoff > size || ph_len > size - phoff) {
            close(fd);
            return -12;
        }
        if (ph_len > sizeof table_stack) {
            table = malloc((size_t)ph_len);
            if (!table) {
                close(fd);
                return -13;
            }
        }
        if (read_full_at(fd, table, (size_t)ph_len, phoff) != (ssize_t)ph_len) {
            if (table != table_stack)
                free(table);
            close(fd);
            return -13;
        }
    }

    int backing_set = 0;
    int backing_file = 0;
    int conflict = 0;
    uint64_t backing_off = 0;
    uint64_t span = UINT64_MAX;
    for (uint64_t i = 0; i < phnum; ++i) {
        const uint8_t *ph = table + i * 56;
        if (rex_rd32(ph) != 1)
            continue;
        uint64_t off = rex_rd64(ph + 8);
        uint64_t start = rex_rd64(ph + 16);
        uint64_t filesz = rex_rd64(ph + 32);
        uint64_t memsz = rex_rd64(ph + 40);
        if (filesz > memsz || memsz > UINT64_MAX - start
            || (filesz != 0 && (off > size || filesz > size - off))) {
            if (table != table_stack)
                free(table);
            close(fd);
            return -14;
        }
        if (memsz == 0)
            continue;
        if (va < start) {
            uint64_t gap = start - va;
            if (gap < span)
                span = gap;
            continue;
        }
        uint64_t rel = va - start;
        if (rel >= memsz)
            continue;
        int is_file = rel < filesz;
        uint64_t next_off = is_file ? off + rel : 0;
        uint64_t seg_span = is_file ? filesz - rel : memsz - rel;
        if (seg_span < span)
            span = seg_span;
        if (backing_set) {
            if (backing_file != is_file || (is_file && backing_off != next_off))
                conflict = 1;
        } else {
            backing_set = 1;
            backing_file = is_file;
            backing_off = next_off;
        }
    }
    if (conflict) {
        if (table != table_stack)
            free(table);
        close(fd);
        return -22;
    }
    if (!backing_set && kind == 1) {
        uint64_t sec_off = 0, sec_span = 0;
        if (find_etrel_section_va(fd, h, size, va, &sec_off, &sec_span)) {
            backing_set = 1;
            backing_file = 1;
            backing_off = sec_off;
            span = sec_span;
        }
    }
    if (table != table_stack)
        free(table);
    if (!backing_set) {
        close(fd);
        return -21;
    }
    if (!backing_file) {
        close(fd);
        return -20;
    }

    uint64_t want = count * 15;
    if (span < want)
        want = span;
    uint8_t code[128 * 15];
    if (read_full_at(fd, code, (size_t)want, backing_off) != (ssize_t)want) {
        close(fd);
        return -23;
    }
    close(fd);

    if (decode_init() != 0)
        return -15;
    if (out_cap < 512)
        return -24;
    char *p = (char *)out;
    char *end = (char *)out + out_cap;
    REX_LIT(p, "{\"schema_version\":1,\"va\":\"");
    p = rex_put_hex(p, va);
    REX_LIT(p, "\",\"instructions\":[");
    const uint8_t *ptr = code;
    size_t left = (size_t)want;
    uint64_t addr = va;
    uint64_t consumed = 0;
    uint64_t listed = 0;
    while (listed < count && left > 0) {
        if ((size_t)(end - p) < 1200) {
            decode_reset();
            return -24;
        }
        const uint8_t *insn_bytes = ptr;
        uint64_t insn_off = backing_off + consumed;
        if (!cs_disasm_iter(decode_handle, &ptr, &left, &addr, decode_insn)) {
            if (cs_errno(decode_handle) != CS_ERR_OK) {
                decode_reset();
                return -15;
            }
            break;
        }
        const char *mn_end = memchr(decode_insn->mnemonic, 0, sizeof decode_insn->mnemonic);
        const char *op_end = memchr(decode_insn->op_str, 0, sizeof decode_insn->op_str);
        if (!mn_end || !op_end || !decode_insn->size || decode_insn->size > 15) {
            decode_reset();
            return -15;
        }
        size_t mn = (size_t)(mn_end - decode_insn->mnemonic);
        size_t op = (size_t)(op_end - decode_insn->op_str);
        if (!mn || mn > 32 || op > 160) {
            decode_reset();
            return -15;
        }
        if (listed > 0)
            *p++ = ',';
        REX_LIT(p, "{\"va\":\"");
        p = rex_put_hex(p, va + consumed);
        REX_LIT(p, "\",\"file_offset\":\"");
        p = rex_put_hex(p, insn_off);
        REX_LIT(p, "\",\"bytes\":\"");
        p = rex_put_hex_bytes(p, insn_bytes, decode_insn->size);
        REX_LIT(p, "\",\"mnemonic\":");
        p = rex_put_json_string(p, (const uint8_t *)decode_insn->mnemonic, mn);
        REX_LIT(p, ",\"operands\":");
        p = rex_put_json_string(p, (const uint8_t *)decode_insn->op_str, op);
        *p++ = '}';
        consumed += decode_insn->size;
        addr = va + consumed;
        listed++;
    }
    const char *stop = listed == count ? "count_limit"
                     : consumed == want ? "file_backed_limit" : "undecodable_or_truncated";
    REX_LIT(p, "],\"next_va\":\"");
    p = rex_put_hex(p, va + consumed);
    REX_LIT(p, "\",\"stop_reason\":\"");
    p = rex_put_lit(p, stop);
    REX_LIT(p, "\"}");
    int32_t used = (int32_t)(p - (char *)out);
    if (native) {
        rex_native_ptr = out;
        rex_native_len = (size_t)used;
    }
    return used;
}
