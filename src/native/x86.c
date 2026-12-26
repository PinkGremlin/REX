#include <capstone/capstone.h>
#include <stdint.h>
#include <string.h>

enum { max_count = 128, max_row = 3 + 32 + 160 };

/* Each row starts with the instruction width and its two text lengths. */
int32_t rex_decode_x86_64(const uint8_t *code, size_t len, uint64_t va,
                          uint8_t *out, size_t cap, uint64_t count)
{
    csh handle;
    if (!count || count > max_count || count > cap / max_row)
        return -1;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return -1;

    cs_insn *insn = cs_malloc(handle);
    if (!insn) {
        cs_close(&handle);
        return -1;
    }

    int32_t used = 0;
    for (uint64_t i = 0; i < count && len; ++i) {
        if (!cs_disasm_iter(handle, &code, &len, &va, insn)) {
            if (cs_errno(handle) != CS_ERR_OK)
                used = -1;
            break;
        }

        const char *mn_end = memchr(insn->mnemonic, 0, sizeof insn->mnemonic);
        const char *op_end = memchr(insn->op_str, 0, sizeof insn->op_str);
        if (!mn_end || !op_end || !insn->size || insn->size > 15) {
            used = -1;
            break;
        }
        size_t mn = (size_t)(mn_end - insn->mnemonic);
        size_t op = (size_t)(op_end - insn->op_str);
        if (!mn || mn > 32 || op > 160) {
            used = -1;
            break;
        }

        uint8_t *row = out + used;
        row[0] = (uint8_t)insn->size;
        row[1] = (uint8_t)mn;
        row[2] = (uint8_t)op;
        memcpy(row + 3, insn->mnemonic, mn);
        memcpy(row + 3 + mn, insn->op_str, op);
        used += (int32_t)(3 + mn + op);
    }

    cs_free(insn, 1);
    cs_close(&handle);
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
