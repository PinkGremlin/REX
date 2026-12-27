typedef struct {
    int valid;
    int kind; /* 0 = compare lhs vs rhs, 1 = result expression, 2 = bitwise test */
    int fp;   /* scalar floating-point compare without integer casts */
    uint16_t lid, rid, resid;
    char lhs[256];
    char rhs[256];
} DCond;

static void dec_copy_buf(char *dst, size_t cap, const Buf *b)
{
    size_t n = b->len < cap - 1 ? b->len : cap - 1;
    if (n)
        memcpy(dst, b->data, n);
    dst[n] = 0;
}

static void dec_put_type(Buf *b, unsigned size)
{
    switch (size) {
    case 1: buf_lit(b, "u8"); break;
    case 2: buf_lit(b, "u16"); break;
    case 4: buf_lit(b, "u32"); break;
    case 8: buf_lit(b, "u64"); break;
    case 16: buf_lit(b, "u128"); break;
    default: buf_lit(b, "u8"); break;
    }
}

static void dec_put_imm(Buf *b, int64_t v)
{
    if (v < 0) {
        buf_ch(b, '-');
        buf_hex(b, (uint64_t)(-(v + 1)) + 1);
    } else {
        buf_hex(b, (uint64_t)v);
    }
}

static const RexDwarfType *dwarf_resolve_qual(uint64_t off)
{
    const RexDwarfType *t = dwarf_type_by_off(off);
    for (int depth = 0; t && depth < 12; ++depth) {
        if (t->has_origin) {
            const RexDwarfType *o = dwarf_type_by_off(t->origin_off);
            if (o && o != t) { t = o; continue; }
        }
        if ((t->tag == 0x16 || t->tag == 0x26 || t->tag == 0x35 || t->tag == 0x37)
            && t->has_type) {
            const RexDwarfType *nt = dwarf_type_by_off(t->type_off);
            if (nt && nt != t) { t = nt; continue; }
        }
        break;
    }
    return t;
}

static const RexDwarfType *dwarf_pointee_struct(uint64_t type_off)
{
    const RexDwarfType *t = dwarf_resolve_qual(type_off);
    if (t && t->tag == 0x0f && t->has_type)
        t = dwarf_resolve_qual(t->type_off);
    if (t && (t->tag == 0x13 || t->tag == 0x02 || t->tag == 0x17))
        return t;
    return NULL;
}

static const RexDwarfMember *dwarf_member_at(const RexDwarfType *st, uint64_t byte_off)
{
    if (!st)
        return NULL;
    for (size_t i = 0; i < st->nmembers; ++i) {
        const RexDwarfMember *m = &st->members[i];
        if (!m->is_enumerator && m->has_offset
            && (m->offset_bits >> 3) == byte_off)
            return m;
    }
    return NULL;
}

static int dwarf_type_is_array(uint64_t type_off)
{
    const RexDwarfType *t = dwarf_resolve_qual(type_off);
    return t && t->tag == 0x01;
}

static unsigned dwarf_type_width_bits(uint64_t type_off)
{
    const RexDwarfType *t = dwarf_resolve_qual(type_off);
    if (!t)
        return 0;
    if (t->tag == 0x0f)
        return 64; /* pointer */
    if (t->has_size && t->byte_size > 0 && t->byte_size <= 16)
        return (unsigned)t->byte_size * 8u;
    return 0;
}

static const RexDwarfType *dwarf_variable_at_addr(uint64_t addr)
{
    for (size_t i = 0; i < G.ndtypes; ++i) {
        const RexDwarfType *t = &G.dtypes[i];
        if (t->tag == 0x34 && t->has_loc_addr && t->loc_addr == addr) {
            const RexDwarfType *meta = dwarf_metadata_type(t);
            return meta && meta->has_name ? meta : t;
        }
    }
    return NULL;
}

static char dec_alias_buf[16][96];
static const char *dec_alias_name[16];
static char dec_xmm_alias_buf[16][96];
static const char *dec_xmm_alias_name[16];
static const RexDwarfType *dec_alias_struct[16];
static uint8_t dec_alias_width[16];
static char dec_ret_type[96];
#define DEC_GEN_MAX_FIELDS 8
typedef struct {
    uint32_t off;
    uint8_t size;
} DecGenField;

typedef struct {
    uint8_t valid;
    uint8_t nfields;
    char tname[48];
    DecGenField fields[DEC_GEN_MAX_FIELDS];
} DecGenStruct;

static DecGenStruct dec_gen_struct[16];
static uint32_t dec_gen_struct_used;

typedef struct {
    int64_t off;
    int64_t stack_offset;
    uint8_t size;
} DecLocal;
static DecLocal dec_locals[128];
static size_t dec_nlocals;

static int dec_local_compare(const void *a, const void *b)
{
    const DecLocal *la = a, *lb = b;
    return la->off < lb->off ? -1 : la->off > lb->off ? 1 : 0;
}

static void dec_local_add(int64_t off, uint8_t size, int64_t stack_offset)
{
    if (off < 0 || dec_nlocals >= 128)
        return;
    for (size_t i = 0; i < dec_nlocals; ++i) {
        if (dec_locals[i].off == off) {
            if (size > dec_locals[i].size)
                dec_locals[i].size = size;
            return;
        }
    }
    dec_locals[dec_nlocals++] = (DecLocal){
        .off = off, .stack_offset = stack_offset, .size = size
    };
}
static const char *const dec_canon_reg_names[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

static void dec_put_canon_reg(Buf *b, unsigned idx)
{
    if (idx < 16 && dec_alias_name[idx]) {
        buf_lit(b, dec_alias_name[idx]);
        return;
    }
    if (idx < 16)
        buf_lit(b, dec_canon_reg_names[idx]);
    else
        buf_lit(b, "reg");
}

static void dec_put_reg(Buf *b, unsigned reg)
{
    int ci = reg_canon_idx(reg);
    if (ci >= 0 && dec_alias_name[ci]) {
        buf_lit(b, dec_alias_name[ci]);
        return;
    }
    const char *name = cs_reg_name(G.cfg_handle, reg);
    if (name && *name)
        buf_lit(b, name);
    else
        buf_lit(b, "reg");
}

static void dec_put_mem_addr(Buf *b, const cs_x86_op *op, const cs_insn *insn)
{
    const cs_x86 *x = &insn->detail->x86;
    (void)x;
    int segmented = 0;
    if (op->mem.segment != X86_REG_INVALID) {
        dec_put_reg(b, op->mem.segment);
        buf_ch(b, ':');
        segmented = 1;
    }
    if (op->mem.base == X86_REG_RIP) {
        uint64_t addr = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
        dec_put_imm(b, (int64_t)addr);
        return;
    }
    if (segmented && op->mem.base == X86_REG_INVALID
        && op->mem.index == X86_REG_INVALID) {
        dec_put_imm(b, (int64_t)op->mem.disp);
        return;
    }
    if (op->mem.base != X86_REG_INVALID && op->mem.index == X86_REG_INVALID
        && op->mem.disp != 0) {
        int base_idx = reg_canon_idx(op->mem.base);
        int ok = (base_idx == 6 && op->mem.disp < 0)
              || (base_idx == 7 && op->mem.disp > -0x20001 && op->mem.disp < 0x20001);
        int64_t off = op->mem.disp < 0 ? -op->mem.disp : op->mem.disp;
        if (ok) {
            for (size_t i = 0; i < dec_nlocals; ++i) {
                if (dec_locals[i].off == off) {
                    buf_lit(b, "local_");
                    buf_dec(b, (uint64_t)off);
                    return;
                }
            }
        }
    }
    int wrote = 0;
    if (op->mem.base != X86_REG_INVALID) {
        dec_put_reg(b, op->mem.base);
        wrote = 1;
    }
    if (op->mem.index != X86_REG_INVALID) {
        if (wrote) buf_lit(b, " + ");
        dec_put_reg(b, op->mem.index);
        if (op->mem.scale > 1) {
            buf_lit(b, " * ");
            buf_dec(b, (uint64_t)op->mem.scale);
        }
        wrote = 1;
    }
    if (op->mem.disp != 0 || !wrote) {
        if (wrote) {
            if (op->mem.disp < 0) {
                buf_lit(b, " - ");
                buf_hex(b, (uint64_t)(-(op->mem.disp + 1)) + 1);
            } else {
                buf_lit(b, " + ");
                buf_hex(b, (uint64_t)op->mem.disp);
            }
        } else {
            dec_put_imm(b, (int64_t)op->mem.disp);
        }
    }
}

static int dec_mem_abs_addr(const cs_x86_op *op, const cs_insn *insn, uint64_t *out)
{
    if (op->type != X86_OP_MEM)
        return 0;
    if (op->mem.base == X86_REG_RIP) {
        *out = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
        return 1;
    }
    if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID) {
        *out = (uint64_t)op->mem.disp;
        return 1;
    }
    return 0;
}

static int dec_string_section(const RexSec *s)
{
    if (!s || !s->name || !s->name_len || s->type == 8 || (s->flags & 4))
        return 0;
    if (memmem(s->name, s->name_len, "rodata", 6)
        || memmem(s->name, s->name_len, "cstring", 7)
        || memmem(s->name, s->name_len, "rdata", 5)
        || memmem(s->name, s->name_len, "__const", 7))
        return 1;
    return 0;
}

static int dec_string_bytes_at_va(uint64_t va, uint64_t *off_out,
                                  uint64_t *avail_out)
{
    if (!va || is_exec_va(va))
        return 0;
    load_sections();
    if (G.secs && G.shnum) {
        const RexSec *hit = NULL;
        for (size_t i = 0; i < G.shnum; ++i) {
            const RexSec *sec = &G.secs[i];
            if (!(sec->flags & 2) || !sec->size)
                continue;
            if (va >= sec->addr && va - sec->addr < sec->size) {
                hit = sec;
                break;
            }
        }
        if (!hit || !dec_string_section(hit))
            return 0;
    }
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 4)
        return 0;
    if (off_out) *off_out = off;
    if (avail_out) *avail_out = avail;
    return 1;
}

static void dec_utf8_put(Buf *b, uint32_t u)
{
    if (u < 0x80) {
        buf_ch(b, (char)u);
    } else if (u < 0x800) {
        buf_ch(b, (char)(0xc0 | (u >> 6)));
        buf_ch(b, (char)(0x80 | (u & 0x3f)));
    } else {
        buf_ch(b, (char)(0xe0 | (u >> 12)));
        buf_ch(b, (char)(0x80 | ((u >> 6) & 0x3f)));
        buf_ch(b, (char)(0x80 | (u & 0x3f)));
    }
}

/* Reconstruct a complete UTF-16LE string. Requiring at least two printable
   units and a NUL terminator avoids mistaking isolated zero-padded single
   bytes for wide strings. */
static int dec_wide_string_at_va(uint64_t va, char *out, size_t cap,
                                 size_t *len_out)
{
    uint64_t off = 0, avail = 0;
    if (cap < 3 || (va & 1) || !dec_string_bytes_at_va(va, &off, &avail))
        return 0;
    size_t limit = avail < 1024 ? (size_t)avail : 1024;
    size_t units = 0, n = 0;
    int nul = 0;
    for (size_t i = 0; i + 1 < limit; i += 2) {
        uint32_t u = (uint32_t)rex_rd16(G.map + off + i);
        if (u == 0) { nul = 1; break; }
        uint8_t lo = (uint8_t)(u & 0xff), hi = (uint8_t)(u >> 8);
        if (lo >= 0x20 && lo < 0x7f && hi >= 0x20 && hi < 0x7f)
            return 0; /* packed ASCII bytes, not UTF-16LE */
        if (u == '\n' || u == '\r' || u == '\t') {
            /* keep controls */
        } else if (u < 0x20 || u == 0x7f || u >= 0xd800) {
            return 0;
        }
        if (u < 0x80) {
            if (n + 1 >= cap) return 0;
            out[n++] = (char)u;
        } else {
            char tmp[6];
            Buf tb = { .data = (uint8_t *)tmp, .cap = sizeof tmp };
            dec_utf8_put(&tb, u);
            if (n + tb.len >= cap) return 0;
            memcpy(out + n, tmp, tb.len);
            n += tb.len;
        }
        units++;
    }
    if (!nul || units < 2 || n == 0)
        return 0;
    out[n] = 0;
    if (len_out) *len_out = n;
    return 1;
}

static int dec_string_at_va(uint64_t va, char *out, size_t cap, size_t *len_out)
{
    uint64_t off = 0, avail = 0;
    if (cap < 2 || !dec_string_bytes_at_va(va, &off, &avail))
        return 0;
    size_t limit = avail < 1024 ? (size_t)avail : 1024;
    size_t total = 0;
    int nul = 0;
    for (; total < limit; ++total) {
        uint8_t c = G.map[off + total];
        if (c == 0) { nul = 1; break; }
        if (!((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t'))
            return 0;
    }
    if (!nul || total < 1)
        return 0;
    size_t n = total < cap - 1 ? total : cap - 1;
    if (n)
        memcpy(out, G.map + off, n);
    out[n] = 0;
    if (len_out) *len_out = n;
    return 1;
}

/* Prefer a complete wide string when the bytes decode as UTF-16LE; otherwise
   fall back to the narrow C string path. */
static int dec_string_ex_at_va(uint64_t va, char *out, size_t cap,
                               size_t *len_out, int *wide_out)
{
    if (dec_wide_string_at_va(va, out, cap, len_out)) {
        if (wide_out) *wide_out = 1;
        return 1;
    }
    if (wide_out) *wide_out = 0;
    return dec_string_at_va(va, out, cap, len_out);
}

/* Whether va names bytes of an allocated non-executable section (or other
   mapped data). Used to name fixed-address globals without mistaking code or
   low integer constants for objects. */
static int dec_data_va(uint64_t va)
{
    if (!va || is_exec_va(va))
        return 0;
    load_sections();
    if (!G.secs)
        return 0;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (!(s->flags & 2) || (s->flags & 4) || !(s->flags & 1) || !s->size)
            continue;
        if (va >= s->addr && va - s->addr < s->size)
            return 1;
    }
    return 0;
}

static uint64_t dec_op_candidate(const cs_x86_op *op, const cs_insn *insn)
{
    if (op->type == X86_OP_IMM) {
        uint64_t v = (uint64_t)op->imm;
        return v > 0xffff ? v : 0;
    }
    if (op->type == X86_OP_MEM) {
        if (op->mem.base == X86_REG_RIP)
            return (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
        if (op->mem.base == X86_REG_INVALID && op->mem.index == X86_REG_INVALID
            && op->mem.disp > 0xffff)
            return (uint64_t)op->mem.disp;
    }
    return 0;
}

static int dec_imm_ascii(uint64_t v, char *out, size_t cap, size_t *len_out)
{
    char tmp[8];
    size_t n = 0;
    for (int i = 0; i < 8; ++i) {
        uint8_t b = (uint8_t)(v >> (i * 8));
        if (b == 0)
            break;
        if (b < 32 || b > 126)
            return 0;
        tmp[n++] = (char)b;
    }
    if (n < 4 || n >= cap)
        return 0;
    for (size_t i = 0; i < n; ++i)
        out[i] = tmp[i];
    out[n] = 0;
    if (len_out) *len_out = n;
    return 1;
}

static void dec_append_quoted(Buf *line, const char *s, size_t len)
{
    buf_lit(line, " /* \"");
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        if (c == '"' || c == '\\')
            buf_ch(line, '\\');
        buf_ch(line, c);
    }
    if (len == 95)
        buf_lit(line, "...");
    buf_lit(line, "\" */");
}

static void dec_annotate_cond(Buf *line, const DCond *c)
{
    if (!c->valid)
        return;
    const char *parts[2] = { c->rhs, c->lhs };
    for (int pi = 0; pi < 2; ++pi) {
        const char *p = parts[pi];
        while (p && *p) {
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && p[2]) {
                uint64_t v = 0;
                int digits = 0;
                p += 2;
                while (*p) {
                    int d = -1;
                    if (*p >= '0' && *p <= '9') d = *p - '0';
                    else if (*p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
                    else if (*p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
                    if (d < 0) break;
                    if (digits < 16) v = (v << 4) | (uint64_t)d;
                    digits++;
                    p++;
                }
                if (digits >= 4 && digits <= 16) {
                    char tmp[16];
                    size_t len = 0;
                    if (dec_imm_ascii(v, tmp, sizeof tmp, &len)) {
                        dec_append_quoted(line, tmp, len);
                        return;
                    }
                }
                continue;
            }
            p++;
        }
    }
}

static void dec_annotate_strings(Buf *line, const cs_insn *ci)
{
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    for (uint8_t oi = 0; oi < x->op_count; ++oi) {
        uint64_t cand = dec_op_candidate(&x->operands[oi], ci);
        char tmp[128];
        size_t len = 0;
        int wide = 0;
        if (cand && dec_string_ex_at_va(cand, tmp, sizeof tmp, &len, &wide)) {
            if (wide) {
                buf_lit(line, " /* L\"");
                for (size_t k = 0; k < len; ++k) {
                    char c = tmp[k];
                    if (c == '"' || c == '\\') buf_ch(line, '\\');
                    buf_ch(line, c);
                }
                buf_lit(line, "\" */");
            } else {
                dec_append_quoted(line, tmp, len);
            }
            return;
        }
    }
    for (uint8_t oi = 0; oi < x->op_count; ++oi) {
        const cs_x86_op *op = &x->operands[oi];
        if (op->type != X86_OP_IMM)
            continue;
        char tmp[16];
        size_t len = 0;
        if (dec_imm_ascii((uint64_t)op->imm, tmp, sizeof tmp, &len)) {
            dec_append_quoted(line, tmp, len);
            return;
        }
    }
}

static void dec_render_op(Buf *b, const cs_x86_op *op, const cs_insn *insn, int address_only)
{
    if (op->type == X86_OP_REG) {
        dec_put_reg(b, op->reg);
    } else if (op->type == X86_OP_IMM) {
        dec_put_imm(b, op->imm);
    } else if (op->type == X86_OP_MEM) {
        if (G.dwarf_loaded && G.dwarf_valid) {
            uint64_t abs_addr = 0;
            if (dec_mem_abs_addr(op, insn, &abs_addr)) {
                const RexDwarfType *gv = dwarf_variable_at_addr(abs_addr);
                if (gv && gv->has_name) {
                    if (address_only) buf_ch(b, '&');
                    buf_put(b, gv->name, gv->name_len);
                    return;
                }
            }
            if (op->mem.base != X86_REG_INVALID && op->mem.index == X86_REG_INVALID
                && op->mem.disp >= 0) {
                int bi = reg_canon_idx(op->mem.base);
                const RexDwarfType *st = bi >= 0 ? dec_alias_struct[bi] : NULL;
                const RexDwarfMember *m = st ? dwarf_member_at(st, (uint64_t)op->mem.disp) : NULL;
                if (m && m->name_len) {
                    if (address_only) buf_ch(b, '&');
                    dec_put_reg(b, op->mem.base);
                    buf_lit(b, "->");
                    buf_put(b, m->name, m->name_len);
                    if (m->has_type && dwarf_type_is_array(m->type_off))
                        buf_lit(b, "[0]");
                    return;
                }
            }
        }
        if (address_only) {
            dec_put_mem_addr(b, op, insn);
        } else {
            buf_lit(b, "*(");
            Buf ty = {0};
            dec_put_type(&ty, op->size);
            buf_put(b, ty.data, ty.len);
            free(ty.data);
            buf_lit(b, "*)(");
            dec_put_mem_addr(b, op, insn);
            buf_ch(b, ')');
        }
    } else {
        buf_ch(b, '?');
    }
}

static void dec_cond_operand(Buf *b, const char *s)
{
    const char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    size_t plen = strlen(p);
    while (plen && (p[plen - 1] == ' ' || p[plen - 1] == '\t'))
        plen--;
    while (plen >= 2 && p[0] == '(' && p[plen - 1] == ')') {
        int depth = 0, match = -1;
        for (size_t i = 0; i < plen; ++i) {
            if (p[i] == '(') depth++;
            else if (p[i] == ')' && --depth == 0) { match = (int)i; break; }
        }
        if (match != (int)plen - 1)
            break;
        p++;
        plen -= 2;
        while (plen && (p[0] == ' ' || p[0] == '\t')) { p++; plen--; }
        while (plen && (p[plen - 1] == ' ' || p[plen - 1] == '\t')) plen--;
    }
    int depth = 0, wrap = 0;
    int prev_operand = 0;
    for (const char *q = p; *q && (size_t)(q - p) < plen; ++q) {
        char c = *q;
        if (c == '"' || c == '\'') {
            char quote = c;
            for (++q; *q; ++q) {
                if (*q == '\\' && q[1]) { q++; continue; }
                if (*q == quote) break;
            }
            prev_operand = 1;
            continue;
        }
        if (c == '/' && q[1] == '*') {
            for (q += 2; q[1] && !(q[0] == '*' && q[1] == '/'); ++q)
                ;
            if (q[1]) q++;
            continue;
        }
        if (c == '(' || c == '[') { depth++; prev_operand = 0; continue; }
        if (c == ')' || c == ']') { if (depth > 0) depth--; prev_operand = 1; continue; }
        if (depth > 0 || c == ' ' || c == '\t')
            continue;
        if (c == '-' && q[1] == '>') { q++; prev_operand = 1; continue; }
        if (c == '?' || c == '+' || c == '-' || c == '*' || c == '/'
            || c == '%' || c == '&' || c == '|' || c == '^'
            || c == '<' || c == '>' || c == '=') {
            if (prev_operand)
                wrap = 1;
            continue;
        }
        prev_operand = 1;
    }
    if (wrap)
        buf_ch(b, '(');
    buf_put(b, p, plen);
    if (wrap)
        buf_ch(b, ')');
}

static int dec_build_cond(const DCond *c, const char *mn, Buf *b)
{
    if (!c->valid) {
        buf_lit(b, "flags_");
        buf_lit(b, mn);
        buf_lit(b, "()");
        return 0;
    }
    int eq = 0, ne = 0, slt = 0, sle = 0, sgt = 0, sge = 0;
    int ult = 0, ule = 0, ugt = 0, uge = 0, sign = 0, nosign = 0;
    if (!strcmp(mn, "je") || !strcmp(mn, "jz")) eq = 1;
    else if (!strcmp(mn, "jne") || !strcmp(mn, "jnz")) ne = 1;
    else if (!strcmp(mn, "jl") || !strcmp(mn, "jnge")) slt = 1;
    else if (!strcmp(mn, "jle") || !strcmp(mn, "jng")) sle = 1;
    else if (!strcmp(mn, "jg") || !strcmp(mn, "jnle")) sgt = 1;
    else if (!strcmp(mn, "jge") || !strcmp(mn, "jnl")) sge = 1;
    else if (!strcmp(mn, "jb") || !strcmp(mn, "jnae") || !strcmp(mn, "jc")) ult = 1;
    else if (!strcmp(mn, "jbe") || !strcmp(mn, "jna")) ule = 1;
    else if (!strcmp(mn, "ja") || !strcmp(mn, "jnbe")) ugt = 1;
    else if (!strcmp(mn, "jae") || !strcmp(mn, "jnb") || !strcmp(mn, "jnc")) uge = 1;
    else if (!strcmp(mn, "js")) sign = 1;
    else if (!strcmp(mn, "jns")) nosign = 1;
    else {
        buf_lit(b, "flags_");
        buf_lit(b, mn);
        buf_lit(b, "()");
        return 0;
    }
    if (c->kind == 0) {
        const char *l = c->lhs;
        const char *r = c->rhs;
        if (c->fp) {
            const char *op = eq ? "==" : ne ? "!=" : slt ? "<" : sle ? "<="
                             : sgt ? ">" : sge ? ">=" : ult ? "<" : ule ? "<="
                             : ugt ? ">" : uge ? ">=" : NULL;
            if (!op) {
                buf_lit(b, "flags_");
                buf_lit(b, mn);
                buf_lit(b, "()");
                return 0;
            }
            buf_ch(b, '(');
            buf_lit(b, l);
            buf_lit(b, ") ");
            buf_lit(b, op);
            buf_lit(b, " (");
            buf_lit(b, r);
            buf_ch(b, ')');
            return 1;
        }
        if (eq) {
            dec_cond_operand(b, l); buf_lit(b, " == "); dec_cond_operand(b, r);
        } else if (ne) {
            dec_cond_operand(b, l); buf_lit(b, " != "); dec_cond_operand(b, r);
        } else if (slt) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sle) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") <= (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sgt) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") > (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sge) {
            buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= (i64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ult) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") < (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ule) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") <= (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ugt) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") > (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (uge) {
            buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") >= (u64)("); buf_lit(b, r); buf_ch(b, ')');
        } else if (sign) {
            buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") - ("); buf_lit(b, r); buf_lit(b, ")) < 0");
        } else if (nosign) {
            buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") - ("); buf_lit(b, r); buf_lit(b, ")) >= 0");
        }
        return 1;
    }
    /* Result/test expressions: lhs holds the expression for result or lhs&rhs. */
    const char *l = c->lhs;
    const char *r = c->rhs;
    if (c->kind == 2) {
        if (eq) { buf_lit(b, "(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) == 0"); return 1; }
        if (ne) { buf_lit(b, "(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) != 0"); return 1; }
        if (sign) { buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) < 0"); return 1; }
        if (nosign) { buf_lit(b, "(i64)(("); buf_lit(b, l); buf_lit(b, ") & ("); buf_lit(b, r); buf_lit(b, ")) >= 0"); return 1; }
    } else {
        if (eq) { dec_cond_operand(b, l); buf_lit(b, " == 0"); return 1; }
        if (ne) { dec_cond_operand(b, l); buf_lit(b, " != 0"); return 1; }
        if (sign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (nosign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
        if (slt) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (sle) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") <= 0"); return 1; }
        if (sgt) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") > 0"); return 1; }
        if (sge) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
        if (ult) { buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (ule) { buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") <= 0"); return 1; }
        if (ugt) { buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") > 0"); return 1; }
        if (uge) { buf_lit(b, "(u64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
    }
    buf_lit(b, "flags_");
    buf_lit(b, mn);
    buf_lit(b, "()");
    return 0;
}

/* The compare state needs both operands kept separately; unlike the old
   single-string helper above, this mirrors the lightweight text state in a
   form that is easy to audit. */

static size_t dec_page_start;

/* Structured decompiler line buffer. Blocks are rendered once into an
   in-memory list, structured into if/else/loop/switch constructs, then
   labels are pruned and only the requested line page is serialized. */
typedef struct {
    uint64_t va;
    uint16_t indent;
    uint8_t is_label;
    uint8_t synthetic;
    uint8_t is_goto;
    uint64_t target_va;
    char *text;
} SDecLine;
static SDecLine *s_lines;
static size_t s_nlines, s_caplines;
static int s_indent;
static int s_oom;
static const uint8_t *g_dec_ret_shared;
static int g_dec_ret_shared_n;

static void sline_push_ex(uint64_t va, const char *text, size_t len, int is_label,
                         uint64_t target_va, int synthetic)
{
    if (s_oom)
        return;
    if (s_nlines == s_caplines) {
        size_t nc = s_caplines ? s_caplines * 2 : 256;
        SDecLine *next = realloc(s_lines, nc * sizeof *next);
        if (!next) { s_oom = 1; return; }
        s_lines = next;
        s_caplines = nc;
    }
    char *copy = malloc(len + 1);
    if (!copy) { s_oom = 1; return; }
    if (len)
        memcpy(copy, text, len);
    copy[len] = 0;
    s_lines[s_nlines++] = (SDecLine){
        .va = va,
        .indent = (uint16_t)(s_indent < 0 ? 0 : s_indent),
        .is_label = (uint8_t)(is_label != 0),
        .synthetic = (uint8_t)(synthetic != 0),
        .target_va = target_va,
        .text = copy,
    };
}

static void sline_push(uint64_t va, const char *text, size_t len, int is_label,
                       uint64_t target_va)
{
    sline_push_ex(va, text, len, is_label, target_va, 0);
}

static void sline_free_all(void)
{
    for (size_t i = 0; i < s_nlines; ++i)
        free(s_lines[i].text);
    free(s_lines);
    s_lines = NULL;
    s_nlines = 0;
    s_caplines = 0;
    s_indent = 0;
    s_oom = 0;
}

static int dec_emit_stmt(Buf *out, uint64_t va, const Buf *text,
                         int *first_line, size_t *nlines, size_t max_lines)
{
    (void)out; (void)first_line; (void)nlines; (void)max_lines;
    sline_push(va, (const char *)text->data, text->len, 0, 0);
    return 1;
}

static void dec_label(Buf *b, uint64_t va)
{
    buf_lit(b, "L_");
    char tmp[24];
    int n = 0;
    uint64_t v = va;
    do {
        tmp[n++] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v);
    while (n > 0)
        buf_ch(b, tmp[--n]);
    buf_ch(b, ':');
}

static int rblock_compare(const void *a, const void *b)
{
    const RBlock *ra = a, *rb = b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    return 0;
}

static int cfg_has_block(const CFG *cfg, uint64_t va)
{
    for (size_t i = 0; i < cfg->nblocks; ++i)
        if (cfg->blocks[i].start == va)
            return 1;
    return 0;
}

/* Deterministic naming policy layer for decompiler identifiers.
   Priority: symbol annotation/DWARF name, readable or demangled symbol,
   prototype parameter name, typed pseudo-name, then a stable vN slot. */
enum { DEC_PSEUDO_PROMOTED = 0, DEC_PSEUDO_RAW = 1, DEC_PSEUDO_KINDS = 2 };
static int dec_pseudo_reg_slot[DEC_PSEUDO_KINDS][16];
static int dec_pseudo_reg_count;
static uint8_t dec_pseudo_slot_used[32];

static void dec_naming_reset(void)
{
    for (int k = 0; k < DEC_PSEUDO_KINDS; ++k)
        for (int i = 0; i < 16; ++i)
            dec_pseudo_reg_slot[k][i] = -1;
    for (int i = 0; i < 32; ++i)
        dec_pseudo_slot_used[i] = 0;
    dec_pseudo_reg_count = 0;
}

static void dec_put_pseudo_reg_kind(Buf *b, int canon, int kind)
{
    if (canon < 0 || canon >= 16 || kind < 0 || kind >= DEC_PSEUDO_KINDS) {
        buf_lit(b, "v0");
        return;
    }
    int slot = dec_pseudo_reg_slot[kind][canon];
    if (slot < 0) {
        slot = dec_pseudo_reg_count < 32 ? dec_pseudo_reg_count++ : 31;
        dec_pseudo_reg_slot[kind][canon] = slot;
    }
    dec_pseudo_slot_used[slot] = 1;
    buf_ch(b, 'v');
    buf_dec(b, (uint64_t)slot);
}

static void dec_put_pseudo_reg(Buf *b, int canon)
{
    dec_put_pseudo_reg_kind(b, canon, DEC_PSEUDO_RAW);
}

static int dec_name_looks_mangled(const uint8_t *nm, size_t nl)
{
    if (!nm || !nl)
        return 0;
    if (nm[0] == '?')
        return 1;
    if (nl >= 2 && nm[0] == '_' && (nm[1] == 'Z' || nm[1] == 'R'))
        return 1;
    if (nl >= 3 && nm[0] == '_' && nm[1] == '_' && nm[2] == 'R')
        return 1;
    return 0;
}

/* Emit a stable C identifier for a target symbol. Mangled names are
   demangled into a deterministic identifier when possible; otherwise the
   original symbol text is preserved. */
static void dec_emit_ident_name(Buf *b, const uint8_t *nm, size_t nl)
{
    if (!nm || !nl) {
        buf_lit(b, "sub_unknown");
        return;
    }
    if (dec_name_looks_mangled(nm, nl)) {
        Buf dm = {0};
        if (demangle_symbol(nm, nl, &dm) && dm.len) {
            char out[200];
            size_t n = 0;
            int last_us = 0;
            for (size_t i = 0; i < dm.len && n + 2 < sizeof out; ++i) {
                unsigned char c = dm.data[i];
                if (c == '(')
                    break;
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')) {
                    out[n++] = (char)c;
                    last_us = 0;
                } else if (c == ':' || c == '<' || c == '>' || c == ','
                           || c == ' ' || c == '&' || c == '*' || c == '~'
                           || c == '$' || c == '.') {
                    if (!last_us && n > 0) {
                        out[n++] = '_';
                        last_us = 1;
                    }
                } else if (c == '_') {
                    out[n++] = '_';
                    last_us = 1;
                }
            }
            while (n > 0 && out[n - 1] == '_')
                n--;
            if (n > 0) {
                if (out[0] >= '0' && out[0] <= '9') {
                    memmove(out + 1, out, n);
                    out[0] = '_';
                    n++;
                }
                out[n] = 0;
                buf_put(b, (const uint8_t *)out, n);
                free(dm.data);
                return;
            }
        }
        free(dm.data);
    }
    buf_put(b, nm, nl);
}

static void dec_put_name(Buf *b, uint64_t target)
{
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (find_name_for_target(target, &nm, &nl) && nl > 0) {
        dec_emit_ident_name(b, nm, nl);
        return;
    }
    char ann[128];
    if (note_c_name_for_va(target, ann, sizeof ann) && ann[0]) {
        buf_lit(b, ann);
        return;
    }
    buf_lit(b, "sub_");
    static const char hx[] = "0123456789abcdef";
    char tmp[20];
    int n = 0;
    uint64_t v = target;
    do { tmp[n++] = hx[v & 15]; v >>= 4; } while (v);
    while (n > 0) buf_ch(b, tmp[--n]);
}

typedef struct {
    int has_cond;
    int has_switch;
    int switch_jt;
    uint16_t switch_expr;
    uint64_t branch_va;
    uint64_t branch_target_va;
    int branch_direct;
    Buf cond;
    Buf cond_neg;
} DecBlockRender;

static const char *dec_invert_jcc(const char *mn)
{
    if (!strcmp(mn, "je")) return "jne";
    if (!strcmp(mn, "jz")) return "jnz";
    if (!strcmp(mn, "jne")) return "je";
    if (!strcmp(mn, "jnz")) return "jz";
    if (!strcmp(mn, "jl") || !strcmp(mn, "jnge")) return "jge";
    if (!strcmp(mn, "jge") || !strcmp(mn, "jnl")) return "jl";
    if (!strcmp(mn, "jle") || !strcmp(mn, "jng")) return "jg";
    if (!strcmp(mn, "jg") || !strcmp(mn, "jnle")) return "jle";
    if (!strcmp(mn, "jb") || !strcmp(mn, "jnae") || !strcmp(mn, "jc")) return "jae";
    if (!strcmp(mn, "jae") || !strcmp(mn, "jnb") || !strcmp(mn, "jnc")) return "jb";
    if (!strcmp(mn, "jbe") || !strcmp(mn, "jna")) return "ja";
    if (!strcmp(mn, "ja") || !strcmp(mn, "jnbe")) return "jbe";
    if (!strcmp(mn, "js")) return "jns";
    if (!strcmp(mn, "jns")) return "js";
    if (!strcmp(mn, "jo")) return "jno";
    if (!strcmp(mn, "jno")) return "jo";
    if (!strcmp(mn, "jp") || !strcmp(mn, "jpe")) return "jnp";
    if (!strcmp(mn, "jnp") || !strcmp(mn, "jpo")) return "jp";
    return NULL;
}

/* Bounded expression/value recovery for the decompiler.  Each function gets
   a small deduplicated expression arena (lazily backed pages), one compact
   state per CFG block, and a single backward liveness pass used to decide
   whether call results need a temporary binding.  All work is bounded by the
   existing CFG instruction/block limits. */

#define DEC_POOL_MAX 8192
#define DEC_HASH_CAP 16384
#define DEC_MAX_LOCALS 128
#define DEC_MAX_CALL_ARGS 16
#define DEC_UNKNOWN 0xffffu

enum {
    DEX_NONE = 0,
    DEX_IMM,
    DEX_REG,
    DEX_PREG,
    DEX_ARG,
    DEX_LOCAL,
    DEX_LOAD,
    DEX_LEA,
    DEX_BIN,
    DEX_UN,
    DEX_CAST,
    DEX_CALL,
    DEX_TEMP,
    DEX_STR,
    DEX_CANARY,
    DEX_JOIN,
    DEX_FREG,
    DEX_FLOAD,
    DEX_FCAST,
};

enum {
    DOP_ADD = 1,
    DOP_SUB,
    DOP_MUL,
    DOP_DIV,
    DOP_MOD,
    DOP_AND,
    DOP_OR,
    DOP_XOR,
    DOP_SHL,
    DOP_SHR,
    DOP_SAR,
    DOP_ROL,
    DOP_ROR,
};

enum {
    DOP_NEG = 1,
    DOP_NOT,
};

enum {
    DOP_CAST_TRUNC = 1,
    DOP_CAST_ZEXT,
    DOP_CAST_SEXT,
};

typedef struct {
    uint16_t a, b;
    uint16_t args[DEC_MAX_CALL_ARGS];
    uint8_t kind, op, width, flags;
    uint8_t nargs, arg_reg, reg, scale;
    int16_t slot;
    int64_t imm;
    const char *text;
    size_t text_len;
} DecNode;

typedef struct {
    uint16_t reg[16];
    uint16_t xmm[16];
    uint16_t slot[DEC_MAX_LOCALS];
    uint16_t arg_written;
} DecState;

#define DEC_MAX_JOINS 64
#define DEC_MAX_GLOBALS 64
#define DEC_MAX_FUNCS 16
#define DEC_MAX_PROTOS 16

typedef struct {
    uint64_t addr;
    uint8_t width;   /* bytes; 0 until a load fixes it */
    uint8_t has_load;
    uint8_t valid;
} DecGlobal;

typedef struct {
    uint64_t addr;
    uint8_t width;   /* bytes; 0 = pointer target unknown */
} DecFuncPtr;

typedef struct {
    uint64_t addr;
    uint8_t nargs;
    uint8_t kind;   /* 1 = tail alias, 2 = direct local call */
    uint8_t ret;
} DecFuncProto;

typedef struct {
    uint16_t block, pred[2], value[2], node;
    uint8_t reg, branch_pred;
} DecJoin;

#define DEC_MAX_PARTIAL 24
typedef struct {
    uint64_t at;
    char reason[32];
    char detail[120];
} DecPartial;

#define DEC_MAX_VERIFY 16
typedef struct {
    const char *kind;
    uint64_t at;
    char detail[96];
} DecVerifyFail;

typedef struct {
    DecVerifyFail items[DEC_MAX_VERIFY];
    size_t n;
} DecVerify;

typedef struct {
    const CFG *cfg;
    DecNode *nodes;
    uint16_t *ht;
    uint16_t nnodes;
    DecState *entry;
    uint8_t *has;
    uint8_t *call_live;
    uint16_t *live_in;
    uint8_t *abi_clear;
    uint8_t *ret_void;
    int void_return;
    uint16_t promoted;
    uint16_t preg[16];
    uint16_t preg_init[16];
    char preg_name[16][16];
    uint8_t reg_alias_for[16];
    char reg_alias_name[16][16];
    uint8_t reg_alias_width[16];
    uint16_t vname_next;
    uint16_t def_mask;
    DecJoin joins[DEC_MAX_JOINS];
    uint16_t njoins;
    uint8_t local_escaped[DEC_MAX_LOCALS];
    uint8_t local_materialized[DEC_MAX_LOCALS];
    uint8_t local_writes[DEC_MAX_LOCALS];
    uint8_t local_used[DEC_MAX_LOCALS];
    DecGlobal globals[DEC_MAX_GLOBALS];
    size_t nglobals;
    DecFuncPtr func_ptrs[DEC_MAX_FUNCS];
    size_t nfunc_ptrs;
    DecFuncProto protos[DEC_MAX_PROTOS];
    size_t nprotos;
    uint64_t arity_addr[16];
    int8_t arity_val[16];
    uint8_t arity_n;
    uint64_t func_addr;
    uint8_t ret_width;
    int ret_fp;
    int failed;
    uint32_t n_calls;
    uint32_t abi_assumed_calls;
    uint32_t heuristic_arity_calls;
    uint32_t unresolved_calls;
    uint32_t live_unknown_values;
    uint32_t unstructured_edges;
    uint32_t observed_evidence;
    DecPartial partials[DEC_MAX_PARTIAL];
    size_t npartials;
} DecCtx;

static void arch_render_block(const CFG *cfg, const RBlock *block,
                              DecBlockRender *br, DecCtx *cx);
static void dec_branch_return_line(DecCtx *cx, int bi, int target_bi, Buf *out);
static void arch_prepend_decls(DecCtx *cx);
static int emit_arch_decompile_query(Buf *out, uint64_t va,
                                     uint64_t line_start, uint64_t line_limit);

static DecCtx *g_dec_ctx;
static uint8_t dec_xmm_used[16];
static uint8_t dec_xmm_param_mask;
static uint8_t dec_xmm_param_width[16];
static int dec_arg_regs[6] = { 5, 4, 3, 2, 8, 9 };
static int dec_arg_count = 6;
static uint16_t dec_signature_param_mask;
static void dec_abi_init(void)
{
    if (G.image_format == IMAGE_FMT_PE) {
        dec_arg_regs[0] = 2;  /* rcx */
        dec_arg_regs[1] = 3;  /* rdx */
        dec_arg_regs[2] = 8;  /* r8  */
        dec_arg_regs[3] = 9;  /* r9  */
        dec_arg_regs[4] = 0;
        dec_arg_regs[5] = 0;
        dec_arg_count = 4;
    } else {
        dec_arg_regs[0] = 5;  /* rdi */
        dec_arg_regs[1] = 4;  /* rsi */
        dec_arg_regs[2] = 3;  /* rdx */
        dec_arg_regs[3] = 2;  /* rcx */
        dec_arg_regs[4] = 8;  /* r8  */
        dec_arg_regs[5] = 9;  /* r9  */
        dec_arg_count = 6;
    }
}

static int dec_block_index(const CFG *cfg, uint64_t va);
static void dec_call_emit(DecCtx *cx, Buf *out, const DecNode *n, int depth);

static const DecGlobal *dec_global_find(const DecCtx *cx, uint64_t addr)
{
    if (!cx)
        return NULL;
    for (size_t i = 0; i < cx->nglobals; ++i)
        if (cx->globals[i].addr == addr && cx->globals[i].valid)
            return &cx->globals[i];
    return NULL;
}

static void dec_note_func_proto(DecCtx *cx, uint64_t addr, unsigned nargs)
{
    if (!cx || !addr || cx->nprotos >= DEC_MAX_PROTOS)
        return;
    for (size_t i = 0; i < cx->nprotos; ++i)
        if (cx->protos[i].addr == addr)
            return;
    cx->protos[cx->nprotos++] = (DecFuncProto){
        .addr = addr, .nargs = (uint8_t)(nargs > 6 ? 6 : nargs),
        .kind = 1
    };
}

static void dec_note_direct_proto(DecCtx *cx, uint64_t addr, unsigned nargs,
                                  uint8_t ret)
{
    if (!cx || !addr)
        return;
    for (size_t i = 0; i < cx->nprotos; ++i)
        if (cx->protos[i].addr == addr) {
            if (cx->protos[i].kind == 1)
                return; /* tail alias already declares this target */
            if (nargs > cx->protos[i].nargs)
                cx->protos[i].nargs = (uint8_t)(nargs > 6 ? 6 : nargs);
            return;
        }
    if (cx->nprotos >= DEC_MAX_PROTOS)
        return;
    cx->protos[cx->nprotos++] = (DecFuncProto){
        .addr = addr, .nargs = (uint8_t)(nargs > 6 ? 6 : nargs),
        .kind = 2, .ret = ret
    };
}

static void dec_note_func_ptr(DecCtx *cx, uint64_t addr, unsigned width)
{
    if (!cx || !addr || cx->nfunc_ptrs >= DEC_MAX_FUNCS)
        return;
    for (size_t i = 0; i < cx->nfunc_ptrs; ++i)
        if (cx->func_ptrs[i].addr == addr) {
            if (!width)
                return;
            if (!cx->func_ptrs[i].width || width < cx->func_ptrs[i].width)
                cx->func_ptrs[i].width = (uint8_t)(width / 8u);
            return;
        }
    cx->func_ptrs[cx->nfunc_ptrs++] = (DecFuncPtr){
        .addr = addr,
        .width = (uint8_t)(width ? width / 8u : 0),
    };
}

/* Emit a constant code address as a local function designator when it is a
   function entry recovered from unwind/symbol data. Returns 1 on success. */
static int dec_emit_func_designator(DecCtx *cx, Buf *out, uint64_t addr,
                                    unsigned width)
{
    if (!addr || !is_exec_va(addr))
        return 0;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (find_name_for_target(addr, &nm, &nl) && nl)
        return 0; /* existing named-target rendering handles symbols/PLT */
    RexFunc rf;
    memset(&rf, 0, sizeof rf);
    if (!fast_resolve_func(addr, &rf, 0) || rf.addr != addr)
        return 0;
    dec_put_name(out, addr);
    dec_note_func_ptr(cx, addr, width ? width : 64);
    return 1;
}

static uint64_t dec_node_hash(const DecNode *n)
{
    uint64_t h = 1469598103934665603ull;
    #define DEC_HMIX(V) do { h ^= (uint64_t)(V); h *= 1099511628211ull; } while (0)
    DEC_HMIX(n->kind);
    DEC_HMIX(n->op);
    DEC_HMIX(n->width);
    DEC_HMIX(n->flags);
    DEC_HMIX(n->a);
    DEC_HMIX(n->b);
    DEC_HMIX(n->nargs);
    DEC_HMIX(n->arg_reg);
    DEC_HMIX(n->reg);
    DEC_HMIX(n->scale);
    DEC_HMIX((uint16_t)n->slot);
    DEC_HMIX(n->imm);
    DEC_HMIX((uintptr_t)n->text);
    DEC_HMIX(n->text_len);
    for (int i = 0; i < n->nargs && i < DEC_MAX_CALL_ARGS; ++i)
        DEC_HMIX(n->args[i]);
    #undef DEC_HMIX
    return h;
}

static int dec_node_equal(const DecNode *x, const DecNode *y)
{
    if (x->kind != y->kind || x->op != y->op || x->width != y->width
        || x->flags != y->flags || x->a != y->a || x->b != y->b
        || x->nargs != y->nargs || x->arg_reg != y->arg_reg
        || x->reg != y->reg || x->scale != y->scale || x->slot != y->slot
        || x->imm != y->imm || x->text != y->text
        || x->text_len != y->text_len)
        return 0;
    for (int i = 0; i < x->nargs && i < DEC_MAX_CALL_ARGS; ++i)
        if (x->args[i] != y->args[i])
            return 0;
    return 1;
}

static uint16_t dec_node_intern(DecCtx *cx, const DecNode *n)
{
    if (!cx || !cx->nodes || !cx->ht || cx->failed)
        return 0;
    size_t pos = (size_t)dec_node_hash(n) & (DEC_HASH_CAP - 1);
    while (cx->ht[pos]) {
        uint16_t id = cx->ht[pos];
        if (dec_node_equal(&cx->nodes[id], n))
            return id;
        pos = (pos + 1) & (DEC_HASH_CAP - 1);
    }
    if (cx->nnodes + 1 >= DEC_POOL_MAX) {
        cx->failed = 1;
        return 0;
    }
    uint16_t id = ++cx->nnodes;
    cx->nodes[id] = *n;
    cx->ht[pos] = id;
    return id;
}

static uint16_t dec_make_reg(DecCtx *cx, int reg, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_REG;
    n.reg = (uint8_t)(reg >= 0 && reg < 16 ? reg : 0);
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_preg(DecCtx *cx, int reg)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_PREG;
    n.reg = (uint8_t)(reg >= 0 && reg < 16 ? reg : 0);
    n.width = 64;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_arg(DecCtx *cx, int reg, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_ARG;
    n.arg_reg = (uint8_t)reg;
    n.reg = (uint8_t)reg;
    n.width = (uint8_t)width;
    if (reg >= 0 && reg < 16 && dec_alias_name[reg]) {
        n.text = dec_alias_name[reg];
        n.text_len = strlen(n.text);
    } else if (reg >= 0 && reg < 16) {
        n.text = dec_canon_reg_names[reg];
        n.text_len = strlen(n.text);
    }
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_imm(DecCtx *cx, int64_t value, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_IMM;
    n.imm = value;
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_local(DecCtx *cx, int slot, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_LOCAL;
    n.slot = (int16_t)slot;
    n.width = (uint8_t)width;
    if (slot >= 0 && slot < (int)dec_nlocals)
        n.imm = dec_locals[slot].off;
    else
        n.imm = 0;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_bin(DecCtx *cx, uint8_t op, uint16_t a, uint16_t b,
                             unsigned width)
{
    if (!a || !b)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_BIN;
    n.op = op;
    n.a = a;
    n.b = b;
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_un(DecCtx *cx, uint8_t op, uint16_t a, unsigned width)
{
    if (!a)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_UN;
    n.op = op;
    n.a = a;
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_cast(DecCtx *cx, uint8_t op, uint16_t a, unsigned width)
{
    if (!a)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_CAST;
    n.op = op;
    n.a = a;
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_temp(DecCtx *cx, uint64_t va, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_TEMP;
    n.imm = (int64_t)va;
    n.width = (uint8_t)width;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_str(DecCtx *cx, const char *s, size_t len)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_STR;
    n.text = s;
    n.text_len = len;
    n.width = 64;
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_canary(DecCtx *cx, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_CANARY;
    n.width = (uint8_t)(width ? width : 64);
    return dec_node_intern(cx, &n);
}

static int dec_xmm_index(unsigned reg)
{
    if (reg >= X86_REG_XMM0 && reg <= X86_REG_XMM15)
        return (int)(reg - X86_REG_XMM0);
    return -1;
}

static uint16_t dec_make_freg(DecCtx *cx, int reg, unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_FREG;
    n.reg = (uint8_t)(reg >= 0 && reg < 16 ? reg : 0);
    n.width = (uint8_t)(width == 32 ? 32 : 64);
    if (reg >= 0 && reg < 16 && dec_xmm_alias_name[reg]) {
        n.text = dec_xmm_alias_name[reg];
        n.text_len = strlen(n.text);
    }
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_fload(DecCtx *cx, uint16_t addr, unsigned width)
{
    if (!addr)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_FLOAD;
    n.a = addr;
    n.width = (uint8_t)(width == 32 ? 32 : 64);
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_fcast(DecCtx *cx, uint16_t a, unsigned width)
{
    if (!a)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_FCAST;
    n.a = a;
    n.width = (uint8_t)(width == 32 ? 32 : 64);
    return dec_node_intern(cx, &n);
}

static uint16_t dec_make_fbin(DecCtx *cx, uint8_t op, uint16_t a, uint16_t b,
                              unsigned width)
{
    if (!a || !b)
        return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_BIN;
    n.op = op;
    n.a = a;
    n.b = b;
    n.width = (uint8_t)(width == 32 ? 32 : 64);
    n.flags = 1; /* floating-point expression */
    return dec_node_intern(cx, &n);
}



static uint16_t dec_make_mem_node(DecCtx *cx, int is_lea, uint16_t base,
                                  uint16_t index, int64_t disp, int scale,
                                  unsigned width)
{
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = is_lea ? DEX_LEA : DEX_LOAD;
    n.a = base;
    n.b = index;
    n.imm = disp;
    n.scale = (uint8_t)(scale > 0 ? scale : 1);
    n.width = (uint8_t)(is_lea ? 64 : width);
    return dec_node_intern(cx, &n);
}

static uint16_t dec_adjust_width(DecCtx *cx, uint16_t id, unsigned want,
                                 int is_signed)
{
    if (!id || !want)
        return id;
    const DecNode *n = &cx->nodes[id];
    if (!n->width || n->width == want)
        return id;
    if (want < n->width)
        return dec_make_cast(cx, DOP_CAST_TRUNC, id, want);
    return dec_make_cast(cx, is_signed ? DOP_CAST_SEXT : DOP_CAST_ZEXT, id, want);
}

static int dec_slot_for_mem(const cs_x86_op *op)
{
    if (!op || op->type != X86_OP_MEM || op->mem.index != X86_REG_INVALID)
        return -1;
    int bc = reg_canon_idx(op->mem.base);
    if (bc != 6 && bc != 7)
        return -1;
    int64_t d = op->mem.disp;
    int ok = (bc == 6 && d < 0)
          || (bc == 7 && d > -0x20001 && d < 0x20001);
    if (!ok)
        return -1;
    int64_t off = d < 0 ? -d : d;
    for (size_t i = 0; i < dec_nlocals && i < DEC_MAX_LOCALS; ++i)
        if (dec_locals[i].off == off)
            return (int)i;
    return -1;
}

static uint16_t dec_state_reg_value(DecCtx *cx, const DecState *s, unsigned reg,
                                    unsigned size_bytes, int is_signed)
{
    int c = reg_canon_idx(reg);
    if (c < 0)
        return 0;
    unsigned want = size_bytes ? size_bytes * 8u : 0;
    uint16_t id = s->reg[c];
    if (id == DEC_UNKNOWN || id == 0)
        return dec_make_reg(cx, c, want ? want : 64);
    return dec_adjust_width(cx, id, want, is_signed);
}

static uint16_t dec_state_reg_raw(DecCtx *cx, const DecState *s, int canon)
{
    if (canon < 0 || canon >= 16)
        return 0;
    uint16_t id = s->reg[canon];
    if (id == DEC_UNKNOWN || id == 0)
        return dec_make_reg(cx, canon, 64);
    return id;
}

static uint16_t dec_addr_fold(DecCtx *cx, uint16_t base, int64_t *disp)
{
    for (int depth = 0; depth < 3 && base; ++depth) {
        const DecNode *n = &cx->nodes[base];
        if (n->kind == DEX_BIN && n->op == DOP_ADD && n->width == 64) {
            uint16_t other = 0;
            const DecNode *r = n->b ? &cx->nodes[n->b] : NULL;
            const DecNode *l = n->a ? &cx->nodes[n->a] : NULL;
            if (r && r->kind == DEX_IMM && !r->flags) {
                *disp += r->imm;
                other = n->a;
            } else if (l && l->kind == DEX_IMM && !l->flags) {
                *disp += l->imm;
                other = n->b;
            }
            if (other) {
                base = other;
                continue;
            }
        }
        if (n->kind == DEX_LEA && n->b == 0 && n->a != 0 && n->scale <= 1) {
            *disp += n->imm;
            base = n->a;
            continue;
        }
        break;
    }
    return base;
}

static uint16_t dec_mem_node(DecCtx *cx, const DecState *s,
                             const cs_x86_op *op, const cs_insn *ci,
                             unsigned width_bits, int as_addr, int *slot_out)
{
    if (slot_out)
        *slot_out = -1;
    if (!op || op->type != X86_OP_MEM)
        return 0;
    if (!as_addr && op->size == 8 && op->mem.segment == X86_REG_FS && op->mem.disp == 0x28
        && op->mem.base == X86_REG_INVALID
        && op->mem.index == X86_REG_INVALID)
        return dec_make_canary(cx, width_bits);
    int slot = dec_slot_for_mem(op);
    if (slot >= 0) {
        if (slot_out)
            *slot_out = slot;
        if (as_addr) {
            uint16_t loc = dec_make_local(cx, slot, 64);
            return dec_make_mem_node(cx, 1, loc, 0, 0, 1, 64);
        }
        if (!cx->local_escaped[slot] && !cx->local_materialized[slot]) {
            uint16_t v = s->slot[slot];
            if (v != DEC_UNKNOWN && v)
                return dec_adjust_width(cx, v, width_bits, 0);
        }
        return dec_make_local(cx, slot, width_bits);
    }
    uint64_t abs_addr = 0;
    int have_abs = 0;
    int64_t disp = op->mem.disp;
    uint8_t scale = op->mem.scale ? op->mem.scale : 1;
    if (op->mem.base == X86_REG_RIP) {
        uint64_t next = ci->address + ci->size;
        abs_addr = next + (uint64_t)op->mem.disp;
        uint64_t disp_off = ci->detail ? ci->detail->x86.encoding.disp_offset : 0;
        uint64_t field = disp_off && disp_off + 4 <= ci->size
            ? ci->address + disp_off : ci->size >= 4 ? next - 4 : next;
        uint64_t resolved = 0;
        if (etrel_rip_target(ci->address, field, next, &resolved))
            abs_addr = resolved;
        have_abs = 1;
    } else if (op->mem.base == X86_REG_INVALID
               && op->mem.index == X86_REG_INVALID) {
        abs_addr = (uint64_t)op->mem.disp;
        have_abs = 1;
    }
    if (have_abs)
        return dec_make_mem_node(cx, as_addr, 0, 0, (int64_t)abs_addr, 1,
                                 width_bits);
    uint16_t base_id = 0, index_id = 0;
    if (op->mem.base != X86_REG_INVALID) {
        int bc = reg_canon_idx(op->mem.base);
        if (bc >= 0 && s->reg[bc] != DEC_UNKNOWN && s->reg[bc] != 0)
            base_id = s->reg[bc];
        else
            base_id = dec_state_reg_value(cx, s, op->mem.base, 8, 0);
    }
    if (op->mem.index != X86_REG_INVALID) {
        int ic = reg_canon_idx(op->mem.index);
        if (ic >= 0 && s->reg[ic] != DEC_UNKNOWN && s->reg[ic] != 0)
            index_id = s->reg[ic];
        else
            index_id = dec_state_reg_value(cx, s, op->mem.index, 8, 0);
    }
    base_id = dec_addr_fold(cx, base_id, &disp);
    return dec_make_mem_node(cx, as_addr, base_id, index_id, disp,
                             (int)scale, width_bits);
}

static uint16_t dec_eval_operand(DecCtx *cx, const DecState *s,
                                 const cs_x86_op *op, const cs_insn *ci,
                                 unsigned width_bits, int as_addr)
{
    if (!op)
        return 0;
    if (op->type == X86_OP_REG) {
        unsigned w = width_bits ? width_bits
                                : (op->size ? (unsigned)op->size * 8u : 64u);
        return dec_state_reg_value(cx, s, op->reg, w / 8u, 0);
    }
    if (op->type == X86_OP_IMM) {
        unsigned w = width_bits ? width_bits
                                : (op->size ? (unsigned)op->size * 8u : 64u);
        return dec_make_imm(cx, op->imm, w);
    }
    if (op->type == X86_OP_MEM) {
        unsigned w = width_bits ? width_bits
                                : (op->size ? (unsigned)op->size * 8u : 64u);
        return dec_mem_node(cx, s, op, ci, w, as_addr, NULL);
    }
    return 0;
}

static int dec_is_fp_node(const DecCtx *cx, uint16_t id)
{
    if (!id || !cx || id >= DEC_POOL_MAX)
        return 0;
    const DecNode *n = &cx->nodes[id];
    return n->kind == DEX_FREG || n->kind == DEX_FLOAD
        || n->kind == DEX_FCAST || (n->kind == DEX_BIN && (n->flags & 1));
}

static uint16_t dec_adjust_fp(DecCtx *cx, uint16_t id, unsigned width)
{
    if (!id)
        return 0;
    unsigned want = width == 32 ? 32 : 64;
    const DecNode *n = &cx->nodes[id];
    if (n->width == want)
        return id;
    if (n->kind == DEX_IMM || n->kind == DEX_CAST)
        return dec_make_fcast(cx, id, want);
    return dec_make_fcast(cx, id, want);
}

static uint16_t dec_fp_operand(DecCtx *cx, const DecState *s,
                               const cs_x86_op *op, const cs_insn *ci,
                               unsigned width)
{
    if (!op || op->type == X86_OP_INVALID)
        return dec_make_fcast(cx, dec_make_imm(cx, 0, 64), width);
    if (op->type == X86_OP_REG) {
        int xi = dec_xmm_index(op->reg);
        if (xi < 0)
            return dec_make_fcast(cx, dec_eval_operand(cx, s, op, ci, 64, 0), width);
        uint16_t v = s->xmm[xi];
        if (v != DEC_UNKNOWN && v)
            return dec_adjust_fp(cx, v, width);
        return dec_make_freg(cx, xi, width);
    }
    if (op->type == X86_OP_IMM) {
        DecNode n;
        memset(&n, 0, sizeof n);
        n.kind = DEX_IMM;
        n.imm = op->imm;
        n.width = (uint8_t)width;
        return dec_make_fcast(cx, dec_node_intern(cx, &n), width);
    }
    if (op->type == X86_OP_MEM) {
        int slot = dec_slot_for_mem(op);
        if (slot >= 0 && !cx->local_escaped[slot]
            && !cx->local_materialized[slot]) {
            uint16_t v = s->slot[slot];
            if (v != DEC_UNKNOWN && v && dec_is_fp_node(cx, v))
                return dec_adjust_fp(cx, v, width);
        }
        uint16_t addr = dec_mem_node(cx, s, op, ci, 64, 1, NULL);
        return dec_make_fload(cx, addr, width);
    }
    return dec_make_fcast(cx, dec_make_imm(cx, 0, 64), width);
}

static void dec_put_reg_width(Buf *b, int reg, unsigned width)
{
    static const char *const r8[16] = {
        "al","bl","cl","dl","sil","dil","bpl","spl",
        "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
    };
    static const char *const r16[16] = {
        "ax","bx","cx","dx","si","di","bp","sp",
        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
    };
    static const char *const r32[16] = {
        "eax","ebx","ecx","edx","esi","edi","ebp","esp",
        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
    };
    if (reg < 0 || reg >= 16) {
        buf_lit(b, "reg");
        return;
    }
    if (width == 8)
        buf_lit(b, r8[reg]);
    else if (width == 16)
        buf_lit(b, r16[reg]);
    else if (width == 32)
        buf_lit(b, r32[reg]);
    else
        buf_lit(b, dec_canon_reg_names[reg]);
}

/* Deterministic readable names for unpropagated machine registers. ABI
   argument names remain available for parameters, while intermediate values
   get stable vN identifiers and a matching declaration. */
static void dec_put_readable_reg(DecCtx *cx, Buf *b, int reg, unsigned width)
{
    if (reg < 0 || reg >= 16) {
        buf_lit(b, "reg");
        return;
    }
    if (!cx || reg == 6 || reg == 7) {
        dec_put_reg_width(b, reg, width);
        return;
    }
    int slot = cx->reg_alias_for[reg];
    if (slot == 0xff) {
        if (cx->vname_next >= 16) {
            dec_put_reg_width(b, reg, width);
            return;
        }
        slot = cx->vname_next++;
        cx->reg_alias_for[reg] = (uint8_t)slot;
        snprintf(cx->reg_alias_name[slot], sizeof cx->reg_alias_name[slot],
                 "v%d", slot);
        cx->reg_alias_width[slot] = 0;
    }
    if (width > cx->reg_alias_width[slot])
        cx->reg_alias_width[slot] = (uint8_t)width;
    buf_lit(b, cx->reg_alias_name[slot]);
}

static void dec_emit_string_literal_ex(Buf *b, const char *s, size_t len,
                                       int wide, uint64_t va)
{
    if (wide)
        buf_ch(b, 'L');
    buf_ch(b, '"');
    for (size_t i = 0; i < len && i < 512; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            buf_ch(b, '\\');
            buf_ch(b, (char)c);
        } else if (c == '\n') {
            buf_lit(b, "\\n");
        } else if (c == '\r') {
            buf_lit(b, "\\r");
        } else if (c == '\t') {
            buf_lit(b, "\\t");
        } else if (c >= 32 && c < 127) {
            buf_ch(b, (char)c);
        } else if (wide) {
            buf_ch(b, (char)c);
        } else {
            buf_lit(b, "\\x");
            static const char hx[] = "0123456789abcdef";
            buf_ch(b, hx[(c >> 4) & 15]);
            buf_ch(b, hx[c & 15]);
        }
    }
    buf_ch(b, '"');
    if (va) {
        buf_lit(b, " /* ");
        buf_hex(b, va);
        buf_lit(b, " */");
    }
}

static void dec_emit_string_literal(Buf *b, const char *s, size_t len)
{
    dec_emit_string_literal_ex(b, s, len, 0, 0);
}

static const char *dec_dwarf_var_name(uint64_t addr, const uint8_t **nm,
                                      size_t *nl)
{
    if (!G.dwarf_loaded || !G.dwarf_valid)
        return NULL;
    const RexDwarfType *v = dwarf_variable_at_addr(addr);
    if (!v || !v->has_name || !v->name_len)
        return NULL;
    if (nm) *nm = v->name;
    if (nl) *nl = v->name_len;
    return "var";
}

static void dec_expr_emit_prec(DecCtx *cx, Buf *out, uint16_t id, int prec,
                               int depth);
static int dec_local_struct_field(int slot, int *base_slot,
                                  int64_t *field_off, uint8_t *sty,
                                  const char **fname);
static uint8_t dec_ty_local_final(int slot);
static int dec_win_struct_ty(uint8_t ty);
static const char *dec_win_struct_field_name(uint8_t sty, int64_t off);

static int dec_node_prec(const DecCtx *cx, uint16_t id)
{
    if (!id)
        return 8;
    const DecNode *n = &cx->nodes[id];
    if (n->kind == DEX_BIN) {
        switch (n->op) {
        case DOP_OR:
        case DOP_XOR: return 1;
        case DOP_AND: return 2;
        case DOP_SHL:
        case DOP_SHR:
        case DOP_SAR:
        case DOP_ROL:
        case DOP_ROR: return 3;
        case DOP_ADD:
        case DOP_SUB: return 4;
        default: return 5;
        }
    }
    if (n->kind == DEX_UN || n->kind == DEX_CAST || n->kind == DEX_FCAST)
        return 6;
    if (n->kind == DEX_LEA)
        return (!n->a && !n->b) ? 8 : 4;
    return 8;
}

static void dec_mem_flatten(DecCtx *cx, const DecNode *n, uint16_t *base,
                            uint16_t *index, int64_t *disp, int *scale)
{
    *base = n->a;
    *index = n->b;
    *disp = n->imm;
    *scale = n->scale ? n->scale : 1;
    if (n->a && cx->nodes[n->a].kind == DEX_LEA && n->b == 0) {
        const DecNode *le = &cx->nodes[n->a];
        if (le->b == 0) {
            *base = le->a;
            *disp += le->imm;
            if (le->scale)
                *scale = le->scale;
        }
    }
}

static void dec_emit_linear_addr(DecCtx *cx, Buf *out, uint16_t base,
                                 uint16_t index, int64_t disp, int scale,
                                 int depth)
{
    int wrote = 0;
    if (base) {
        int p = dec_node_prec(cx, base);
        if (p < 4)
            buf_ch(out, '(');
        dec_expr_emit_prec(cx, out, base, 0, depth + 1);
        if (p < 4)
            buf_ch(out, ')');
        wrote = 1;
    }
    if (index) {
        if (wrote)
            buf_lit(out, " + ");
        dec_expr_emit_prec(cx, out, index, 5, depth + 1);
        if (scale > 1) {
            buf_lit(out, " * ");
            buf_dec(out, (uint64_t)scale);
        }
        wrote = 1;
    }
    if (disp != 0 || !wrote) {
        if (wrote) {
            if (disp < 0) {
                buf_lit(out, " - ");
                dec_put_imm(out, -disp);
            } else {
                buf_lit(out, " + ");
                dec_put_imm(out, disp);
            }
        } else {
            dec_put_imm(out, disp);
        }
    }
}

static void dec_expr_emit_prec(DecCtx *cx, Buf *out, uint16_t id, int prec,
                               int depth)
{
    if (!id || id >= DEC_POOL_MAX || depth > 32) {
        buf_lit(out, "0");
        return;
    }
    const DecNode *n = &cx->nodes[id];
    int need_paren = dec_node_prec(cx, id) < prec;
    if (need_paren)
        buf_ch(out, '(');
    switch (n->kind) {
    case DEX_IMM:
        if (n->imm >= 0x1000 && n->width >= 32) {
            char str[96];
            size_t slen = 0;
            const uint8_t *vnm = NULL;
            size_t vnl = 0;
            uint64_t addr = (uint64_t)n->imm;
            int wide = 0;
            if (dec_string_ex_at_va(addr, str, sizeof str, &slen, &wide)) {
                dec_emit_string_literal_ex(out, str, slen, wide, addr);
                break;
            }
            if (dec_dwarf_var_name(addr, &vnm, &vnl)) {
                buf_ch(out, '&');
                buf_put(out, vnm, vnl);
                break;
            }
            if (dec_emit_func_designator(cx, out, addr, n->width))
                break;
        }
        dec_put_imm(out, n->imm);
        break;
    case DEX_REG:
        if (cx && cx->live_unknown_values < 1000000u)
            cx->live_unknown_values++;
        if (n->reg < 16 && (dec_signature_param_mask & (1u << n->reg)))
            dec_put_reg_width(out, n->reg, n->width);
        else
            dec_put_readable_reg(cx, out, n->reg, n->width);
        break;
    case DEX_PREG: {
        int pc = n->reg & 15;
        if (cx && cx->preg_name[pc][0])
            buf_lit(out, cx->preg_name[pc]);
        else if (cx && cx->reg_alias_name[pc][0])
            buf_lit(out, cx->reg_alias_name[pc]);
        else {
            buf_lit(out, "v");
            buf_dec(out, (uint64_t)pc);
        }
        break;
    }
    case DEX_ARG:
        if (n->text && n->text_len)
            buf_put(out, n->text, n->text_len);
        else if (n->arg_reg < 16
                 && !(dec_signature_param_mask & (1u << n->arg_reg))
                 && !dec_alias_name[n->arg_reg])
            dec_put_readable_reg(cx, out, n->arg_reg, n->width);
        else
            dec_put_reg_width(out, n->reg, n->width);
        break;
    case DEX_LOCAL: {
        int base_slot = -1;
        const char *fname = NULL;
        if (dec_local_struct_field(n->slot, &base_slot, NULL, NULL, &fname)) {
            if (base_slot >= 0 && base_slot < DEC_MAX_LOCALS)
                cx->local_used[base_slot] = 1;
            buf_lit(out, "local_");
            buf_dec(out, (uint64_t)dec_locals[base_slot].off);
            buf_ch(out, '.');
            buf_lit(out, fname);
            break;
        }
        if (n->slot >= 0 && n->slot < DEC_MAX_LOCALS)
            cx->local_used[n->slot] = 1;
        buf_lit(out, "local_");
        buf_dec(out, (uint64_t)(n->imm < 0 ? -n->imm : n->imm));
        break;
    }
    case DEX_TEMP:
        buf_lit(out, "tmp_");
        buf_hex(out, (uint64_t)n->imm);
        break;
    case DEX_STR:
        dec_emit_string_literal(out, n->text ? n->text : "", n->text_len);
        break;
    case DEX_CANARY:
        buf_lit(out, "__readfsqword(0x28)");
        break;
    case DEX_JOIN: {
        int jidx = -1;
        if (cx) {
            for (uint16_t ji = 0; ji < cx->njoins; ++ji)
                if (cx->joins[ji].node == id) { jidx = (int)ji; break; }
        }
        buf_lit(out, "join_");
        buf_dec(out, (uint64_t)(jidx >= 0 ? jidx : 0));
        break;
    }
    case DEX_FREG:
        if (n->reg < 16 && dec_xmm_used[n->reg] < (n->width == 32 ? 32 : 64))
            dec_xmm_used[n->reg] = n->width == 32 ? 32 : 64;
        if (n->text && n->text_len)
            buf_put(out, n->text, n->text_len);
        else {
            buf_lit(out, "xmm");
            buf_dec(out, n->reg);
        }
        break;
    case DEX_FLOAD:
        buf_lit(out, "*(double*)(");
        dec_expr_emit_prec(cx, out, n->a, 0, depth + 1);
        buf_ch(out, ')');
        break;
    case DEX_FCAST:
        buf_lit(out, n->width == 32 ? "(float)(" : "(double)(");
        dec_expr_emit_prec(cx, out, n->a, 0, depth + 1);
        buf_ch(out, ')');
        break;

    case DEX_UN: {
        if (n->op == DOP_NEG) buf_lit(out, "-");
        else buf_lit(out, "~");
        dec_expr_emit_prec(cx, out, n->a, 6, depth + 1);
        break;
    }
    case DEX_CAST:
        buf_ch(out, '(');
        if (n->op == DOP_CAST_ZEXT)
            buf_ch(out, 'u');
        else
            buf_ch(out, 'i');
        if (n->width)
            buf_dec(out, n->width);
        else
            buf_lit(out, "64");
        buf_lit(out, ")(");
        dec_expr_emit_prec(cx, out, n->a, 0, depth + 1);
        buf_ch(out, ')');
        break;
    case DEX_BIN: {
        const char *op = "?";
        switch (n->op) {
        case DOP_ADD: op = "+"; break;
        case DOP_SUB: op = "-"; break;
        case DOP_MUL: op = "*"; break;
        case DOP_DIV: op = "/"; break;
        case DOP_MOD: op = "%"; break;
        case DOP_AND: op = "&"; break;
        case DOP_OR: op = "|"; break;
        case DOP_XOR: op = "^"; break;
        case DOP_SHL: op = "<<"; break;
        case DOP_SHR: op = ">>"; break;
        case DOP_SAR: op = ">>"; break;
        case DOP_ROL: op = "<<<"; break;
        case DOP_ROR: op = ">>>"; break;
        default: break;
        }
        int p = dec_node_prec(cx, id);
        dec_expr_emit_prec(cx, out, n->a, p, depth + 1);
        buf_ch(out, ' ');
        buf_lit(out, op);
        buf_ch(out, ' ');
        dec_expr_emit_prec(cx, out, n->b, p + 1, depth + 1);
        break;
    }
    case DEX_LEA: {
        uint16_t base = n->a, index = n->b;
        int64_t disp = n->imm;
        int scale = n->scale ? n->scale : 1;
        if (!base && !index) {
            uint64_t addr = (uint64_t)disp;
            const uint8_t *vnm = NULL;
            size_t vnl = 0;
            char str[96];
            size_t slen = 0;
            int wide = 0;
            if (dec_string_ex_at_va(addr, str, sizeof str, &slen, &wide)) {
                dec_emit_string_literal_ex(out, str, slen, wide, addr);
            } else if (dec_dwarf_var_name(addr, &vnm, &vnl)) {
                buf_ch(out, '&');
                buf_put(out, vnm, vnl);
            } else if (dec_emit_func_designator(cx, out, addr, 64)) {
                /* function designator */
            } else if (dec_global_find(cx, addr)) {
                char gname[40];
                snprintf(gname, sizeof gname, "&g_%llx",
                         (unsigned long long)addr);
                buf_lit(out, gname);
            } else {
                const uint8_t *fnm = NULL;
                size_t fnl = 0;
                if (find_name_for_target(addr, &fnm, &fnl) && fnl) {
                    dec_emit_ident_name(out, fnm, fnl);
                } else {
                    buf_hex(out, addr);
                }
            }
        } else if (base && !index && n->scale <= 1
                   && cx->nodes[base].kind == DEX_LOCAL
                   && disp == 0) {
            buf_ch(out, '&');
            dec_expr_emit_prec(cx, out, base, 0, depth + 1);
        } else {
            dec_emit_linear_addr(cx, out, base, index, disp, scale, depth);
        }
        break;
    }
    case DEX_LOAD: {
        uint16_t base = 0, index = 0;
        int64_t disp = 0;
        int scale = 1;
        dec_mem_flatten(cx, n, &base, &index, &disp, &scale);
        if (!base && !index) {
            uint64_t addr = (uint64_t)disp;
            const uint8_t *vnm = NULL;
            size_t vnl = 0;
            if (dec_dwarf_var_name(addr, &vnm, &vnl)) {
                buf_put(out, vnm, vnl);
                break;
            }
            const DecGlobal *g = dec_global_find(cx, addr);
            unsigned gb = (n->width ? n->width : 64) / 8;
            if (g && g->width == gb
                && (gb == 1 || gb == 2 || gb == 4 || gb == 8)) {
                char gname[40];
                snprintf(gname, sizeof gname, "g_%llx",
                         (unsigned long long)addr);
                buf_lit(out, gname);
                break;
            }
            buf_lit(out, "*(");
            dec_put_type(out, (unsigned)((n->width ? n->width : 64) / 8));
            buf_lit(out, "*)(");
            buf_hex(out, addr);
            buf_ch(out, ')');
            break;
        }
        if (!index && base && cx->nodes[base].kind == DEX_ARG) {
            int ar = cx->nodes[base].arg_reg;
            const RexDwarfType *st = (ar >= 0 && ar < 16) ? dec_alias_struct[ar] : NULL;
            if (st && disp >= 0) {
                const RexDwarfMember *m = dwarf_member_at(st, (uint64_t)disp);
                if (m && m->name_len) {
                    unsigned mw = m->has_type
                        ? dwarf_type_width_bits(m->type_off) : 0;
                    int field_cast = mw && n->width && mw > n->width
                        && !dwarf_type_is_array(m->type_off);
                    if (field_cast) {
                        buf_lit(out, "(i");
                        buf_dec(out, n->width);
                        buf_lit(out, ")(");
                    }
                    dec_expr_emit_prec(cx, out, base, 8, depth + 1);
                    buf_lit(out, "->");
                    buf_put(out, m->name, m->name_len);
                    if (m->has_type && dwarf_type_is_array(m->type_off))
                        buf_lit(out, "[0]");
                    if (field_cast)
                        buf_ch(out, ')');
                    break;
                }
            }
            if (ar >= 0 && ar < 16 && dec_gen_struct[ar].valid && disp >= 0) {
                const DecGenStruct *gs = &dec_gen_struct[ar];
                int handled = 0;
                for (int fi = 0; fi < gs->nfields; ++fi) {
                    if (gs->fields[fi].off != (uint32_t)disp)
                        continue;
                    unsigned fw = (unsigned)gs->fields[fi].size * 8u;
                    int field_cast = fw && n->width && fw > n->width;
                    if (field_cast) {
                        buf_lit(out, "(i");
                        buf_dec(out, n->width);
                        buf_lit(out, ")(");
                    }
                    dec_expr_emit_prec(cx, out, base, 8, depth + 1);
                    buf_lit(out, "->field_");
                    buf_dec(out, (uint64_t)disp);
                    if (field_cast)
                        buf_ch(out, ')');
                    handled = 1;
                    break;
                }
                if (handled)
                    break;
            }
        }
        if (index && base && disp == 0 && scale > 1
            && n->width && scale * 8 == (int)n->width
            && cx->nodes[base].kind == DEX_ARG) {
            buf_lit(out, "((");
            dec_put_type(out, (unsigned)(n->width / 8));
            buf_lit(out, "*)");
            dec_expr_emit_prec(cx, out, base, 0, depth + 1);
            buf_lit(out, ")[");
            dec_expr_emit_prec(cx, out, index, 0, depth + 1);
            buf_ch(out, ']');
            break;
        }
        buf_lit(out, "*(");
        dec_put_type(out, (unsigned)((n->width ? n->width : 64) / 8));
        buf_lit(out, "*)(");
        dec_emit_linear_addr(cx, out, base, index, disp, scale, depth + 1);
        buf_ch(out, ')');
        break;
    }
    case DEX_CALL:
        dec_call_emit(cx, out, n, depth);
        break;
    default:
        if (cx && cx->live_unknown_values < 1000000u)
            cx->live_unknown_values++;
        buf_lit(out, "?");
        break;
    }
    if (need_paren)
        buf_ch(out, ')');
}

/* Calls need their argument count separately from nargs (which is unchanged
   for interning); use a dedicated renderer so the generic emitter stays
   simple. */
static void dec_call_emit(DecCtx *cx, Buf *out, const DecNode *n, int depth)
{
    if (n->text && n->text_len) {
        dec_emit_ident_name(out, (const uint8_t *)n->text, n->text_len);
    } else if (n->a) {
        buf_lit(out, "(*");
        dec_expr_emit_prec(cx, out, n->a, 0, depth + 1);
        buf_ch(out, ')');
    } else if (n->flags & 8) {
        dec_put_name(out, (uint64_t)n->imm);
    } else {
        buf_lit(out, "sub_unknown");
    }
    buf_ch(out, '(');
    int argc = n->nargs ? (int)n->nargs : (n->flags & 7);
    if (argc > DEC_MAX_CALL_ARGS) argc = DEC_MAX_CALL_ARGS;
    for (int i = 0; i < argc; ++i) {
        if (i) buf_lit(out, ", ");
        dec_expr_emit_prec(cx, out, n->args[i], 0, depth + 1);
    }
    buf_ch(out, ')');
}

static int dec_dwarf_param_count(uint64_t addr)
{
    if (!G.dwarf_loaded || !G.dwarf_valid)
        return -1;
    const RexDwarfType *sp = dwarf_subprogram_at(addr);
    if (!sp)
        return -1;
    const RexDwarfType *meta = dwarf_metadata_type(sp);
    int n = 0;
    for (size_t i = 0; i < meta->nmembers && n < 6; ++i) {
        if (!meta->members[i].is_enumerator)
            n++;
    }
    return n;
}


/* Small libc/POSIX prototype arity table used only to avoid inventing
   phantom arguments for well-known imports in stripped binaries. */
typedef struct {
    const char *name;
    uint8_t nargs;
    uint8_t variadic;
    uint8_t ret;
    uint8_t arg[DEC_MAX_CALL_ARGS];
    uint8_t fmt_pos; /* 1-based C argument position of a format string, or 0 */
    const char *argname[DEC_MAX_CALL_ARGS];
} DecKnownSig;

enum {
    DTY_NONE = 0,
    DTY_U8, DTY_U16, DTY_U32, DTY_U64,
    DTY_I32, DTY_I64, DTY_BOOL, DTY_FLOAT, DTY_DOUBLE,
    DTY_U8P, DTY_U16P, DTY_U32P, DTY_U64P,
    DTY_U8PP, DTY_U16PP, DTY_U32PP, DTY_U64PP,
    DTY_VOIDP, DTY_VOIDPP, DTY_FILEP, DTY_FILEPP,
    /* Windows scalar/ABI types */
    DTY_W_BOOL, DTY_W_INT, DTY_W_UINT, DTY_W_DWORD, DTY_W_LONG, DTY_W_ULONG,
    DTY_W_LONG_PTR, DTY_W_ULONG_PTR, DTY_W_SIZE_T, DTY_W_LRESULT,
    DTY_W_WPARAM, DTY_W_LPARAM, DTY_W_ATOM, DTY_W_COLORREF, DTY_W_HRESULT,
    DTY_W_WORD, DTY_W_BYTE,
    /* Opaque Windows handles (pointer-sized) */
    DTY_W_HWND, DTY_W_HDC, DTY_W_HMENU, DTY_W_HINSTANCE, DTY_W_HMODULE,
    DTY_W_HANDLE, DTY_W_HICON, DTY_W_HCURSOR, DTY_W_HBRUSH, DTY_W_HFONT,
    DTY_W_HGDIOBJ, DTY_W_HKEY, DTY_W_HMONITOR, DTY_W_HBITMAP, DTY_W_HPEN,
    /* Windows pointers and struct-pointer parameters */
    DTY_W_LPVOID, DTY_W_LPCWSTR, DTY_W_LPWSTR, DTY_W_LPCSTR, DTY_W_LPSTR,
    DTY_W_LPRECT, DTY_W_LPPAINTSTRUCT, DTY_W_LPMSG, DTY_W_LPWNDCLASSEXW,
    DTY_W_LPPOINT, DTY_W_LPDWORD, DTY_W_LPINT, DTY_W_WNDPROC,
    DTY_W_FARPROC,
    /* Value structs */
    DTY_W_RECT, DTY_W_PAINTSTRUCT, DTY_W_POINT, DTY_W_MSG, DTY_W_WNDCLASSEXW,
};

/* Track the Windows scalar/struct typedefs referenced by a PE decompile so
   each function gets self-contained declarations. */
static uint32_t dec_win_typedef_mask;
enum {
    DWT_BYTE = 1u << 0,
    DWT_WORD = 1u << 1,
    DWT_UINT = 1u << 2,
    DWT_LONG = 1u << 3,
    DWT_ULONG = 1u << 4,
    DWT_LONGPTR = 1u << 5,
    DWT_ULONGPTR = 1u << 6,
    DWT_HANDLE = 1u << 7,
    DWT_RECT = 1u << 8,
    DWT_POINT = 1u << 9,
    DWT_PAINTSTRUCT = 1u << 10,
    DWT_MSG = 1u << 11,
    DWT_WNDCLASSEXW = 1u << 12,
};

static void dec_note_win_type(uint8_t ty)
{
    if (G.image_format != IMAGE_FMT_PE)
        return;
    switch (ty) {
    case DTY_W_BOOL: case DTY_W_LONG: case DTY_W_HRESULT:
        dec_win_typedef_mask |= DWT_LONG;
        break;
    case DTY_W_UINT: case DTY_W_DWORD: case DTY_W_ATOM: case DTY_W_COLORREF:
        dec_win_typedef_mask |= DWT_UINT;
        break;
    case DTY_W_ULONG:
        dec_win_typedef_mask |= DWT_ULONG;
        break;
    case DTY_W_WORD:
        dec_win_typedef_mask |= DWT_WORD;
        break;
    case DTY_W_BYTE:
        dec_win_typedef_mask |= DWT_BYTE;
        break;
    case DTY_W_LONG_PTR: case DTY_W_LRESULT: case DTY_W_LPARAM:
        dec_win_typedef_mask |= DWT_LONGPTR;
        break;
    case DTY_W_ULONG_PTR: case DTY_W_SIZE_T: case DTY_W_WPARAM:
        dec_win_typedef_mask |= DWT_ULONGPTR;
        break;
    case DTY_W_LPDWORD:
        dec_win_typedef_mask |= DWT_UINT;
        break;
    case DTY_W_LPRECT:
        dec_win_typedef_mask |= DWT_LONG | DWT_RECT;
        break;
    case DTY_W_LPPAINTSTRUCT:
        dec_win_typedef_mask |= DWT_BYTE | DWT_LONG | DWT_HANDLE
                              | DWT_RECT | DWT_PAINTSTRUCT;
        break;
    case DTY_W_LPMSG:
        dec_win_typedef_mask |= DWT_UINT | DWT_LONGPTR | DWT_ULONGPTR
                              | DWT_HANDLE | DWT_POINT | DWT_MSG;
        break;
    case DTY_W_LPWNDCLASSEXW:
        dec_win_typedef_mask |= DWT_UINT | DWT_HANDLE | DWT_WNDCLASSEXW;
        break;
    case DTY_W_LPPOINT:
        dec_win_typedef_mask |= DWT_LONG | DWT_POINT;
        break;
    case DTY_W_RECT:
        dec_win_typedef_mask |= DWT_LONG | DWT_RECT;
        break;
    case DTY_W_POINT:
        dec_win_typedef_mask |= DWT_LONG | DWT_POINT;
        break;
    case DTY_W_PAINTSTRUCT:
        dec_win_typedef_mask |= DWT_BYTE | DWT_LONG | DWT_HANDLE
                              | DWT_RECT | DWT_PAINTSTRUCT;
        break;
    case DTY_W_MSG:
        dec_win_typedef_mask |= DWT_UINT | DWT_LONGPTR | DWT_ULONGPTR
                              | DWT_HANDLE | DWT_POINT | DWT_MSG;
        break;
    case DTY_W_WNDCLASSEXW:
        dec_win_typedef_mask |= DWT_UINT | DWT_HANDLE | DWT_WNDCLASSEXW;
        break;
    default:
        if (ty >= DTY_W_HWND && ty <= DTY_W_HPEN)
            dec_win_typedef_mask |= DWT_HANDLE;
        else if (ty >= DTY_W_LPVOID && ty <= DTY_W_FARPROC)
            dec_win_typedef_mask |= DWT_HANDLE;
        break;
    }
}

static const char *dec_ty_name(uint8_t ty)
{
    dec_note_win_type(ty);
    switch (ty) {
    case DTY_U8: return "u8";
    case DTY_U16: return "u16";
    case DTY_U32: return "u32";
    case DTY_U64: return "u64";
    case DTY_I32: return "i32";
    case DTY_I64: return "i64";
    case DTY_BOOL: return "bool";
    case DTY_FLOAT: return "float";
    case DTY_DOUBLE: return "double";
    case DTY_U8P: return "u8*";
    case DTY_U16P: return "u16*";
    case DTY_U32P: return "u32*";
    case DTY_U64P: return "u64*";
    case DTY_U8PP: return "u8**";
    case DTY_U16PP: return "u16**";
    case DTY_U32PP: return "u32**";
    case DTY_U64PP: return "u64**";
    case DTY_VOIDP: return "void*";
    case DTY_VOIDPP: return "void**";
    case DTY_FILEP: return "FILE*";
    case DTY_FILEPP: return "FILE**";
    case DTY_W_BOOL: return "BOOL";
    case DTY_W_INT: return "int";
    case DTY_W_UINT: return "UINT";
    case DTY_W_DWORD: return "DWORD";
    case DTY_W_LONG: return "LONG";
    case DTY_W_ULONG: return "ULONG";
    case DTY_W_LONG_PTR: return "LONG_PTR";
    case DTY_W_ULONG_PTR: return "ULONG_PTR";
    case DTY_W_SIZE_T: return "SIZE_T";
    case DTY_W_LRESULT: return "LRESULT";
    case DTY_W_WPARAM: return "WPARAM";
    case DTY_W_LPARAM: return "LPARAM";
    case DTY_W_ATOM: return "ATOM";
    case DTY_W_COLORREF: return "COLORREF";
    case DTY_W_HRESULT: return "HRESULT";
    case DTY_W_WORD: return "WORD";
    case DTY_W_BYTE: return "BYTE";
    case DTY_W_HWND: return "HWND";
    case DTY_W_HDC: return "HDC";
    case DTY_W_HMENU: return "HMENU";
    case DTY_W_HINSTANCE: return "HINSTANCE";
    case DTY_W_HMODULE: return "HMODULE";
    case DTY_W_HANDLE: return "HANDLE";
    case DTY_W_HICON: return "HICON";
    case DTY_W_HCURSOR: return "HCURSOR";
    case DTY_W_HBRUSH: return "HBRUSH";
    case DTY_W_HFONT: return "HFONT";
    case DTY_W_HGDIOBJ: return "HGDIOBJ";
    case DTY_W_HKEY: return "HKEY";
    case DTY_W_HMONITOR: return "HMONITOR";
    case DTY_W_HBITMAP: return "HBITMAP";
    case DTY_W_HPEN: return "HPEN";
    case DTY_W_LPVOID: return "LPVOID";
    case DTY_W_LPCWSTR: return "LPCWSTR";
    case DTY_W_LPWSTR: return "LPWSTR";
    case DTY_W_LPCSTR: return "LPCSTR";
    case DTY_W_LPSTR: return "LPSTR";
    case DTY_W_LPRECT: return "RECT*";
    case DTY_W_LPPAINTSTRUCT: return "PAINTSTRUCT*";
    case DTY_W_LPMSG: return "MSG*";
    case DTY_W_LPWNDCLASSEXW: return "WNDCLASSEXW*";
    case DTY_W_LPPOINT: return "POINT*";
    case DTY_W_LPDWORD: return "DWORD*";
    case DTY_W_LPINT: return "int*";
    case DTY_W_WNDPROC: return "WNDPROC";
    case DTY_W_FARPROC: return "FARPROC";
    case DTY_W_RECT: return "RECT";
    case DTY_W_PAINTSTRUCT: return "PAINTSTRUCT";
    case DTY_W_POINT: return "POINT";
    case DTY_W_MSG: return "MSG";
    case DTY_W_WNDCLASSEXW: return "WNDCLASSEXW";
    default: return "";
    }
}

typedef struct {
    const char *name;
    uint8_t arity;
    uint8_t variadic;
} DecKnownArity;

static const DecKnownArity dec_known_arity_table[] = {
    { "__asprintf_chk", 3, 1 },
    { "__dprintf_chk", 3, 1 },
    { "__errno_location", 0, 0 },
    { "__execl_chk", 2, 1 },
    { "__execle_chk", 2, 1 },
    { "__execlp_chk", 2, 1 },
    { "__execv_chk", 2, 0 },
    { "__execvp_chk", 2, 0 },
    { "__fdelt_chk", 1, 0 },
    { "__fgets_chk", 4, 0 },
    { "__fgets_unlocked_chk", 4, 0 },
    { "__fprintf_chk", 3, 1 },
    { "__fread_chk", 5, 0 },
    { "__fread_unlocked_chk", 5, 0 },
    { "__getcwd_chk", 3, 0 },
    { "__longjmp_chk", 2, 0 },
    { "__memcpy_chk", 4, 0 },
    { "__memmove_chk", 4, 0 },
    { "__memset_chk", 4, 0 },
    { "__open64_2", 2, 0 },
    { "__open_2", 2, 0 },
    { "__poll_chk", 3, 0 },
    { "__ppoll_chk", 4, 0 },
    { "__printf_chk", 2, 1 },
    { "__read_chk", 4, 0 },
    { "__readlink_chk", 4, 0 },
    { "__readlinkat_chk", 5, 0 },
    { "__realpath_chk", 3, 0 },
    { "__recv_chk", 5, 0 },
    { "__recvfrom_chk", 6, 0 },
    { "__snprintf_chk", 5, 1 },
    { "__sprintf_chk", 4, 1 },
    { "__stack_chk_fail", 0, 0 },
    { "__strcat_chk", 3, 0 },
    { "__strcpy_chk", 3, 0 },
    { "__strlen_chk", 2, 0 },
    { "__strncat_chk", 4, 0 },
    { "__strncpy_chk", 4, 0 },
    { "__syslog_chk", 3, 1 },
    { "__vasprintf_chk", 4, 0 },
    { "__vdprintf_chk", 4, 0 },
    { "__vfprintf_chk", 4, 0 },
    { "__vprintf_chk", 3, 0 },
    { "__vsnprintf_chk", 6, 0 },
    { "__vsprintf_chk", 5, 0 },
    { "_exit", 1, 0 },
    { "abort", 0, 0 },
    { "accept", 3, 0 },
    { "access", 2, 0 },
    { "aligned_alloc", 2, 0 },
    { "asprintf", 2, 1 },
    { "atof", 1, 0 },
    { "atoi", 1, 0 },
    { "atol", 1, 0 },
    { "atoll", 1, 0 },
    { "basename", 1, 0 },
    { "bind", 3, 0 },
    { "bindtextdomain", 2, 0 },
    { "brk", 1, 0 },
    { "bsearch", 5, 0 },
    { "calloc", 2, 0 },
    { "chdir", 1, 0 },
    { "clearerr", 1, 0 },
    { "clearerr_unlocked", 1, 0 },
    { "clock", 0, 0 },
    { "clock_gettime", 2, 0 },
    { "close", 1, 0 },
    { "closedir", 1, 0 },
    { "connect", 3, 0 },
    { "copy_file_range", 6, 0 },
    { "dcgettext", 3, 0 },
    { "dirname", 1, 0 },
    { "dlclose", 1, 0 },
    { "dlerror", 0, 0 },
    { "dlopen", 2, 0 },
    { "dlsym", 2, 0 },
    { "dprintf", 2, 1 },
    { "dup", 1, 0 },
    { "dup2", 2, 0 },
    { "epoll_create", 1, 0 },
    { "epoll_create1", 1, 0 },
    { "epoll_ctl", 4, 0 },
    { "epoll_wait", 4, 0 },
    { "err", 2, 1 },
    { "errx", 2, 1 },
    { "eventfd", 2, 0 },
    { "execl", 2, 1 },
    { "execlp", 2, 1 },
    { "execv", 2, 1 },
    { "exit", 1, 0 },
    { "fclose", 1, 0 },
    { "fcntl", 2, 1 },
    { "feof", 1, 0 },
    { "feof_unlocked", 1, 0 },
    { "ferror", 1, 0 },
    { "ferror_unlocked", 1, 0 },
    { "fflush", 1, 0 },
    { "fflush_unlocked", 1, 0 },
    { "fgetc", 1, 0 },
    { "fgetc_unlocked", 1, 0 },
    { "fgets", 3, 0 },
    { "fgets_unlocked", 3, 0 },
    { "fileno", 1, 0 },
    { "fileno_unlocked", 1, 0 },
    { "flockfile", 1, 0 },
    { "fopen", 2, 0 },
    { "fork", 0, 0 },
    { "fprintf", 2, 1 },
    { "fputc", 2, 0 },
    { "fputc_unlocked", 2, 0 },
    { "fputs", 2, 0 },
    { "fputs_unlocked", 2, 0 },
    { "fread", 4, 0 },
    { "fread_unlocked", 4, 0 },
    { "free", 1, 0 },
    { "freeaddrinfo", 1, 0 },
    { "freopen", 3, 0 },
    { "fscanf", 2, 1 },
    { "fseek", 3, 0 },
    { "fstat", 2, 0 },
    { "ftrylockfile", 1, 0 },
    { "funlockfile", 1, 0 },
    { "fwrite", 4, 0 },
    { "fwrite_unlocked", 4, 0 },
    { "gai_strerror", 1, 0 },
    { "getaddrinfo", 4, 0 },
    { "getc", 1, 0 },
    { "getc_unlocked", 1, 0 },
    { "getchar_unlocked", 0, 0 },
    { "getcwd", 2, 0 },
    { "getdelim", 4, 0 },
    { "getegid", 0, 0 },
    { "getentropy", 2, 0 },
    { "getenv", 1, 0 },
    { "geteuid", 0, 0 },
    { "getgid", 0, 0 },
    { "getline", 3, 0 },
    { "getopt", 3, 0 },
    { "getopt_long", 5, 0 },
    { "getopt_long_only", 5, 0 },
    { "getpagesize", 0, 0 },
    { "getpgrp", 0, 0 },
    { "getpid", 0, 0 },
    { "getppid", 0, 0 },
    { "getrandom", 3, 0 },
    { "getsockopt", 5, 0 },
    { "gettext", 1, 0 },
    { "gettimeofday", 2, 0 },
    { "getuid", 0, 0 },
    { "getw", 1, 0 },
    { "gmtime", 1, 0 },
    { "gsignal", 1, 0 },
    { "htonl", 1, 0 },
    { "htons", 1, 0 },
    { "iconv_close", 1, 0 },
    { "iconv_open", 2, 0 },
    { "inet_ntop", 4, 0 },
    { "inet_pton", 3, 0 },
    { "ioctl", 2, 1 },
    { "isalnum", 1, 0 },
    { "isalpha", 1, 0 },
    { "isatty", 1, 0 },
    { "isdigit", 1, 0 },
    { "islower", 1, 0 },
    { "isspace", 1, 0 },
    { "isupper", 1, 0 },
    { "listen", 2, 0 },
    { "localtime", 1, 0 },
    { "longjmp", 2, 0 },
    { "lseek", 3, 0 },
    { "lstat", 2, 0 },
    { "malloc", 1, 0 },
    { "memcmp", 3, 0 },
    { "memcpy", 3, 0 },
    { "memmem", 4, 0 },
    { "memmove", 3, 0 },
    { "memset", 3, 0 },
    { "mmap", 6, 0 },
    { "mprotect", 3, 0 },
    { "munmap", 2, 0 },
    { "ntohl", 1, 0 },
    { "ntohs", 1, 0 },
    { "open", 2, 1 },
    { "open64", 2, 1 },
    { "opendir", 1, 0 },
    { "pclose", 1, 0 },
    { "perror", 1, 0 },
    { "pipe", 1, 0 },
    { "poll", 2, 0 },
    { "popen", 2, 0 },
    { "posix_memalign", 3, 0 },
    { "pread", 4, 0 },
    { "preadv", 4, 0 },
    { "printf", 1, 1 },
    { "pthread_attr_destroy", 1, 0 },
    { "pthread_attr_init", 1, 0 },
    { "pthread_attr_setdetachstate", 2, 0 },
    { "pthread_attr_setstacksize", 2, 0 },
    { "pthread_cond_broadcast", 1, 0 },
    { "pthread_cond_destroy", 1, 0 },
    { "pthread_cond_init", 2, 0 },
    { "pthread_cond_signal", 2, 0 },
    { "pthread_cond_timedwait", 3, 0 },
    { "pthread_cond_wait", 2, 0 },
    { "pthread_condattr_destroy", 1, 0 },
    { "pthread_condattr_init", 1, 0 },
    { "pthread_condattr_setclock", 2, 0 },
    { "pthread_create", 4, 0 },
    { "pthread_detach", 1, 0 },
    { "pthread_exit", 1, 0 },
    { "pthread_getspecific", 1, 0 },
    { "pthread_join", 2, 0 },
    { "pthread_key_create", 2, 0 },
    { "pthread_mutex_destroy", 1, 0 },
    { "pthread_mutex_init", 1, 0 },
    { "pthread_mutex_lock", 1, 0 },
    { "pthread_mutex_timedlock", 2, 0 },
    { "pthread_mutex_trylock", 1, 0 },
    { "pthread_mutex_unlock", 1, 0 },
    { "pthread_mutexattr_destroy", 1, 0 },
    { "pthread_mutexattr_init", 1, 0 },
    { "pthread_mutexattr_settype", 2, 0 },
    { "pthread_once", 2, 0 },
    { "pthread_rwlock_destroy", 1, 0 },
    { "pthread_rwlock_init", 2, 0 },
    { "pthread_rwlock_rdlock", 1, 0 },
    { "pthread_rwlock_unlock", 1, 0 },
    { "pthread_rwlock_wrlock", 1, 0 },
    { "pthread_self", 0, 0 },
    { "pthread_setspecific", 2, 0 },
    { "putc", 2, 0 },
    { "putc_unlocked", 2, 0 },
    { "putchar", 1, 0 },
    { "putchar_unlocked", 1, 0 },
    { "puts", 1, 0 },
    { "putw", 2, 0 },
    { "pwrite", 4, 0 },
    { "pwritev", 4, 0 },
    { "qsort", 4, 0 },
    { "rand", 0, 0 },
    { "read", 3, 0 },
    { "readv", 3, 0 },
    { "realloc", 2, 0 },
    { "realpath", 2, 0 },
    { "recv", 4, 0 },
    { "recvfrom", 6, 0 },
    { "regcomp", 3, 0 },
    { "regexec", 5, 0 },
    { "regfree", 1, 0 },
    { "rewind", 1, 0 },
    { "rmdir", 1, 0 },
    { "scanf", 1, 1 },
    { "sched_yield", 0, 0 },
    { "select", 5, 0 },
    { "send", 4, 0 },
    { "sendfile", 4, 0 },
    { "sendto", 6, 0 },
    { "setlocale", 2, 0 },
    { "setsockopt", 5, 0 },
    { "setvbuf", 4, 0 },
    { "shutdown", 2, 0 },
    { "sigaddset", 2, 0 },
    { "sigemptyset", 1, 0 },
    { "signal", 2, 0 },
    { "signalfd", 3, 0 },
    { "sleep", 1, 0 },
    { "snprintf", 3, 1 },
    { "socket", 3, 0 },
    { "splice", 6, 0 },
    { "sprintf", 2, 1 },
    { "srand", 1, 0 },
    { "sscanf", 2, 1 },
    { "stat", 2, 0 },
    { "strcat", 2, 0 },
    { "strchr", 2, 0 },
    { "strcmp", 2, 0 },
    { "strcpy", 2, 0 },
    { "strdup", 1, 0 },
    { "strerror", 1, 0 },
    { "strlen", 1, 0 },
    { "strncat", 3, 0 },
    { "strncmp", 3, 0 },
    { "strncpy", 3, 0 },
    { "strndup", 2, 0 },
    { "strrchr", 2, 0 },
    { "strsignal", 1, 0 },
    { "strstr", 2, 0 },
    { "strtod", 2, 0 },
    { "strtok", 2, 0 },
    { "strtok_r", 3, 0 },
    { "strtol", 3, 0 },
    { "strtoll", 3, 0 },
    { "strtoul", 3, 0 },
    { "strtoull", 3, 0 },
    { "sync", 0, 0 },
    { "syscall", 1, 1 },
    { "system", 1, 0 },
    { "tee", 4, 0 },
    { "textdomain", 1, 0 },
    { "time", 1, 0 },
    { "timerfd_create", 2, 0 },
    { "tolower", 1, 0 },
    { "toupper", 1, 0 },
    { "unlink", 1, 0 },
    { "usleep", 1, 0 },
    { "vasprintf", 3, 0 },
    { "vdprintf", 3, 0 },
    { "vfork", 0, 0 },
    { "vfprintf", 3, 0 },
    { "vmsplice", 4, 0 },
    { "vprintf", 2, 0 },
    { "vsnprintf", 4, 0 },
    { "warn", 1, 1 },
    { "warnx", 1, 1 },
    { "write", 3, 0 },
    { "writev", 3, 0 },
};

static int dec_str_compare(const char *a, size_t alen, const char *b);

/* Windows API arities used for import/IAT call recovery. */
static const DecKnownArity dec_win_arity_table[] = {
    { "BeginPaint", 2, 0 },
    { "CallWindowProcA", 5, 0 },
    { "CallWindowProcW", 5, 0 },
    { "ClientToScreen", 2, 0 },
    { "CloseHandle", 1, 0 },
    { "CoInitialize", 1, 0 },
    { "CoTaskMemFree", 1, 0 },
    { "CoUninitialize", 1, 0 },
    { "CopyFileA", 3, 0 },
    { "CopyFileW", 3, 0 },
    { "CopyMemory", 3, 0 },
    { "CreateCompatibleBitmap", 3, 0 },
    { "CreateCompatibleDC", 1, 0 },
    { "CreateDirectoryA", 2, 0 },
    { "CreateDirectoryW", 2, 0 },
    { "CreateEventA", 4, 0 },
    { "CreateEventW", 4, 0 },
    { "CreateFileA", 7, 0 },
    { "CreateFileMappingA", 6, 0 },
    { "CreateFileMappingW", 6, 0 },
    { "CreateFileW", 7, 0 },
    { "CreateFontA", 14, 0 },
    { "CreateFontIndirectA", 1, 0 },
    { "CreateFontIndirectW", 1, 0 },
    { "CreateFontW", 14, 0 },
    { "CreateMutexA", 3, 0 },
    { "CreateMutexW", 3, 0 },
    { "CreatePen", 3, 0 },
    { "CreateProcessA", 10, 0 },
    { "CreateProcessW", 10, 0 },
    { "CreateSolidBrush", 1, 0 },
    { "CreateThread", 6, 0 },
    { "CreateWindowExA", 12, 0 },
    { "CreateWindowExW", 12, 0 },
    { "DefWindowProcA", 4, 0 },
    { "DefWindowProcW", 4, 0 },
    { "DeleteCriticalSection", 1, 0 },
    { "DeleteDC", 1, 0 },
    { "DeleteFileA", 1, 0 },
    { "DeleteFileW", 1, 0 },
    { "DeleteObject", 1, 0 },
    { "DestroyWindow", 1, 0 },
    { "DeviceIoControl", 8, 0 },
    { "DialogBoxParamA", 5, 0 },
    { "DialogBoxParamW", 5, 0 },
    { "DispatchMessageA", 1, 0 },
    { "DispatchMessageW", 1, 0 },
    { "DrawTextA", 5, 0 },
    { "DrawTextExA", 6, 0 },
    { "DrawTextExW", 6, 0 },
    { "DrawTextW", 5, 0 },
    { "EnableWindow", 2, 0 },
    { "EndDialog", 2, 0 },
    { "EndPaint", 2, 0 },
    { "EnterCriticalSection", 1, 0 },
    { "ExitProcess", 1, 0 },
    { "ExitThread", 1, 0 },
    { "FillRect", 3, 0 },
    { "FindClose", 1, 0 },
    { "FindFirstFileA", 2, 0 },
    { "FindFirstFileW", 2, 0 },
    { "FindNextFileA", 2, 0 },
    { "FindNextFileW", 2, 0 },
    { "FindWindowA", 2, 0 },
    { "FindWindowW", 2, 0 },
    { "FlushInstructionCache", 3, 0 },
    { "FlushViewOfFile", 2, 0 },
    { "FormatMessageA", 7, 0 },
    { "FormatMessageW", 7, 0 },
    { "FrameRect", 3, 0 },
    { "FreeLibrary", 1, 0 },
    { "GetActiveWindow", 0, 0 },
    { "GetClassNameA", 3, 0 },
    { "GetClassNameW", 3, 0 },
    { "GetClientRect", 2, 0 },
    { "GetCommandLineA", 0, 0 },
    { "GetCommandLineW", 0, 0 },
    { "GetConsoleMode", 2, 0 },
    { "GetCurrentProcess", 0, 0 },
    { "GetCurrentProcessId", 0, 0 },
    { "GetCurrentThread", 0, 0 },
    { "GetCurrentThreadId", 0, 0 },
    { "GetCursorPos", 1, 0 },
    { "GetDC", 1, 0 },
    { "GetDesktopWindow", 0, 0 },
    { "GetDeviceCaps", 2, 0 },
    { "GetDlgItem", 2, 0 },
    { "GetDlgItemTextA", 4, 0 },
    { "GetDlgItemTextW", 4, 0 },
    { "GetEnvironmentVariableA", 3, 0 },
    { "GetEnvironmentVariableW", 3, 0 },
    { "GetFileAttributesA", 1, 0 },
    { "GetFileAttributesW", 1, 0 },
    { "GetFileSize", 2, 0 },
    { "GetFocus", 0, 0 },
    { "GetForegroundWindow", 0, 0 },
    { "GetFullPathNameA", 4, 0 },
    { "GetFullPathNameW", 4, 0 },
    { "GetLastError", 0, 0 },
    { "GetMessageA", 4, 0 },
    { "GetMessageW", 4, 0 },
    { "GetModuleFileNameA", 3, 0 },
    { "GetModuleFileNameW", 3, 0 },
    { "GetModuleHandleA", 1, 0 },
    { "GetModuleHandleW", 1, 0 },
    { "GetParent", 1, 0 },
    { "GetProcAddress", 2, 0 },
    { "GetProcessHeap", 0, 0 },
    { "GetStartupInfoA", 1, 0 },
    { "GetStartupInfoW", 1, 0 },
    { "GetStockObject", 1, 0 },
    { "GetSysColor", 1, 0 },
    { "GetSysColorBrush", 1, 0 },
    { "GetSystemDirectoryA", 2, 0 },
    { "GetSystemDirectoryW", 2, 0 },
    { "GetSystemMetrics", 1, 0 },
    { "GetSystemTimeAsFileTime", 1, 0 },
    { "GetTempPathA", 2, 0 },
    { "GetTempPathW", 2, 0 },
    { "GetTextExtentPoint32A", 4, 0 },
    { "GetTextExtentPoint32W", 4, 0 },
    { "GetTickCount", 0, 0 },
    { "GetTickCount64", 0, 0 },
    { "GetVersion", 0, 0 },
    { "GetVersionExA", 1, 0 },
    { "GetVersionExW", 1, 0 },
    { "GetWindow", 2, 0 },
    { "GetWindowDC", 1, 0 },
    { "GetWindowLongA", 2, 0 },
    { "GetWindowLongPtrA", 2, 0 },
    { "GetWindowLongPtrW", 2, 0 },
    { "GetWindowLongW", 2, 0 },
    { "GetWindowRect", 2, 0 },
    { "GetWindowTextA", 3, 0 },
    { "GetWindowTextLengthA", 1, 0 },
    { "GetWindowTextLengthW", 1, 0 },
    { "GetWindowTextW", 3, 0 },
    { "GetWindowThreadProcessId", 2, 0 },
    { "GetWindowsDirectoryA", 2, 0 },
    { "GetWindowsDirectoryW", 2, 0 },
    { "GlobalAlloc", 2, 0 },
    { "GlobalFree", 1, 0 },
    { "HeapAlloc", 3, 0 },
    { "HeapFree", 3, 0 },
    { "HeapReAlloc", 4, 0 },
    { "InflateRect", 3, 0 },
    { "InitializeCriticalSection", 1, 0 },
    { "InvalidateRect", 3, 0 },
    { "IsDebuggerPresent", 0, 0 },
    { "IsWindow", 1, 0 },
    { "IsWindowVisible", 1, 0 },
    { "KillTimer", 2, 0 },
    { "LdrLoadDll", 4, 0 },
    { "LeaveCriticalSection", 1, 0 },
    { "LoadCursorA", 2, 0 },
    { "LoadCursorW", 2, 0 },
    { "LoadIconA", 2, 0 },
    { "LoadIconW", 2, 0 },
    { "LoadImageA", 6, 0 },
    { "LoadImageW", 6, 0 },
    { "LoadLibraryA", 1, 0 },
    { "LoadLibraryExA", 3, 0 },
    { "LoadLibraryExW", 3, 0 },
    { "LoadLibraryW", 1, 0 },
    { "LoadStringA", 4, 0 },
    { "LoadStringW", 4, 0 },
    { "LocalAlloc", 2, 0 },
    { "LocalFree", 1, 0 },
    { "MapViewOfFile", 5, 0 },
    { "MessageBeep", 1, 0 },
    { "MessageBoxA", 4, 0 },
    { "MessageBoxW", 4, 0 },
    { "MoveFileA", 2, 0 },
    { "MoveFileW", 2, 0 },
    { "MoveWindow", 6, 0 },
    { "MultiByteToWideChar", 6, 0 },
    { "NtAllocateVirtualMemory", 6, 0 },
    { "NtProtectVirtualMemory", 5, 0 },
    { "NtQueryVirtualMemory", 6, 0 },
    { "OffsetRect", 3, 0 },
    { "OutputDebugStringA", 1, 0 },
    { "OutputDebugStringW", 1, 0 },
    { "PeekMessageA", 5, 0 },
    { "PeekMessageW", 5, 0 },
    { "PostMessageA", 4, 0 },
    { "PostMessageW", 4, 0 },
    { "PostQuitMessage", 1, 0 },
    { "PtInRect", 2, 0 },
    { "QueryPerformanceCounter", 1, 0 },
    { "QueryPerformanceFrequency", 1, 0 },
    { "ReadFile", 5, 0 },
    { "RegCloseKey", 1, 0 },
    { "RegOpenKeyExA", 5, 0 },
    { "RegOpenKeyExW", 5, 0 },
    { "RegQueryValueExA", 6, 0 },
    { "RegQueryValueExW", 6, 0 },
    { "RegSetValueExA", 6, 0 },
    { "RegSetValueExW", 6, 0 },
    { "RegisterClassA", 1, 0 },
    { "RegisterClassExA", 1, 0 },
    { "RegisterClassExW", 1, 0 },
    { "RegisterClassW", 1, 0 },
    { "ReleaseDC", 2, 0 },
    { "ReleaseMutex", 1, 0 },
    { "RemoveDirectoryA", 1, 0 },
    { "RemoveDirectoryW", 1, 0 },
    { "ResetEvent", 1, 0 },
    { "RtlAdjustPrivilege", 4, 0 },
    { "RtlAllocateHeap", 3, 0 },
    { "RtlCaptureContext", 1, 0 },
    { "RtlCompareMemory", 3, 0 },
    { "RtlEqualMemory", 3, 0 },
    { "RtlFillMemory", 3, 0 },
    { "RtlFreeHeap", 3, 0 },
    { "RtlGetVersion", 1, 0 },
    { "RtlInitUnicodeString", 2, 0 },
    { "RtlLookupFunctionEntry", 3, 0 },
    { "RtlMoveMemory", 3, 0 },
    { "RtlZeroMemory", 2, 0 },
    { "SHGetFolderPathA", 5, 0 },
    { "SHGetFolderPathW", 5, 0 },
    { "ScreenToClient", 2, 0 },
    { "SelectObject", 2, 0 },
    { "SendMessageA", 4, 0 },
    { "SendMessageW", 4, 0 },
    { "SetBkColor", 2, 0 },
    { "SetBkMode", 2, 0 },
    { "SetConsoleCtrlHandler", 2, 0 },
    { "SetConsoleMode", 2, 0 },
    { "SetCursorPos", 2, 0 },
    { "SetDlgItemTextA", 3, 0 },
    { "SetDlgItemTextW", 3, 0 },
    { "SetEndOfFile", 1, 0 },
    { "SetEvent", 1, 0 },
    { "SetFilePointer", 4, 0 },
    { "SetFocus", 1, 0 },
    { "SetForegroundWindow", 1, 0 },
    { "SetLastError", 1, 0 },
    { "SetParent", 2, 0 },
    { "SetRect", 5, 0 },
    { "SetTextColor", 2, 0 },
    { "SetTimer", 4, 0 },
    { "SetUnhandledExceptionFilter", 1, 0 },
    { "SetWindowLongA", 3, 0 },
    { "SetWindowLongPtrA", 3, 0 },
    { "SetWindowLongPtrW", 3, 0 },
    { "SetWindowLongW", 3, 0 },
    { "SetWindowPos", 7, 0 },
    { "SetWindowTextA", 2, 0 },
    { "SetWindowTextW", 2, 0 },
    { "ShowWindow", 2, 0 },
    { "Sleep", 1, 0 },
    { "SysAllocString", 1, 0 },
    { "SysFreeString", 1, 0 },
    { "TerminateProcess", 2, 0 },
    { "TlsAlloc", 0, 0 },
    { "TlsFree", 1, 0 },
    { "TlsGetValue", 1, 0 },
    { "TlsSetValue", 2, 0 },
    { "TranslateMessage", 1, 0 },
    { "UnmapViewOfFile", 1, 0 },
    { "UnregisterClassA", 2, 0 },
    { "UnregisterClassW", 2, 0 },
    { "UpdateWindow", 1, 0 },
    { "ValidateRect", 2, 0 },
    { "VirtualAlloc", 4, 0 },
    { "VirtualFree", 3, 0 },
    { "VirtualProtect", 4, 0 },
    { "VirtualQuery", 3, 0 },
    { "WSACleanup", 0, 0 },
    { "WSAStartup", 2, 0 },
    { "WaitForMultipleObjects", 4, 0 },
    { "WaitForSingleObject", 2, 0 },
    { "WideCharToMultiByte", 8, 0 },
    { "WriteConsoleA", 5, 0 },
    { "WriteConsoleW", 5, 0 },
    { "WriteFile", 5, 0 },
    { "_snprintf", 3, 1 },
    { "_snwprintf", 3, 1 },
    { "accept", 3, 0 },
    { "bind", 3, 0 },
    { "closesocket", 1, 0 },
    { "connect", 3, 0 },
    { "freeaddrinfo", 1, 0 },
    { "getaddrinfo", 4, 0 },
    { "gethostbyname", 1, 0 },
    { "htonl", 1, 0 },
    { "htons", 1, 0 },
    { "inet_addr", 1, 0 },
    { "listen", 2, 0 },
    { "lstrcatA", 2, 0 },
    { "lstrcatW", 2, 0 },
    { "lstrcmpA", 2, 0 },
    { "lstrcmpW", 2, 0 },
    { "lstrcmpiA", 2, 0 },
    { "lstrcmpiW", 2, 0 },
    { "lstrcpyA", 2, 0 },
    { "lstrcpyW", 2, 0 },
    { "lstrcpynA", 3, 0 },
    { "lstrcpynW", 3, 0 },
    { "lstrlenA", 1, 0 },
    { "lstrlenW", 1, 0 },
    { "ntohl", 1, 0 },
    { "ntohs", 1, 0 },
    { "recv", 4, 0 },
    { "send", 4, 0 },
    { "socket", 3, 0 },
    { "sprintf_s", 3, 1 },
    { "wsprintfA", 2, 1 },
    { "wsprintfW", 2, 1 },
    { "wvsprintfA", 3, 0 },
    { "wvsprintfW", 3, 0 },
};

static const DecKnownArity *dec_win_arity_bsearch(const char *name, size_t len)
{
    size_t lo = 0, hi = sizeof dec_win_arity_table / sizeof dec_win_arity_table[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = dec_str_compare(name, len, dec_win_arity_table[mid].name);
        if (c == 0) return &dec_win_arity_table[mid];
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

static int dec_str_compare(const char *a, size_t alen, const char *b)
{
    size_t n = strlen(b);
    size_t m = alen < n ? alen : n;
    int c = memcmp(a, b, m);
    if (c) return c;
    if (alen == n) return 0;
    return alen < n ? -1 : 1;
}

static const DecKnownArity *dec_known_bsearch(const char *name, size_t len)
{
    size_t lo = 0, hi = sizeof dec_known_arity_table / sizeof dec_known_arity_table[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = dec_str_compare(name, len, dec_known_arity_table[mid].name);
        if (c == 0)
            return &dec_known_arity_table[mid];
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return NULL;
}

static const DecKnownSig *dec_win_sig_lookup(const uint8_t *name, size_t len);
static const DecKnownSig *dec_known_sig(const uint8_t *name, size_t len);

static int dec_known_arity(const uint8_t *name, size_t len, int *max_only)
{
    if (!name || !len)
        return -1;
    const char *nm = (const char *)name;
    const DecKnownArity *e = dec_known_bsearch(nm, len);
    if (!e) e = dec_win_arity_bsearch(nm, len);
    if (!e) {
        const DecKnownSig *ws = dec_win_sig_lookup(name, len);
        if (ws) {
            *max_only = ws->variadic;
            return ws->nargs;
        }
    }
    if (!e) {
        /* glibc emits ABI-tagged aliases such as __isoc99_sscanf and
           __isoc23_strtoul; the underlying prototype is unchanged. */
        static const char *const prefixes[] = {
            "__isoc99_", "__isoc23_", "__isoc23_", "__isoc94_", "__isoc2a_",
            "__builtin_", "__GI_", "__REDIRECT_", "__hidden_",
        };
        for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0] && !e; ++i) {
            size_t pl = strlen(prefixes[i]);
            if (len > pl && !memcmp(nm, prefixes[i], pl))
                e = dec_known_bsearch(nm + pl, len - pl);
        }
        if (!e && len > 4 && !memcmp(nm + len - 4, "_2", 2))
            e = dec_known_bsearch(nm, len - 2);
    }
    if (!e)
        return -1;
    *max_only = e->variadic;
    return e->arity;
}

/* Resolve the arity of a direct callee that is a thin tail-jump wrapper
   around a known import (for example a local getc wrapper). */
static int dec_wrapper_arity(uint64_t target, int *variadic, int depth)
{
    if (!target || depth > 4 || !is_exec_va(target) || !cfg_ensure_handle())
        return -1;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    int var = 0;
    if (plt_name_for_va(target, NULL, NULL, &nm, &nl) && nm && nl) {
        int a = dec_known_arity(nm, nl, &var);
        if (a >= 0) { *variadic = var; return a; }
    }
    if (find_name_for_target(target, &nm, &nl) && nm && nl) {
        int a = dec_known_arity(nm, nl, &var);
        if (a >= 0) { *variadic = var; return a; }
    }
    uint64_t off = 0, avail = 0;
    if (!va_to_file(target, &off, &avail) || avail < 1)
        return -1;
    uint8_t buf[64];
    size_t len = avail < sizeof buf ? (size_t)avail : sizeof buf;
    memcpy(buf, G.map + off, len);
    cs_insn *insns = NULL;
    size_t cnt = cs_disasm(G.cfg_handle, buf, len, target, 2, &insns);
    int res = -1;
    if (cnt >= 1 && insns) {
        const cs_x86 *x = insns[0].id == X86_INS_JMP && insns[0].detail
                        ? &insns[0].detail->x86 : NULL;
        if (x && x->op_count >= 1 && x->operands[0].type == X86_OP_IMM) {
            uint64_t t = (uint64_t)x->operands[0].imm;
            if (t != target)
                res = dec_wrapper_arity(t, variadic, depth + 1);
        } else if (x && x->op_count >= 1
                   && x->operands[0].type == X86_OP_MEM
                   && (x->operands[0].mem.base == X86_REG_RIP
                       || (x->operands[0].mem.base == X86_REG_INVALID
                           && x->operands[0].mem.index == X86_REG_INVALID))) {
            uint64_t got = x->operands[0].mem.base == X86_REG_RIP
                ? (uint64_t)(insns[0].address + insns[0].size
                             + (uint64_t)x->operands[0].mem.disp)
                : (uint64_t)x->operands[0].mem.disp;
            const GotRel *gr = got_lookup(got);
            if (gr && gr->name && gr->name_len) {
                int a = dec_known_arity(gr->name, gr->name_len, &var);
                if (a >= 0) { *variadic = var; res = a; }
            }
        }
    }
    if (insns)
        cs_free(insns, cnt);
    return res;
}

static int dec_thunk_import_name_depth(uint64_t target, const uint8_t **nm,
                                       size_t *nl, int depth)
{
    if (!target || depth > 3 || !is_exec_va(target) || !cfg_ensure_handle())
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(target, &off, &avail) || avail < 2)
        return 0;
    uint8_t buf[48];
    size_t len = avail < sizeof buf ? (size_t)avail : sizeof buf;
    memcpy(buf, G.map + off, len);
    cs_insn *insns = NULL;
    size_t cnt = cs_disasm(G.cfg_handle, buf, len, target, 4, &insns);
    int res = 0;
    uint64_t reg_addr[16];
    memset(reg_addr, 0, sizeof reg_addr);
    for (size_t ii = 0; insns && ii < cnt && !res; ++ii) {
        const cs_insn *ci = &insns[ii];
        if (!ci->detail)
            continue;
        const cs_x86 *x = &ci->detail->x86;
        if (!strcmp(ci->mnemonic, "endbr64") || !strcmp(ci->mnemonic, "endbr32")
            || !strcmp(ci->mnemonic, "nop"))
            continue;
        if (!strcmp(ci->mnemonic, "mov") && x->op_count >= 2
            && x->operands[0].type == X86_OP_REG
            && x->operands[1].type == X86_OP_MEM) {
            int rc = reg_canon_idx(x->operands[0].reg);
            uint64_t addr = 0;
            int have = 0;
            const cs_x86_op *m = &x->operands[1];
            if (m->mem.base == X86_REG_RIP) {
                addr = (uint64_t)(ci->address + ci->size + (uint64_t)m->mem.disp);
                have = 1;
            } else if (m->mem.base == X86_REG_INVALID
                       && m->mem.index == X86_REG_INVALID) {
                addr = (uint64_t)m->mem.disp;
                have = 1;
            }
            if (rc >= 0 && rc < 16 && have)
                reg_addr[rc] = addr;
            continue;
        }
        if (!strcmp(ci->mnemonic, "jmp") && x->op_count >= 1) {
            uint64_t got = 0;
            int have_got = 0;
            if (x->operands[0].type == X86_OP_MEM) {
                if (x->operands[0].mem.base == X86_REG_RIP) {
                    got = (uint64_t)(ci->address + ci->size
                                     + (uint64_t)x->operands[0].mem.disp);
                    have_got = 1;
                } else if (x->operands[0].mem.base == X86_REG_INVALID
                           && x->operands[0].mem.index == X86_REG_INVALID) {
                    got = (uint64_t)x->operands[0].mem.disp;
                    have_got = 1;
                }
            } else if (x->operands[0].type == X86_OP_REG) {
                int rc = reg_canon_idx(x->operands[0].reg);
                if (rc >= 0 && rc < 16 && reg_addr[rc]) {
                    got = reg_addr[rc];
                    have_got = 1;
                }
            } else if (x->operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t)x->operands[0].imm;
                if (t && t != target)
                    res = dec_thunk_import_name_depth(t, nm, nl, depth + 1);
            }
            if (have_got) {
                const GotRel *gr = got_lookup(got);
                if (gr && gr->name && gr->name_len) {
                    if (nm) *nm = gr->name;
                    if (nl) *nl = gr->name_len;
                    res = 1;
                }
            }
        }
    }
    if (insns) cs_free(insns, cnt);
    return res;
}

static int dec_thunk_import_name(uint64_t target, const uint8_t **nm, size_t *nl)
{
    return dec_thunk_import_name_depth(target, nm, nl, 0);
}

/* True when target's entry is a tail-jump/PLT thunk whose body forwards
   arguments untouched; scanning that body for argument reads would falsely
   trim real call arguments. */
static int dec_thin_wrapper(uint64_t target, int depth)
{
    if (!target || depth > 4 || !is_exec_va(target) || !cfg_ensure_handle())
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(target, &off, &avail) || avail < 2)
        return 0;
    uint8_t buf[32];
    size_t len = avail < sizeof buf ? (size_t)avail : sizeof buf;
    memcpy(buf, G.map + off, len);
    cs_insn *insns = NULL;
    size_t cnt = cs_disasm(G.cfg_handle, buf, len, target, 2, &insns);
    int res = 0;
    if (insns && cnt >= 1) {
        const cs_insn *ci = &insns[0];
        /* endbr64/endbr32/padding before a tail jump is common on CET hosts */
        if (cnt >= 2 && (!strcmp(ci->mnemonic, "endbr64")
                         || !strcmp(ci->mnemonic, "endbr32")
                         || !strcmp(ci->mnemonic, "nop")))
            ci = &insns[1];
        if (!strcmp(ci->mnemonic, "jmp") && ci->detail) {
            const cs_x86 *x = &ci->detail->x86;
            if (x->op_count >= 1) {
                if (x->operands[0].type == X86_OP_IMM) {
                    uint64_t t = (uint64_t)x->operands[0].imm;
                    res = t != target;
                } else if (x->operands[0].type == X86_OP_MEM
                           && x->operands[0].mem.base == X86_REG_RIP) {
                    res = 1;
                }
            }
        }
    }
    if (insns)
        cs_free(insns, cnt);
    (void)depth;
    return res;
}

static void dec_insn_use_def(const cs_insn *ci, uint16_t *use_out,
                             uint16_t *def_out);

/* Count distinct integer argument registers a direct local callee reads.
   Used only to trim phantom arguments created by registers that merely held
   expression temporaries at the call site and were never part of the callee's
   parameter list. Bounded to 128 instructions / 512 bytes and cached per
   decompile request. */
static int dec_callee_arg_count(DecCtx *cx, uint64_t target)
{
    if (!cx || !target)
        return -1;
    for (size_t i = 0; i < cx->arity_n; ++i)
        if (cx->arity_addr[i] == target)
            return (int)cx->arity_val[i];
    if (!is_exec_va(target) || !cfg_ensure_handle())
        return -1;
    RexFunc rf;
    memset(&rf, 0, sizeof rf);
    if (!fast_resolve_func(target, &rf, 0) || rf.addr != target
        || rf.end <= rf.addr)
        return -1;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(target, &off, &avail) || avail < 1)
        return -1;
    uint64_t size = rf.end - rf.addr;
    if (size > 512)
        size = 512;
    if (avail < size)
        size = avail;
    cs_insn *insns = NULL;
    size_t cnt = cs_disasm(G.cfg_handle, G.map + off, (size_t)size, target,
                           128, &insns);
    if (!insns || cnt == 0) {
        if (insns)
            cs_free(insns, cnt);
        return -1;
    }
    uint16_t argmask = 0;
    for (int ai = 0; ai < dec_arg_count; ++ai)
        argmask = (uint16_t)(argmask | (1u << dec_arg_regs[ai]));
    uint16_t live = argmask, read = 0;
    for (size_t i = 0; i < cnt; ++i) {
        const cs_insn *ci = &insns[i];
        uint16_t use = 0, def = 0;
        dec_insn_use_def(ci, &use, &def);
        read = (uint16_t)(read | (use & live & argmask));
        live = (uint16_t)(live & ~def);
        if (insn_is_ret(ci))
            break;
        if (ci->id == X86_INS_JMP)
            break;
    }
    cs_free(insns, cnt);
    int last = -1;
    for (int ai = 0; ai < dec_arg_count; ++ai)
        if (read & (1u << dec_arg_regs[ai]))
            last = ai;
    int res = last + 1;
    if (cx->arity_n < 16) {
        cx->arity_addr[cx->arity_n] = target;
        cx->arity_val[cx->arity_n] = (int8_t)res;
        cx->arity_n++;
    }
    return res;
}

enum {
    DEC_ARITY_NONE = 0,
    DEC_ARITY_DWARF,
    DEC_ARITY_KNOWN,
    DEC_ARITY_HEURISTIC,
    DEC_ARITY_ABI,
};

static int dec_call_arity(DecCtx *cx, const DecState *s, int direct,
                          uint64_t target, const uint8_t *name, size_t name_len,
                          int *source_out)
{
    if (source_out) *source_out = DEC_ARITY_NONE;
    if (direct) {
        int n = dec_dwarf_param_count(target);
        if (n >= 0 && n <= 6) {
            if (source_out) *source_out = DEC_ARITY_DWARF;
            return n;
        }
    }
    int argc = 0;
    for (int ai = 0; ai < dec_arg_count; ++ai) {
        int c = dec_arg_regs[ai];
        if (s->arg_written & (1u << c))
            argc = ai + 1;
    }
    if (argc > dec_arg_count) argc = dec_arg_count;
    int variadic = 0;
    int known = name && name_len ? dec_known_arity(name, name_len, &variadic) : -1;
    if (known < 0 && direct && target)
        known = dec_wrapper_arity(target, &variadic, 0);
    int max_args = G.image_format == IMAGE_FMT_PE ? DEC_MAX_CALL_ARGS : 6;
    if (G.image_format == IMAGE_FMT_PE && max_args > (int)sizeof ((DecNode *)0)->args / (int)sizeof(uint16_t))
        max_args = (int)(sizeof ((DecNode *)0)->args / sizeof(uint16_t));
    if (known >= 0) {
        if (known > max_args) known = max_args;
        if (variadic)
            argc = argc > known ? argc : known;
        else
            argc = known;
        if (source_out) *source_out = DEC_ARITY_KNOWN;
    } else {
        if (source_out) *source_out = DEC_ARITY_ABI;
        if (direct && target) {
            /* PLT/import stubs forward arguments without touching them; scanning
               the stub body would report zero live argument registers and erase
               real call arguments. Only use a real local function body. The
               callee scan also recovers arguments forwarded unchanged from the
               caller's own incoming registers, where arg_written is still zero. */
            const uint8_t *pnm = NULL;
            size_t pnl = 0;
            int is_plt = plt_name_for_va(target, NULL, NULL, &pnm, &pnl);
            if (!is_plt && !dec_thin_wrapper(target, 0)) {
                int callee_n = dec_callee_arg_count(cx, target);
                if (callee_n >= 0 && callee_n != argc) {
                    argc = callee_n;
                    if (source_out) *source_out = DEC_ARITY_HEURISTIC;
                }
            }
        }
    }
    return argc;
}

static int dec_node_addr_value(const DecCtx *cx, uint16_t id,
                               uint64_t *out, int depth)
{
    if (!cx || !id || id >= DEC_POOL_MAX || depth > 4)
        return 0;
    const DecNode *n = &cx->nodes[id];
    if (n->kind == DEX_IMM) {
        if (n->imm >= 0x1000) {
            *out = (uint64_t)n->imm;
            return 1;
        }
        return 0;
    }
    if ((n->kind == DEX_LOAD || n->kind == DEX_LEA)
        && !n->a && !n->b) {
        int64_t v = n->imm;
        if (v >= 0x1000) {
            *out = (uint64_t)v;
            return 1;
        }
    }
    if (n->kind == DEX_LOAD && n->a && !n->b && n->imm == 0)
        return dec_node_addr_value(cx, n->a, out, depth + 1);
    if (n->kind == DEX_CAST || n->kind == DEX_FCAST)
        return dec_node_addr_value(cx, n->a, out, depth + 1);
    if (n->kind == DEX_BIN && n->op == DOP_ADD) {
        uint64_t a = 0, b = 0;
        int ha = dec_node_addr_value(cx, n->a, &a, depth + 1);
        int hb = dec_node_addr_value(cx, n->b, &b, depth + 1);
        if (ha && hb) { *out = a + b; return 1; }
        if (ha && cx->nodes[n->b].kind == DEX_IMM) {
            *out = a + (uint64_t)cx->nodes[n->b].imm;
            return 1;
        }
        if (hb && cx->nodes[n->a].kind == DEX_IMM) {
            *out = b + (uint64_t)cx->nodes[n->a].imm;
            return 1;
        }
    }
    return 0;
}

static uint16_t dec_build_call(DecCtx *cx, const DecState *s,
                               const cs_insn *ci, const RInsn *ri, int render)
{
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 1)
        return 0;
    const cs_x86_op *op = &x->operands[0];
    uint64_t target = 0;
    int direct = 0;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    uint16_t indirect = 0;
    const uint8_t *iname = NULL;
    size_t iname_len = 0;
    if (op->type == X86_OP_IMM) {
        target = (uint64_t)op->imm;
        if (!x86_direct_call_target(ci, &target))
            target = (uint64_t)op->imm;
        direct = 1;
    } else if (op->type == X86_OP_MEM
               && (op->mem.base == X86_REG_RIP
                   || (G.image_format == IMAGE_FMT_PE
                       && op->mem.base == X86_REG_INVALID
                       && op->mem.index == X86_REG_INVALID))) {
        uint64_t got = op->mem.base == X86_REG_RIP
            ? (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp)
            : (uint64_t)op->mem.disp;
        const GotRel *gr = got_lookup(got);
        if (gr) {
            iname = gr->name;
            iname_len = gr->name_len;
            direct = 1;
        } else {
            indirect = dec_mem_node(cx, s, op, ci, 64, 0, NULL);
        }
    } else {
        indirect = dec_eval_operand(cx, s, op, ci, 64, 0);
    }
    if (!direct && indirect) {
        uint64_t addr = 0;
        if (dec_node_addr_value(cx, indirect, &addr, 0)) {
            const GotRel *gr = got_lookup(addr);
            if (gr && gr->name && gr->name_len) {
                iname = gr->name;
                iname_len = gr->name_len;
                direct = 1;
            }
        }
    }
    if (direct && !iname) {
        if (!find_name_for_target(target, &nm, &nl)) {
            nm = NULL;
            nl = 0;
        }
        const uint8_t *tn = NULL;
        size_t tl = 0;
        if (!nm && dec_thunk_import_name(target, &tn, &tl)) {
            iname = tn;
            iname_len = tl;
            nm = tn;
            nl = tl;
        }
    }
    /* A local function can share a libc name without sharing its prototype. */
    const uint8_t *import = iname;
    size_t import_len = iname_len;
    if (direct && !import)
        plt_name_for_va(target, NULL, NULL, &import, &import_len);
    int arity_src = DEC_ARITY_NONE;
    int argc = dec_call_arity(cx, s, direct && !iname, target, import, import_len,
                              &arity_src);
    uint8_t call_ty = DTY_NONE;
    if (import && import_len) {
        const DecKnownSig *cs = dec_known_sig(import, import_len);
        if (cs) call_ty = cs->ret;
    } else if (nm && nl) {
        const DecKnownSig *cs = dec_known_sig(nm, nl);
        if (cs) call_ty = cs->ret;
    }
    if (cx && render && direct && !iname && !nm && target)
        dec_note_direct_proto(cx, target, (unsigned)argc, call_ty);
    if (cx && render) {
        cx->n_calls++;
        if (arity_src == DEC_ARITY_HEURISTIC) {
            cx->heuristic_arity_calls++;
            cx->abi_assumed_calls++;
        } else if (arity_src == DEC_ARITY_ABI) {
            cx->abi_assumed_calls++;
            cx->heuristic_arity_calls++;
        }
        if (!iname && !nm && !direct) {
            cx->unresolved_calls++;
            if (cx->npartials < DEC_MAX_PARTIAL) {
                DecPartial *p = &cx->partials[cx->npartials++];
                p->at = ri ? ri->va : 0;
                snprintf(p->reason, sizeof p->reason, "%s", "unresolved_indirect_call");
                snprintf(p->detail, sizeof p->detail, "%s", "call target not resolved");
            }
        }
        if (arity_src == DEC_ARITY_ABI || arity_src == DEC_ARITY_HEURISTIC) {
            if (cx->npartials < DEC_MAX_PARTIAL) {
                DecPartial *p = &cx->partials[cx->npartials++];
                p->at = ri ? ri->va : 0;
                snprintf(p->reason, sizeof p->reason, "%s", "heuristic_arity");
                snprintf(p->detail, sizeof p->detail, "%s",
                         arity_src == DEC_ARITY_HEURISTIC
                         ? "argument count inferred from callee scan"
                         : "argument count assumed from ABI registers");
            }
        }
    }
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_CALL;
    n.flags = (uint8_t)((argc > 7 ? 7 : argc) | (direct ? 8 : 0));
    n.op = call_ty;
    n.width = 64;
    n.nargs = (uint8_t)argc;
    if (iname) {
        n.text = (const char *)iname;
        n.text_len = iname_len;
    } else if (nm) {
        n.text = (const char *)nm;
        n.text_len = nl;
    } else if (direct) {
        n.imm = (int64_t)target;
    } else {
        n.a = indirect;
    }
    for (int ai = 0; ai < argc; ++ai) {
        uint16_t id = 0;
        if (G.image_format == IMAGE_FMT_PE && ai >= dec_arg_count) {
            int64_t off = 0x20 + (int64_t)(ai - dec_arg_count) * 8;
            int slot = -1;
            for (int si = 0; si < (int)dec_nlocals; ++si)
                if (dec_locals[si].off == off) { slot = si; break; }
            if (slot >= 0) {
                id = s->slot[slot];
                if (id == DEC_UNKNOWN || !id)
                    id = dec_make_local(cx, slot, 64);
            } else {
                cs_x86_op mop;
                memset(&mop, 0, sizeof mop);
                mop.type = X86_OP_MEM;
                mop.size = 8;
                mop.mem.base = X86_REG_RSP;
                mop.mem.disp = off;
                id = dec_mem_node(cx, s, &mop, ci, 64, 0, NULL);
            }
        } else {
            int c = dec_arg_regs[ai];
            id = dec_state_reg_raw(cx, s, c);
            if (!id)
                id = dec_make_reg(cx, c, 64);
        }
        n.args[ai] = id;
    }
    (void)ri;
    return dec_node_intern(cx, &n);
}

static void dec_clear_caller_saved(DecState *s)
{
    static const int clobber[9] = { 0, 2, 3, 4, 5, 8, 9, 10, 11 };
    for (int i = 0; i < 9; ++i) {
        int c = clobber[i];
        if (G.image_format == IMAGE_FMT_PE && (c == 4 || c == 5))
            continue; /* Windows x64 preserves rsi/rdi */
        s->reg[c] = DEC_UNKNOWN;
    }
    for (int i = 0; i < 16; ++i)
        s->xmm[i] = DEC_UNKNOWN;
    s->arg_written = 0;
}

static void dec_update_arg_written(DecState *s, int canon)
{
    if (canon < 0 || canon >= 16)
        return;
    for (int ai = 0; ai < dec_arg_count; ++ai)
        if (dec_arg_regs[ai] == canon) {
            s->arg_written = (uint16_t)(s->arg_written | (1u << canon));
            return;
        }
}

static void dec_emit_buf_line(uint64_t va, Buf *b)
{
    if (b && b->len)
        sline_push(va, (const char *)b->data, b->len, 0, 0);
}

static void dec_emit_lvalue(DecCtx *cx, const DecState *s, Buf *out,
                            const cs_x86_op *op, const cs_insn *ci,
                            unsigned width_bits)
{
    if (op->type == X86_OP_REG) {
        int c = reg_canon_idx(op->reg);
        if (c >= 0 && (dec_signature_param_mask & (1u << c)))
            dec_put_reg_width(out, c, width_bits ? width_bits : 64);
        else if (c >= 0)
            dec_put_readable_reg(cx, out, c, width_bits ? width_bits : 64);
        else
            buf_lit(out, "?");
        return;
    }
    if (op->type == X86_OP_MEM) {
        uint16_t memid = dec_mem_node(cx, s, op, ci, width_bits, 0, NULL);
        if (memid)
            dec_expr_emit_prec(cx, out, memid, 8, 0);
        else
            buf_lit(out, "?");
        return;
    }
    buf_lit(out, "?");
}

static void dec_store_value(DecCtx *cx, DecState *s, uint64_t va,
                            const cs_insn *ci, const cs_x86_op *dest,
                            uint16_t val, unsigned width_bits, int render)
{
    if (dest->type == X86_OP_REG) {
        int c = reg_canon_idx(dest->reg);
        if (c >= 0) {
            s->reg[c] = dec_adjust_width(cx, val, width_bits, 0);
            dec_update_arg_written(s, c);
            return;
        }
    }
    if (dest->type != X86_OP_MEM)
        return;
    int slot = dec_slot_for_mem(dest);
    int field_base = -1;
    const char *field_name = NULL;
    if (slot >= 0) {
        uint16_t stored = dec_adjust_width(cx, val, width_bits, 0);
        s->slot[slot] = stored;
        int found_field = dec_local_struct_field(slot, &field_base, NULL,
                                                 NULL, &field_name);
        if (!found_field) {
            uint8_t own = dec_ty_local_final(slot);
            if (dec_win_struct_ty(own)) {
                const char *fn = dec_win_struct_field_name(own, 0);
                if (fn) {
                    field_base = slot;
                    field_name = fn;
                    found_field = 1;
                }
            }
        }
        if (found_field && field_base >= 0) {
            cx->local_used[field_base] = 1;
            if (!render)
                return;
            Buf fl = {0};
            buf_lit(&fl, "local_");
            buf_dec(&fl, (uint64_t)dec_locals[field_base].off);
            buf_ch(&fl, '.');
            buf_lit(&fl, field_name);
            buf_lit(&fl, " = ");
            dec_expr_emit_prec(cx, &fl, stored, 0, 0);
            buf_ch(&fl, ';');
            dec_emit_buf_line(va, &fl);
            free(fl.data);
            return;
        }
        if (!cx->local_escaped[slot] && !cx->local_materialized[slot])
            return;
    }
    if (!render)
        return;
    Buf line = {0};
    if (slot >= 0) {
        cx->local_used[slot] = 1;
        buf_lit(&line, "local_");
        buf_dec(&line, (uint64_t)(dec_locals[slot].off < 0
                                  ? -dec_locals[slot].off : dec_locals[slot].off));
    } else {
        uint16_t memid = dec_mem_node(cx, s, dest, ci, width_bits, 0, NULL);
        if (memid)
            dec_expr_emit_prec(cx, &line, memid, 0, 0);
        else
            buf_lit(&line, "?");
    }
    buf_lit(&line, " = ");
    dec_expr_emit_prec(cx, &line, val, 0, 0);
    buf_ch(&line, ';');
    dec_emit_buf_line(va, &line);
    free(line.data);
}

static void dec_store_fp(DecCtx *cx, DecState *s, uint64_t va,
                         const cs_insn *ci, const cs_x86_op *dest,
                         uint16_t val, unsigned width, int render)
{
    if (!dest || !val)
        return;
    if (dest->type == X86_OP_REG) {
        int xi = dec_xmm_index(dest->reg);
        if (xi >= 0)
            s->xmm[xi] = dec_adjust_fp(cx, val, width);
        return;
    }
    if (dest->type != X86_OP_MEM)
        return;
    int slot = dec_slot_for_mem(dest);
    if (slot >= 0) {
        s->slot[slot] = dec_adjust_fp(cx, val, width);
        if (!cx->local_escaped[slot] && !cx->local_materialized[slot])
            return;
    }
    if (!render)
        return;
    uint16_t addr = dec_mem_node(cx, s, dest, ci, 64, 1, NULL);
    Buf line = {0};
    const char *ty = width == 32 ? "float" : "double";
    buf_lit(&line, "*(");
    buf_lit(&line, ty);
    buf_lit(&line, "*)(");
    dec_expr_emit_prec(cx, &line, addr, 0, 0);
    buf_lit(&line, ") = ");
    dec_expr_emit_prec(cx, &line, val, 0, 0);
    buf_ch(&line, ';');
    dec_emit_buf_line(va, &line);
    free(line.data);
}

static int dec_is_cmp_or_test(const cs_insn *ci)
{
    const char *mn = ci->mnemonic;
    return !strcmp(mn, "cmp") || !strcmp(mn, "test")
        || !strncmp(mn, "ucomi", 5) || !strncmp(mn, "comi", 4);
}

static void dec_capture_cond(DecCtx *cx, const DecState *s,
                             const cs_insn *ci, DCond *cond, int render)
{
    if (!cond || !ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 2)
        return;
    cond->fp = 0;
    uint16_t lid = dec_eval_operand(cx, s, &x->operands[0], ci,
                                    x->operands[0].size * 8u, 0);
    uint16_t rid = dec_eval_operand(cx, s, &x->operands[1], ci,
                                    x->operands[1].size * 8u, 0);
    int is_test = !strcmp(ci->mnemonic, "test");
    cond->lid = lid;
    cond->rid = rid;
    cond->resid = 0;
    cond->valid = lid != 0 || rid != 0;
    if (is_test && lid == rid) {
        cond->kind = 1;
        cond->resid = lid;
    } else {
        cond->kind = is_test ? 2 : 0;
    }
    if (!render)
        return;
    Buf lhs = {0}, rhs = {0};
    dec_expr_emit_prec(cx, &lhs, lid, 0, 0);
    dec_expr_emit_prec(cx, &rhs, rid, 0, 0);
    dec_copy_buf(cond->lhs, sizeof cond->lhs, &lhs);
    cond->rhs[0] = 0;
    if (cond->kind != 1)
        dec_copy_buf(cond->rhs, sizeof cond->rhs, &rhs);
    free(lhs.data);
    free(rhs.data);
}

static void dec_capture_fp_cond(DecCtx *cx, const DecState *s,
                                const cs_insn *ci, DCond *cond, int render)
{
    if (!cond || !ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 2)
        return;
    const char *mn = ci->mnemonic;
    size_t ml = strlen(mn);
    unsigned width = ml >= 2 && !strcmp(mn + ml - 2, "sd") ? 64 : 32;
    uint16_t l = dec_fp_operand(cx, s, &x->operands[0], ci, width);
    uint16_t r = dec_fp_operand(cx, s, &x->operands[1], ci, width);
    cond->valid = 1;
    cond->kind = 0;
    cond->fp = 1;
    cond->lid = l;
    cond->rid = r;
    cond->resid = 0;
    if (!render)
        return;
    Buf lhs = {0}, rhs = {0};
    dec_expr_emit_prec(cx, &lhs, l, 0, 0);
    dec_expr_emit_prec(cx, &rhs, r, 0, 0);
    dec_copy_buf(cond->lhs, sizeof cond->lhs, &lhs);
    dec_copy_buf(cond->rhs, sizeof cond->rhs, &rhs);
    free(lhs.data);
    free(rhs.data);
}

static void dec_set_result_cond(DecCtx *cx, const DecState *s, uint16_t result,
                                unsigned width_bits, DCond *cond, int render)
{
    (void)s;
    if (!cond)
        return;
    if (!result) {
        cond->valid = 0;
        return;
    }
    cond->valid = 1;
    cond->kind = 1;
    cond->fp = 0;
    cond->lid = 0;
    cond->rid = 0;
    cond->resid = result;
    if (render) {
        Buf tmp = {0};
        dec_expr_emit_prec(cx, &tmp, result, 0, 0);
        dec_copy_buf(cond->lhs, sizeof cond->lhs, &tmp);
        cond->rhs[0] = 0;
        free(tmp.data);
    }
    (void)width_bits;
}

static uint8_t dec_binop_for_mnemonic(const char *mn)
{
    if (!strcmp(mn, "add")) return DOP_ADD;
    if (!strcmp(mn, "sub")) return DOP_SUB;
    if (!strcmp(mn, "and")) return DOP_AND;
    if (!strcmp(mn, "or")) return DOP_OR;
    if (!strcmp(mn, "xor")) return DOP_XOR;
    if (!strcmp(mn, "imul") || !strcmp(mn, "mul")) return DOP_MUL;
    if (!strcmp(mn, "shl") || !strcmp(mn, "sal")) return DOP_SHL;
    if (!strcmp(mn, "shr")) return DOP_SHR;
    if (!strcmp(mn, "sar")) return DOP_SAR;
    if (!strcmp(mn, "rol")) return DOP_ROL;
    if (!strcmp(mn, "ror")) return DOP_ROR;
    return 0;
}

static void dec_apply_binary(DecCtx *cx, DecState *s, const cs_insn *ci,
                             const RInsn *ri, uint8_t op, DCond *cond,
                             int render)
{
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 2)
        return;
    const cs_x86_op *dst = &x->operands[0];
    const cs_x86_op *src = &x->operands[1];
    unsigned width = dst->size * 8u;
    if (!width) width = src->size * 8u;
    if (!width) width = 64;
    uint16_t lhs = dec_eval_operand(cx, s, dst, ci, width, 0);
    uint16_t rhs = dec_eval_operand(cx, s, src, ci, width, 0);
    uint16_t res = dec_make_bin(cx, op, lhs, rhs, width);
    dec_store_value(cx, s, ri->va, ci, dst, res, width, render);
    dec_set_result_cond(cx, s, res, width, cond, render);
}

static void dec_apply_unary(DecCtx *cx, DecState *s, const cs_insn *ci,
                            const RInsn *ri, uint8_t op, DCond *cond,
                            int render)
{
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 1)
        return;
    const cs_x86_op *dst = &x->operands[0];
    unsigned width = dst->size * 8u;
    uint16_t lhs = dec_eval_operand(cx, s, dst, ci, width, 0);
    uint16_t res = 0;
    if (op == DOP_ADD || op == DOP_SUB) {
        uint16_t one = dec_make_imm(cx, 1, width);
        res = dec_make_bin(cx, op, lhs, one, width);
    } else {
        res = dec_make_un(cx, op == DOP_NEG ? DOP_NEG : DOP_NOT, lhs, width);
    }
    dec_store_value(cx, s, ri->va, ci, dst, res, width, render);
    dec_set_result_cond(cx, s, res, width, cond, render);
}

static void dec_apply_call(DecCtx *cx, DecState *s, const cs_insn *ci,
                           const RInsn *ri, size_t idx, int render)
{
    uint16_t cid = dec_build_call(cx, s, ci, ri, render);
    int live = cx->call_live && idx < cx->cfg->ninsns && cx->call_live[idx];
    dec_clear_caller_saved(s);
    uint16_t tmp = 0;
    uint8_t call_ty = DTY_NONE;
    if (cid) {
        const DecNode *cn = &cx->nodes[cid];
        if (cn->kind == DEX_CALL)
            call_ty = cn->op;
    }
    if (live) {
        unsigned w = cx->ret_width ? cx->ret_width : 64;
        DecNode tn;
        memset(&tn, 0, sizeof tn);
        tn.kind = DEX_TEMP;
        tn.imm = (int64_t)ri->va;
        tn.width = (uint8_t)w;
        tn.op = call_ty;
        uint16_t tid = dec_node_intern(cx, &tn);
        tmp = tid;
        s->reg[0] = tmp ? tmp : DEC_UNKNOWN;
    } else {
        s->reg[0] = DEC_UNKNOWN;
    }
    if (!render)
        return;
    Buf line = {0};
    if (live && cid && tmp) {
        unsigned w = cx->ret_width ? cx->ret_width : 64;
        const char *tname = call_ty ? dec_ty_name(call_ty) : "";
        if (!tname || !*tname)
            tname = NULL;
        if (tname)
            buf_lit(&line, tname);
        else
            dec_put_type(&line, (unsigned)((w ? w : 64) / 8));
        buf_ch(&line, ' ');
        buf_lit(&line, "tmp_");
        buf_hex(&line, ri->va);
        buf_lit(&line, " = ");
        const DecNode *cn = &cx->nodes[cid];
        dec_call_emit(cx, &line, cn, 0);
        buf_ch(&line, ';');
    } else if (cid) {
        const DecNode *cn = &cx->nodes[cid];
        dec_call_emit(cx, &line, cn, 0);
        buf_ch(&line, ';');
    }
    if (line.len)
        dec_emit_buf_line(ri->va, &line);
    free(line.data);
}

static void dec_put_return(Buf *line, DecCtx *cx, const DecState *s)
{
    if (cx && cx->void_return) {
        buf_lit(line, "return;");
        return;
    }
    uint16_t rv = s->reg[0];
    if ((rv == DEC_UNKNOWN || rv == 0) && s->xmm[0] != DEC_UNKNOWN && s->xmm[0] != 0) {
        rv = dec_adjust_fp(cx, s->xmm[0], 64);
    }
    buf_lit(line, "return");
    if (rv != DEC_UNKNOWN && rv != 0) {
        buf_ch(line, ' ');
        const DecNode *n = &cx->nodes[rv];
        if (n->kind == DEX_CALL)
            dec_call_emit(cx, line, n, 0);
        else
            dec_expr_emit_prec(cx, line, rv, 0, 0);
        buf_ch(line, ';');
    } else if (dec_ret_type[0] && strcmp(dec_ret_type, "void") != 0) {
        buf_lit(line, " (");
        buf_lit(line, dec_ret_type);
        buf_lit(line, ")");
        dec_put_readable_reg(cx, line, 0, cx && cx->ret_width ? cx->ret_width : 64);
        buf_ch(line, ';');
    } else if ((dec_ret_type[0] && !strcmp(dec_ret_type, "void"))
               || !(cx && (cx->def_mask & 1u))) {
        buf_ch(line, ';');
    } else {
        buf_ch(line, ' ');
        dec_put_readable_reg(cx, line, 0, cx && cx->ret_width ? cx->ret_width : 64);
        buf_ch(line, ';');
    }
}

static void dec_emit_return(DecCtx *cx, DecState *s, const RInsn *ri,
                            int render)
{
    if (!render)
        return;
    Buf line = {0};
    dec_put_return(&line, cx, s);
    dec_emit_buf_line(ri->va, &line);
    free(line.data);
}

static void dec_clear_defs(DecCtx *cx, DecState *s, const cs_insn *ci)
{
    (void)cx;
    uint16_t uses = 0, defs = 0;
    ir_operand_reg_mask(ci, &uses, &defs);
    for (int c = 0; c < 16; ++c) {
        if (defs & (1u << c)) {
            s->reg[c] = DEC_UNKNOWN;
            for (int ai = 0; ai < dec_arg_count; ++ai)
                if (dec_arg_regs[ai] == c)
                    s->arg_written = (uint16_t)(s->arg_written & ~(1u << c));
        }
    }
    (void)uses;
}

static void dec_step_insn(DecCtx *cx, DecState *s, const cs_insn *ci,
                          const RInsn *ri, size_t idx, DCond *cond, int render)
{
    if (!ci->detail)
        return;
    if (cx && cx->abi_clear && idx < cx->cfg->ninsns && cx->abi_clear[idx])
        return; /* compiler -fzero-call-used-regs epilogue run */
    const char *mn = ci->mnemonic;
    const cs_x86 *x = &ci->detail->x86;
    unsigned nop = x->op_count;
    if (!strncmp(mn, "bnd ", 4))
        mn += 4;
    else if (!strncmp(mn, "notrack ", 8))
        mn += 8;
    if (!strcmp(mn, "nop") || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32")
        || !strcmp(mn, "nopw") || !strcmp(mn, "nopl") || !strcmp(mn, "data16")
        || !strcmp(mn, "vzeroupper"))
        return;
    if ((!strncmp(mn, "ucomi", 5) || !strncmp(mn, "comi", 4)) && nop >= 2) {
        if (render)
            dec_capture_fp_cond(cx, s, ci, cond, 1);
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "movsd") || !strcmp(mn, "movss"))) {
        unsigned fw = mn[strlen(mn) - 1] == 'd' ? 64 : 32;
        uint16_t v = dec_fp_operand(cx, s, &x->operands[1], ci, fw);
        dec_store_fp(cx, s, ri->va, ci, &x->operands[0], v, fw, render);
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "movapd") || !strcmp(mn, "movaps")
                     || !strcmp(mn, "movupd") || !strcmp(mn, "movups"))) {
        if (x->operands[0].type != X86_OP_REG || x->operands[1].type != X86_OP_REG)
            goto unsupported; /* 128-bit vector memory transfer, not one double */
        int di = dec_xmm_index(x->operands[0].reg);
        int si = dec_xmm_index(x->operands[1].reg);
        if (di < 0 || si < 0)
            goto unsupported;
        uint16_t v = s->xmm[si];
        if (v == DEC_UNKNOWN || !v)
            v = dec_make_freg(cx, si, 64);
        s->xmm[di] = v;
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "addsd") || !strcmp(mn, "addss")
                     || !strcmp(mn, "subsd") || !strcmp(mn, "subss")
                     || !strcmp(mn, "mulsd") || !strcmp(mn, "mulss")
                     || !strcmp(mn, "divsd") || !strcmp(mn, "divss"))) {
        unsigned fw = mn[strlen(mn) - 1] == 'd' ? 64 : 32;
        uint8_t op = mn[0] == 'a' ? DOP_ADD : mn[0] == 's' ? DOP_SUB
                   : mn[0] == 'm' ? DOP_MUL : DOP_DIV;
        uint16_t a = dec_fp_operand(cx, s, &x->operands[0], ci, fw);
        uint16_t b = dec_fp_operand(cx, s, &x->operands[1], ci, fw);
        uint16_t result = dec_make_fbin(cx, op, a, b, fw);
        dec_store_fp(cx, s, ri->va, ci, &x->operands[0], result, fw, render);
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "cvtsi2sd") || !strcmp(mn, "cvtsi2ss"))) {
        unsigned fw = mn[strlen(mn) - 1] == 'd' ? 64 : 32;
        const cs_x86_op *src = &x->operands[1];
        unsigned sw = src->size ? (unsigned)src->size * 8u : 64u;
        uint16_t iv = dec_eval_operand(cx, s, src, ci, sw, 0);
        uint16_t result = dec_make_fcast(cx, iv, fw);
        dec_store_fp(cx, s, ri->va, ci, &x->operands[0], result, fw, render);
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "cvtsd2ss") || !strcmp(mn, "cvtss2sd"))) {
        unsigned dw = mn[strlen(mn) - 1] == 'd' ? 64 : 32;
        unsigned sw = dw == 64 ? 32 : 64;
        uint16_t v = dec_fp_operand(cx, s, &x->operands[1], ci, sw);
        uint16_t result = dec_make_fcast(cx, v, dw);
        dec_store_fp(cx, s, ri->va, ci, &x->operands[0], result, dw, render);
        return;
    }
    if (nop >= 2 && (!strcmp(mn, "cvttsd2si") || !strcmp(mn, "cvttss2si")
                     || !strcmp(mn, "cvtsd2si") || !strcmp(mn, "cvtss2si"))) {
        unsigned fw = strstr(mn, "sd") ? 64 : 32;
        unsigned dw = x->operands[0].size ? (unsigned)x->operands[0].size * 8u : 32u;
        uint16_t v = dec_fp_operand(cx, s, &x->operands[1], ci, fw);
        uint16_t result = dec_make_cast(cx, DOP_CAST_TRUNC, v, dw);
        if (x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c >= 0) {
                s->reg[c] = result;
                dec_update_arg_written(s, c);
            }
        } else if (x->operands[0].type == X86_OP_MEM) {
            dec_store_value(cx, s, ri->va, ci, &x->operands[0], result, dw, render);
        }
        return;
    }
    if (dec_is_cmp_or_test(ci)) {
        if (render)
            dec_capture_cond(cx, s, ci, cond, 1);
        return;
    }
    if (insn_is_call(ci)) {
        dec_apply_call(cx, s, ci, ri, idx, render);
        if (cond)
            cond->valid = 0;
        return;
    }
    if (insn_is_ret(ci)) {
        if (render && cx && cx->ret_void && idx < cx->cfg->ninsns
            && cx->ret_void[idx]) {
            sline_push(ri->va, "return;", 7, 0, 0);
            return;
        }
        dec_emit_return(cx, s, ri, render);
        return;
    }
    if (insn_is_jump(ci) || ci->id == X86_INS_JMP)
        return;
    /* Memory xchg is atomic even without LOCK. The ordinary load/assign
       lift cannot represent synchronization or direction-flag effects. */
    if (x->prefix[0] == 0xf0 || x->prefix[0] == 0xf2 || x->prefix[0] == 0xf3
        || (ci->id == X86_INS_XCHG && nop >= 2
            && (x->operands[0].type == X86_OP_MEM || x->operands[1].type == X86_OP_MEM)))
        goto unsupported;
    if ((!strcmp(mn, "push") || !strcmp(mn, "pop")) && nop >= 1
        && x->operands[0].type == X86_OP_REG) {
        int c = reg_canon_idx(x->operands[0].reg);
        if (c == 6 || c == 1 || (c >= 12 && c <= 15)
            || (G.image_format == IMAGE_FMT_PE && (c == 4 || c == 5)))
            return; /* callee-saved prologue/epilogue */
        if (render) {
            Buf line = {0};
            buf_lit(&line, mn);
            buf_ch(&line, ' ');
            dec_expr_emit_prec(cx, &line,
                               dec_eval_operand(cx, s, &x->operands[0], ci, 64, 0),
                               0, 0);
            buf_ch(&line, ';');
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
        }
        return;
    }
    if (!strcmp(mn, "leave"))
        return;
    if ((!strcmp(mn, "sub") || !strcmp(mn, "add")) && nop >= 2
        && x->operands[0].type == X86_OP_REG
        && reg_canon_idx(x->operands[0].reg) == 7
        && x->operands[1].type == X86_OP_IMM)
        return; /* stack frame adjust */
    if (!strcmp(mn, "mov") && nop >= 2
        && x->operands[0].type == X86_OP_REG
        && (reg_canon_idx(x->operands[0].reg) == 6
            || reg_canon_idx(x->operands[0].reg) == 7)
        && x->operands[1].type == X86_OP_REG
        && (reg_canon_idx(x->operands[1].reg) == 6
            || reg_canon_idx(x->operands[1].reg) == 7))
        return; /* frame pointer setup/restore */

    if (!strcmp(mn, "xor") || !strcmp(mn, "pxor")
        || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) {
        if (nop >= 2 && x->operands[0].type == X86_OP_REG
            && x->operands[1].type == X86_OP_REG
            && x->operands[0].reg == x->operands[1].reg) {
            int xi = dec_xmm_index(x->operands[0].reg);
            if (xi >= 0) {
                uint16_t z = dec_make_fcast(cx, dec_make_imm(cx, 0, 64), 64);
                dec_store_fp(cx, s, ri->va, ci, &x->operands[0], z, 64, render);
                return;
            }
            int c = reg_canon_idx(x->operands[0].reg);
            unsigned width = x->operands[0].size * 8u;
            if (c < 0)
                goto unsupported;
            uint16_t z = dec_make_imm(cx, 0, width ? width : 64);
            s->reg[c] = z;
            dec_update_arg_written(s, c);
            dec_set_result_cond(cx, s, z, width ? width : 64, cond, render);
            return;
        }
    }
    if ((!strncmp(mn, "mov", 3) || !strncmp(mn, "vmov", 4))
        && nop >= 2 && strcmp(mn, "movzx") && strcmp(mn, "movsx")
        && strcmp(mn, "movsxd")) {
        if ((x->operands[0].type == X86_OP_REG
             && reg_canon_idx(x->operands[0].reg) < 0)
            || (x->operands[1].type == X86_OP_REG
                && reg_canon_idx(x->operands[1].reg) < 0))
            goto unsupported;
        if (x->operands[0].type == X86_OP_MEM && x->operands[1].type == X86_OP_MEM)
            goto unsupported; /* Non-repeated string moves also depend on DF. */
        unsigned width = x->operands[0].size * 8u;
        if (!width) width = x->operands[1].size * 8u;
        if (!width) width = 64;
        uint16_t val = dec_eval_operand(cx, s, &x->operands[1], ci, width, 0);
        if (x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c >= 0) {
                if (val && cx->nodes[val].kind == DEX_CANARY) {
                    /* A saved guard is a snapshot, not another TLS read
                       when the value is used in the epilogue. */
                    uint16_t temp = dec_make_temp(cx, ri->va, width);
                    if (render && temp) {
                        Buf line = {0};
                        dec_put_type(&line, width / 8);
                        buf_ch(&line, ' ');
                        dec_expr_emit_prec(cx, &line, temp, 0, 0);
                        buf_lit(&line, " = ");
                        dec_expr_emit_prec(cx, &line, val, 0, 0);
                        buf_ch(&line, ';');
                        dec_emit_buf_line(ri->va, &line);
                        free(line.data);
                    }
                    val = temp;
                }
                s->reg[c] = dec_adjust_width(cx, val, width, 0);
                dec_update_arg_written(s, c);
            } else {
                dec_clear_defs(cx, s, ci);
            }
        } else if (x->operands[0].type == X86_OP_MEM) {
            dec_store_value(cx, s, ri->va, ci, &x->operands[0], val, width,
                            render);
        }
        return;
    }
    if (!strcmp(mn, "lea") && nop >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_MEM) {
        uint16_t addr = dec_mem_node(cx, s, &x->operands[1], ci, 64, 1, NULL);
        int c = reg_canon_idx(x->operands[0].reg);
        if (c >= 0) {
            s->reg[c] = addr;
            dec_update_arg_written(s, c);
        }
        return;
    }
    if ((!strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd"))
        && nop >= 2) {
        unsigned dstw = x->operands[0].size * 8u;
        unsigned srcw = x->operands[1].size * 8u;
        uint16_t src = dec_eval_operand(cx, s, &x->operands[1], ci, srcw, 0);
        uint8_t cop = !strcmp(mn, "movzx") ? DOP_CAST_ZEXT : DOP_CAST_SEXT;
        uint16_t val = dec_make_cast(cx, cop, src, dstw ? dstw : 64);
        if (x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c >= 0) {
                s->reg[c] = val;
                dec_update_arg_written(s, c);
            }
        } else if (x->operands[0].type == X86_OP_MEM) {
            dec_store_value(cx, s, ri->va, ci, &x->operands[0], val,
                            dstw ? dstw : 64, render);
        }
        return;
    }
    uint8_t bop = dec_binop_for_mnemonic(mn);
    if (bop && nop >= 2 && strcmp(mn, "imul") && strcmp(mn, "mul")) {
        dec_apply_binary(cx, s, ci, ri, bop, cond, render);
        return;
    }
    if ((!strcmp(mn, "div") || !strcmp(mn, "idiv")) && nop >= 1) {
        const cs_x86_op *src = &x->operands[0];
        unsigned w = src->size ? (unsigned)src->size * 8u : 64u;
        uint16_t dividend = dec_state_reg_value(cx, s, X86_REG_RAX, w / 8u, 0);
        uint16_t divisor = dec_eval_operand(cx, s, src, ci, w, 0);
        if (!strcmp(mn, "idiv")) {
            dividend = dec_make_cast(cx, DOP_CAST_SEXT, dividend, w);
            divisor = dec_make_cast(cx, DOP_CAST_SEXT, divisor, w);
        }
        s->reg[0] = dec_make_bin(cx, DOP_DIV, dividend, divisor, w);
        s->reg[3] = dec_make_bin(cx, DOP_MOD, dividend, divisor, w);
        return;
    }
    if ((!strcmp(mn, "btc") || !strcmp(mn, "btr") || !strcmp(mn, "bts")) && nop >= 2) {
        const cs_x86_op *dst = &x->operands[0];
        unsigned w = dst->size ? (unsigned)dst->size * 8u : 64u;
        uint16_t idx = dec_eval_operand(cx, s, &x->operands[1], ci, w, 0);
        uint16_t one = dec_make_imm(cx, 1, w);
        uint16_t mask = dec_make_bin(cx, DOP_SHL, one, idx, w);
        uint16_t old = dec_eval_operand(cx, s, dst, ci, w, 0);
        uint16_t res;
        if (!strcmp(mn, "btc"))
            res = dec_make_bin(cx, DOP_XOR, old, mask, w);
        else if (!strcmp(mn, "btr"))
            res = dec_make_bin(cx, DOP_AND, old,
                               dec_make_un(cx, DOP_NOT, mask, w), w);
        else
            res = dec_make_bin(cx, DOP_OR, old, mask, w);
        dec_store_value(cx, s, ri->va, ci, dst, res, w, render);
        return;
    }
    if (!strcmp(mn, "imul") && nop >= 2) {
        const cs_x86_op *dst = &x->operands[0];
        unsigned width = dst->size * 8u;
        uint16_t a = dec_eval_operand(cx, s, &x->operands[1], ci, width, 0);
        uint16_t b = nop >= 3
            ? dec_eval_operand(cx, s, &x->operands[2], ci, width, 0)
            : dec_eval_operand(cx, s, dst, ci, width, 0);
        uint16_t res = dec_make_bin(cx, DOP_MUL, a, b, width ? width : 64);
        dec_store_value(cx, s, ri->va, ci, dst, res, width ? width : 64, render);
        dec_set_result_cond(cx, s, res, width ? width : 64, cond, render);
        return;
    }
    if ((!strcmp(mn, "inc") || !strcmp(mn, "dec") || !strcmp(mn, "neg")
         || !strcmp(mn, "not")) && nop >= 1) {
        uint8_t uop = (!strcmp(mn, "inc")) ? DOP_ADD
                    : (!strcmp(mn, "dec")) ? DOP_SUB
                    : (!strcmp(mn, "neg")) ? DOP_NEG : DOP_NOT;
        dec_apply_unary(cx, s, ci, ri, uop, cond, render);
        return;
    }
    if ((!strcmp(mn, "shl") || !strcmp(mn, "sal") || !strcmp(mn, "shr")
         || !strcmp(mn, "sar") || !strcmp(mn, "rol") || !strcmp(mn, "ror"))
        && nop >= 2) {
        dec_apply_binary(cx, s, ci, ri, dec_binop_for_mnemonic(mn), cond, render);
        return;
    }
    if ((!strcmp(mn, "shrx") || !strcmp(mn, "shlx") || !strcmp(mn, "sarx"))
        && nop >= 3) {
        unsigned width = x->operands[0].size * 8u;
        uint16_t a = dec_eval_operand(cx, s, &x->operands[1], ci, width, 0);
        uint16_t b = dec_eval_operand(cx, s, &x->operands[2], ci, width, 0);
        uint8_t op = !strcmp(mn, "shlx") ? DOP_SHL
                   : !strcmp(mn, "sarx") ? DOP_SAR : DOP_SHR;
        uint16_t res = dec_make_bin(cx, op, a, b, width ? width : 64);
        if (x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c >= 0) {
                s->reg[c] = res;
                dec_update_arg_written(s, c);
            }
        }
        dec_set_result_cond(cx, s, res, width ? width : 64, cond, render);
        return;
    }
    if (!strcmp(mn, "cdqe") || !strcmp(mn, "cwde")) {
        uint16_t low = dec_state_reg_value(cx, s, X86_REG_EAX, 4, 0);
        uint16_t ext = dec_make_cast(cx, DOP_CAST_SEXT, low, 64);
        s->reg[0] = ext;
        return;
    }
    if (!strcmp(mn, "cqo") || !strcmp(mn, "cdq") || !strcmp(mn, "cwd")) {
        s->reg[3] = DEC_UNKNOWN;
        if (render) {
            Buf line = {0};
            dec_put_readable_reg(cx, &line, 3, 64);
            buf_lit(&line, " = (i64)");
            dec_put_readable_reg(cx, &line, 0, 64);
            buf_lit(&line, " < 0 ? -1 : 0;");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
        }
        return;
    }
    if (!strcmp(mn, "xchg") && nop >= 2) {
        if (x->operands[0].type == X86_OP_REG
            && x->operands[1].type == X86_OP_REG) {
            int a = reg_canon_idx(x->operands[0].reg);
            int b = reg_canon_idx(x->operands[1].reg);
            if (a >= 0 && b >= 0) {
                uint16_t tmp = s->reg[a];
                s->reg[a] = s->reg[b];
                s->reg[b] = tmp;
            }
        } else if (render) {
            Buf line = {0};
            uint16_t a = dec_eval_operand(cx, s, &x->operands[0], ci,
                                          x->operands[0].size * 8u, 0);
            uint16_t b = dec_eval_operand(cx, s, &x->operands[1], ci,
                                          x->operands[1].size * 8u, 0);
            buf_lit(&line, "swap(");
            dec_expr_emit_prec(cx, &line, a, 0, 0);
            buf_lit(&line, ", ");
            dec_expr_emit_prec(cx, &line, b, 0, 0);
            buf_lit(&line, ");");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
        }
        return;
    }
    if (!strncmp(mn, "set", 3) && nop >= 1) {
        unsigned w = x->operands[0].size * 8u;
        unsigned reg = x->operands[0].type == X86_OP_REG ? x->operands[0].reg : X86_REG_INVALID;
        int c = reg_canon_idx(reg);
        uint16_t old = c >= 0 ? s->reg[c] : 0;
        /* A low-byte write does not define the rest of the register. The
           common zero-then-setcc idiom does, since those bits are known zero. */
        uint16_t temp = 0;
        if (c >= 0 && reg != X86_REG_AH && reg != X86_REG_BH
            && reg != X86_REG_CH && reg != X86_REG_DH && old && old != DEC_UNKNOWN
            && cx->nodes[old].kind == DEX_IMM && cx->nodes[old].imm == 0
            && cx->nodes[old].width >= 32)
            temp = dec_make_temp(cx, ri->va, 32);
        char jn[16];
        snprintf(jn, sizeof jn, "j%s", mn + 3);
        if (render) {
            Buf line = {0}, cb = {0};
            dec_build_cond(cond, jn, &cb);
            if (temp) {
                buf_lit(&line, "u32 ");
                dec_expr_emit_prec(cx, &line, temp, 0, 0);
            } else
                dec_emit_lvalue(cx, s, &line, &x->operands[0], ci, w ? w : 8);
            buf_lit(&line, " = (");
            buf_put(&line, cb.data, cb.len);
            buf_lit(&line, ") ? 1 : 0;");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
            free(cb.data);
        }
        if (c >= 0) {
            s->reg[c] = temp ? temp : DEC_UNKNOWN;
            if (temp)
                dec_update_arg_written(s, c);
        }
        return;
    }
    if (!strncmp(mn, "cmov", 4) && nop >= 2) {
        unsigned w = x->operands[0].size * 8u;
        if (render) {
            Buf line = {0}, cb = {0};
            char jn[16];
            snprintf(jn, sizeof jn, "j%s", mn + 4);
            dec_build_cond(cond, jn, &cb);
            uint16_t old = dec_eval_operand(cx, s, &x->operands[0], ci,
                                            w ? w : 64, 0);
            uint16_t src = dec_eval_operand(cx, s, &x->operands[1], ci,
                                            x->operands[1].size * 8u, 0);
            dec_emit_lvalue(cx, s, &line, &x->operands[0], ci, w ? w : 64);
            buf_lit(&line, " = (");
            buf_put(&line, cb.data, cb.len);
            buf_lit(&line, ") ? (");
            dec_expr_emit_prec(cx, &line, src, 0, 0);
            buf_lit(&line, ") : (");
            dec_expr_emit_prec(cx, &line, old, 0, 0);
            buf_lit(&line, ");");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
            free(cb.data);
        }
        if (x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c >= 0) s->reg[c] = DEC_UNKNOWN;
        }
        return;
    }
    if (!strcmp(mn, "syscall") || !strcmp(mn, "sysenter") || !strcmp(mn, "int")) {
        if (render) {
            Buf line = {0};
            buf_lit(&line, "syscall;");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
        }
        dec_clear_caller_saved(s);
        return;
    }
    if (!strcmp(mn, "ud2") || !strcmp(mn, "hlt")) {
        if (render) {
            Buf line = {0};
            buf_lit(&line, "__builtin_trap();");
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
        }
        return;
    }
unsupported:
    /* Unknown instruction: keep the raw instruction as an honest comment so
       output stays valid C and downstream parsers ignore the unsupported
       semantics; follow with a conservative register clobber. */
    if (render) {
        Buf line = {0};
        buf_lit(&line, "/* unsupported: ");
        for (size_t k = 0; ri->mnemonic[k]; ++k) {
            char ch = ri->mnemonic[k];
            if (ch == '*' && ri->mnemonic[k + 1] == '/') {
                buf_lit(&line, "* /");
                ++k;
            } else {
                buf_ch(&line, ch);
            }
        }
        if (ri->operands[0]) {
            buf_ch(&line, ' ');
            for (size_t k = 0; ri->operands[k]; ++k) {
                char ch = ri->operands[k];
                if (ch == '*' && ri->operands[k + 1] == '/') {
                    buf_lit(&line, "* /");
                    ++k;
                } else {
                    buf_ch(&line, ch);
                }
            }
        }
        buf_lit(&line, " */");
        dec_emit_buf_line(ri->va, &line);
        free(line.data);
    }
    dec_clear_defs(cx, s, ci);
    if (nop >= 1 && x->operands[0].type == X86_OP_REG) {
        int xi = dec_xmm_index(x->operands[0].reg);
        if (xi >= 0)
            s->xmm[xi] = DEC_UNKNOWN;
    }
    if (cond)
        cond->valid = 0;
}

/* Register use/def masks for the decompiler's liveness pass. */
static void dec_insn_use_def(const cs_insn *ci, uint16_t *use_out,
                             uint16_t *def_out)
{
    uint32_t u = 0, d = 0;
    if (!ci || !ci->detail) {
        *use_out = 0;
        *def_out = 0;
        return;
    }
    const cs_x86 *x = &ci->detail->x86;
    const char *mn = ci->mnemonic;
    int is_call = insn_is_call(ci);
    int is_ret = insn_is_ret(ci);
    int is_jump = insn_is_jump(ci) || ci->id == X86_INS_JMP;
    if (!strcmp(mn, "nop") || !strncmp(mn, "nopw", 4) || !strncmp(mn, "nopl", 4)
        || !strncmp(mn, "endbr", 5) || !strcmp(mn, "data16")
        || !strcmp(mn, "vzeroupper")) {
        *use_out = 0;
        *def_out = 0;
        return;
    }
    if (!strcmp(mn, "push") || !strcmp(mn, "pop")) {
        if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG) {
            int c = reg_canon_idx(x->operands[0].reg);
            if (c == 6 || c == 1 || c == 7 || (c >= 12 && c <= 15)
                || (G.image_format == IMAGE_FMT_PE && (c == 4 || c == 5))) {
                *use_out = 0;
                *def_out = 0;
                return;
            }
        }
    }
    if (is_call) {
        /* Caller-saved registers are clobbered; arguments are consumed on
           the way in, and the return value is defined at the call. */
        int keep_si = G.image_format == IMAGE_FMT_PE;
        for (int c = 0; c < 16; ++c)
            if (c == 0 || c == 2 || c == 3 || (c == 4 && !keep_si)
                || (c == 5 && !keep_si) || (c >= 8 && c <= 11))
                d |= 1u << c;
        *use_out = 0;
        *def_out = (uint16_t)d;
        return;
    }
    if (is_ret) {
        u |= 1u << 0;
        *use_out = (uint16_t)u;
        *def_out = 0;
        return;
    }
    if (is_jump) {
        for (uint8_t i = 0; i < x->op_count; ++i) {
            const cs_x86_op *op = &x->operands[i];
            if (op->type == X86_OP_REG) {
                int c = reg_canon_idx(op->reg);
                if (c >= 0) u |= 1u << c;
            } else if (op->type == X86_OP_MEM) {
                int c = reg_canon_idx(op->mem.base);
                if (c >= 0) u |= 1u << c;
                c = reg_canon_idx(op->mem.index);
                if (c >= 0) u |= 1u << c;
            }
        }
        *use_out = (uint16_t)u;
        *def_out = 0;
        return;
    }
    int is_cmp = dec_is_cmp_or_test(ci);
    int is_push = !strcmp(mn, "push");
    int is_leave = !strcmp(mn, "leave");
    int is_syscall = !strcmp(mn, "syscall") || !strcmp(mn, "sysenter");
    int writes_op0 = !is_cmp && !is_push && !is_leave && !is_syscall
        && strcmp(mn, "nop") && strncmp(mn, "endbr", 5) && strcmp(mn, "ud2")
        && strcmp(mn, "hlt") && strcmp(mn, "int3") && strcmp(mn, "ret");
    int write_only = !strcmp(mn, "mov") || !strcmp(mn, "movabs")
        || !strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")
        || !strcmp(mn, "lea") || !strcmp(mn, "pop") || !strncmp(mn, "set", 3)
        || !strncmp(mn, "movss", 5) || !strncmp(mn, "movsd", 5)
        || !strncmp(mn, "movaps", 6) || !strncmp(mn, "movups", 6)
        || !strncmp(mn, "movdqa", 6) || !strncmp(mn, "movdqu", 6);
    int xor_self = 0;
    if ((!strcmp(mn, "xor") || !strcmp(mn, "pxor") || !strcmp(mn, "xorps")
         || !strcmp(mn, "xorpd"))
        && x->op_count >= 2 && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_REG
        && x->operands[0].reg == x->operands[1].reg)
        xor_self = 1;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type == X86_OP_REG) {
            int c = reg_canon_idx(op->reg);
            if (c < 0) continue;
            if (i == 0 && writes_op0) {
                d |= 1u << c;
                if (!write_only && !xor_self)
                    u |= 1u << c;
            } else if (!xor_self) {
                u |= 1u << c;
            }
        } else if (op->type == X86_OP_MEM) {
            int c = reg_canon_idx(op->mem.base);
            if (c >= 0) u |= 1u << c;
            c = reg_canon_idx(op->mem.index);
            if (c >= 0) u |= 1u << c;
        }
    }
    if (!strcmp(mn, "cqo") || !strcmp(mn, "cdq") || !strcmp(mn, "cwd")) {
        u |= 1u << 0;
        d |= 1u << 3;
    }
    if (!strcmp(mn, "cdqe") || !strcmp(mn, "cwde")) {
        u |= 1u << 0;
        d |= 1u << 0;
    }
    if (!strcmp(mn, "div") || !strcmp(mn, "idiv")) {
        u |= (1u << 0) | (1u << 3);
        d |= (1u << 0) | (1u << 3);
    }
    if (!strcmp(mn, "mul")) {
        u |= (1u << 0) | (1u << 3);
        d |= (1u << 0) | (1u << 3);
    }
    if (is_syscall) {
        int keep_si = G.image_format == IMAGE_FMT_PE;
        for (int c = 0; c < 16; ++c)
            if (c == 0 || c == 2 || c == 3 || (c == 4 && !keep_si)
                || (c == 5 && !keep_si) || (c >= 8 && c <= 11))
                d |= 1u << c;
    }
    *use_out = (uint16_t)u;
    *def_out = (uint16_t)d;
}

static int dec_block_succs(const CFG *cfg, size_t bi, int *out, int cap)
{
    int n = 0;
    const RBlock *b = &cfg->blocks[bi];
    for (uint8_t e = 0; e < b->succ_count && n < cap; ++e) {
        if (!b->succ_va[e])
            continue;
        int si = dec_block_index(cfg, b->succ_va[e]);
        if (si < 0)
            continue;
        int dup = 0;
        for (int k = 0; k < n; ++k)
            if (out[k] == si) { dup = 1; break; }
        if (!dup)
            out[n++] = si;
    }
    for (size_t j = 0; j < cfg->njtables && n < cap; ++j) {
        if (cfg->jtables[j].from != b->start)
            continue;
        const RJumpTable *jt = &cfg->jtables[j];
        if (jt->case_targets && jt->case_count) {
            for (uint32_t k = 0; k < jt->case_count && n < cap; ++k) {
                if (!jt->case_targets[k])
                    continue;
                int si = dec_block_index(cfg, jt->case_targets[k]);
                if (si < 0)
                    continue;
                int dup = 0;
                for (int q = 0; q < n; ++q)
                    if (out[q] == si) { dup = 1; break; }
                if (!dup)
                    out[n++] = si;
            }
        } else if (jt->targets) {
            for (uint32_t k = 0; k < jt->count && n < cap; ++k) {
                int si = dec_block_index(cfg, jt->targets[k]);
                if (si < 0)
                    continue;
                int dup = 0;
                for (int q = 0; q < n; ++q)
                    if (out[q] == si) { dup = 1; break; }
                if (!dup)
                    out[n++] = si;
            }
        }
    }
    return n;
}

static void dec_state_init_unknown(DecState *s)
{
    for (int i = 0; i < 16; ++i) {
        s->reg[i] = DEC_UNKNOWN;
        s->xmm[i] = DEC_UNKNOWN;
    }
    for (int i = 0; i < DEC_MAX_LOCALS; ++i)
        s->slot[i] = DEC_UNKNOWN;
    s->arg_written = 0;
}

static int dec_state_merge(DecState *dst, const DecState *src)
{
    int changed = 0;
    for (int i = 0; i < 16; ++i) {
        if (dst->reg[i] != src->reg[i] && dst->reg[i] != DEC_UNKNOWN) {
            dst->reg[i] = DEC_UNKNOWN;
            changed = 1;
        }
        if (dst->xmm[i] != src->xmm[i] && dst->xmm[i] != DEC_UNKNOWN) {
            dst->xmm[i] = DEC_UNKNOWN;
            changed = 1;
        }
    }
    for (int i = 0; i < DEC_MAX_LOCALS; ++i) {
        if (dst->slot[i] != src->slot[i] && dst->slot[i] != DEC_UNKNOWN) {
            dst->slot[i] = DEC_UNKNOWN;
            changed = 1;
        }
    }
    uint16_t aw = (uint16_t)(dst->arg_written | src->arg_written);
    if (aw != dst->arg_written) {
        dst->arg_written = aw;
        changed = 1;
    }
    return changed;
}

/* Compact use-based type evidence. This is a small forward dataflow over the
   CFG registers and frame slots. It follows parameter/local origins through
   copies, spills and pointer dereferences, and consumes a small prototype
   table for common C library calls. Every list is bounded by existing CFG
   and local-slot limits. */
static const char *dec_win_arg_default_name(uint8_t ty)
{
    switch (ty) {
    case DTY_W_HWND: return "hwnd";
    case DTY_W_HDC: return "hdc";
    case DTY_W_HMENU: return "hMenu";
    case DTY_W_HINSTANCE: return "hInstance";
    case DTY_W_HMODULE: return "hModule";
    case DTY_W_HANDLE: return "hHandle";
    case DTY_W_HICON: return "hIcon";
    case DTY_W_HCURSOR: return "hCursor";
    case DTY_W_HBRUSH: return "hBrush";
    case DTY_W_HFONT: return "hFont";
    case DTY_W_HGDIOBJ: return "hObject";
    case DTY_W_HKEY: return "hKey";
    case DTY_W_HMONITOR: return "hMonitor";
    case DTY_W_HBITMAP: return "hBitmap";
    case DTY_W_HPEN: return "hPen";
    case DTY_W_LPCWSTR: case DTY_W_LPWSTR: return "lpString";
    case DTY_W_LPCSTR: case DTY_W_LPSTR: return "lpString";
    case DTY_W_LPVOID: return "lpParam";
    case DTY_W_LPRECT: return "lpRect";
    case DTY_W_LPPAINTSTRUCT: return "lpPaint";
    case DTY_W_LPMSG: return "lpMsg";
    case DTY_W_LPWNDCLASSEXW: return "lpwcx";
    case DTY_W_LPPOINT: return "lpPoint";
    case DTY_W_LPDWORD: return "lpdwValue";
    case DTY_W_LPINT: return "lpValue";
    case DTY_W_WPARAM: return "wParam";
    case DTY_W_LPARAM: return "lParam";
    case DTY_W_LRESULT: return "lResult";
    case DTY_W_WNDPROC: return "lpfnWndProc";
    case DTY_W_FARPROC: return "lpProc";
    case DTY_W_COLORREF: return "color";
    case DTY_W_ATOM: return "atom";
    case DTY_W_HRESULT: return "hr";
    case DTY_W_UINT: return "uValue";
    case DTY_W_DWORD: return "dwValue";
    case DTY_W_INT: return "nValue";
    case DTY_W_BOOL: return "bValue";
    case DTY_W_BYTE: return "byValue";
    case DTY_W_WORD: return "wValue";
    case DTY_W_SIZE_T: return "size";
    case DTY_U8P: return "buf";
    case DTY_U16P: return "wstr";
    case DTY_VOIDP: return "ptr";
    default: return NULL;
    }
}

static int dec_ty_is_ptr(uint8_t ty)
{
    if (ty >= DTY_U8P && ty <= DTY_FILEPP)
        return 1;
    if (ty >= DTY_W_HWND && ty <= DTY_W_HPEN)
        return 1;
    if (ty >= DTY_W_LPVOID && ty <= DTY_W_FARPROC)
        return 1;
    return 0;
}

static int dec_ty_is_dbl(uint8_t ty)
{
    return (ty >= DTY_U8PP && ty <= DTY_U64PP)
        || ty == DTY_VOIDPP || ty == DTY_FILEPP;
}

static uint8_t dec_ty_rank(uint8_t ty)
{
    if (!ty)
        return 0;
    if (ty == DTY_FILEP || ty == DTY_FILEPP
        || (ty >= DTY_W_LPRECT && ty <= DTY_W_LPINT))
        return 3;
    if (ty == DTY_VOIDP || ty == DTY_VOIDPP)
        return 1;
    if (dec_ty_is_ptr(ty))
        return 2;
    return 1;
}

static uint8_t dec_ty_bytes(uint8_t ty)
{
    switch (ty) {
    case DTY_U8: return 1;
    case DTY_U16: return 2;
    case DTY_U32: case DTY_I32: return 4;
    case DTY_U64: case DTY_I64: return 8;
    case DTY_BOOL: return 1;
    case DTY_FLOAT: return 4;
    case DTY_DOUBLE: return 8;
    case DTY_W_BOOL: case DTY_W_INT: case DTY_W_UINT: case DTY_W_DWORD:
    case DTY_W_LONG: case DTY_W_ULONG: case DTY_W_ATOM:
    case DTY_W_COLORREF: case DTY_W_HRESULT: case DTY_W_WORD:
        return 4;
    case DTY_W_BYTE: return 1;
    case DTY_W_LONG_PTR: case DTY_W_ULONG_PTR: case DTY_W_SIZE_T:
    case DTY_W_LRESULT: case DTY_W_WPARAM: case DTY_W_LPARAM:
        return 8;
    case DTY_W_RECT: return 16;
    case DTY_W_PAINTSTRUCT: return 72;
    case DTY_W_POINT: return 8;
    case DTY_W_MSG: return 48;
    case DTY_W_WNDCLASSEXW: return 80;
    default: return 0;
    }
}

static int dec_win_struct_ty(uint8_t ty)
{
    return ty == DTY_W_RECT || ty == DTY_W_PAINTSTRUCT
        || ty == DTY_W_POINT || ty == DTY_W_MSG
        || ty == DTY_W_WNDCLASSEXW;
}

static uint8_t dec_ty_pointee(uint8_t ptr_ty)
{
    switch (ptr_ty) {
    case DTY_W_LPRECT: return DTY_W_RECT;
    case DTY_W_LPPAINTSTRUCT: return DTY_W_PAINTSTRUCT;
    case DTY_W_LPMSG: return DTY_W_MSG;
    case DTY_W_LPWNDCLASSEXW: return DTY_W_WNDCLASSEXW;
    case DTY_W_LPPOINT: return DTY_W_POINT;
    case DTY_W_LPDWORD: return DTY_W_DWORD;
    case DTY_W_LPINT: return DTY_W_INT;
    case DTY_U8P: return DTY_U8;
    case DTY_U16P: return DTY_U16;
    case DTY_U32P: return DTY_U32;
    case DTY_U64P: return DTY_U64;
    default: return DTY_NONE;
    }
}

/* Offsets and types of fields in common Windows structures passed by pointer
   to well-known APIs. Used to type stack locals and stored register values. */
static uint8_t dec_win_struct_field(uint8_t sty, int64_t off)
{
    switch (sty) {
    case DTY_W_RECT:
        if (off == 0 || off == 4 || off == 8 || off == 12) return DTY_W_LONG;
        break;
    case DTY_W_POINT:
        if (off == 0 || off == 4) return DTY_W_LONG;
        break;
    case DTY_W_PAINTSTRUCT:
        if (off == 0) return DTY_W_HDC;
        if (off == 8) return DTY_W_BOOL;
        if (off == 12) return DTY_W_RECT;
        if (off == 28) return DTY_W_BOOL;
        if (off == 32) return DTY_W_BOOL;
        if (off >= 36 && off < 68) return DTY_W_BYTE;
        break;
    case DTY_W_MSG:
        if (off == 0) return DTY_W_HWND;
        if (off == 8) return DTY_W_UINT;
        if (off == 16) return DTY_W_WPARAM;
        if (off == 24) return DTY_W_LPARAM;
        if (off == 32) return DTY_W_DWORD;
        if (off == 36) return DTY_W_POINT;
        if (off == 44) return DTY_W_DWORD;
        break;
    case DTY_W_WNDCLASSEXW:
        if (off == 0) return DTY_W_UINT;
        if (off == 4) return DTY_W_UINT;
        if (off == 8) return DTY_W_WNDPROC;
        if (off == 16) return DTY_W_INT;
        if (off == 20) return DTY_W_INT;
        if (off == 24) return DTY_W_HINSTANCE;
        if (off == 32) return DTY_W_HICON;
        if (off == 40) return DTY_W_HCURSOR;
        if (off == 48) return DTY_W_HBRUSH;
        if (off == 56) return DTY_W_LPCWSTR;
        if (off == 64) return DTY_W_LPCWSTR;
        if (off == 72) return DTY_W_HICON;
        break;
    default:
        break;
    }
    return DTY_NONE;
}

static const char *dec_win_struct_field_name(uint8_t sty, int64_t off)
{
    switch (sty) {
    case DTY_W_RECT:
        if (off == 0) return "left";
        if (off == 4) return "top";
        if (off == 8) return "right";
        if (off == 12) return "bottom";
        break;
    case DTY_W_POINT:
        if (off == 0) return "x";
        if (off == 4) return "y";
        break;
    case DTY_W_PAINTSTRUCT:
        if (off == 0) return "hdc";
        if (off == 8) return "fErase";
        if (off == 12) return "rcPaint";
        if (off == 28) return "fRestore";
        if (off == 32) return "fIncUpdate";
        if (off >= 36 && off < 68) return "rgbReserved";
        break;
    case DTY_W_MSG:
        if (off == 0) return "hwnd";
        if (off == 8) return "message";
        if (off == 16) return "wParam";
        if (off == 24) return "lParam";
        if (off == 32) return "time";
        if (off == 36) return "pt";
        if (off == 44) return "lPrivate";
        break;
    case DTY_W_WNDCLASSEXW:
        if (off == 0) return "cbSize";
        if (off == 4) return "style";
        if (off == 8) return "lpfnWndProc";
        if (off == 16) return "cbClsExtra";
        if (off == 20) return "cbWndExtra";
        if (off == 24) return "hInstance";
        if (off == 32) return "hIcon";
        if (off == 40) return "hCursor";
        if (off == 48) return "hbrBackground";
        if (off == 56) return "lpszMenuName";
        if (off == 64) return "lpszClassName";
        if (off == 72) return "hIconSm";
        break;
    default:
        break;
    }
    return NULL;
}

static uint8_t dec_ty_from_mask(uint8_t mask, int dbl)
{
    if (!mask)
        return DTY_NONE;
    if ((mask & (uint8_t)(mask - 1)) == 0) {
        if (mask == 1) return dbl ? DTY_U8PP : DTY_U8P;
        if (mask == 2) return dbl ? DTY_U16PP : DTY_U16P;
        if (mask == 4) return dbl ? DTY_U32PP : DTY_U32P;
        if (mask == 8) return dbl ? DTY_U64PP : DTY_U64P;
    }
    return dbl ? DTY_VOIDPP : DTY_VOIDP;
}

static uint8_t dec_ty_ptr_to(uint8_t ty)
{
    switch (ty) {
    case DTY_W_DWORD: return DTY_W_LPDWORD;
    case DTY_W_INT: return DTY_W_LPINT;
    case DTY_W_RECT: return DTY_W_LPRECT;
    case DTY_W_PAINTSTRUCT: return DTY_W_LPPAINTSTRUCT;
    case DTY_W_MSG: return DTY_W_LPMSG;
    case DTY_W_WNDCLASSEXW: return DTY_W_LPWNDCLASSEXW;
    case DTY_W_POINT: return DTY_W_LPPOINT;
    case DTY_W_LPCWSTR: case DTY_W_LPWSTR: return DTY_W_LPVOID;
    case DTY_W_LPRECT: case DTY_W_LPPAINTSTRUCT: case DTY_W_LPMSG:
    case DTY_W_LPWNDCLASSEXW: case DTY_W_LPPOINT: return DTY_VOIDPP;
    case DTY_U8: case DTY_BOOL: return DTY_U8P;
    case DTY_U16: return DTY_U16P;
    case DTY_U32: case DTY_I32: return DTY_U32P;
    case DTY_U64: case DTY_I64: return DTY_U64P;
    case DTY_U8P: return DTY_U8PP;
    case DTY_U16P: return DTY_U16PP;
    case DTY_U32P: return DTY_U32PP;
    case DTY_U64P: return DTY_U64PP;
    case DTY_VOIDP: return DTY_VOIDPP;
    case DTY_FILEP: return DTY_FILEPP;
    default: return DTY_VOIDP;
    }
}

#define DEC_TY_ORIGINS (6 + DEC_MAX_LOCALS)
typedef struct {
    uint8_t direct_ty[DEC_TY_ORIGINS];
    uint8_t direct_rank[DEC_TY_ORIGINS];
    uint8_t direct_mask[DEC_TY_ORIGINS];
    uint8_t dbl_mask[DEC_TY_ORIGINS];
    uint8_t generic[DEC_TY_ORIGINS]; /* bit 0 direct, bit 1 double pointer */
    uint8_t arg_width_hint[6]; /* narrowest spill/read width in bytes */
    uint8_t ret_type;
    uint8_t ret_type_set;
    uint8_t arg_name_set[6];
    char arg_name[6][32];
} DecTypeEv;

static DecTypeEv dec_ty_ev;
static int dec_ty_nest;
static int dec_ty_summary_budget;
static uint64_t dec_ty_scan_addr;

static void dec_ty_callee_summary(uint64_t target, uint8_t out[6]);
static uint8_t dec_ty_final(int idx, int pointer_fallback);

typedef struct {
    uint8_t rorig[16], rdepth[16], rtype[16];
    uint8_t raddr[16];
    uint8_t sorig[DEC_MAX_LOCALS], sdepth[DEC_MAX_LOCALS], stype[DEC_MAX_LOCALS];
    uint64_t rconst[16];
    uint8_t vararg_ready;
} DecTyState;

static const DecKnownSig dec_known_sig_table[] = {
    { "access", 2, 0, DTY_U32, { DTY_U8P, DTY_U32 } },
    { "calloc", 2, 0, DTY_VOIDP, { DTY_U64, DTY_U64 } },
    { "clearerr", 1, 0, DTY_NONE, { DTY_FILEP } },
    { "clearerr_unlocked", 1, 0, DTY_NONE, { DTY_FILEP } },
    { "close", 1, 0, DTY_U32, { DTY_U32 } },
    { "dcgettext", 3, 0, DTY_U8P, { DTY_U8P, DTY_U8P, DTY_U32 } },
    { "exit", 1, 0, DTY_NONE, { DTY_U32 } },
    { "fclose", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fdopen", 2, 0, DTY_FILEP, { DTY_U32, DTY_U8P } },
    { "feof", 1, 0, DTY_U32, { DTY_FILEP } },
    { "ferror", 1, 0, DTY_U32, { DTY_FILEP } },
    { "ferror_unlocked", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fflush", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fflush_unlocked", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fgetc", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fgetc_unlocked", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fgets", 3, 0, DTY_U8P, { DTY_U8P, DTY_U32, DTY_FILEP } },
    { "fileno", 1, 0, DTY_U32, { DTY_FILEP } },
    { "fopen", 2, 0, DTY_FILEP, { DTY_U8P, DTY_U8P } },
    { "fprintf", 2, 1, DTY_U32, { DTY_FILEP, DTY_U8P }, 2 },
    { "fputc", 2, 0, DTY_U32, { DTY_U32, DTY_FILEP } },
    { "fputs", 2, 0, DTY_U32, { DTY_U8P, DTY_FILEP } },
    { "fputs_unlocked", 2, 0, DTY_U32, { DTY_U8P, DTY_FILEP } },
    { "fread", 4, 0, DTY_U64, { DTY_VOIDP, DTY_U64, DTY_U64, DTY_FILEP } },
    { "fread_unlocked", 4, 0, DTY_U64, { DTY_VOIDP, DTY_U64, DTY_U64, DTY_FILEP } },
    { "free", 1, 0, DTY_NONE, { DTY_VOIDP } },
    { "fseek", 3, 0, DTY_U32, { DTY_FILEP, DTY_I64, DTY_U32 } },
    { "fstat", 2, 0, DTY_U32, { DTY_U32, DTY_VOIDP } },
    { "ftell", 1, 0, DTY_I64, { DTY_FILEP } },
    { "fwrite", 4, 0, DTY_U64, { DTY_VOIDP, DTY_U64, DTY_U64, DTY_FILEP } },
    { "fwrite_unlocked", 4, 0, DTY_U64, { DTY_VOIDP, DTY_U64, DTY_U64, DTY_FILEP } },
    { "getc", 1, 0, DTY_U32, { DTY_FILEP } },
    { "getc_unlocked", 1, 0, DTY_U32, { DTY_FILEP } },
    { "getchar_unlocked", 0, 0, DTY_U32, { DTY_NONE } },
    { "getenv", 1, 0, DTY_U8P, { DTY_U8P } },
    { "gettext", 1, 0, DTY_U8P, { DTY_U8P } },
    { "lstat", 2, 0, DTY_U32, { DTY_U8P, DTY_VOIDP } },
    { "malloc", 1, 0, DTY_VOIDP, { DTY_U64 } },
    { "memcmp", 3, 0, DTY_U32, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "memcpy", 3, 0, DTY_VOIDP, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "memmove", 3, 0, DTY_VOIDP, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "memset", 3, 0, DTY_VOIDP, { DTY_VOIDP, DTY_U32, DTY_U64 } },
    { "open", 2, 1, DTY_U32, { DTY_U8P, DTY_U32 } },
    { "open64", 2, 1, DTY_U32, { DTY_U8P, DTY_U32 } },
    { "pclose", 1, 0, DTY_U32, { DTY_FILEP } },
    { "popen", 2, 0, DTY_FILEP, { DTY_U8P, DTY_U8P } },
    { "printf", 1, 1, DTY_U32, { DTY_U8P }, 1 },
    { "putc", 2, 0, DTY_U32, { DTY_U32, DTY_FILEP } },
    { "putc_unlocked", 2, 0, DTY_U32, { DTY_U32, DTY_FILEP } },
    { "putchar_unlocked", 1, 0, DTY_U32, { DTY_U32 } },
    { "puts", 1, 0, DTY_U32, { DTY_U8P } },
    { "read", 3, 0, DTY_U64, { DTY_U32, DTY_VOIDP, DTY_U64 } },
    { "realloc", 2, 0, DTY_VOIDP, { DTY_VOIDP, DTY_U64 } },
    { "rewind", 1, 0, DTY_NONE, { DTY_FILEP } },
    { "snprintf", 3, 1, DTY_U32, { DTY_U8P, DTY_U64, DTY_U8P }, 3 },
    { "sprintf", 2, 1, DTY_U32, { DTY_U8P, DTY_U8P }, 2 },
    { "sscanf", 2, 1, DTY_U32, { DTY_U8P, DTY_U8P }, 2 },
    { "stat", 2, 0, DTY_U32, { DTY_U8P, DTY_VOIDP } },
    { "strcasecmp", 2, 0, DTY_U32, { DTY_U8P, DTY_U8P } },
    { "strcat", 2, 0, DTY_U8P, { DTY_U8P, DTY_U8P } },
    { "strchr", 2, 0, DTY_U8P, { DTY_U8P, DTY_U32 } },
    { "strcmp", 2, 0, DTY_U32, { DTY_U8P, DTY_U8P } },
    { "strcpy", 2, 0, DTY_U8P, { DTY_U8P, DTY_U8P } },
    { "strdup", 1, 0, DTY_U8P, { DTY_U8P } },
    { "strerror", 1, 0, DTY_U8P, { DTY_U32 } },
    { "strlen", 1, 0, DTY_U64, { DTY_U8P } },
    { "strncasecmp", 3, 0, DTY_U32, { DTY_U8P, DTY_U8P, DTY_U64 } },
    { "strncat", 3, 0, DTY_U8P, { DTY_U8P, DTY_U8P, DTY_U64 } },
    { "strncmp", 3, 0, DTY_U32, { DTY_U8P, DTY_U8P, DTY_U64 } },
    { "strncpy", 3, 0, DTY_U8P, { DTY_U8P, DTY_U8P, DTY_U64 } },
    { "strrchr", 2, 0, DTY_U8P, { DTY_U8P, DTY_U32 } },
    { "strstr", 2, 0, DTY_U8P, { DTY_U8P, DTY_U8P } },
    { "strtod", 2, 0, DTY_DOUBLE, { DTY_U8P, DTY_U8PP } },
    { "strtol", 3, 0, DTY_I64, { DTY_U8P, DTY_U8PP, DTY_I32 } },
    { "strtoul", 3, 0, DTY_U64, { DTY_U8P, DTY_U8PP, DTY_U32 } },
    { "ungetc", 2, 0, DTY_U32, { DTY_U32, DTY_FILEP } },
    { "unlink", 1, 0, DTY_U32, { DTY_U8P } },
    { "write", 3, 0, DTY_U64, { DTY_U32, DTY_VOIDP, DTY_U64 } },
};

/* Typed signatures for common Windows APIs (A/W variants). */
static const DecKnownSig dec_win_sig_table[] = {
    { "BeginPaint", 2, 0, DTY_W_HDC, { DTY_W_HWND, DTY_W_LPPAINTSTRUCT }, 0, { "hwnd", "lpPaint" } },
    { "CallWindowProcA", 5, 0, DTY_W_LRESULT, { DTY_W_WNDPROC, DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "lpPrevWndFunc", "hwnd", "msg", "wParam", "lParam" } },
    { "CallWindowProcW", 5, 0, DTY_W_LRESULT, { DTY_W_WNDPROC, DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "lpPrevWndFunc", "hwnd", "msg", "wParam", "lParam" } },
    { "ClientToScreen", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPPOINT }, 0, { "hWnd", "lpPoint" } },
    { "CloseHandle", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hObject" } },
    { "CoInitialize", 1, 0, DTY_I32, { DTY_VOIDP } },
    { "CoTaskMemFree", 1, 0, DTY_NONE, { DTY_VOIDP } },
    { "CoUninitialize", 1, 0, DTY_NONE, { DTY_NONE } },
    { "CopyFileA", 3, 0, DTY_W_BOOL, { DTY_W_LPCSTR, DTY_W_LPCSTR, DTY_W_BOOL }, 0, { "lpExistingFileName", "lpNewFileName", "bFailIfExists" } },
    { "CopyFileW", 3, 0, DTY_W_BOOL, { DTY_W_LPCWSTR, DTY_W_LPCWSTR, DTY_W_BOOL }, 0, { "lpExistingFileName", "lpNewFileName", "bFailIfExists" } },
    { "CopyMemory", 3, 0, DTY_NONE, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "CreateCompatibleBitmap", 3, 0, DTY_W_HBITMAP, { DTY_W_HDC, DTY_W_INT, DTY_W_INT }, 0, { "hdc", "cx", "cy" } },
    { "CreateCompatibleDC", 1, 0, DTY_W_HDC, { DTY_W_HDC }, 0, { "hdc" } },
    { "CreateDirectoryA", 2, 0, DTY_W_BOOL, { DTY_W_LPCSTR, DTY_W_LPVOID }, 0, { "lpPathName", "lpSecurityAttributes" } },
    { "CreateDirectoryW", 2, 0, DTY_W_BOOL, { DTY_W_LPCWSTR, DTY_W_LPVOID }, 0, { "lpPathName", "lpSecurityAttributes" } },
    { "CreateEventA", 4, 0, DTY_W_HANDLE, { DTY_W_LPVOID, DTY_W_BOOL, DTY_W_BOOL, DTY_W_LPCSTR }, 0, { "lpEventAttributes", "bManualReset", "bInitialState", "lpName" } },
    { "CreateEventW", 4, 0, DTY_W_HANDLE, { DTY_W_LPVOID, DTY_W_BOOL, DTY_W_BOOL, DTY_W_LPCWSTR }, 0, { "lpEventAttributes", "bManualReset", "bInitialState", "lpName" } },
    { "CreateFileA", 7, 0, DTY_W_HANDLE, { DTY_W_LPCSTR, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_HANDLE }, 0, { "lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes", "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile" } },
    { "CreateFileMappingA", 6, 0, DTY_W_HANDLE, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPCSTR }, 0, { "hFile", "lpFileMappingAttributes", "flProtect", "dwMaximumSizeHigh", "dwMaximumSizeLow", "lpName" } },
    { "CreateFileMappingW", 6, 0, DTY_W_HANDLE, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPCWSTR }, 0, { "hFile", "lpFileMappingAttributes", "flProtect", "dwMaximumSizeHigh", "dwMaximumSizeLow", "lpName" } },
    { "CreateFileW", 7, 0, DTY_W_HANDLE, { DTY_W_LPCWSTR, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_HANDLE }, 0, { "lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes", "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile" } },
    { "CreateFontA", 14, 0, DTY_W_HFONT, { DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPCSTR }, 0, { "cHeight", "cWidth", "cEscapement", "cOrientation", "cWeight", "bItalic", "bUnderline", "bStrikeOut", "dwCharSet", "dwOutputPrecision", "dwClipPrecision", "dwQuality", "dwPitchAndFamily", "pszFaceName" } },
    { "CreateFontIndirectA", 1, 0, DTY_W_HFONT, { DTY_W_LPVOID }, 0, { "lplf" } },
    { "CreateFontIndirectW", 1, 0, DTY_W_HFONT, { DTY_W_LPVOID }, 0, { "lplf" } },
    { "CreateFontW", 14, 0, DTY_W_HFONT, { DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPCWSTR }, 0, { "cHeight", "cWidth", "cEscapement", "cOrientation", "cWeight", "bItalic", "bUnderline", "bStrikeOut", "dwCharSet", "dwOutputPrecision", "dwClipPrecision", "dwQuality", "dwPitchAndFamily", "pszFaceName" } },
    { "CreateMutexA", 3, 0, DTY_W_HANDLE, { DTY_W_LPVOID, DTY_W_BOOL, DTY_W_LPCSTR }, 0, { "lpMutexAttributes", "bInitialOwner", "lpName" } },
    { "CreateMutexW", 3, 0, DTY_W_HANDLE, { DTY_W_LPVOID, DTY_W_BOOL, DTY_W_LPCWSTR }, 0, { "lpMutexAttributes", "bInitialOwner", "lpName" } },
    { "CreatePen", 3, 0, DTY_W_HPEN, { DTY_W_INT, DTY_W_INT, DTY_W_COLORREF }, 0, { "iStyle", "cWidth", "color" } },
    { "CreateProcessA", 10, 0, DTY_W_BOOL, { DTY_W_LPCSTR, DTY_W_LPSTR, DTY_W_LPVOID, DTY_W_LPVOID, DTY_W_BOOL, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_LPCSTR, DTY_W_LPVOID, DTY_W_LPVOID }, 0, { "lpApplicationName", "lpCommandLine", "lpProcessAttributes", "lpThreadAttributes", "bInheritHandles", "dwCreationFlags", "lpEnvironment", "lpCurrentDirectory", "lpStartupInfo", "lpProcessInformation" } },
    { "CreateProcessW", 10, 0, DTY_W_BOOL, { DTY_W_LPCWSTR, DTY_W_LPWSTR, DTY_W_LPVOID, DTY_W_LPVOID, DTY_W_BOOL, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_LPCWSTR, DTY_W_LPVOID, DTY_W_LPVOID }, 0, { "lpApplicationName", "lpCommandLine", "lpProcessAttributes", "lpThreadAttributes", "bInheritHandles", "dwCreationFlags", "lpEnvironment", "lpCurrentDirectory", "lpStartupInfo", "lpProcessInformation" } },
    { "CreateSolidBrush", 1, 0, DTY_W_HBRUSH, { DTY_W_COLORREF }, 0, { "color" } },
    { "CreateThread", 6, 0, DTY_W_HANDLE, { DTY_W_LPVOID, DTY_W_SIZE_T, DTY_W_LPVOID, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD }, 0, { "lpThreadAttributes", "dwStackSize", "lpStartAddress", "lpParameter", "dwCreationFlags", "lpThreadId" } },
    { "CreateWindowExA", 12, 0, DTY_W_HWND, { DTY_W_DWORD, DTY_W_LPCSTR, DTY_W_LPCSTR, DTY_W_DWORD, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_HWND, DTY_W_HMENU, DTY_W_HINSTANCE, DTY_W_LPVOID }, 0, { "dwExStyle", "lpClassName", "lpWindowName", "dwStyle", "X", "Y", "nWidth", "nHeight", "hWndParent", "hMenu", "hInstance", "lpParam" } },
    { "CreateWindowExW", 12, 0, DTY_W_HWND, { DTY_W_DWORD, DTY_W_LPCWSTR, DTY_W_LPCWSTR, DTY_W_DWORD, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_HWND, DTY_W_HMENU, DTY_W_HINSTANCE, DTY_W_LPVOID }, 0, { "dwExStyle", "lpClassName", "lpWindowName", "dwStyle", "X", "Y", "nWidth", "nHeight", "hWndParent", "hMenu", "hInstance", "lpParam" } },
    { "DefWindowProcA", 4, 0, DTY_W_LRESULT, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "DefWindowProcW", 4, 0, DTY_W_LRESULT, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "DeleteCriticalSection", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpCriticalSection" } },
    { "DeleteDC", 1, 0, DTY_W_BOOL, { DTY_W_HDC }, 0, { "hdc" } },
    { "DeleteFileA", 1, 0, DTY_W_BOOL, { DTY_W_LPCSTR }, 0, { "lpFileName" } },
    { "DeleteFileW", 1, 0, DTY_W_BOOL, { DTY_W_LPCWSTR }, 0, { "lpFileName" } },
    { "DeleteObject", 1, 0, DTY_W_BOOL, { DTY_W_HGDIOBJ }, 0, { "hObject" } },
    { "DestroyWindow", 1, 0, DTY_W_BOOL, { DTY_W_HWND }, 0, { "hwnd" } },
    { "DeviceIoControl", 8, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD, DTY_VOIDP }, 0, { "hDevice", "dwIoControlCode", "lpInBuffer", "nInBufferSize", "lpOutBuffer", "nOutBufferSize", "lpBytesReturned", "lpOverlapped" } },
    { "DialogBoxParamA", 5, 0, DTY_W_LONG_PTR, { DTY_W_HINSTANCE, DTY_W_LPCSTR, DTY_W_HWND, DTY_W_LPVOID, DTY_W_LPARAM }, 0, { "hInstance", "lpTemplateName", "hWndParent", "lpDialogFunc", "dwInitParam" } },
    { "DialogBoxParamW", 5, 0, DTY_W_LONG_PTR, { DTY_W_HINSTANCE, DTY_W_LPCWSTR, DTY_W_HWND, DTY_W_LPVOID, DTY_W_LPARAM }, 0, { "hInstance", "lpTemplateName", "hWndParent", "lpDialogFunc", "dwInitParam" } },
    { "DispatchMessageA", 1, 0, DTY_W_LRESULT, { DTY_W_LPMSG }, 0, { "lpMsg" } },
    { "DispatchMessageW", 1, 0, DTY_W_LRESULT, { DTY_W_LPMSG }, 0, { "lpMsg" } },
    { "DrawTextA", 5, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPCSTR, DTY_W_INT, DTY_W_LPRECT, DTY_W_UINT }, 0, { "hdc", "lpchText", "cchText", "lprc", "format" } },
    { "DrawTextExA", 6, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPCSTR, DTY_W_INT, DTY_W_LPRECT, DTY_W_UINT, DTY_W_LPVOID }, 0, { "hdc", "lpchText", "cchText", "lprc", "format", "lpDTParams" } },
    { "DrawTextExW", 6, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPCWSTR, DTY_W_INT, DTY_W_LPRECT, DTY_W_UINT, DTY_W_LPVOID }, 0, { "hdc", "lpchText", "cchText", "lprc", "format", "lpDTParams" } },
    { "DrawTextW", 5, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPCWSTR, DTY_W_INT, DTY_W_LPRECT, DTY_W_UINT }, 0, { "hdc", "lpchText", "cchText", "lprc", "format" } },
    { "EnableWindow", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_BOOL }, 0, { "hWnd", "bEnable" } },
    { "EndDialog", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LONG_PTR }, 0, { "hDlg", "nResult" } },
    { "EndPaint", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPPAINTSTRUCT }, 0, { "hwnd", "lpPaint" } },
    { "EnterCriticalSection", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpCriticalSection" } },
    { "ExitProcess", 1, 0, DTY_NONE, { DTY_W_UINT }, 0, { "uExitCode" } },
    { "ExitThread", 1, 0, DTY_NONE, { DTY_W_DWORD }, 0, { "dwExitCode" } },
    { "FillRect", 3, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPRECT, DTY_W_HBRUSH }, 0, { "hDC", "lprc", "hbr" } },
    { "FindClose", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hFindFile" } },
    { "FindFirstFileA", 2, 0, DTY_W_HANDLE, { DTY_W_LPCSTR, DTY_VOIDP }, 0, { "lpFileName", "lpFindFileData" } },
    { "FindFirstFileW", 2, 0, DTY_W_HANDLE, { DTY_W_LPCWSTR, DTY_VOIDP }, 0, { "lpFileName", "lpFindFileData" } },
    { "FindNextFileA", 2, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_VOIDP }, 0, { "hFindFile", "lpFindFileData" } },
    { "FindNextFileW", 2, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_VOIDP }, 0, { "hFindFile", "lpFindFileData" } },
    { "FindWindowA", 2, 0, DTY_W_HWND, { DTY_W_LPCSTR, DTY_W_LPCSTR }, 0, { "lpClassName", "lpWindowName" } },
    { "FindWindowW", 2, 0, DTY_W_HWND, { DTY_W_LPCWSTR, DTY_W_LPCWSTR }, 0, { "lpClassName", "lpWindowName" } },
    { "FlushInstructionCache", 3, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_SIZE_T }, 0, { "hProcess", "lpBaseAddress", "dwSize" } },
    { "FlushViewOfFile", 2, 0, DTY_W_BOOL, { DTY_W_LPVOID, DTY_W_SIZE_T }, 0, { "lpBaseAddress", "dwNumberOfBytesToFlush" } },
    { "FormatMessageA", 7, 0, DTY_W_DWORD, { DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPSTR, DTY_W_DWORD, DTY_VOIDP }, 0, { "dwFlags", "lpSource", "dwMessageId", "dwLanguageId", "lpBuffer", "nSize", "Arguments" } },
    { "FormatMessageW", 7, 0, DTY_W_DWORD, { DTY_W_DWORD, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_DWORD, DTY_W_LPWSTR, DTY_W_DWORD, DTY_VOIDP }, 0, { "dwFlags", "lpSource", "dwMessageId", "dwLanguageId", "lpBuffer", "nSize", "Arguments" } },
    { "FrameRect", 3, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_LPRECT, DTY_W_HBRUSH }, 0, { "hDC", "lprc", "hbr" } },
    { "FreeLibrary", 1, 0, DTY_W_BOOL, { DTY_W_HMODULE }, 0, { "hLibModule" } },
    { "GetActiveWindow", 0, 0, DTY_W_HWND, { DTY_NONE } },
    { "GetClassNameA", 3, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPSTR, DTY_W_INT }, 0, { "hWnd", "lpClassName", "nMaxCount" } },
    { "GetClassNameW", 3, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPWSTR, DTY_W_INT }, 0, { "hWnd", "lpClassName", "nMaxCount" } },
    { "GetClientRect", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPRECT }, 0, { "hwnd", "lpRect" } },
    { "GetCommandLineA", 0, 0, DTY_W_LPSTR, { DTY_NONE } },
    { "GetCommandLineW", 0, 0, DTY_W_LPWSTR, { DTY_NONE } },
    { "GetConsoleMode", 2, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPDWORD }, 0, { "hConsoleHandle", "lpMode" } },
    { "GetCurrentProcess", 0, 0, DTY_W_HANDLE, { DTY_NONE } },
    { "GetCurrentProcessId", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "GetCurrentThread", 0, 0, DTY_W_HANDLE, { DTY_NONE } },
    { "GetCurrentThreadId", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "GetCursorPos", 1, 0, DTY_W_BOOL, { DTY_W_LPPOINT }, 0, { "lpPoint" } },
    { "GetDC", 1, 0, DTY_W_HDC, { DTY_W_HWND }, 0, { "hwnd" } },
    { "GetDesktopWindow", 0, 0, DTY_W_HWND, { DTY_NONE } },
    { "GetDeviceCaps", 2, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_INT }, 0, { "hdc", "index" } },
    { "GetDlgItem", 2, 0, DTY_W_HWND, { DTY_W_HWND, DTY_W_INT }, 0, { "hDlg", "nIDDlgItem" } },
    { "GetDlgItemTextA", 4, 0, DTY_W_UINT, { DTY_W_HWND, DTY_W_INT, DTY_W_LPSTR, DTY_W_INT }, 0, { "hDlg", "nIDDlgItem", "lpString", "cchMaxCount" } },
    { "GetDlgItemTextW", 4, 0, DTY_W_UINT, { DTY_W_HWND, DTY_W_INT, DTY_W_LPWSTR, DTY_W_INT }, 0, { "hDlg", "nIDDlgItem", "lpString", "cchMaxCount" } },
    { "GetEnvironmentVariableA", 3, 0, DTY_W_DWORD, { DTY_W_LPCSTR, DTY_W_LPSTR, DTY_W_DWORD }, 0, { "lpName", "lpBuffer", "nSize" } },
    { "GetEnvironmentVariableW", 3, 0, DTY_W_DWORD, { DTY_W_LPCWSTR, DTY_W_LPWSTR, DTY_W_DWORD }, 0, { "lpName", "lpBuffer", "nSize" } },
    { "GetFileAttributesA", 1, 0, DTY_W_DWORD, { DTY_W_LPCSTR }, 0, { "lpFileName" } },
    { "GetFileAttributesW", 1, 0, DTY_W_DWORD, { DTY_W_LPCWSTR }, 0, { "lpFileName" } },
    { "GetFileSize", 2, 0, DTY_W_DWORD, { DTY_W_HANDLE, DTY_W_LPDWORD }, 0, { "hFile", "lpFileSizeHigh" } },
    { "GetFocus", 0, 0, DTY_W_HWND, { DTY_NONE } },
    { "GetForegroundWindow", 0, 0, DTY_W_HWND, { DTY_NONE } },
    { "GetFullPathNameA", 4, 0, DTY_W_DWORD, { DTY_W_LPCSTR, DTY_W_DWORD, DTY_W_LPSTR, DTY_VOIDP }, 0, { "lpFileName", "nBufferLength", "lpBuffer", "lpFilePart" } },
    { "GetFullPathNameW", 4, 0, DTY_W_DWORD, { DTY_W_LPCWSTR, DTY_W_DWORD, DTY_W_LPWSTR, DTY_VOIDP }, 0, { "lpFileName", "nBufferLength", "lpBuffer", "lpFilePart" } },
    { "GetLastError", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "GetMessageA", 4, 0, DTY_W_BOOL, { DTY_W_LPMSG, DTY_W_HWND, DTY_W_UINT, DTY_W_UINT }, 0, { "lpMsg", "hWnd", "wMsgFilterMin", "wMsgFilterMax" } },
    { "GetMessageW", 4, 0, DTY_W_BOOL, { DTY_W_LPMSG, DTY_W_HWND, DTY_W_UINT, DTY_W_UINT }, 0, { "lpMsg", "hWnd", "wMsgFilterMin", "wMsgFilterMax" } },
    { "GetModuleFileNameA", 3, 0, DTY_W_DWORD, { DTY_W_HMODULE, DTY_W_LPSTR, DTY_W_DWORD }, 0, { "hModule", "lpFilename", "nSize" } },
    { "GetModuleFileNameW", 3, 0, DTY_W_DWORD, { DTY_W_HMODULE, DTY_W_LPWSTR, DTY_W_DWORD }, 0, { "hModule", "lpFilename", "nSize" } },
    { "GetModuleHandleA", 1, 0, DTY_W_HMODULE, { DTY_W_LPCSTR }, 0, { "lpModuleName" } },
    { "GetModuleHandleW", 1, 0, DTY_W_HMODULE, { DTY_W_LPCWSTR }, 0, { "lpModuleName" } },
    { "GetParent", 1, 0, DTY_W_HWND, { DTY_W_HWND }, 0, { "hWnd" } },
    { "GetProcAddress", 2, 0, DTY_W_FARPROC, { DTY_W_HMODULE, DTY_W_LPCSTR }, 0, { "hModule", "lpProcName" } },
    { "GetProcessHeap", 0, 0, DTY_W_HANDLE, { DTY_NONE } },
    { "GetStartupInfoA", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpStartupInfo" } },
    { "GetStartupInfoW", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpStartupInfo" } },
    { "GetStockObject", 1, 0, DTY_W_HGDIOBJ, { DTY_W_INT }, 0, { "i" } },
    { "GetSysColor", 1, 0, DTY_W_DWORD, { DTY_W_INT }, 0, { "nIndex" } },
    { "GetSysColorBrush", 1, 0, DTY_W_HBRUSH, { DTY_W_INT }, 0, { "nIndex" } },
    { "GetSystemDirectoryA", 2, 0, DTY_W_UINT, { DTY_W_LPSTR, DTY_W_UINT }, 0, { "lpBuffer", "uSize" } },
    { "GetSystemDirectoryW", 2, 0, DTY_W_UINT, { DTY_W_LPWSTR, DTY_W_UINT }, 0, { "lpBuffer", "uSize" } },
    { "GetSystemMetrics", 1, 0, DTY_W_INT, { DTY_W_INT }, 0, { "nIndex" } },
    { "GetSystemTimeAsFileTime", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpSystemTimeAsFileTime" } },
    { "GetTempPathA", 2, 0, DTY_W_DWORD, { DTY_W_DWORD, DTY_W_LPSTR }, 0, { "nBufferLength", "lpBuffer" } },
    { "GetTempPathW", 2, 0, DTY_W_DWORD, { DTY_W_DWORD, DTY_W_LPWSTR }, 0, { "nBufferLength", "lpBuffer" } },
    { "GetTextExtentPoint32A", 4, 0, DTY_W_BOOL, { DTY_W_HDC, DTY_W_LPCSTR, DTY_W_INT, DTY_VOIDP }, 0, { "hdc", "lpString", "c", "lpSize" } },
    { "GetTextExtentPoint32W", 4, 0, DTY_W_BOOL, { DTY_W_HDC, DTY_W_LPCWSTR, DTY_W_INT, DTY_VOIDP }, 0, { "hdc", "lpString", "c", "lpSize" } },
    { "GetTickCount", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "GetTickCount64", 0, 0, DTY_U64, { DTY_NONE } },
    { "GetVersion", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "GetVersionExA", 1, 0, DTY_W_BOOL, { DTY_VOIDP }, 0, { "lpVersionInformation" } },
    { "GetVersionExW", 1, 0, DTY_W_BOOL, { DTY_VOIDP }, 0, { "lpVersionInformation" } },
    { "GetWindow", 2, 0, DTY_W_HWND, { DTY_W_HWND, DTY_W_UINT }, 0, { "hWnd", "uCmd" } },
    { "GetWindowDC", 1, 0, DTY_W_HDC, { DTY_W_HWND }, 0, { "hwnd" } },
    { "GetWindowLongA", 2, 0, DTY_W_LONG, { DTY_W_HWND, DTY_W_INT }, 0, { "hWnd", "nIndex" } },
    { "GetWindowLongPtrA", 2, 0, DTY_W_LONG_PTR, { DTY_W_HWND, DTY_W_INT }, 0, { "hWnd", "nIndex" } },
    { "GetWindowLongPtrW", 2, 0, DTY_W_LONG_PTR, { DTY_W_HWND, DTY_W_INT }, 0, { "hWnd", "nIndex" } },
    { "GetWindowLongW", 2, 0, DTY_W_LONG, { DTY_W_HWND, DTY_W_INT }, 0, { "hWnd", "nIndex" } },
    { "GetWindowRect", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPRECT }, 0, { "hwnd", "lpRect" } },
    { "GetWindowTextA", 3, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPSTR, DTY_W_INT }, 0, { "hWnd", "lpString", "nMaxCount" } },
    { "GetWindowTextLengthA", 1, 0, DTY_W_INT, { DTY_W_HWND }, 0, { "hWnd" } },
    { "GetWindowTextLengthW", 1, 0, DTY_W_INT, { DTY_W_HWND }, 0, { "hWnd" } },
    { "GetWindowTextW", 3, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPWSTR, DTY_W_INT }, 0, { "hWnd", "lpString", "nMaxCount" } },
    { "GetWindowThreadProcessId", 2, 0, DTY_W_DWORD, { DTY_W_HWND, DTY_W_LPDWORD }, 0, { "hWnd", "lpdwProcessId" } },
    { "GetWindowsDirectoryA", 2, 0, DTY_W_UINT, { DTY_W_LPSTR, DTY_W_UINT }, 0, { "lpBuffer", "uSize" } },
    { "GetWindowsDirectoryW", 2, 0, DTY_W_UINT, { DTY_W_LPWSTR, DTY_W_UINT }, 0, { "lpBuffer", "uSize" } },
    { "GlobalAlloc", 2, 0, DTY_W_LPVOID, { DTY_W_UINT, DTY_W_SIZE_T }, 0, { "uFlags", "dwBytes" } },
    { "GlobalFree", 1, 0, DTY_W_LPVOID, { DTY_W_LPVOID }, 0, { "hMem" } },
    { "HeapAlloc", 3, 0, DTY_W_LPVOID, { DTY_W_HANDLE, DTY_W_DWORD, DTY_W_SIZE_T }, 0, { "hHeap", "dwFlags", "dwBytes" } },
    { "HeapFree", 3, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_DWORD, DTY_W_LPVOID }, 0, { "hHeap", "dwFlags", "lpMem" } },
    { "HeapReAlloc", 4, 0, DTY_W_LPVOID, { DTY_W_HANDLE, DTY_W_DWORD, DTY_W_LPVOID, DTY_W_SIZE_T }, 0, { "hHeap", "dwFlags", "lpMem", "dwBytes" } },
    { "InflateRect", 3, 0, DTY_W_BOOL, { DTY_W_LPRECT, DTY_W_INT, DTY_W_INT }, 0, { "lprc", "dx", "dy" } },
    { "InitializeCriticalSection", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpCriticalSection" } },
    { "InvalidateRect", 3, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPRECT, DTY_W_BOOL }, 0, { "hwnd", "lpRect", "bErase" } },
    { "IsDebuggerPresent", 0, 0, DTY_W_BOOL, { DTY_NONE } },
    { "IsWindow", 1, 0, DTY_W_BOOL, { DTY_W_HWND }, 0, { "hWnd" } },
    { "IsWindowVisible", 1, 0, DTY_W_BOOL, { DTY_W_HWND }, 0, { "hWnd" } },
    { "KillTimer", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_ULONG_PTR }, 0, { "hWnd", "uIDEvent" } },
    { "LdrLoadDll", 4, 0, DTY_U32, { DTY_VOIDP, DTY_U32, DTY_VOIDP, DTY_VOIDP } },
    { "LeaveCriticalSection", 1, 0, DTY_NONE, { DTY_VOIDP }, 0, { "lpCriticalSection" } },
    { "LoadCursorA", 2, 0, DTY_W_HCURSOR, { DTY_W_HINSTANCE, DTY_W_LPCSTR }, 0, { "hInstance", "lpCursorName" } },
    { "LoadCursorW", 2, 0, DTY_W_HCURSOR, { DTY_W_HINSTANCE, DTY_W_LPCWSTR }, 0, { "hInstance", "lpCursorName" } },
    { "LoadIconA", 2, 0, DTY_W_HICON, { DTY_W_HINSTANCE, DTY_W_LPCSTR }, 0, { "hInstance", "lpIconName" } },
    { "LoadIconW", 2, 0, DTY_W_HICON, { DTY_W_HINSTANCE, DTY_W_LPCWSTR }, 0, { "hInstance", "lpIconName" } },
    { "LoadImageA", 6, 0, DTY_W_HANDLE, { DTY_W_HINSTANCE, DTY_W_LPCSTR, DTY_W_UINT, DTY_W_INT, DTY_W_INT, DTY_W_UINT }, 0, { "hInst", "name", "type", "cx", "cy", "fuLoad" } },
    { "LoadImageW", 6, 0, DTY_W_HANDLE, { DTY_W_HINSTANCE, DTY_W_LPCWSTR, DTY_W_UINT, DTY_W_INT, DTY_W_INT, DTY_W_UINT }, 0, { "hInst", "name", "type", "cx", "cy", "fuLoad" } },
    { "LoadLibraryA", 1, 0, DTY_W_HMODULE, { DTY_W_LPCSTR }, 0, { "lpLibFileName" } },
    { "LoadLibraryExA", 3, 0, DTY_W_HMODULE, { DTY_W_LPCSTR, DTY_W_HANDLE, DTY_W_DWORD }, 0, { "lpLibFileName", "hFile", "dwFlags" } },
    { "LoadLibraryExW", 3, 0, DTY_W_HMODULE, { DTY_W_LPCWSTR, DTY_W_HANDLE, DTY_W_DWORD }, 0, { "lpLibFileName", "hFile", "dwFlags" } },
    { "LoadLibraryW", 1, 0, DTY_W_HMODULE, { DTY_W_LPCWSTR }, 0, { "lpLibFileName" } },
    { "LoadStringA", 4, 0, DTY_I32, { DTY_VOIDP, DTY_U32, DTY_U8P, DTY_I32 } },
    { "LoadStringW", 4, 0, DTY_I32, { DTY_VOIDP, DTY_U32, DTY_U16P, DTY_I32 } },
    { "LocalAlloc", 2, 0, DTY_W_LPVOID, { DTY_W_UINT, DTY_W_SIZE_T }, 0, { "uFlags", "uBytes" } },
    { "LocalFree", 1, 0, DTY_W_LPVOID, { DTY_W_LPVOID }, 0, { "hMem" } },
    { "MapViewOfFile", 5, 0, DTY_W_LPVOID, { DTY_W_HANDLE, DTY_W_DWORD, DTY_W_DWORD, DTY_W_DWORD, DTY_W_SIZE_T }, 0, { "hFileMappingObject", "dwDesiredAccess", "dwFileOffsetHigh", "dwFileOffsetLow", "dwNumberOfBytesToMap" } },
    { "MessageBeep", 1, 0, DTY_W_BOOL, { DTY_W_UINT }, 0, { "uType" } },
    { "MessageBoxA", 4, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPCSTR, DTY_W_LPCSTR, DTY_W_UINT }, 0, { "hwnd", "lpText", "lpCaption", "uType" } },
    { "MessageBoxW", 4, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_LPCWSTR, DTY_W_LPCWSTR, DTY_W_UINT }, 0, { "hwnd", "lpText", "lpCaption", "uType" } },
    { "MoveFileA", 2, 0, DTY_W_BOOL, { DTY_W_LPCSTR, DTY_W_LPCSTR }, 0, { "lpExistingFileName", "lpNewFileName" } },
    { "MoveFileW", 2, 0, DTY_W_BOOL, { DTY_W_LPCWSTR, DTY_W_LPCWSTR }, 0, { "lpExistingFileName", "lpNewFileName" } },
    { "MoveWindow", 6, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_BOOL }, 0, { "hwnd", "X", "Y", "nWidth", "nHeight", "bRepaint" } },
    { "MultiByteToWideChar", 6, 0, DTY_W_INT, { DTY_W_UINT, DTY_W_DWORD, DTY_W_LPCSTR, DTY_W_INT, DTY_W_LPWSTR, DTY_W_INT }, 0, { "CodePage", "dwFlags", "lpMultiByteStr", "cbMultiByte", "lpWideCharStr", "cchWideChar" } },
    { "NtAllocateVirtualMemory", 6, 0, DTY_U32, { DTY_VOIDP, DTY_VOIDP, DTY_U64, DTY_VOIDP, DTY_U64, DTY_U32 } },
    { "NtProtectVirtualMemory", 5, 0, DTY_U32, { DTY_VOIDP, DTY_VOIDP, DTY_VOIDP, DTY_U32, DTY_U32P } },
    { "NtQueryVirtualMemory", 6, 0, DTY_U32, { DTY_VOIDP, DTY_VOIDP, DTY_U32, DTY_VOIDP, DTY_U64, DTY_U64P } },
    { "OffsetRect", 3, 0, DTY_W_BOOL, { DTY_W_LPRECT, DTY_W_INT, DTY_W_INT }, 0, { "lprc", "dx", "dy" } },
    { "OutputDebugStringA", 1, 0, DTY_NONE, { DTY_W_LPCSTR }, 0, { "lpOutputString" } },
    { "OutputDebugStringW", 1, 0, DTY_NONE, { DTY_W_LPCWSTR }, 0, { "lpOutputString" } },
    { "PeekMessageA", 5, 0, DTY_W_BOOL, { DTY_W_LPMSG, DTY_W_HWND, DTY_W_UINT, DTY_W_UINT, DTY_W_UINT }, 0, { "lpMsg", "hWnd", "wMsgFilterMin", "wMsgFilterMax", "wRemoveMsg" } },
    { "PeekMessageW", 5, 0, DTY_W_BOOL, { DTY_W_LPMSG, DTY_W_HWND, DTY_W_UINT, DTY_W_UINT, DTY_W_UINT }, 0, { "lpMsg", "hWnd", "wMsgFilterMin", "wMsgFilterMax", "wRemoveMsg" } },
    { "PostMessageA", 4, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "PostMessageW", 4, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "PostQuitMessage", 1, 0, DTY_NONE, { DTY_W_INT }, 0, { "nExitCode" } },
    { "PtInRect", 2, 0, DTY_W_BOOL, { DTY_W_LPRECT, DTY_W_POINT }, 0, { "lprc", "pt" } },
    { "QueryPerformanceCounter", 1, 0, DTY_W_BOOL, { DTY_VOIDP }, 0, { "lpPerformanceCount" } },
    { "QueryPerformanceFrequency", 1, 0, DTY_W_BOOL, { DTY_VOIDP }, 0, { "lpFrequency" } },
    { "ReadFile", 5, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD, DTY_VOIDP }, 0, { "hFile", "lpBuffer", "nNumberOfBytesToRead", "lpNumberOfBytesRead", "lpOverlapped" } },
    { "RegCloseKey", 1, 0, DTY_I32, { DTY_VOIDP } },
    { "RegOpenKeyExA", 5, 0, DTY_I32, { DTY_VOIDP, DTY_U8P, DTY_U32, DTY_U32, DTY_U32P } },
    { "RegOpenKeyExW", 5, 0, DTY_I32, { DTY_VOIDP, DTY_U16P, DTY_U32, DTY_U32, DTY_U32P } },
    { "RegQueryValueExA", 6, 0, DTY_I32, { DTY_VOIDP, DTY_U8P, DTY_U32P, DTY_U32P, DTY_VOIDP, DTY_U32P } },
    { "RegQueryValueExW", 6, 0, DTY_I32, { DTY_VOIDP, DTY_U16P, DTY_U32P, DTY_U32P, DTY_VOIDP, DTY_U32P } },
    { "RegSetValueExA", 6, 0, DTY_I32, { DTY_VOIDP, DTY_U8P, DTY_U32, DTY_U32, DTY_VOIDP, DTY_U32 } },
    { "RegSetValueExW", 6, 0, DTY_I32, { DTY_VOIDP, DTY_U16P, DTY_U32, DTY_U32, DTY_VOIDP, DTY_U32 } },
    { "RegisterClassA", 1, 0, DTY_W_ATOM, { DTY_W_LPVOID }, 0, { "lpWndClass" } },
    { "RegisterClassExA", 1, 0, DTY_W_ATOM, { DTY_W_LPVOID }, 0, { "lpwcx" } },
    { "RegisterClassExW", 1, 0, DTY_W_ATOM, { DTY_W_LPWNDCLASSEXW }, 0, { "lpwcx" } },
    { "RegisterClassW", 1, 0, DTY_W_ATOM, { DTY_W_LPVOID }, 0, { "lpWndClass" } },
    { "ReleaseDC", 2, 0, DTY_W_INT, { DTY_W_HWND, DTY_W_HDC }, 0, { "hWnd", "hDC" } },
    { "ReleaseMutex", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hMutex" } },
    { "RemoveDirectoryA", 1, 0, DTY_W_BOOL, { DTY_W_LPCSTR }, 0, { "lpPathName" } },
    { "RemoveDirectoryW", 1, 0, DTY_W_BOOL, { DTY_W_LPCWSTR }, 0, { "lpPathName" } },
    { "ResetEvent", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hEvent" } },
    { "RtlAdjustPrivilege", 4, 0, DTY_U32, { DTY_U32, DTY_U32, DTY_U32, DTY_U32P } },
    { "RtlAllocateHeap", 3, 0, DTY_VOIDP, { DTY_VOIDP, DTY_U32, DTY_U64 } },
    { "RtlCaptureContext", 1, 0, DTY_NONE, { DTY_VOIDP } },
    { "RtlCompareMemory", 3, 0, DTY_U64, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "RtlEqualMemory", 3, 0, DTY_U32, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "RtlFillMemory", 3, 0, DTY_NONE, { DTY_VOIDP, DTY_U64, DTY_U32 } },
    { "RtlFreeHeap", 3, 0, DTY_U32, { DTY_VOIDP, DTY_U32, DTY_VOIDP } },
    { "RtlGetVersion", 1, 0, DTY_U32, { DTY_VOIDP } },
    { "RtlInitUnicodeString", 2, 0, DTY_NONE, { DTY_VOIDP, DTY_U16P } },
    { "RtlLookupFunctionEntry", 3, 0, DTY_VOIDP, { DTY_U64, DTY_U64, DTY_VOIDP } },
    { "RtlMoveMemory", 3, 0, DTY_NONE, { DTY_VOIDP, DTY_VOIDP, DTY_U64 } },
    { "RtlZeroMemory", 2, 0, DTY_NONE, { DTY_VOIDP, DTY_U64 } },
    { "SHGetFolderPathA", 5, 0, DTY_W_HRESULT, { DTY_W_HWND, DTY_W_INT, DTY_W_HANDLE, DTY_W_DWORD, DTY_W_LPSTR }, 0, { "hwnd", "csidl", "hToken", "dwFlags", "pszPath" } },
    { "SHGetFolderPathW", 5, 0, DTY_W_HRESULT, { DTY_W_HWND, DTY_W_INT, DTY_W_HANDLE, DTY_W_DWORD, DTY_W_LPWSTR }, 0, { "hwnd", "csidl", "hToken", "dwFlags", "pszPath" } },
    { "ScreenToClient", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPPOINT }, 0, { "hWnd", "lpPoint" } },
    { "SelectObject", 2, 0, DTY_W_HGDIOBJ, { DTY_W_HDC, DTY_W_HGDIOBJ }, 0, { "hdc", "h" } },
    { "SendMessageA", 4, 0, DTY_W_LRESULT, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "SendMessageW", 4, 0, DTY_W_LRESULT, { DTY_W_HWND, DTY_W_UINT, DTY_W_WPARAM, DTY_W_LPARAM }, 0, { "hwnd", "msg", "wParam", "lParam" } },
    { "SetBkColor", 2, 0, DTY_W_COLORREF, { DTY_W_HDC, DTY_W_COLORREF }, 0, { "hdc", "color" } },
    { "SetBkMode", 2, 0, DTY_W_INT, { DTY_W_HDC, DTY_W_INT }, 0, { "hdc", "mode" } },
    { "SetConsoleCtrlHandler", 2, 0, DTY_W_BOOL, { DTY_W_LPVOID, DTY_W_BOOL }, 0, { "HandlerRoutine", "Add" } },
    { "SetConsoleMode", 2, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_DWORD }, 0, { "hConsoleHandle", "dwMode" } },
    { "SetCursorPos", 2, 0, DTY_W_BOOL, { DTY_W_INT, DTY_W_INT }, 0, { "X", "Y" } },
    { "SetDlgItemTextA", 3, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_INT, DTY_W_LPCSTR }, 0, { "hDlg", "nIDDlgItem", "lpString" } },
    { "SetDlgItemTextW", 3, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_INT, DTY_W_LPCWSTR }, 0, { "hDlg", "nIDDlgItem", "lpString" } },
    { "SetEndOfFile", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hFile" } },
    { "SetEvent", 1, 0, DTY_W_BOOL, { DTY_W_HANDLE }, 0, { "hEvent" } },
    { "SetFilePointer", 4, 0, DTY_W_DWORD, { DTY_W_HANDLE, DTY_W_LONG, DTY_W_LPDWORD, DTY_W_DWORD }, 0, { "hFile", "lDistanceToMove", "lpDistanceToMoveHigh", "dwMoveMethod" } },
    { "SetFocus", 1, 0, DTY_W_HWND, { DTY_W_HWND }, 0, { "hwnd" } },
    { "SetForegroundWindow", 1, 0, DTY_W_BOOL, { DTY_W_HWND }, 0, { "hwnd" } },
    { "SetLastError", 1, 0, DTY_NONE, { DTY_W_DWORD }, 0, { "dwErrCode" } },
    { "SetParent", 2, 0, DTY_W_HWND, { DTY_W_HWND, DTY_W_HWND }, 0, { "hWndChild", "hWndNewParent" } },
    { "SetRect", 5, 0, DTY_W_BOOL, { DTY_W_LPRECT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT }, 0, { "lprc", "xLeft", "yTop", "xRight", "yBottom" } },
    { "SetTextColor", 2, 0, DTY_W_COLORREF, { DTY_W_HDC, DTY_W_COLORREF }, 0, { "hdc", "color" } },
    { "SetTimer", 4, 0, DTY_W_ULONG_PTR, { DTY_W_HWND, DTY_W_ULONG_PTR, DTY_W_UINT, DTY_W_LPVOID }, 0, { "hWnd", "nIDEvent", "uElapse", "lpTimerFunc" } },
    { "SetUnhandledExceptionFilter", 1, 0, DTY_W_LPVOID, { DTY_W_LPVOID }, 0, { "lpTopLevelExceptionFilter" } },
    { "SetWindowLongA", 3, 0, DTY_W_LONG, { DTY_W_HWND, DTY_W_INT, DTY_W_LONG }, 0, { "hWnd", "nIndex", "dwNewLong" } },
    { "SetWindowLongPtrA", 3, 0, DTY_W_LONG_PTR, { DTY_W_HWND, DTY_W_INT, DTY_W_LONG_PTR }, 0, { "hWnd", "nIndex", "dwNewLong" } },
    { "SetWindowLongPtrW", 3, 0, DTY_W_LONG_PTR, { DTY_W_HWND, DTY_W_INT, DTY_W_LONG_PTR }, 0, { "hWnd", "nIndex", "dwNewLong" } },
    { "SetWindowLongW", 3, 0, DTY_W_LONG, { DTY_W_HWND, DTY_W_INT, DTY_W_LONG }, 0, { "hWnd", "nIndex", "dwNewLong" } },
    { "SetWindowPos", 7, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_HWND, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_INT, DTY_W_UINT }, 0, { "hwnd", "hWndInsertAfter", "X", "Y", "cx", "cy", "uFlags" } },
    { "SetWindowTextA", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPCSTR }, 0, { "hWnd", "lpString" } },
    { "SetWindowTextW", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPCWSTR }, 0, { "hWnd", "lpString" } },
    { "ShowWindow", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_INT }, 0, { "hwnd", "nCmdShow" } },
    { "Sleep", 1, 0, DTY_NONE, { DTY_W_DWORD }, 0, { "dwMilliseconds" } },
    { "SysAllocString", 1, 0, DTY_VOIDP, { DTY_U16P } },
    { "SysFreeString", 1, 0, DTY_NONE, { DTY_VOIDP } },
    { "TerminateProcess", 2, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_UINT }, 0, { "hProcess", "uExitCode" } },
    { "TlsAlloc", 0, 0, DTY_W_DWORD, { DTY_NONE } },
    { "TlsFree", 1, 0, DTY_W_BOOL, { DTY_W_DWORD }, 0, { "dwTlsIndex" } },
    { "TlsGetValue", 1, 0, DTY_W_LPVOID, { DTY_W_DWORD }, 0, { "dwTlsIndex" } },
    { "TlsSetValue", 2, 0, DTY_W_BOOL, { DTY_W_DWORD, DTY_W_LPVOID }, 0, { "dwTlsIndex", "lpTlsValue" } },
    { "TranslateMessage", 1, 0, DTY_W_BOOL, { DTY_W_LPMSG }, 0, { "lpMsg" } },
    { "UnmapViewOfFile", 1, 0, DTY_W_BOOL, { DTY_W_LPVOID }, 0, { "lpBaseAddress" } },
    { "UnregisterClassA", 2, 0, DTY_W_BOOL, { DTY_W_LPCSTR, DTY_W_HINSTANCE }, 0, { "lpClassName", "hInstance" } },
    { "UnregisterClassW", 2, 0, DTY_W_BOOL, { DTY_W_LPCWSTR, DTY_W_HINSTANCE }, 0, { "lpClassName", "hInstance" } },
    { "UpdateWindow", 1, 0, DTY_W_BOOL, { DTY_W_HWND }, 0, { "hwnd" } },
    { "ValidateRect", 2, 0, DTY_W_BOOL, { DTY_W_HWND, DTY_W_LPRECT }, 0, { "hwnd", "lpRect" } },
    { "VirtualAlloc", 4, 0, DTY_W_LPVOID, { DTY_W_LPVOID, DTY_W_SIZE_T, DTY_W_DWORD, DTY_W_DWORD }, 0, { "lpAddress", "dwSize", "flAllocationType", "flProtect" } },
    { "VirtualFree", 3, 0, DTY_W_BOOL, { DTY_W_LPVOID, DTY_W_SIZE_T, DTY_W_DWORD }, 0, { "lpAddress", "dwSize", "dwFreeType" } },
    { "VirtualProtect", 4, 0, DTY_W_BOOL, { DTY_W_LPVOID, DTY_W_SIZE_T, DTY_W_DWORD, DTY_W_LPDWORD }, 0, { "lpAddress", "dwSize", "flNewProtect", "lpflOldProtect" } },
    { "VirtualQuery", 3, 0, DTY_W_SIZE_T, { DTY_W_LPVOID, DTY_W_LPVOID, DTY_W_SIZE_T }, 0, { "lpAddress", "lpBuffer", "dwLength" } },
    { "WSACleanup", 0, 0, DTY_W_INT, { DTY_NONE } },
    { "WSAStartup", 2, 0, DTY_W_INT, { DTY_W_WORD, DTY_W_LPVOID }, 0, { "wVersionRequested", "lpWSAData" } },
    { "WaitForMultipleObjects", 4, 0, DTY_W_DWORD, { DTY_W_DWORD, DTY_VOIDP, DTY_W_BOOL, DTY_W_DWORD }, 0, { "nCount", "lpHandles", "bWaitAll", "dwMilliseconds" } },
    { "WaitForSingleObject", 2, 0, DTY_W_DWORD, { DTY_W_HANDLE, DTY_W_DWORD }, 0, { "hHandle", "dwMilliseconds" } },
    { "WideCharToMultiByte", 8, 0, DTY_W_INT, { DTY_W_UINT, DTY_W_DWORD, DTY_W_LPCWSTR, DTY_W_INT, DTY_W_LPSTR, DTY_W_INT, DTY_W_LPCSTR, DTY_VOIDP }, 0, { "CodePage", "dwFlags", "lpWideCharStr", "cchWideChar", "lpMultiByteStr", "cbMultiByte", "lpDefaultChar", "lpUsedDefaultChar" } },
    { "WriteConsoleA", 5, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD, DTY_W_LPVOID }, 0, { "hConsoleOutput", "lpBuffer", "nNumberOfCharsToWrite", "lpNumberOfCharsWritten", "lpReserved" } },
    { "WriteConsoleW", 5, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD, DTY_W_LPVOID }, 0, { "hConsoleOutput", "lpBuffer", "nNumberOfCharsToWrite", "lpNumberOfCharsWritten", "lpReserved" } },
    { "WriteFile", 5, 0, DTY_W_BOOL, { DTY_W_HANDLE, DTY_W_LPVOID, DTY_W_DWORD, DTY_W_LPDWORD, DTY_VOIDP }, 0, { "hFile", "lpBuffer", "nNumberOfBytesToWrite", "lpNumberOfBytesWritten", "lpOverlapped" } },
    { "_snprintf", 3, 1, DTY_U32, { DTY_U8P, DTY_U64, DTY_U8P }, 3 },
    { "_snwprintf", 3, 1, DTY_U32, { DTY_U16P, DTY_U64, DTY_U16P } },
    { "accept", 3, 0, DTY_U64, { DTY_U64, DTY_VOIDP, DTY_VOIDP } },
    { "bind", 3, 0, DTY_W_INT, { DTY_U64, DTY_VOIDP, DTY_W_INT } },
    { "closesocket", 1, 0, DTY_W_INT, { DTY_U64 } },
    { "connect", 3, 0, DTY_W_INT, { DTY_U64, DTY_VOIDP, DTY_W_INT } },
    { "freeaddrinfo", 1, 0, DTY_NONE, { DTY_VOIDP } },
    { "getaddrinfo", 4, 0, DTY_W_INT, { DTY_W_LPCSTR, DTY_W_LPCSTR, DTY_VOIDP, DTY_VOIDP } },
    { "gethostbyname", 1, 0, DTY_W_LPVOID, { DTY_W_LPCSTR } },
    { "htonl", 1, 0, DTY_U32, { DTY_U32 } },
    { "htons", 1, 0, DTY_U32, { DTY_U32 } },
    { "inet_addr", 1, 0, DTY_U32, { DTY_W_LPCSTR } },
    { "listen", 2, 0, DTY_W_INT, { DTY_U64, DTY_W_INT } },
    { "lstrcatA", 2, 0, DTY_W_LPSTR, { DTY_W_LPSTR, DTY_W_LPCSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcatW", 2, 0, DTY_W_LPWSTR, { DTY_W_LPWSTR, DTY_W_LPCWSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcmpA", 2, 0, DTY_W_INT, { DTY_W_LPCSTR, DTY_W_LPCSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcmpW", 2, 0, DTY_W_INT, { DTY_W_LPCWSTR, DTY_W_LPCWSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcmpiA", 2, 0, DTY_W_INT, { DTY_W_LPCSTR, DTY_W_LPCSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcmpiW", 2, 0, DTY_W_INT, { DTY_W_LPCWSTR, DTY_W_LPCWSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcpyA", 2, 0, DTY_W_LPSTR, { DTY_W_LPSTR, DTY_W_LPCSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcpyW", 2, 0, DTY_W_LPWSTR, { DTY_W_LPWSTR, DTY_W_LPCWSTR }, 0, { "lpString1", "lpString2" } },
    { "lstrcpynA", 3, 0, DTY_W_LPSTR, { DTY_W_LPSTR, DTY_W_LPCSTR, DTY_W_INT }, 0, { "lpString1", "lpString2", "iMaxLength" } },
    { "lstrcpynW", 3, 0, DTY_W_LPWSTR, { DTY_W_LPWSTR, DTY_W_LPCWSTR, DTY_W_INT }, 0, { "lpString1", "lpString2", "iMaxLength" } },
    { "lstrlenA", 1, 0, DTY_W_INT, { DTY_W_LPCSTR }, 0, { "lpString" } },
    { "lstrlenW", 1, 0, DTY_W_INT, { DTY_W_LPCWSTR }, 0, { "lpString" } },
    { "ntohl", 1, 0, DTY_U32, { DTY_U32 } },
    { "ntohs", 1, 0, DTY_U32, { DTY_U32 } },
    { "recv", 4, 0, DTY_W_INT, { DTY_U64, DTY_U8P, DTY_W_INT, DTY_W_INT } },
    { "send", 4, 0, DTY_W_INT, { DTY_U64, DTY_U8P, DTY_W_INT, DTY_W_INT } },
    { "socket", 3, 0, DTY_U64, { DTY_W_INT, DTY_W_INT, DTY_W_INT } },
    { "sprintf_s", 3, 1, DTY_U32, { DTY_U8P, DTY_U64, DTY_U8P }, 3 },
    { "wsprintfA", 2, 1, DTY_W_INT, { DTY_W_LPSTR, DTY_W_LPCSTR }, 2 },
    { "wsprintfW", 2, 1, DTY_W_INT, { DTY_W_LPWSTR, DTY_W_LPCWSTR } },
    { "wvsprintfA", 3, 0, DTY_W_INT, { DTY_W_LPSTR, DTY_W_LPCSTR, DTY_VOIDP } },
    { "wvsprintfW", 3, 0, DTY_W_INT, { DTY_W_LPWSTR, DTY_W_LPCWSTR, DTY_VOIDP } },
};

static const DecKnownSig *dec_win_sig_lookup(const uint8_t *name, size_t len)
{
    size_t lo = 0, hi = sizeof dec_win_sig_table / sizeof dec_win_sig_table[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = dec_str_compare((const char *)name, len, dec_win_sig_table[mid].name);
        if (c == 0)
            return &dec_win_sig_table[mid];
        if (c < 0) hi = mid;
        else lo = mid + 1;
    }
    return NULL;
}

static const DecKnownSig *dec_known_sig(const uint8_t *name, size_t len)
{
    size_t lo = 0, hi = sizeof dec_known_sig_table / sizeof dec_known_sig_table[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = dec_str_compare((const char *)name, len, dec_known_sig_table[mid].name);
        if (c == 0)
            return &dec_known_sig_table[mid];
        if (c < 0) hi = mid;
        else lo = mid + 1;
    }
    return dec_win_sig_lookup(name, len);
}

static int dec_ty_idx(uint8_t orig)
{
    if (orig >= 1 && orig <= 6)
        return (int)orig - 1;
    if (orig >= 8 && orig < 8 + DEC_MAX_LOCALS) {
        int slot = (int)orig - 8;
        if (slot < (int)dec_nlocals)
            return 6 + slot;
    }
    return -1;
}

static uint8_t dec_ty_width_mask(unsigned bytes)
{
    if (bytes == 1) return 1;
    if (bytes == 2) return 2;
    if (bytes == 4) return 4;
    if (bytes == 8) return 8;
    return 0;
}

static void dec_ty_rec_mask(const DecTyState *st, uint8_t orig, uint8_t depth,
                            uint8_t mask)
{
    for (int chain = 0; chain < 4 && orig; ++chain) {
        int idx = dec_ty_idx(orig);
        if (idx >= 0) {
            if (depth == 0)
                dec_ty_ev.direct_mask[idx] |= mask;
            else if (depth == 1)
                dec_ty_ev.dbl_mask[idx] |= mask;
        }
        if (orig < 8)
            break;
        int slot = (int)orig - 8;
        if (slot < 0 || slot >= DEC_MAX_LOCALS || !st || !st->sorig[slot])
            break;
        uint8_t next = st->sorig[slot];
        if (next == orig)
            break;
        depth = (uint8_t)(depth + st->sdepth[slot]);
        orig = next;
    }
}

static void dec_ty_rec_generic(const DecTyState *st, uint8_t orig, uint8_t depth)
{
    for (int chain = 0; chain < 4 && orig; ++chain) {
        int idx = dec_ty_idx(orig);
        if (idx >= 0 && depth <= 1)
            dec_ty_ev.generic[idx] |= (uint8_t)(1u << depth);
        if (orig < 8)
            break;
        int slot = (int)orig - 8;
        if (slot < 0 || slot >= DEC_MAX_LOCALS || !st || !st->sorig[slot])
            break;
        uint8_t next = st->sorig[slot];
        if (next == orig)
            break;
        depth = (uint8_t)(depth + st->sdepth[slot]);
        orig = next;
    }
}

static void dec_ty_set_explicit(int idx, uint8_t ty)
{
    if (idx < 0 || !ty)
        return;
    uint8_t rank = dec_ty_rank(ty);
    if (rank >= dec_ty_ev.direct_rank[idx]) {
        dec_ty_ev.direct_ty[idx] = ty;
        dec_ty_ev.direct_rank[idx] = rank;
    }
}

static void dec_ty_rec_type(const DecTyState *st, uint8_t orig, uint8_t depth,
                            uint8_t expected)
{
    if (!expected)
        return;
    for (int chain = 0; chain < 4 && orig; ++chain) {
        int idx = dec_ty_idx(orig);
        if (idx >= 0) {
            if (depth == 0) {
                dec_ty_set_explicit(idx, expected);
            } else if (depth == 1) {
                if (dec_ty_is_ptr(expected)) {
                    dec_ty_set_explicit(idx, dec_ty_ptr_to(expected));
                } else {
                    uint8_t mb = dec_ty_width_mask(dec_ty_bytes(expected));
                    dec_ty_ev.direct_mask[idx] |= mb;
                }
            } else if (depth == 2 && !dec_ty_is_ptr(expected)) {
                uint8_t mb = dec_ty_width_mask(dec_ty_bytes(expected));
                dec_ty_ev.dbl_mask[idx] |= mb;
            }
        }
        if (orig < 8)
            break;
        int slot = (int)orig - 8;
        if (slot < 0 || slot >= DEC_MAX_LOCALS || !st || !st->sorig[slot])
            break;
        uint8_t next = st->sorig[slot];
        if (next == orig)
            break;
        depth = (uint8_t)(depth + st->sdepth[slot]);
        orig = next;
    }
}

/* Address-of-local origin (LEA of a stack slot): the API parameter type is a
   pointer, so the stack slot itself holds the pointee value. */
static void dec_ty_rec_addr_local(uint8_t orig, uint8_t expected)
{
    if (orig < 8 || orig >= 8 + DEC_MAX_LOCALS)
        return;
    int slot = (int)orig - 8;
    if (slot >= (int)dec_nlocals)
        return;
    uint8_t pt = dec_ty_pointee(expected);
    if (!pt)
        return;
    int idx = dec_ty_idx(orig);
    if (idx >= 0)
        dec_ty_set_explicit(idx, pt);
}

static int dec_ty_state_merge(DecTyState *dst, const DecTyState *src)
{
    int changed = 0;
    for (int r = 0; r < 16; ++r) {
        if (dst->rorig[r] != src->rorig[r]) {
            if (dst->rorig[r] == 0) {
                dst->rorig[r] = src->rorig[r];
                dst->rdepth[r] = src->rdepth[r];
            } else if (src->rorig[r] == 0) {
                dst->rorig[r] = 0;
                dst->rdepth[r] = 0;
            } else {
                dst->rorig[r] = 0;
                dst->rdepth[r] = 0;
            }
            changed = 1;
        } else if (dst->rorig[r] && dst->rdepth[r] != src->rdepth[r]) {
            dst->rdepth[r] = 0;
            dst->rorig[r] = 0;
            changed = 1;
        }
        if (dst->rtype[r] != src->rtype[r]) {
            if (!dst->rtype[r]) {
                dst->rtype[r] = src->rtype[r];
                changed = 1;
            } else if (src->rtype[r]) {
                dst->rtype[r] = DTY_NONE;
                changed = 1;
            }
        }
        if (dst->raddr[r] != src->raddr[r]) {
            dst->raddr[r] = 0;
            changed = 1;
        }
    }
    for (int i = 0; i < (int)dec_nlocals && i < DEC_MAX_LOCALS; ++i) {
        if (dst->sorig[i] != src->sorig[i]) {
            if (!dst->sorig[i]) {
                dst->sorig[i] = src->sorig[i];
                dst->sdepth[i] = src->sdepth[i];
                changed = 1;
            } else if (src->sorig[i]) {
                dst->sorig[i] = 0;
                dst->sdepth[i] = 0;
                changed = 1;
            }
        } else if (dst->sorig[i] && dst->sdepth[i] != src->sdepth[i]) {
            dst->sorig[i] = 0;
            dst->sdepth[i] = 0;
            changed = 1;
        }
        if (dst->stype[i] != src->stype[i]) {
            if (!dst->stype[i]) {
                dst->stype[i] = src->stype[i];
                changed = 1;
            } else if (src->stype[i]) {
                dst->stype[i] = DTY_NONE;
                changed = 1;
            }
        }
    }
    for (int r = 0; r < 16; ++r) {
        if (dst->rconst[r] != src->rconst[r]) {
            dst->rconst[r] = 0;
            changed = 1;
        }
    }
    if (dst->vararg_ready != src->vararg_ready) {
        dst->vararg_ready = 0;
        changed = 1;
    }
    return changed;
}

static void dec_ty_clear_reg(DecTyState *st, int c)
{
    if (c < 0 || c >= 16)
        return;
    st->rorig[c] = 0;
    st->rdepth[c] = 0;
    st->rtype[c] = DTY_NONE;
    st->rconst[c] = 0;
    st->raddr[c] = 0;
}

static void dec_ty_call_clear(DecTyState *st)
{
    static const int clobber[9] = { 0, 2, 3, 4, 5, 8, 9, 10, 11 };
    for (int i = 0; i < 9; ++i) {
        int c = clobber[i];
        if (G.image_format == IMAGE_FMT_PE && (c == 4 || c == 5))
            continue;
        dec_ty_clear_reg(st, c);
    }
}

static const DecKnownSig *dec_ty_call_sig(const cs_insn *ci)
{
    if (!ci || !ci->detail)
        return NULL;
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 1)
        return NULL;
    const cs_x86_op *op = &x->operands[0];
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (op->type == X86_OP_IMM) {
        uint64_t target = (uint64_t)op->imm;
        if (!x86_direct_call_target(ci, &target))
            target = (uint64_t)op->imm;
        const uint8_t *inm = NULL;
        size_t inl = 0;
        plt_name_for_va(target, NULL, NULL, &inm, &inl);
        if (inm && inl) { nm = inm; nl = inl; }
        else if (!find_name_for_target(target, &nm, &nl)) {
            if (dec_thunk_import_name(target, &inm, &inl) && inm && inl) {
                nm = inm;
                nl = inl;
            } else {
                return NULL;
            }
        }
    } else if (op->type == X86_OP_MEM
               && (op->mem.base == X86_REG_RIP
                   || (G.image_format == IMAGE_FMT_PE
                       && op->mem.base == X86_REG_INVALID
                       && op->mem.index == X86_REG_INVALID))) {
        uint64_t got = op->mem.base == X86_REG_RIP
            ? (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp)
            : (uint64_t)op->mem.disp;
        const GotRel *gr = got_lookup(got);
        if (!gr || !gr->name || !gr->name_len)
            return NULL;
        nm = gr->name;
        nl = gr->name_len;
    } else {
        return NULL;
    }
    return dec_known_sig(nm, nl);
}

/* Pick the register in a memory operand that holds the pointer. With
   base+index addressing the compiler may put an integer index in the base
   register and a pointer (e.g. a table address) in the index register. */
static int dec_ty_mem_origin(const DecTyState *st, const cs_x86_op *op,
                             uint8_t *orig_out, uint8_t *depth_out)
{
    *orig_out = 0;
    *depth_out = 0;
    if (!op || op->type != X86_OP_MEM)
        return 0;
    int bc = op->mem.base != X86_REG_INVALID ? reg_canon_idx(op->mem.base) : -1;
    int ic = op->mem.index != X86_REG_INVALID ? reg_canon_idx(op->mem.index) : -1;
    uint8_t bo = bc >= 0 ? st->rorig[bc] : 0;
    uint8_t io = ic >= 0 && ic != bc ? st->rorig[ic] : 0;
    int bp = bc >= 0 && dec_ty_is_ptr(st->rtype[bc]);
    int ip = ic >= 0 && dec_ty_is_ptr(st->rtype[ic]);
    if (bo && io) {
        *orig_out = bo;
        *depth_out = st->rdepth[bc];
        return 1;
    }
    if (bo) {
        if (ip && !bp)
            return 0;
        *orig_out = bo;
        *depth_out = st->rdepth[bc];
        return 1;
    }
    if (io) {
        if (bp)
            return 0;
        *orig_out = io;
        *depth_out = st->rdepth[ic];
        return 1;
    }
    return 0;
}

static int dec_parse_format_types(uint64_t va, uint8_t *out, int max)
{
    char fmt[512];
    size_t len = 0;
    if (!va || !max || !dec_string_at_va(va, fmt, sizeof fmt, &len))
        return 0;
    int n = 0;
    size_t i = 0;
    while (i < len && n < max) {
        if (fmt[i++] != '%')
            continue;
        if (i < len && fmt[i] == '%') { i++; continue; }
        while (i < len && strchr("-+ #0'", fmt[i])) i++;
        if (i < len && fmt[i] == '*') { out[n++] = DTY_U32; i++; }
        else while (i < len && fmt[i] >= '0' && fmt[i] <= '9') i++;
        if (i < len && fmt[i] == '.') {
            i++;
            if (i < len && fmt[i] == '*') { out[n++] = DTY_U32; i++; }
            else while (i < len && fmt[i] >= '0' && fmt[i] <= '9') i++;
        }
        int lng = 0;
        if (i < len && (fmt[i] == 'h' || fmt[i] == 'l')) {
            char c = fmt[i++];
            if (i < len && fmt[i] == c) { i++; lng = c == 'l' ? 3 : 1; }
            else lng = c == 'l' ? 2 : 1;
        } else if (i < len && (fmt[i] == 'z' || fmt[i] == 'j' || fmt[i] == 't')) {
            lng = 3; i++;
        } else if (i < len && fmt[i] == 'L') {
            lng = 4; i++;
        }
        if (i >= len)
            break;
        char conv = fmt[i++];
        uint8_t ty = DTY_NONE;
        switch (conv) {
        case 's': ty = DTY_U8P; break;
        case 'p': ty = DTY_VOIDP; break;
        case 'n': ty = DTY_U32P; break;
        case 'c': ty = DTY_U32; break;
        case 'd': case 'i': case 'u': case 'x': case 'X': case 'o':
            ty = (lng >= 2 && lng != 4) ? DTY_U64 : DTY_U32;
            break;
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G':
        case 'a': case 'A':
            continue; /* floating variadic argument uses xmm registers */
        default:
            ty = DTY_NONE;
            break;
        }
        if (n < max)
            out[n++] = ty;
    }
    return n;
}

static void dec_ty_step(const RInsn *ri, const cs_insn *ci, DecTyState *st,
                        int collect, int width_hint, const CFG *cfg)
{
    if (!ci || !ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    const char *mn = ci->mnemonic;
    if (!strncmp(mn, "bnd ", 4)) mn += 4;
    unsigned nop = x->op_count;
    int is_lea = ci->id == X86_INS_LEA || !strcmp(mn, "lea");
    /* Every non-LEA memory operand that uses an argument/local-derived base
       is a dereference of that pointer origin. */
    if (!is_lea) {
        for (uint8_t oi = 0; oi < nop; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            if (op->type != X86_OP_MEM)
                continue;
            uint8_t oo = 0, dd = 0;
            if (!dec_ty_mem_origin(st, op, &oo, &dd))
                continue;
            uint8_t mb = dec_ty_width_mask(op->size);
            if (mb && collect) {
                if (op->mem.disp >= 0x40 || op->mem.disp <= -0x40)
                    dec_ty_rec_generic(st, oo, dd);
                dec_ty_rec_mask(st, oo, dd, mb);
            }
        }
    }
    int is_jmp = ci->id == X86_INS_JMP || !strcmp(mn, "jmp");
    int is_tail = 0;
    uint64_t call_target = 0;
    int have_target = 0;
    if (is_jmp && nop >= 1) {
        if (x->operands[0].type == X86_OP_IMM) {
            uint64_t tgt = (uint64_t)x->operands[0].imm;
            call_target = tgt;
            have_target = 1;
            if (!cfg_has_block(cfg, tgt))
                is_tail = 1;
        } else if (x->operands[0].type == X86_OP_MEM
                   && x->operands[0].mem.base == X86_REG_RIP) {
            is_tail = 1;
        }
    }
    if (insn_is_call(ci) || is_tail) {
        const DecKnownSig *sig = dec_ty_call_sig(ci);
        if (!sig && insn_is_call(ci) && nop >= 1
            && x->operands[0].type == X86_OP_REG) {
            int rc = reg_canon_idx(x->operands[0].reg);
            uint64_t iat = (rc >= 0 && rc < 16) ? st->rconst[rc] : 0;
            if (iat) {
                const GotRel *gr = got_lookup(iat);
                if (gr && gr->name && gr->name_len)
                    sig = dec_known_sig(gr->name, gr->name_len);
            }
        }
        if (!have_target && insn_is_call(ci) && nop >= 1
            && x->operands[0].type == X86_OP_IMM) {
            uint64_t tgt = (uint64_t)x->operands[0].imm;
            if (!x86_direct_call_target(ci, &tgt))
                tgt = (uint64_t)x->operands[0].imm;
            call_target = tgt;
            have_target = 1;
        }
        uint8_t callee_args[6] = {0};
        const uint8_t *arg_types = NULL;
        int arg_n = 0;
        if (sig) {
            arg_types = sig->arg;
            arg_n = sig->nargs;
        } else if (collect && have_target && call_target
                   && call_target != dec_ty_scan_addr
                   && dec_ty_nest < 2 && dec_ty_summary_budget > 0) {
            dec_ty_callee_summary(call_target, callee_args);
            arg_types = callee_args;
            arg_n = 6;
        }
        int fmt_pos = -1, var_start = 0;
        if (sig && sig->fmt_pos) {
            fmt_pos = (int)sig->fmt_pos - 1;
            var_start = (int)sig->nargs;
        } else if (!sig && st->vararg_ready) {
            for (int ai = 0; ai < dec_arg_count; ++ai) {
                int c = dec_arg_regs[ai];
                uint64_t addr = (c >= 0 && c < 16) ? st->rconst[c] : 0;
                if (!addr)
                    continue;
                uint8_t types[8];
                if (dec_parse_format_types(addr, types, 8) > 0) {
                    fmt_pos = ai;
                    var_start = ai + 1;
                    break;
                }
            }
        }
        if (collect) {
            if (arg_types) {
                for (int i = 0; i < arg_n && i < 6 && i < dec_arg_count; ++i) {
                    uint8_t aty = arg_types[i];
                    if (!aty || (!sig && dec_ty_rank(aty) < 2
                                 && aty != DTY_VOIDP))
                        continue;
                    int c = dec_arg_regs[i];
                    if (c < 0 || c >= 16 || !st->rorig[c])
                        continue;
                    uint8_t org = st->rorig[c];
                    if (G.image_format == IMAGE_FMT_PE && st->raddr[c])
                        dec_ty_rec_addr_local(org, aty);
                    else
                        dec_ty_rec_type(st, org, st->rdepth[c], aty);
                    if (sig && sig->argname[i] && !st->raddr[c]
                        && st->rdepth[c] == 0 && org >= 1 && org <= 6) {
                        int ai = (int)org - 1;
                        if (!dec_ty_ev.arg_name_set[ai]) {
                            size_t al = strlen(sig->argname[i]);
                            if (al > sizeof dec_ty_ev.arg_name[ai] - 1)
                                al = sizeof dec_ty_ev.arg_name[ai] - 1;
                            memcpy(dec_ty_ev.arg_name[ai], sig->argname[i], al);
                            dec_ty_ev.arg_name[ai][al] = 0;
                            dec_ty_ev.arg_name_set[ai] = 1;
                        }
                    }
                }
                /* Win64 stack arguments live in the caller shadow/argument
                   area at [rsp + 0x20 + 8*(i-4)]. Use spilled origins there
                   to recover the callee's parameter types. */
                if (G.image_format == IMAGE_FMT_PE && sig
                    && sig->nargs > dec_arg_count) {
                    int lim = sig->nargs < DEC_MAX_CALL_ARGS
                            ? sig->nargs : DEC_MAX_CALL_ARGS;
                    for (int i = dec_arg_count; i < lim; ++i) {
                        uint8_t aty = arg_types[i];
                        if (!aty)
                            continue;
                        int64_t off = 0x20 + (int64_t)(i - dec_arg_count) * 8;
                        for (int si = 0; si < (int)dec_nlocals; ++si) {
                            if (dec_locals[si].off != off)
                                continue;
                            uint8_t org = st->sorig[si];
                            if (!org || st->sdepth[si] != 0)
                                break;
                            dec_ty_rec_type(st, org, 0, aty);
                            break;
                        }
                    }
                }
            }
            if (fmt_pos >= 0 && fmt_pos < dec_arg_count) {
                int fc = dec_arg_regs[fmt_pos];
                uint64_t faddr = (fc >= 0 && fc < 16) ? st->rconst[fc] : 0;
                uint8_t types[8];
                int nv = faddr ? dec_parse_format_types(faddr, types, 8) : 0;
                for (int k = 0; k < nv && var_start + k < dec_arg_count; ++k) {
                    if (!types[k])
                        continue;
                    int c = dec_arg_regs[var_start + k];
                    if (c >= 0 && c < 16 && st->rorig[c])
                        dec_ty_rec_type(st, st->rorig[c], st->rdepth[c], types[k]);
                }
            }
        }
        if (is_tail) {
            dec_ty_call_clear(st);
            st->vararg_ready = 0;
            if (sig && sig->ret) {
                st->rtype[0] = sig->ret;
                dec_ty_ev.ret_type = sig->ret;
                dec_ty_ev.ret_type_set = 1;
            }
            return;
        }
        uint64_t ret_fmt = 0;
        if (sig && sig->ret == DTY_U8P) {
            if (!strcmp(sig->name, "gettext") && dec_arg_count > 0) {
                int c = dec_arg_regs[0];
                if (c >= 0 && c < 16) ret_fmt = st->rconst[c];
            } else if (!strcmp(sig->name, "dcgettext") && dec_arg_count > 1) {
                int c = dec_arg_regs[1];
                if (c >= 0 && c < 16) ret_fmt = st->rconst[c];
            }
        }
        dec_ty_call_clear(st);
        st->vararg_ready = 0;
        if (sig && sig->ret)
            st->rtype[0] = sig->ret;
        if (ret_fmt)
            st->rconst[0] = ret_fmt;
        (void)ri;
        return;
    }
    if (insn_is_ret(ci) || insn_is_jump(ci) || ci->id == X86_INS_JMP)
        return;
    if (!strcmp(mn, "cmp") || !strcmp(mn, "test")) {
        if (collect && nop >= 2) {
            uint8_t oo[2] = {0, 0};
            for (int oi = 0; oi < 2; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type == X86_OP_REG) {
                    int c = reg_canon_idx(op->reg);
                    if (c >= 0 && st->rorig[c] && st->rdepth[c] == 0)
                        oo[oi] = st->rorig[c];
                } else if (op->type == X86_OP_MEM) {
                    int slot = dec_slot_for_mem(op);
                    if (slot >= 0)
                        oo[oi] = (uint8_t)(8 + slot);
                }
            }
            if (oo[0] && oo[1] && oo[0] != oo[1]) {
                int ia = dec_ty_idx(oo[0]);
                int ib = dec_ty_idx(oo[1]);
                uint8_t ta = ia >= 0 ? dec_ty_final(ia, 0) : DTY_NONE;
                uint8_t tb = ib >= 0 ? dec_ty_final(ib, 0) : DTY_NONE;
                if (dec_ty_is_ptr(ta) && dec_ty_rank(ta) >= 2
                    && (!tb || tb == DTY_VOIDP || tb == DTY_VOIDPP))
                    dec_ty_rec_type(st, oo[1], 0, ta);
                else if (dec_ty_is_ptr(tb) && dec_ty_rank(tb) >= 2
                         && (!ta || ta == DTY_VOIDP || ta == DTY_VOIDPP))
                    dec_ty_rec_type(st, oo[0], 0, tb);
            }
        }
        return;
    }
    if (!strcmp(mn, "nop") || !strncmp(mn, "endbr", 5)
        || !strncmp(mn, "ucomi", 5) || !strncmp(mn, "comi", 4)
        || (nop >= 2 && (!strcmp(mn, "add") || !strcmp(mn, "sub"))
            && x->operands[0].type == X86_OP_REG
            && reg_canon_idx(x->operands[0].reg) == 7))
        return;
    if (is_lea && nop >= 2 && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_MEM) {
        int dc = reg_canon_idx(x->operands[0].reg);
        if (dc >= 0) {
            const cs_x86_op *mop = &x->operands[1];
            int bc = mop->mem.base != X86_REG_INVALID
                   ? reg_canon_idx(mop->mem.base) : -1;
            if (dc == 0)
                st->vararg_ready = 0;
            if (bc >= 0 && st->rorig[bc]) {
                st->rorig[dc] = st->rorig[bc];
                st->rdepth[dc] = st->rdepth[bc];
                st->rtype[dc] = st->rtype[bc];
                st->rconst[dc] = st->rconst[bc];
                st->raddr[dc] = st->raddr[bc];
            } else {
                dec_ty_clear_reg(st, dc);
                st->rtype[dc] = DTY_VOIDP; /* address of data/stack */
                int slot = (G.image_format == IMAGE_FMT_PE)
                         ? dec_slot_for_mem(mop) : -1;
                if (slot >= 0) {
                    st->rorig[dc] = (uint8_t)(8 + slot);
                    st->rdepth[dc] = 0;
                    st->raddr[dc] = 1;
                } else {
                    uint64_t caddr = 0;
                    int havec = 0;
                    if (mop->mem.base == X86_REG_RIP) {
                        caddr = (uint64_t)(ci->address + ci->size + mop->mem.disp);
                        havec = 1;
                    } else if (mop->mem.base == X86_REG_INVALID
                               && mop->mem.index == X86_REG_INVALID) {
                        caddr = (uint64_t)mop->mem.disp;
                        havec = 1;
                    }
                    if (havec)
                        st->rconst[dc] = caddr;
                }
            }
        }
        return;
    }
    if (!strcmp(mn, "mov") || !strcmp(mn, "movabs")) {
        if (nop < 2)
            return;
        const cs_x86_op *d = &x->operands[0], *s = &x->operands[1];
        if (d->type == X86_OP_REG) {
            int dc = reg_canon_idx(d->reg);
            if (dc < 0)
                return;
            if (dc == 0)
                st->vararg_ready = 0;
            if (s->type == X86_OP_REG) {
                int sc = reg_canon_idx(s->reg);
                if (sc >= 0) {
                    st->rorig[dc] = st->rorig[sc];
                    st->rdepth[dc] = st->rdepth[sc];
                    st->rtype[dc] = st->rtype[sc];
                    st->rconst[dc] = st->rconst[sc];
                    st->raddr[dc] = st->raddr[sc];
                } else {
                    dec_ty_clear_reg(st, dc);
                }
            } else if (s->type == X86_OP_IMM) {
                dec_ty_clear_reg(st, dc);
                st->rconst[dc] = (uint64_t)s->imm;
                if (dc == 0 && s->imm == 0)
                    st->vararg_ready = 1;
            } else if (s->type == X86_OP_MEM) {
                int slot = dec_slot_for_mem(s);
                if (slot >= 0) {
                    st->rorig[dc] = (uint8_t)(8 + slot);
                    st->rdepth[dc] = 0;
                    st->rtype[dc] = st->stype[slot];
                    st->rconst[dc] = 0;
                    st->raddr[dc] = 0;
                    if (collect && st->stype[slot])
                        dec_ty_rec_type(st, (uint8_t)(8 + slot), 0, st->stype[slot]);
                } else {
                    uint8_t oo = 0, dd = 0;
                    if (s->size == 8 && s->mem.disp == 0
                        && s->mem.index == X86_REG_INVALID
                        && dec_ty_mem_origin(st, s, &oo, &dd)) {
                        st->rorig[dc] = oo;
                        st->rdepth[dc] = (uint8_t)(dd + 1);
                    } else {
                        st->rorig[dc] = 0;
                        st->rdepth[dc] = 0;
                    }
                    st->rtype[dc] = DTY_NONE;
                    st->rconst[dc] = 0;
                    st->raddr[dc] = 0;
                    uint64_t addr = 0;
                    int have_addr = 0;
                    if (s->mem.base == X86_REG_RIP) {
                        addr = (uint64_t)(ci->address + ci->size
                                          + (uint64_t)s->mem.disp);
                        have_addr = 1;
                    } else if (s->mem.base == X86_REG_INVALID
                               && s->mem.index == X86_REG_INVALID) {
                        addr = (uint64_t)s->mem.disp;
                        have_addr = 1;
                    }
                    if (have_addr)
                        st->rconst[dc] = addr;
                }
            }
            return;
        }
        if (d->type == X86_OP_MEM) {
            int slot = dec_slot_for_mem(d);
            if (slot < 0) {
                if (d->size && collect) {
                    /* store through a pointer origin: dereference base */
                    uint8_t oo = 0, dd = 0;
                    if (dec_ty_mem_origin(st, d, &oo, &dd)) {
                        uint8_t mb = dec_ty_width_mask(d->size);
                        if (mb) dec_ty_rec_mask(st, oo, dd, mb);
                    }
                }
                return;
            }
            uint8_t so = 0, sd = 0, sty = DTY_NONE;
            if (s->type == X86_OP_REG) {
                int sc = reg_canon_idx(s->reg);
                if (sc >= 0) {
                    so = st->rorig[sc];
                    sd = st->rdepth[sc];
                    sty = st->rtype[sc];
                    if (collect && width_hint && so >= 1 && so <= 6 && sd == 0) {
                        unsigned bytes = s->size;
                        uint8_t mb = dec_ty_width_mask(bytes);
                        if (mb) {
                            uint8_t cur = dec_ty_ev.arg_width_hint[so - 1];
                            if (!cur || bytes < cur)
                                dec_ty_ev.arg_width_hint[so - 1] = (uint8_t)bytes;
                        }
                    }
                    if (collect && G.image_format == IMAGE_FMT_PE && so) {
                        /* Propagate known Windows struct field types back to
                           the stored register origin (e.g. WNDCLASSEXW.hInstance
                           assigned from the HINSTANCE argument). */
                        int64_t mdisp = d->mem.disp;
                        for (int li = 0; li < (int)dec_nlocals; ++li) {
                            int lidx = 6 + li;
                            uint8_t lty = (lidx < DEC_TY_ORIGINS)
                                        ? dec_ty_ev.direct_ty[lidx] : DTY_NONE;
                            if (!dec_win_struct_ty(lty))
                                continue;
                            int64_t foff = mdisp - dec_locals[li].stack_offset;
                            if (foff < 0
                                || foff >= (int64_t)dec_ty_bytes(lty))
                                continue;
                            uint8_t fty = dec_win_struct_field(lty, foff);
                            if (!fty)
                                continue;
                            if (st->raddr[sc])
                                dec_ty_rec_addr_local(so, fty);
                            else
                                dec_ty_rec_type(st, so, sd, fty);
                            dec_ty_set_explicit(6 + slot, fty);
                            break;
                        }
                    }
                }
            }
            if (so != (uint8_t)(8 + slot)) {
                st->sorig[slot] = so;
                st->sdepth[slot] = sd;
            }
            st->stype[slot] = sty;
            if (collect && sty)
                dec_ty_rec_type(st, (uint8_t)(8 + slot), 0, sty);
            return;
        }
        return;
    }
    if (!strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
        if (nop < 2 || x->operands[0].type != X86_OP_REG)
            return;
        int dc = reg_canon_idx(x->operands[0].reg);
        if (dc < 0)
            return;
        if (dc == 0)
            st->vararg_ready = 0;
        st->rconst[dc] = 0;
        const cs_x86_op *s = &x->operands[1];
        if (s->type == X86_OP_REG) {
            int sc = reg_canon_idx(s->reg);
            if (sc >= 0 && st->rorig[sc]) {
                st->rorig[dc] = st->rorig[sc];
                st->rdepth[dc] = st->rdepth[sc];
                uint8_t ty = x->operands[0].size == 1 ? DTY_U8 :
                             x->operands[0].size == 2 ? DTY_U16 :
                             x->operands[0].size == 4 ? DTY_U32 : DTY_U64;
                st->rtype[dc] = ty;

            } else {
                dec_ty_clear_reg(st, dc);
            }
        } else if (s->type == X86_OP_MEM) {
            int slot = dec_slot_for_mem(s);
            if (slot >= 0) {
                st->rorig[dc] = (uint8_t)(8 + slot);
                st->rdepth[dc] = 0;
            } else {
                st->rorig[dc] = 0;
                st->rdepth[dc] = 0;
            }
            st->rtype[dc] = x->operands[0].size == 1 ? DTY_U8 :
                            x->operands[0].size == 2 ? DTY_U16 :
                            x->operands[0].size == 4 ? DTY_U32 : DTY_U64;
        }
        return;
    }
    if (!strncmp(mn, "set", 3) && nop >= 1 && x->operands[0].type == X86_OP_REG) {
        int dc = reg_canon_idx(x->operands[0].reg);
        if (dc >= 0) {
            st->rorig[dc] = 0;
            st->rdepth[dc] = 0;
            st->rtype[dc] = DTY_BOOL;
            st->rconst[dc] = 0;
            if (dc == 0) st->vararg_ready = 0;
        }
        return;
    }
    if (!strncmp(mn, "cmov", 4) && nop >= 2 && x->operands[0].type == X86_OP_REG) {
        int dc = reg_canon_idx(x->operands[0].reg);
        int sc = x->operands[1].type == X86_OP_REG
               ? reg_canon_idx(x->operands[1].reg) : -1;
        if (dc >= 0) {
            st->rconst[dc] = 0;
            if (dc == 0) st->vararg_ready = 0;
            if (sc >= 0 && st->rorig[dc] == st->rorig[sc]
                && st->rdepth[dc] == st->rdepth[sc]) {
                /* same origin */
            } else {
                dec_ty_clear_reg(st, dc);
            }
        }
        return;
    }
    if ((!strcmp(mn, "add") || !strcmp(mn, "sub")) && nop >= 2
        && x->operands[0].type == X86_OP_REG) {
        int dc = reg_canon_idx(x->operands[0].reg);
        if (dc < 0)
            return;
        uint8_t src_o = 0, src_d = 0;
        int same_reg = 0;
        if (x->operands[1].type == X86_OP_REG) {
            int sc = reg_canon_idx(x->operands[1].reg);
            if (sc >= 0) {
                src_o = st->rorig[sc];
                src_d = st->rdepth[sc];
                if (sc == dc)
                    same_reg = 1;
            }
        }
        if (!strcmp(mn, "sub") && same_reg) {
            dec_ty_clear_reg(st, dc);
            if (dc == 0)
                st->vararg_ready = 1;
            return;
        }
        if (dc == 0)
            st->vararg_ready = 0;
        st->rconst[dc] = 0;
        int src_is_imm = x->operands[1].type == X86_OP_IMM;
        if (src_is_imm) {
            if (st->rtype[dc])
                st->rtype[dc] = DTY_NONE;
        } else if (st->rorig[dc] && src_o && src_o == st->rorig[dc]) {
            /* same origin duplicated, e.g. add r,r */
        } else if (!st->rorig[dc] && src_o) {
            st->rorig[dc] = src_o;
            st->rdepth[dc] = src_d;
            st->rtype[dc] = DTY_NONE;
        } else if (st->rorig[dc] || src_o) {
            /* combining an origin with an unrelated/unknown value: the
               result is no longer that object's value (e.g. index + table) */
            dec_ty_clear_reg(st, dc);
        }
        return;
    }
    if ((!strcmp(mn, "inc") || !strcmp(mn, "dec")) && nop >= 1) {
        if (x->operands[0].type == X86_OP_REG
            && reg_canon_idx(x->operands[0].reg) == 0) {
            st->vararg_ready = 0;
            st->rconst[0] = 0;
        }
        return; /* preserve origin across pointer increment/decrement */
    }
    if (!strcmp(mn, "pop") && nop >= 1 && x->operands[0].type == X86_OP_REG) {
        int dc = reg_canon_idx(x->operands[0].reg);
        dec_ty_clear_reg(st, dc);
        if (dc == 0) st->vararg_ready = 0;
        return;
    }
    if (!strcmp(mn, "push") || !strcmp(mn, "leave") || !strcmp(mn, "cdqe")
        || !strcmp(mn, "cwde") || !strcmp(mn, "cqo") || !strcmp(mn, "cdq")
        || !strcmp(mn, "cwd"))
        return;
    if ((!strcmp(mn, "shl") || !strcmp(mn, "sal") || !strcmp(mn, "shr")
         || !strcmp(mn, "sar") || !strcmp(mn, "rol") || !strcmp(mn, "ror")
         || !strcmp(mn, "imul") || !strcmp(mn, "mul") || !strcmp(mn, "div")
         || !strcmp(mn, "idiv") || !strcmp(mn, "and") || !strcmp(mn, "or")
         || !strcmp(mn, "xor") || !strcmp(mn, "neg") || !strcmp(mn, "not"))
        && nop >= 1 && x->operands[0].type == X86_OP_REG) {
        int dc = reg_canon_idx(x->operands[0].reg);
        if (dc >= 0) {
            int self_zero = (!strcmp(mn, "xor") && nop >= 2
                && x->operands[1].type == X86_OP_REG
                && reg_canon_idx(x->operands[1].reg) == dc);
            dec_ty_clear_reg(st, dc);
            if (dc == 0)
                st->vararg_ready = self_zero ? 1 : 0;
        }
        return;
    }
    uint16_t uses = 0, defs = 0;
    dec_insn_use_def(ci, &uses, &defs);
    (void)uses;
    for (int c = 0; c < 16; ++c) {
        if (defs & (1u << c)) {
            dec_ty_clear_reg(st, c);
            if (c == 0) st->vararg_ready = 0;
        }
    }
}

static void dec_ty_scan(const CFG *cfg, uint64_t func_addr)
{
    memset(&dec_ty_ev, 0, sizeof dec_ty_ev);
    if (!cfg || !cfg->nblocks || !cfg->ninsns || !cfg_ensure_handle())
        return;
    uint64_t prev_scan_addr = dec_ty_scan_addr;
    dec_ty_scan_addr = func_addr;
    if (dec_ty_nest == 0)
        dec_ty_summary_budget = 32;
    size_t nb = cfg->nblocks;
    DecTyState *states = calloc(nb, sizeof *states);
    uint8_t *have = calloc(nb, 1);
    if (!states || !have) {
        free(states);
        free(have);
        dec_ty_scan_addr = prev_scan_addr;
        return;
    }
    size_t entry = 0;
    for (size_t i = 0; i < nb; ++i)
        if (cfg->blocks[i].start == func_addr) { entry = i; break; }
    for (int ai = 0; ai < dec_arg_count; ++ai) {
        int c = dec_arg_regs[ai];
        if (c >= 0 && c < 16) {
            states[entry].rorig[c] = (uint8_t)(1 + ai);
            states[entry].rdepth[c] = 0;
            states[entry].rtype[c] = DTY_NONE;
        }
    }
    have[entry] = 1;
    for (int round = 0; round < 12; ++round) {
        int changed = 0;
        for (size_t bi = 0; bi < nb; ++bi) {
            if (!have[bi])
                continue;
            DecTyState cur = states[bi];
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes;
                size_t clen = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                    continue;
                dec_ty_step(ri, G.cfg_insn, &cur, 0, bi == entry, cfg);
            }
            int succ[260];
            int ns = dec_block_succs(cfg, bi, succ, 260);
            for (int k = 0; k < ns; ++k) {
                int si = succ[k];
                if (!have[si]) {
                    states[si] = cur;
                    have[si] = 1;
                    changed = 1;
                } else if (dec_ty_state_merge(&states[si], &cur)) {
                    changed = 1;
                }
            }
        }
        if (!changed)
            break;
    }
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t bi = 0; bi < nb; ++bi) {
            if (!have[bi])
                continue;
            DecTyState cur = states[bi];
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes;
                size_t clen = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                    continue;
                dec_ty_step(ri, G.cfg_insn, &cur, 1, bi == entry, cfg);
                if (insn_is_ret(G.cfg_insn) && cur.rtype[0]) {
                    dec_ty_ev.ret_type = cur.rtype[0];
                    dec_ty_ev.ret_type_set = 1;
                }
            }
        }
    }
    free(states);
    free(have);
    dec_ty_scan_addr = prev_scan_addr;
}

static uint8_t dec_ty_final(int idx, int pointer_fallback)
{
    if (idx < 0 || idx >= DEC_TY_ORIGINS)
        return DTY_NONE;
    uint8_t dm = dec_ty_ev.direct_mask[idx];
    uint8_t mm = dec_ty_ev.dbl_mask[idx];
    uint8_t ex = dec_ty_ev.direct_ty[idx];
    uint8_t er = dec_ty_ev.direct_rank[idx];
    if (ex && dec_win_struct_ty(ex))
        return ex;
    if (mm) {
        if ((dec_ty_ev.generic[idx] & 2u)
            && !(dec_ty_is_ptr(ex) && dec_ty_rank(ex) >= 2))
            return DTY_VOIDPP;
        uint8_t p2 = dec_ty_from_mask(mm, 1);
        if (dec_ty_is_ptr(ex) && dec_ty_is_dbl(ex)
            && dec_ty_rank(ex) >= dec_ty_rank(p2))
            return ex;
        return p2;
    }
    if (dm) {
        if ((dec_ty_ev.generic[idx] & 1u)
            && !(dec_ty_is_ptr(ex) && dec_ty_rank(ex) >= 2))
            return DTY_VOIDP;
        uint8_t p = dec_ty_from_mask(dm, 0);
        if (dec_ty_is_ptr(ex) && er >= dec_ty_rank(p))
            return ex;
        return p;
    }
    if (ex)
        return ex;
    if (pointer_fallback)
        return DTY_VOIDP;
    return DTY_NONE;
}

static uint8_t dec_ty_arg_final(int ai, int pointer_fallback)
{
    return dec_ty_final(ai, pointer_fallback);
}

static uint8_t dec_ty_local_final(int slot)
{
    if (slot < 0 || slot >= (int)dec_nlocals)
        return DTY_NONE;
    return dec_ty_final(6 + slot, 0);
}

/* If a stack slot lies inside a known Windows struct local, return the base
   local slot, field offset, struct type and field name. */
static int dec_local_struct_field(int slot, int *base_slot,
                                  int64_t *field_off, uint8_t *sty,
                                  const char **fname)
{
    if (G.image_format != IMAGE_FMT_PE || slot < 0
        || slot >= (int)dec_nlocals)
        return 0;
    int64_t off = dec_locals[slot].off;
    for (int i = 0; i < (int)dec_nlocals; ++i) {
        if (i == slot)
            continue;
        uint8_t lty = dec_ty_local_final(i);
        if (!dec_win_struct_ty(lty))
            continue;
        int64_t boff = dec_locals[i].off;
        int64_t size = (int64_t)dec_ty_bytes(lty);
        if (off < boff || off >= boff + size)
            continue;
        int64_t foff = off - boff;
        const char *fn = dec_win_struct_field_name(lty, foff);
        if (!fn)
            continue;
        if (base_slot) *base_slot = i;
        if (field_off) *field_off = foff;
        if (sty) *sty = lty;
        if (fname) *fname = fn;
        return 1;
    }
    return 0;
}

/* Build bounded parameter-type hints for a small direct callee in the same
   image. This lets wrapper functions around known library calls propagate
   their parameter contract to callers. */
static void dec_ty_callee_summary(uint64_t target, uint8_t out[6])
{
    memset(out, 0, 6);
    if (!target || dec_ty_nest >= 2 || dec_ty_summary_budget <= 0)
        return;
    if (target == dec_ty_scan_addr)
        return;
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (plt_name_for_va(target, NULL, NULL, &nm, &nl) && nl)
        return;
    if (find_name_for_target(target, &nm, &nl) && nl
        && dec_known_sig(nm, nl))
        return;
    RexFunc rf;
    memset(&rf, 0, sizeof rf);
    if (!fast_resolve_func(target, &rf, 0) || rf.addr != target
        || rf.end <= rf.addr)
        return;
    uint64_t size = rf.end - rf.addr;
    if (size > 0x2000)
        return;
    CFG ccfg;
    if (!cfg_parse(rf.addr, rf.end, &ccfg)) {
        cfg_free(&ccfg);
        return;
    }
    dec_ty_summary_budget--;
    DecTypeEv saved_ev = dec_ty_ev;
    DecLocal saved_locals[DEC_MAX_LOCALS];
    size_t saved_n = dec_nlocals;
    if (saved_n > DEC_MAX_LOCALS)
        saved_n = DEC_MAX_LOCALS;
    if (saved_n)
        memcpy(saved_locals, dec_locals, saved_n * sizeof(DecLocal));
    dec_nlocals = 0;
    if (cfg_ensure_handle()) {
        for (size_t bi = 0; bi < ccfg.nblocks; ++bi) {
            const RBlock *b = &ccfg.blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &ccfg.insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes;
                size_t clen = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                    continue;
                if (!G.cfg_insn->detail)
                    continue;
                const cs_x86 *cx = &G.cfg_insn->detail->x86;
                int is_lea = G.cfg_insn->id == X86_INS_LEA;
                for (uint8_t oi = 0; oi < cx->op_count; ++oi) {
                    const cs_x86_op *op = &cx->operands[oi];
                    if (op->type != X86_OP_MEM
                        || op->mem.base == X86_REG_INVALID)
                        continue;
                    if (!is_lea && op->mem.index != X86_REG_INVALID)
                        continue;
                    int bc = reg_canon_idx(op->mem.base);
                    int ok = (bc == 6 && op->mem.disp < 0)
                          || (bc == 7 && op->mem.disp > -0x20001
                              && op->mem.disp < 0x20001);
                    if (ok) {
                        int64_t off = op->mem.disp < 0
                                    ? -op->mem.disp : op->mem.disp;
                        dec_local_add(off, is_lea ? 0 : op->size, op->mem.disp);
                    }
                }
            }
        }
    }
    if (dec_nlocals > 1)
        qsort(dec_locals, dec_nlocals, sizeof *dec_locals, dec_local_compare);
    dec_ty_nest++;
    dec_ty_scan(&ccfg, rf.addr);
    dec_ty_nest--;
    for (int ai = 0; ai < 6; ++ai) {
        uint8_t ty = dec_ty_arg_final(ai, 0);
        if (ty && dec_ty_is_ptr(ty)
            && (dec_ty_rank(ty) >= 2 || ty == DTY_VOIDP))
            out[ai] = ty;
    }
    dec_ty_ev = saved_ev;
    dec_nlocals = saved_n;
    if (saved_n)
        memcpy(dec_locals, saved_locals, saved_n * sizeof(DecLocal));
    cfg_free(&ccfg);
}

static void dec_ctx_scan_escapes(DecCtx *cx)
{
    const CFG *cfg = cx->cfg;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            if (!ci->detail)
                continue;
            int is_lea = !strcmp(ci->mnemonic, "lea");
            const cs_x86 *x = &ci->detail->x86;
            const char *mn = ci->mnemonic;
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                if (x->operands[oi].type != X86_OP_MEM)
                    continue;
                int slot = dec_slot_for_mem(&x->operands[oi]);
                if (slot < 0)
                    continue;
                if (is_lea)
                    cx->local_escaped[slot] = 1;
                int writes = oi == 0 && !dec_is_cmp_or_test(ci)
                    && strcmp(mn, "lea") != 0 && strcmp(mn, "push") != 0
                    && strncmp(mn, "cmp", 3) != 0 && strncmp(mn, "test", 4) != 0;
                if (writes && cx->local_writes[slot] < 255)
                    cx->local_writes[slot]++;
            }
        }
    }
    for (int i = 0; i < DEC_MAX_LOCALS; ++i)
        if (cx->local_writes[i] > 1)
            cx->local_materialized[i] = 1;
}

static void dec_ctx_liveness(DecCtx *cx)
{
    const CFG *cfg = cx->cfg;
    size_t nb = cfg->nblocks;
    if (!nb || !cfg->ninsns)
        return;
    uint16_t *buse = calloc(nb, sizeof *buse);
    uint16_t *bdef = calloc(nb, sizeof *bdef);
    uint16_t *lin = cx->live_in;
    uint16_t *lout = calloc(nb, sizeof *lout);
    if (!buse || !bdef || !lin || !lout) {
        free(buse); free(bdef); free(lout);
        return;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        uint16_t u = 0, d = 0;
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            uint16_t iu = 0, id = 0;
            dec_insn_use_def(G.cfg_insn, &iu, &id);
            u = (uint16_t)(u | (iu & ~d));
            d = (uint16_t)(d | id);
        }
        buse[bi] = u;
        bdef[bi] = d;
        cx->def_mask = (uint16_t)(cx->def_mask | d);
    }
    for (int round = 0; round < 64; ++round) {
        int changed = 0;
        for (size_t bi = nb; bi-- > 0;) {
            int succ[260];
            int ns = dec_block_succs(cfg, bi, succ, 260);
            uint16_t out = 0;
            for (int k = 0; k < ns; ++k)
                out = (uint16_t)(out | lin[succ[k]]);
            uint16_t in = (uint16_t)(buse[bi] | (out & ~bdef[bi]));
            if (out != lout[bi] || in != lin[bi]) {
                lout[bi] = out;
                lin[bi] = in;
                changed = 1;
            }
        }
        if (!changed)
            break;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        uint16_t live = lout[bi];
        for (uint32_t k = b->insn_count; k-- > 0;) {
            size_t idx = b->first_insn + k;
            const RInsn *ri = &cfg->insns[idx];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            if (insn_is_call(ci) && (live & (1u << 0)))
                cx->call_live[idx] = 1;
            uint16_t u = 0, d = 0;
            dec_insn_use_def(ci, &u, &d);
            live = (uint16_t)((live & ~d) | u);
        }
    }
    free(buse);
    free(bdef);
    free(lout);
}

static int dec_target_is_stack_chk_fail(uint64_t target);
static int dec_block_is_stack_chk_trap(const CFG *cfg, int bi);
static int dec_block_is_abi_trap(const CFG *cfg, int bi);

static int dec_block_is_ret_only(const CFG *cfg, int bi)
{
    if (G.arch != REX_ARCH_X86_64)
        return 0;
    if (!cfg || bi < 0 || (size_t)bi >= cfg->nblocks)
        return 0;
    const RBlock *b = &cfg->blocks[bi];
    if (b->insn_count == 0)
        return 0;
    const RInsn *last = &cfg->insns[b->first_insn + b->insn_count - 1];
    if (strncmp(last->mnemonic, "ret", 3))
        return 0;
    for (uint32_t k = 0; k + 1 < b->insn_count; ++k) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        const char *mn = ri->mnemonic;
        if (!strcmp(mn, "leave") || !strcmp(mn, "pop") || !strcmp(mn, "nop")
            || !strcmp(mn, "nopw") || !strcmp(mn, "nopl")
            || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32"))
            continue;
        if (!strcmp(mn, "add") || !strcmp(mn, "sub")) {
            if (strstr(ri->operands, "rsp"))
                continue;
        }
        if (!strcmp(mn, "mov") && strstr(ri->operands, "rsp")
            && strstr(ri->operands, "rbp"))
            continue;
        return 0;
    }
    return 1;
}

static int dec_block_is_ret_value(const CFG *cfg, int bi)
{
    if (G.arch != REX_ARCH_X86_64)
        return 0;
    if (!cfg || bi < 0 || (size_t)bi >= cfg->nblocks)
        return 0;
    const RBlock *b = &cfg->blocks[bi];
    if (b->insn_count == 0)
        return 0;
    const RInsn *last = &cfg->insns[b->first_insn + b->insn_count - 1];
    if (strncmp(last->mnemonic, "ret", 3))
        return 0;
    for (uint32_t k = 0; k + 1 < b->insn_count; ++k) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        const char *mn = ri->mnemonic;
        if (!strcmp(mn, "leave") || !strcmp(mn, "pop") || !strcmp(mn, "nop")
            || !strcmp(mn, "nopw") || !strcmp(mn, "nopl")
            || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32")
            || !strcmp(mn, "cdqe") || !strcmp(mn, "cwde"))
            continue;
        if (!strcmp(mn, "add") || !strcmp(mn, "sub")) {
            if (strstr(ri->operands, "rsp"))
                continue;
        }
        if (!strcmp(mn, "mov") && strstr(ri->operands, "rsp")
            && strstr(ri->operands, "rbp"))
            continue;
        if (!strcmp(mn, "mov") || !strcmp(mn, "movabs")
            || !strcmp(mn, "lea") || !strcmp(mn, "movzx")
            || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
            const char *comma = strchr(ri->operands, ',');
            if (!comma)
                return 0;
            size_t dl = (size_t)(comma - ri->operands);
            while (dl > 0 && ri->operands[dl - 1] == ' ')
                dl--;
            const char *d = ri->operands;
            int dest_ret = (dl == 3 && !strncmp(d, "rax", 3))
                        || (dl == 3 && !strncmp(d, "eax", 3))
                        || (dl == 2 && !strncmp(d, "ax", 2))
                        || (dl == 2 && !strncmp(d, "al", 2));
            if (!dest_ret)
                return 0;
            continue;
        }
        if ((!strcmp(mn, "xor") || !strcmp(mn, "sub"))
            && !strcmp(ri->operands, "eax, eax"))
            continue;
        return 0;
    }
    return 1;
}

/* A shared return tail may assign a small constant/copy to the return
   register just before falling into the epilogue/ret block. Recognize those
   blocks so branches return directly instead of jumping to a label. */
static int dec_block_is_return_tail(const CFG *cfg, int bi, int depth)
{
    if (dec_block_is_ret_value(cfg, bi))
        return 1;
    if (depth > 3 || !cfg || bi < 0 || (size_t)bi >= cfg->nblocks)
        return 0;
    const RBlock *b = &cfg->blocks[bi];
    if (!b->insn_count || b->succ_count != 1 || b->unresolved_indirect
        || (b->succ_kind[0] != 1 && b->succ_kind[0] != 3))
        return 0;
    int tbi = dec_block_index(cfg, b->succ_va[0]);
    if (tbi < 0 || tbi == bi)
        return 0;
    int saw_work = 0;
    for (uint32_t k = 0; k < b->insn_count; ++k) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        const char *mn = ri->mnemonic;
        if (!strcmp(mn, "nop") || !strncmp(mn, "endbr", 5)
            || !strcmp(mn, "leave") || !strcmp(mn, "pop"))
            continue;
        if ((!strcmp(mn, "add") || !strcmp(mn, "sub"))
            && strstr(ri->operands, "rsp"))
            continue;
        if (!strcmp(mn, "jmp") && k + 1 == b->insn_count && !saw_work)
            continue; /* empty trampoline block coalesces into its target */
        if (!strcmp(mn, "mov") || !strcmp(mn, "movabs")
            || !strcmp(mn, "lea") || !strcmp(mn, "movzx")
            || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
            const char *comma = strchr(ri->operands, ',');
            if (!comma)
                return 0;
            size_t dl = (size_t)(comma - ri->operands);
            while (dl > 0 && ri->operands[dl - 1] == ' ')
                dl--;
            const char *d = ri->operands;
            int dest_ret = (dl == 3 && !strncmp(d, "rax", 3))
                        || (dl == 3 && !strncmp(d, "eax", 3))
                        || (dl == 2 && !strncmp(d, "ax", 2))
                        || (dl == 2 && !strncmp(d, "al", 2));
            if (!dest_ret)
                return 0;
            saw_work = 1;
            continue;
        }
        if ((!strcmp(mn, "xor") || !strcmp(mn, "sub"))
            && !strcmp(ri->operands, "eax, eax")) {
            saw_work = 1;
            continue;
        }
        return 0;
    }
    return dec_block_is_return_tail(cfg, tbi, depth + 1);
}
/* A conditional branch to a bare return block is a shared return, not a
   real fan-in of runtime values. Keep the branch path's return value out
   of the join state; the structure builder emits it on the branch path. */
static int dec_skip_ret_edge(const CFG *cfg, size_t bi, int si)
{
    const RBlock *b = &cfg->blocks[bi];
    if (b->succ_count < 2 || !dec_block_is_return_tail(cfg, si, 0))
        return 0;
    int has_cond = 0;
    for (uint8_t e = 0; e < b->succ_count; ++e) {
        int ov = dec_block_index(cfg, b->succ_va[e]);
        if (ov != si && ((ov >= 0 && dec_block_is_abi_trap(cfg, ov))
                         || (ov < 0 && dec_target_is_stack_chk_fail(b->succ_va[e]))))
            return 0; /* the normal path is the shared return */
        if (b->succ_kind[e] == 2)
            has_cond = 1;
    }
    return has_cond;
}

static void dec_ctx_propagate(DecCtx *cx, size_t bi, size_t entry, const DecState *st,
                              int *changed)
{
    const CFG *cfg = cx->cfg;
    int succ[260];
    int ns = dec_block_succs(cfg, bi, succ, 260);
    for (int k = 0; k < ns; ++k) {
        int si = succ[k];
        if ((size_t)si == entry)
            continue;
        if (!cx->has[si]) {
            cx->entry[si] = *st;
            cx->has[si] = 1;
            *changed = 1;
        } else if (dec_state_merge(&cx->entry[si], st)) {
            *changed = 1;
        }
    }
}

static void dec_eval_promote_sync(const DecCtx *cx, DecState *s);

static void dec_eval_block(DecCtx *cx, size_t bi, DecState *s)
{
    const RBlock *b = &cx->cfg->blocks[bi];
    DCond cond;
    memset(&cond, 0, sizeof cond);
    for (uint32_t k = 0; k < b->insn_count; ++k) {
        size_t idx = b->first_insn + k;
        const RInsn *ri = &cx->cfg->insns[idx];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t va = ri->va;
        if (cs_disasm_iter(G.cfg_handle, &cp, &clen, &va, G.cfg_insn)) {
            dec_step_insn(cx, s, G.cfg_insn, ri, idx, &cond, 0);
            dec_eval_promote_sync(cx, s);
        }
    }
}

static int dec_ctx_solve(DecCtx *cx, size_t entry, const DecState *initial)
{
    size_t nb = cx->cfg->nblocks;
    memset(cx->has, 0, nb);
    cx->entry[entry] = *initial;
    cx->has[entry] = 1;
    for (int round = 0; round < 32 && !cx->failed; ++round) {
        int changed = 0;
        for (size_t bi = 0; bi < nb; ++bi) {
            if (!cx->has[bi])
                continue;
            DecState cur = cx->entry[bi];
            for (uint16_t j = 0; j < cx->njoins; ++j)
                if (cx->joins[j].block == bi)
                    cur.reg[cx->joins[j].reg] = cx->joins[j].node;
            dec_eval_block(cx, bi, &cur);
            const RBlock *cb = &cx->cfg->blocks[bi];
            if (cb->insn_count) {
                const RInsn *last = &cx->cfg->insns[cb->first_insn + cb->insn_count - 1];
                if (!strncmp(last->mnemonic, "ret", 3)
                    && cur.reg[0] == DEC_UNKNOWN && cur.xmm[0] != DEC_UNKNOWN
                    && cur.xmm[0] != 0)
                    cx->ret_fp = 1;
            }
            dec_ctx_propagate(cx, bi, entry, &cur, &changed);
            if (cx->failed)
                break;
        }
        if (!changed && !cx->failed)
            return 1;
    }
    return 0;
}

static void dec_ctx_promote_init(DecCtx *cx)
{
    cx->promoted = 0;
    memset(cx->preg, 0, sizeof cx->preg);
    memset(cx->preg_init, 0, sizeof cx->preg_init);
    if (!cx)
        return;
    int entry = dec_block_index(cx->cfg, cx->func_addr);
    uint16_t mask = 0;
    for (size_t bi = 0; bi < cx->cfg->nblocks; ++bi) {
        if (!cx->has[bi] || (int)bi == entry)
            continue;
        const RBlock *rb = &cx->cfg->blocks[bi];
        if (rb->insn_count) {
            const RInsn *last = &cx->cfg->insns[rb->first_insn + rb->insn_count - 1];
            if (!strncmp(last->mnemonic, "ret", 3))
                continue;
        }
        uint16_t live = cx->live_in[bi];
        for (int c = 0; c < 16; ++c) {
            if (c == 7 || !(live & (1u << c)))
                continue;
            if (!(cx->def_mask & (1u << c)))
                continue;
            if (cx->entry[bi].reg[c] == DEC_UNKNOWN)
                mask = (uint16_t)(mask | (1u << c));
        }
    }
    cx->promoted = mask;
    int vn = 0;
    for (int c = 0; c < 16; ++c)
        if (mask & (1u << c)) {
            cx->preg[c] = dec_make_preg(cx, c);
            snprintf(cx->preg_name[c], sizeof cx->preg_name[c], "v%d", vn++);
        }
    cx->vname_next = (uint8_t)vn;
    if (cx->failed)
        cx->promoted = 0;
}

static void dec_eval_promote_sync(const DecCtx *cx, DecState *s)
{
    if (!cx || !cx->promoted || !s)
        return;
    for (int c = 0; c < 16; ++c)
        if (cx->promoted & (1u << c))
            s->reg[c] = cx->preg[c];
}

/* Start with the unambiguous case: two edges whose predecessor blocks
   have no other exit, with stable RHS values on both paths. Assigning
   in those blocks works with structured branches and with explicit gotos
   without moving a read or a side effect across an edge. */
static void dec_ctx_find_joins(DecCtx *cx, size_t entry)
{
    const CFG *cfg = cx->cfg;
    if (cfg->nblocks < 3 || cfg->stop || cfg->has_unresolved_jump
        || cfg->neh_edges || cx->failed)
        return;
    struct Incoming {
        uint16_t pred[2], other[2];
        uint8_t count, complex, cond[2];
    };
    struct Incoming *incoming = calloc(cfg->nblocks, sizeof *incoming);
    if (!incoming)
        return;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        int succ[260];
        int ns = dec_block_succs(cfg, bi, succ, 260);
        int simple = b->succ_count == 1 && ns == 1 && !b->unresolved_indirect
            && (b->succ_kind[0] == 1 || b->succ_kind[0] == 3);
        int cond_branch = 0;
        if (!simple && b->succ_count == 2 && ns == 2 && !b->unresolved_indirect) {
            int kinds = 0;
            for (uint8_t e = 0; e < b->succ_count; ++e)
                kinds |= 1 << b->succ_kind[e];
            cond_branch = (kinds & (1 << 2)) != 0;
        }
        for (int k = 0; k < ns; ++k) {
            int s = succ[k];
            struct Incoming *in = &incoming[s];
            if (bi == (size_t)s || !cx->has[bi] || in->count == 2) {
                in->complex = 1;
                continue;
            }
            if (simple) {
                in->pred[in->count] = (uint16_t)bi;
                in->cond[in->count] = 0;
                in->other[in->count] = 0xffff;
                in->count++;
            } else if (cond_branch) {
                in->pred[in->count] = (uint16_t)bi;
                in->cond[in->count] = 1;
                in->other[in->count] = (uint16_t)succ[k == 0 ? 1 : 0];
                in->count++;
            } else {
                in->complex = 1;
            }
        }
    }
    for (size_t bi = 0; bi < cfg->nblocks && cx->njoins < DEC_MAX_JOINS && !cx->failed; ++bi) {
        struct Incoming *in = &incoming[bi];
        if (bi == entry || in->complex || in->count != 2 || !cx->has[bi])
            continue;
        if (dec_block_is_ret_only(cfg, (int)bi))
            continue; /* bare return block: predecessor returns inline */
        int p0 = in->pred[0], p1 = in->pred[1];
        if (in->cond[0] || in->cond[1]) {
            int ci = in->cond[0] ? 0 : 1;
            int si = 1 - ci;
            /* The conditional predecessor must pass through the simple one
               on the non-joining path, so the join assignment in the branch
               block is overwritten before the join on that path. */
            if (in->cond[si] || in->other[ci] != in->pred[si])
                continue;
        }
        DecState a = cx->entry[p0], b = cx->entry[p1];
        dec_eval_block(cx, p0, &a);
        dec_eval_block(cx, p1, &b);
        for (int r = 0; r < 16 && cx->njoins < DEC_MAX_JOINS; ++r) {
            uint16_t x = a.reg[r], y = b.reg[r];
            if (r == 7 || !(cx->live_in[bi] & (1u << r))
                || cx->entry[bi].reg[r] != DEC_UNKNOWN
                || !x || !y || x == DEC_UNKNOWN || y == DEC_UNKNOWN || x == y)
                continue;
            const DecNode *nx = &cx->nodes[x], *ny = &cx->nodes[y];
            int xok = nx->kind == DEX_IMM || nx->kind == DEX_ARG || nx->kind == DEX_TEMP
                   || nx->kind == DEX_BIN || nx->kind == DEX_UN || nx->kind == DEX_CAST;
            int yok = ny->kind == DEX_IMM || ny->kind == DEX_ARG || ny->kind == DEX_TEMP
                   || ny->kind == DEX_BIN || ny->kind == DEX_UN || ny->kind == DEX_CAST;
            if (!xok || !yok
                || (nx->width != 32 && nx->width != 64)
                || (ny->width != 32 && ny->width != 64))
                continue;
            DecNode node = { .kind = DEX_JOIN,
                             .width = (uint8_t)(nx->width > ny->width ? nx->width : ny->width),
                             .reg = (uint8_t)r, .imm = (int64_t)cfg->blocks[bi].start };
            uint16_t id = dec_node_intern(cx, &node);
            if (!id)
                break;
            uint8_t branch_pred = (uint8_t)(in->cond[0] ? 0 : in->cond[1] ? 1 : 2);
            cx->joins[cx->njoins++] = (DecJoin){ .block = (uint16_t)bi,
                .pred = {(uint16_t)p0, (uint16_t)p1}, .value = {x, y}, .node = id,
                .reg = (uint8_t)r, .branch_pred = branch_pred };
        }
    }
    free(incoming);
}

/* Detect compiler-inserted -fzero-call-used-regs epilogues: a run of
   fldz/fstp, xor/sub reg,reg and pxor/xorps/xorpd xmm,xmm immediately before
   a return. Such a run is ABI hygiene, not source control flow. */
typedef struct {
    int start;      /* first clear instruction index in block */
    int end;        /* one past last clear instruction */
    uint16_t gpr;   /* cleared general registers */
    uint16_t xmm;   /* cleared vector registers */
    int fldz, fstp;
} DecClearRun;

static int dec_insn_is_clear_item(const RInsn *ri, DecClearRun *run)
{
    const char *mn = ri->mnemonic;
    if (!strcmp(mn, "fldz")) {
        run->fldz++;
        return 1;
    }
    if (!strcmp(mn, "fstp") && !strncmp(ri->operands, "st(0)", 5)) {
        run->fstp++;
        return 1;
    }
    if (strcmp(mn, "xor") && strcmp(mn, "sub") && strcmp(mn, "pxor")
        && strcmp(mn, "xorps") && strcmp(mn, "xorpd"))
        return 0;
    const uint8_t *cp = ri->bytes;
    size_t clen = ri->size;
    uint64_t a = ri->va;
    if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
        return 0;
    const cs_insn *ci = G.cfg_insn;
    if (!ci->detail)
        return 0;
    const cs_x86 *x = &ci->detail->x86;
    if (x->op_count < 2 || x->operands[0].type != X86_OP_REG
        || x->operands[1].type != X86_OP_REG
        || x->operands[0].reg != x->operands[1].reg)
        return 0;
    int xi = dec_xmm_index(x->operands[0].reg);
    if (xi >= 0) {
        run->xmm = (uint16_t)(run->xmm | (1u << xi));
        return 1;
    }
    int c = reg_canon_idx(x->operands[0].reg);
    if (c >= 0) {
        run->gpr = (uint16_t)(run->gpr | (1u << c));
        return 1;
    }
    return 0;
}

static int dec_block_clear_run(const CFG *cfg, const RBlock *b, DecClearRun *out)
{
    memset(out, 0, sizeof *out);
    if (!cfg || !b || !b->insn_count || !cfg_ensure_handle())
        return 0;
    const RInsn *last = &cfg->insns[b->first_insn + b->insn_count - 1];
    if (strncmp(last->mnemonic, "ret", 3))
        return 0;
    int k = (int)b->insn_count - 2;
    /* Allow a small epilogue (leave/pops/stack restore) between the run and
       the return instruction. */
    while (k >= 0) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        const char *mn = ri->mnemonic;
        int epi = !strcmp(mn, "leave") || !strcmp(mn, "pop")
               || !strcmp(mn, "nop") || !strncmp(mn, "endbr", 5)
               || ((!strcmp(mn, "add") || !strcmp(mn, "sub"))
                   && strstr(ri->operands, "rsp"))
               || (!strcmp(mn, "mov") && strstr(ri->operands, "rsp")
                   && strstr(ri->operands, "rbp"));
        if (!epi)
            break;
        k--;
    }
    int end = k + 1;
    DecClearRun run;
    memset(&run, 0, sizeof run);
    while (k >= 0) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        if (!dec_insn_is_clear_item(ri, &run))
            break;
        k--;
    }
    int start = k + 1;
    if (start >= end)
        return 0;
    int gpr_n = __builtin_popcount((unsigned)run.gpr);
    int xmm_n = __builtin_popcount((unsigned)run.xmm);
    if (run.fldz != run.fstp)
        return 0;
    if (!(gpr_n >= 2 && (xmm_n >= 2 || run.fldz >= 2 || gpr_n >= 4)))
        return 0;
    run.start = start;
    run.end = end;
    *out = run;
    return 1;
}

static int dec_cfg_void_clear_returns(const CFG *cfg)
{
    if (!cfg || !cfg->nblocks)
        return 0;
    int rets = 0;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        if (!b->insn_count)
            continue;
        const RInsn *last = &cfg->insns[b->first_insn + b->insn_count - 1];
        if (strncmp(last->mnemonic, "ret", 3))
            continue;
        rets++;
        DecClearRun run;
        if (!dec_block_clear_run(cfg, b, &run))
            return 0;
        if (!((run.gpr & 1u) && (run.xmm & 1u)))
            return 0;
    }
    return rets > 0;
}

static void dec_ctx_collect_globals(DecCtx *cx)
{
    if (!cx || !cx->nodes)
        return;
    for (uint16_t id = 1; id <= cx->nnodes; ++id) {
        const DecNode *n = &cx->nodes[id];
        uint64_t addr = 0;
        unsigned bytes = 0;
        int is_lea = 0;
        if (n->kind == DEX_LOAD && !n->a && !n->b) {
            addr = (uint64_t)n->imm;
            unsigned w = n->width ? n->width : 64;
            if (w != 8 && w != 16 && w != 32 && w != 64)
                continue;
            bytes = w / 8;
        } else if (n->kind == DEX_LEA && !n->a && !n->b) {
            addr = (uint64_t)n->imm;
            is_lea = 1;
        } else {
            continue;
        }
        if (addr < 0x1000 || is_exec_va(addr) || !dec_data_va(addr))
            continue;
        if (dec_dwarf_var_name(addr, NULL, NULL))
            continue;
        char str[96];
        size_t slen = 0;
        int wstr = 0;
        if (is_lea && dec_string_ex_at_va(addr, str, sizeof str, &slen, &wstr))
            continue;
        DecGlobal *g = NULL;
        for (size_t i = 0; i < cx->nglobals; ++i)
            if (cx->globals[i].addr == addr) { g = &cx->globals[i]; break; }
        if (!g) {
            if (cx->nglobals >= DEC_MAX_GLOBALS)
                continue;
            g = &cx->globals[cx->nglobals++];
            memset(g, 0, sizeof *g);
            g->addr = addr;
            g->valid = 1;
        }
        if (is_lea)
            continue;
        if (g->has_load && g->width != bytes) {
            g->valid = 0;
            continue;
        }
        if (!g->valid)
            continue;
        g->width = (uint8_t)bytes;
        g->has_load = 1;
    }
    for (size_t i = 0; i < cx->nglobals; ++i)
        if (cx->globals[i].valid && !cx->globals[i].has_load)
            cx->globals[i].width = 8;
}

static DecCtx *dec_ctx_prepare(const CFG *cfg, uint64_t func_addr,
                               uint8_t ret_width)
{
    if (!cfg || !cfg->nblocks || !cfg->ninsns)
        return NULL;
    size_t nb = cfg->nblocks;
    DecCtx *cx = calloc(1, sizeof *cx);
    if (!cx)
        return NULL;
    cx->cfg = cfg;
    cx->func_addr = func_addr;
    cx->ret_width = ret_width;
    memset(cx->reg_alias_for, 0xff, sizeof cx->reg_alias_for);
    cx->nodes = calloc(DEC_POOL_MAX, sizeof *cx->nodes);
    cx->ht = calloc(DEC_HASH_CAP, sizeof *cx->ht);
    cx->entry = calloc(nb, sizeof *cx->entry);
    cx->has = calloc(nb, 1);
    cx->call_live = calloc(cfg->ninsns ? cfg->ninsns : 1, 1);
    cx->live_in = calloc(nb, sizeof *cx->live_in);
    cx->abi_clear = calloc(cfg->ninsns ? cfg->ninsns : 1, 1);
    cx->ret_void = calloc(cfg->ninsns ? cfg->ninsns : 1, 1);
    if (!cx->nodes || !cx->ht || !cx->entry || !cx->has || !cx->call_live
        || !cx->live_in || !cx->abi_clear || !cx->ret_void) {
        free(cx->nodes); free(cx->ht); free(cx->entry);
        free(cx->has); free(cx->call_live); free(cx->live_in);
        free(cx->abi_clear); free(cx->ret_void); free(cx);
        return NULL;
    }
    {
        int rets = 0, all_void = 1;
        for (size_t bi = 0; bi < nb; ++bi) {
            const RBlock *b = &cfg->blocks[bi];
            if (!b->insn_count)
                continue;
            const RInsn *last = &cfg->insns[b->first_insn + b->insn_count - 1];
            if (strncmp(last->mnemonic, "ret", 3))
                continue;
            rets++;
            DecClearRun run;
            if (!dec_block_clear_run(cfg, b, &run)) {
                all_void = 0;
                continue;
            }
            for (int k = run.start; k < run.end; ++k) {
                size_t idx = b->first_insn + (uint32_t)k;
                if (idx < cfg->ninsns)
                    cx->abi_clear[idx] = 1;
            }
            if ((run.gpr & 1u) && (run.xmm & 1u)) {
                size_t ridx = b->first_insn + b->insn_count - 1;
                if (ridx < cfg->ninsns)
                    cx->ret_void[ridx] = 1;
            } else {
                all_void = 0;
            }
        }
        cx->void_return = rets > 0 && all_void;
    }
    dec_ctx_scan_escapes(cx);
    dec_ctx_liveness(cx);
    size_t entry = 0;
    for (size_t i = 0; i < nb; ++i)
        if (cfg->blocks[i].start == func_addr) { entry = i; break; }
    for (size_t i = 0; i < nb; ++i)
        dec_state_init_unknown(&cx->entry[i]);
    DecState st;
    dec_state_init_unknown(&st);
    for (int ai = 0; ai < dec_arg_count; ++ai) {
        int c = dec_arg_regs[ai];
        if (!(dec_signature_param_mask & (1u << c))
            && !dec_alias_name[c] && !dec_alias_width[c])
            continue;
        unsigned w = dec_alias_width[c] ? dec_alias_width[c] : 64;
        uint16_t id = dec_make_arg(cx, c, w);
        if (id)
            st.reg[c] = id;
    }
    for (int i = 0; i < 16; ++i)
        if (dec_xmm_param_mask & (1u << i))
            st.xmm[i] = dec_make_freg(cx, i, dec_xmm_param_width[i]);
    int solved = dec_ctx_solve(cx, entry, &st);
    if (solved)
        dec_ctx_find_joins(cx, entry);
    if (cx->njoins)
        solved = dec_ctx_solve(cx, entry, &st);
    if (solved) {
        DecState promote_st = st;
        dec_ctx_promote_init(cx);
        if (cx->promoted) {
            for (int c = 0; c < 16; ++c) {
                if (!(cx->promoted & (1u << c)))
                    continue;
                uint16_t init = promote_st.reg[c];
                cx->preg_init[c] = (init && init != DEC_UNKNOWN) ? init : 0;
                promote_st.reg[c] = cx->preg[c];
            }
            dec_ctx_solve(cx, entry, &promote_st);
        }
    }
    dec_ctx_collect_globals(cx);
    g_dec_ctx = cx;
    return cx;
}

static void dec_ctx_free_current(void)
{
    DecCtx *cx = g_dec_ctx;
    g_dec_ctx = NULL;
    if (!cx)
        return;
    free(cx->nodes);
    free(cx->ht);
    free(cx->entry);
    free(cx->has);
    free(cx->call_live);
    free(cx->live_in);
    free(cx->abi_clear);
    free(cx->ret_void);
    free(cx);
}

static int dec_preceding_eax_zero(const CFG *cfg, const RBlock *block,
                                  uint32_t ii)
{
    if (!cfg || !block || ii == 0)
        return 0;
    uint32_t k = ii;
    int steps = 0;
    while (k > 0 && steps < 8) {
        k--;
        steps++;
        const RInsn *ri = &cfg->insns[block->first_insn + k];
        if ((!strcmp(ri->mnemonic, "xor")
             || !strcmp(ri->mnemonic, "sub"))
            && !strcmp(ri->operands, "eax, eax"))
            return 1;
        if (!strcmp(ri->mnemonic, "mov")
            && (!strcmp(ri->operands, "eax, 0")
                || !strcmp(ri->operands, "eax, 0x0")))
            return 1;
    }
    return 0;
}

static void dec_render_step(DecCtx *cx, DecState *s, const cs_insn *ci,
                            const RInsn *ri, size_t idx, DCond *cond)
{
    uint16_t oldv[16];
    if (cx && cx->promoted) {
        for (int c = 0; c < 16; ++c)
            oldv[c] = s->reg[c];
    }
    dec_step_insn(cx, s, ci, ri, idx, cond, 1);
    if (!cx || !cx->promoted)
        return;
    for (int c = 0; c < 16; ++c) {
        if (!(cx->promoted & (1u << c)))
            continue;
        uint16_t nv = s->reg[c];
        if (nv != oldv[c] && nv && nv != DEC_UNKNOWN && nv != cx->preg[c]) {
            Buf line = {0};
            dec_expr_emit_prec(cx, &line, cx->preg[c], 0, 0);
            buf_lit(&line, " = ");
            dec_expr_emit_prec(cx, &line, nv, 0, 0);
            buf_ch(&line, ';');
            dec_emit_buf_line(ri->va, &line);
            free(line.data);
            if (cond && cond->valid && cond->kind == 1 && cond->resid == nv) {
                cond->resid = cx->preg[c];
                Buf tmp = {0};
                dec_expr_emit_prec(cx, &tmp, cx->preg[c], 0, 0);
                dec_copy_buf(cond->lhs, sizeof cond->lhs, &tmp);
                cond->rhs[0] = 0;
                free(tmp.data);
            }
        }
        s->reg[c] = cx->preg[c];
    }
}

/* x86 flags survive across simple moves and block boundaries. When a block
   starts with a conditional jump whose compare lives in its unique fallthrough
   predecessor, seed the condition so the branch renders as a real expression
   instead of flags_jcc(). */
static void dec_inherit_block_cond(const CFG *cfg, int bi, DecState *env,
                                   DCond *cond, DecCtx *cx)
{
    if (!cfg || !env || !cond || !cx || bi <= 0 || (size_t)bi >= cfg->nblocks)
        return;
    const RBlock *cur = &cfg->blocks[bi];
    const RBlock *pb = &cfg->blocks[bi - 1];
    if (!pb->insn_count || !cur->insn_count)
        return;
    const RInsn *plast = &cfg->insns[pb->first_insn + pb->insn_count - 1];
    if (plast->mnemonic[0] != 'j' || !strcmp(plast->mnemonic, "jmp"))
        return;
    if (plast->va + plast->size != cur->start)
        return;
    int preds = 0;
    for (size_t p = 0; p < cfg->nblocks; ++p) {
        int succ[260];
        int ns = dec_block_succs(cfg, (int)p, succ, 260);
        for (int k = 0; k < ns; ++k)
            if (succ[k] == bi) { preds++; break; }
    }
    if (preds != 1)
        return;
    int limit = (int)pb->insn_count - 1;
    int low = limit - 8 > 0 ? limit - 8 : 0;
    for (int k = limit - 1; k >= low; --k) {
        const RInsn *ri = &cfg->insns[pb->first_insn + (uint32_t)k];
        const char *mn = ri->mnemonic;
        if (!strcmp(mn, "mov") || !strcmp(mn, "movabs") || !strcmp(mn, "lea")
            || !strcmp(mn, "movzx") || !strcmp(mn, "movsx")
            || !strcmp(mn, "movsxd") || !strcmp(mn, "push")
            || !strcmp(mn, "pop") || !strcmp(mn, "nop")
            || !strncmp(mn, "endbr", 5) || !strncmp(mn, "nop", 3))
            continue;
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            return;
        if (dec_is_cmp_or_test(G.cfg_insn)) {
            dec_capture_cond(cx, env, G.cfg_insn, cond, 1);
            return;
        }
        return;
    }
}

static void dec_render_block(const CFG *cfg, const RBlock *block,
                             DecBlockRender *br, DecCtx *cx)
{
    if (G.arch != REX_ARCH_X86_64) {
        arch_render_block(cfg, block, br, cx);
        return;
    }
    Buf line = {0}, tmp1 = {0}, tmp2 = {0}, condb = {0};
    memset(br, 0, sizeof *br);
    br->switch_jt = -1;
    DCond cond;
    memset(&cond, 0, sizeof cond);
    int bi = dec_block_index(cfg, block->start);
    DecState env;
    if (cx && bi >= 0 && (size_t)bi < cfg->nblocks && cx->has[bi])
        env = cx->entry[bi];
    else
        dec_state_init_unknown(&env);
    for (uint16_t j = 0; j < cx->njoins; ++j)
        if (cx->joins[j].block == bi)
            env.reg[cx->joins[j].reg] = cx->joins[j].node;
    dec_inherit_block_cond(cfg, bi, &env, &cond, cx);
    const RJumpTable *block_jt = NULL;
    for (size_t j = 0; j < cfg->njtables; ++j)
        if (cfg->jtables[j].from == block->start) {
            block_jt = &cfg->jtables[j];
            break;
        }
    uint16_t switch_index_expr = 0;
    for (uint32_t ii = 0; ii < block->insn_count; ++ii) {
        size_t idx = block->first_insn + ii;
        const RInsn *ri = &cfg->insns[idx];
        if (cx && cx->abi_clear && idx < cfg->ninsns && cx->abi_clear[idx])
            continue;
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn)) {
            buf_reset(&line);
            buf_lit(&line, "/* undecodable */");
            dec_emit_buf_line(ri->va, &line);
            continue;
        }
        const cs_insn *ci = G.cfg_insn;
        const char *mn = ci->mnemonic;
        if (!strncmp(mn, "notrack ", 8))
            mn += 8;
        else if (!strncmp(mn, "bnd ", 4))
            mn += 4;
        else if (!strncmp(mn, "lock ", 5))
            mn += 5;
        const cs_x86 *x = &ci->detail->x86;
        unsigned nop = x->op_count;
        if (block_jt && block_jt->index_reg < 16 && nop) {
            int idxr = block_jt->index_reg;
            int writes_idx = 0, uses_idx_mem = 0;
            if (x->operands[0].type == X86_OP_REG
                && reg_canon_idx(x->operands[0].reg) == idxr)
                writes_idx = 1;
            for (unsigned oi = 0; oi < nop; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type != X86_OP_MEM)
                    continue;
                if (reg_canon_idx(op->mem.base) == idxr
                    || reg_canon_idx(op->mem.index) == idxr)
                    uses_idx_mem = 1;
            }
            if (writes_idx && uses_idx_mem) {
                uint16_t id = env.reg[idxr];
                if (id && id != DEC_UNKNOWN)
                    switch_index_expr = id;
            }
        }
        buf_reset(&line);
        /* Jump-table dispatch (including prefixed indirect jumps such as
           `notrack jmp rax`, `bnd jmp [mem]`). */
        if (ci->id == X86_INS_JMP && nop && x->operands[0].type != X86_OP_IMM) {
            for (size_t j = 0; j < cfg->njtables; ++j) {
                const RJumpTable *jt = &cfg->jtables[j];
                if (jt->site == ri->va && jt->case_count && jt->case_targets) {
                    br->has_switch = 1;
                    br->switch_jt = (int)j;
                    br->branch_va = ri->va;
                    if (switch_index_expr) {
                        br->switch_expr = switch_index_expr;
                    } else if (jt->index_reg < 16) {
                        uint16_t id = env.reg[jt->index_reg];
                        if (id && id != DEC_UNKNOWN)
                            br->switch_expr = id;
                    }
                    break;
                }
            }
            if (br->has_switch)
                continue;
        }
        if (insn_is_jump(ci) || ci->id == X86_INS_JMP) {
            uint64_t target = 0;
            int direct = 0;
            if (nop >= 1 && x->operands[0].type == X86_OP_IMM) {
                target = (uint64_t)x->operands[0].imm;
                if (!insn_imm_target(ci, &target))
                    target = (uint64_t)x->operands[0].imm;
                direct = 1;
            }
            if (ci->id == X86_INS_JMP) {
                if (direct) {
                    if (!cfg_has_block(cfg, target)) {
                        const uint8_t *tnm = NULL;
                        size_t tnl = 0;
                        plt_name_for_va(target, NULL, NULL, &tnm, &tnl);
                        int targc = dec_call_arity(cx, &env, 1, target,
                                                   tnm, tnl, NULL);
                        int proto_alias = 0;
                        if (cx && direct && !(tnm && tnl) && is_exec_va(target)
                            && targc >= 0 && targc <= 6) {
                            const uint8_t *sym = NULL;
                            size_t sl = 0;
                            if (!find_name_for_target(target, &sym, &sl)
                                && !dec_preceding_eax_zero(cfg, block, ii)) {
                                proto_alias = 1;
                                dec_note_func_proto(cx, target,
                                                    (unsigned)targc);
                            }
                        }
                        buf_lit(&line, "return ");
                        if (proto_alias) {
                            char alias[48];
                            snprintf(alias, sizeof alias, "__rex_sub_%llx",
                                     (unsigned long long)target);
                            buf_lit(&line, alias);
                        } else {
                            dec_put_name(&line, target);
                        }
                        buf_ch(&line, '(');
                        for (int ai = 0; ai < targc; ++ai) {
                            if (ai) buf_lit(&line, ", ");
                            uint16_t id = dec_state_reg_raw(cx, &env,
                                                            dec_arg_regs[ai]);
                            dec_expr_emit_prec(cx, &line, id, 0, 0);
                        }
                        buf_lit(&line, "); /* tail call */");
                    }
                } else {
                    uint16_t tgt = nop ? dec_eval_operand(cx, &env, &x->operands[0],
                                                          ci, 64, 0) : 0;
                    uint64_t got_addr = 0;
                    int have_got = 0;
                    if (nop >= 1 && x->operands[0].type == X86_OP_MEM) {
                        if (x->operands[0].mem.base == X86_REG_RIP) {
                            got_addr = (uint64_t)(ci->address + ci->size
                                                  + (uint64_t)x->operands[0].mem.disp);
                            have_got = 1;
                        } else if (G.image_format == IMAGE_FMT_PE
                                   && x->operands[0].mem.base == X86_REG_INVALID
                                   && x->operands[0].mem.index == X86_REG_INVALID) {
                            got_addr = (uint64_t)x->operands[0].mem.disp;
                            have_got = 1;
                        }
                    }
                    if (!have_got && tgt && cx)
                        have_got = dec_node_addr_value(cx, tgt, &got_addr, 0);
                    const GotRel *gr = have_got ? got_lookup(got_addr) : NULL;
                    uint16_t cid = (gr && gr->name && gr->name_len)
                                 ? dec_build_call(cx, &env, ci, ri, 1) : 0;
                    if (cid && cx && cx->nodes[cid].text) {
                        buf_lit(&line, "return ");
                        dec_call_emit(cx, &line, &cx->nodes[cid], 0);
                        buf_lit(&line, "; /* tail call */");
                    } else {
                        buf_lit(&line, "goto *(");
                        dec_expr_emit_prec(cx, &line, tgt, 0, 0);
                        buf_lit(&line, "); /* unresolved_jump */");
                    }
                }
            } else if (direct && (dec_target_is_stack_chk_fail(target)
                                  || dec_block_is_abi_trap(
                                         cfg, dec_block_index(cfg, target))
                                  || (cfg_has_block(cfg, target)
                                      && dec_block_is_abi_trap(
                                             cfg, dec_block_index(
                                                 cfg, ri->va + ci->size))))) {
                /* Stack-guard failure branches are compiler instrumentation,
                   not source-level control flow. The prologue/epilogue
                   __readfsqword expression remains visible. */
            } else {
                br->has_cond = 1;
                br->branch_va = ri->va;
                br->branch_target_va = target;
                br->branch_direct = direct;
                buf_reset(&br->cond);
                buf_reset(&br->cond_neg);
                if (direct && mn[0] == 'j') {
                    dec_build_cond(&cond, mn, &br->cond);
                    const char *inv = dec_invert_jcc(mn);
                    if (inv) {
                        dec_build_cond(&cond, inv, &br->cond_neg);
                    } else {
                        buf_lit(&br->cond_neg, "!(");
                        buf_put(&br->cond_neg, br->cond.data, br->cond.len);
                        buf_ch(&br->cond_neg, ')');
                    }
                } else {
                    buf_lit(&br->cond, "flags_");
                    buf_lit(&br->cond, mn);
                    buf_lit(&br->cond, "()");
                    buf_lit(&br->cond_neg, "!(");
                    buf_put(&br->cond_neg, br->cond.data, br->cond.len);
                    buf_ch(&br->cond_neg, ')');
                }
            }
            if (line.len) {
                dec_emit_buf_line(ri->va, &line);
            }
            continue;
        }
        if (dec_is_cmp_or_test(ci)) {
            dec_render_step(cx, &env, ci, ri, idx, &cond);
            continue;
        }
        dec_render_step(cx, &env, ci, ri, idx, &cond);
    }
    if (block->succ_count == 1 && !block->unresolved_indirect && block->insn_count
        && (block->succ_kind[0] == 1 || block->succ_kind[0] == 3)) {
        int tbi = dec_block_index(cfg, block->succ_va[0]);
        if (tbi >= 0 && tbi != bi && cx
            && !(g_dec_ret_shared && tbi < g_dec_ret_shared_n
                 && g_dec_ret_shared[tbi])
            && dec_block_is_return_tail(cfg, tbi, 0)) {
            Buf ret = {0};
            dec_branch_return_line(cx, bi, tbi, &ret);
            if (ret.len) {
                const RInsn *last = &cfg->insns[block->first_insn + block->insn_count - 1];
                size_t before = s_nlines;
                sline_push(last->va, (const char *)ret.data, ret.len, 0, 0);
                if (s_nlines > before)
                    s_lines[s_nlines - 1].synthetic = 1;
            }
            free(ret.data);
        }
    }
    for (uint16_t j = 0; j < cx->njoins; ++j) {
        const DecJoin *join = &cx->joins[j];
        int edge = join->pred[0] == bi ? 0 : join->pred[1] == bi ? 1 : -1;
        if (edge < 0 || !block->insn_count)
            continue;
        if (join->branch_pred < 2 && join->pred[join->branch_pred] == bi)
            continue; /* emitted on the explicit branch path by structuring */
        buf_reset(&line);
        uint16_t value = env.reg[join->reg];
        if (value == DEC_UNKNOWN || !value)
            value = join->value[edge];
        dec_expr_emit_prec(cx, &line, join->node, 0, 0);
        buf_lit(&line, " = ");
        dec_expr_emit_prec(cx, &line, value, 0, 0);
        buf_ch(&line, ';');
        const RInsn *last = &cfg->insns[block->first_insn + block->insn_count - 1];
        size_t before = s_nlines;
        dec_emit_buf_line(last->va, &line);
        if (s_nlines > before)
            s_lines[s_nlines - 1].synthetic = 1;
    }
    free(line.data);
    free(tmp1.data);
    free(tmp2.data);
    free(condb.data);
}

/* Structured control-flow recovery                                         */

typedef struct {
    const CFG *cfg;
    DecCtx *dcx;
    int n;
    int words;
    int pwords;
    int entry;
    int *adj_start;
    int *adj_items;
    int nadj;
    int *pred_start;
    int *pred_items;
    int npred;
    int *idom;
    int *ipdom;
    uint64_t *dom;
    uint64_t *pdom;
    uint8_t *reachable;
    uint8_t *can_exit;
    uint8_t *exit_edge;
    uint8_t *visited;
    uint8_t *loop_header;
    int *cond_true;
    int *cond_false;
    int *jump_to;
    int *fall_to;
    int *switch_jt;
    uint64_t *cond_true_ext;
    uint64_t *jump_ext;
    uint8_t *guard_trap;
    uint8_t *ret_only;
    uint8_t *ret_split;
    uint32_t *bfs_seen;
    uint32_t bfs_gen;
    int *bfs_stack;
    uint32_t *search_mark_a;
    uint32_t *search_mark_b;
    uint16_t *search_dist_a;
    uint16_t *search_dist_b;
    uint32_t search_gen;
    uint8_t *ret_shared;
    int loop_latch;
    int *lipdom;
    int lipdom_hdr;
} StructInfo;

static int si_bit(const uint64_t *bits, int idx)
{
    return (int)((bits[idx >> 6] >> (idx & 63)) & 1u);
}

static void si_set(uint64_t *bits, int idx)
{
    bits[idx >> 6] |= 1ull << (idx & 63);
}

static int dec_block_index(const CFG *cfg, uint64_t va)
{
    size_t lo = 0, hi = cfg->nblocks;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cfg->blocks[mid].start < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < cfg->nblocks && cfg->blocks[lo].start == va)
        return (int)lo;
    return -1;
}

static void dec_struct_free(StructInfo *si)
{
    free(si->adj_start);
    free(si->adj_items);
    free(si->pred_start);
    free(si->pred_items);
    free(si->idom);
    free(si->ipdom);
    free(si->dom);
    free(si->pdom);
    free(si->reachable);
    free(si->can_exit);
    free(si->exit_edge);
    free(si->visited);
    free(si->loop_header);
    free(si->cond_true);
    free(si->cond_false);
    free(si->jump_to);
    free(si->fall_to);
    free(si->switch_jt);
    free(si->cond_true_ext);
    free(si->jump_ext);
    free(si->guard_trap);
    free(si->ret_only);
    free(si->ret_split);
    free(si->bfs_seen);
    free(si->bfs_stack);
    free(si->search_mark_a);
    free(si->search_mark_b);
    free(si->search_dist_a);
    free(si->search_dist_b);
    free(si->ret_shared);
    free(si->lipdom);
    memset(si, 0, sizeof *si);
}

static uint64_t dec_parse_hex_operand(const char *s)
{
    if (!s || s[0] != '0' || (s[1] != 'x' && s[1] != 'X'))
        return 0;
    uint64_t v = 0;
    int any = 0;
    for (const char *p = s + 2; *p; ++p) {
        int d;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (*p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
        else break;
        v = (v << 4) | (uint64_t)d;
        any = 1;
    }
    return any ? v : 0;
}

static int dec_target_is_stack_chk_fail(uint64_t target)
{
    load_plts();
    size_t lo = 0, hi = G.nplts;
    if (!target || !hi || target < G.plts[0].stub || target > G.plts[hi - 1].stub)
        return 0;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.plts[mid].stub < target) lo = mid + 1; else hi = mid;
    }
    if (lo >= G.nplts || G.plts[lo].stub != target)
        return 0;
    const uint8_t *nm = G.plts[lo].name;
    size_t nl = G.plts[lo].name_len;
    return (nl == 16 && !memcmp(nm, "__stack_chk_fail", 16))
        || (nl == 22 && !memcmp(nm, "__stack_chk_fail_local", 22));
}

static int dec_block_is_stack_chk_trap(const CFG *cfg, int bi)
{
    if (!cfg || bi < 0 || (size_t)bi >= cfg->nblocks)
        return 0;
    const RBlock *b = &cfg->blocks[bi];
    uint32_t lim = b->insn_count < 8 ? b->insn_count : 8;
    for (uint32_t k = 0; k < lim; ++k) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        if (strcmp(ri->mnemonic, "call") && strcmp(ri->mnemonic, "jmp"))
            continue;
        uint64_t tgt = dec_parse_hex_operand(ri->operands);
        if (tgt && dec_target_is_stack_chk_fail(tgt))
            return 1;
    }
    return 0;
}

/* SysV variadic prologue saves xmm0..xmm7 under a test of al. The source
   function has no such branch; keep clang/gcc's save sequence out of lifted
   control flow just like the stack-protector guard. */
static int dec_block_is_varargs_save(const CFG *cfg, int bi)
{
    if (!cfg || bi < 0 || (size_t)bi >= cfg->nblocks)
        return 0;
    const RBlock *b = &cfg->blocks[bi];
    if (b->insn_count != 8 || b->succ_count != 1 || b->unresolved_indirect)
        return 0;
    unsigned mask = 0;
    for (uint32_t k = 0; k < b->insn_count; ++k) {
        const RInsn *ri = &cfg->insns[b->first_insn + k];
        if (strncmp(ri->mnemonic, "mov", 3) || !strstr(ri->operands, ", xmm"))
            return 0;
        int found = 0;
        for (unsigned r = 0; r < 8; ++r) {
            char pat[10];
            snprintf(pat, sizeof pat, ", xmm%u", r);
            if (strstr(ri->operands, pat)) {
                mask |= 1u << r;
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
    }
    return mask == 0xffu;
}

static int dec_block_is_abi_trap(const CFG *cfg, int bi)
{
    return dec_block_is_stack_chk_trap(cfg, bi)
        || dec_block_is_varargs_save(cfg, bi);
}

static int dec_idom_intersect(int a, int b, const int *idom, const int *rpo)
{
    int guard = 0;
    while (a != b && guard++ < 8192) {
        while (rpo[a] > rpo[b])
            a = idom[a];
        while (rpo[b] > rpo[a])
            b = idom[b];
    }
    return a == b ? a : (rpo[a] < rpo[b] ? a : b);
}

static int dec_struct_prepare(const CFG *cfg, StructInfo *si)
{
    memset(si, 0, sizeof *si);
    int n = (int)cfg->nblocks;
    si->cfg = cfg;
    si->n = n;
    si->loop_latch = -1;
    si->lipdom = NULL;
    si->lipdom_hdr = -1;
    if (n <= 0)
        return 0;
    int words = (n + 63) / 64;
    si->words = words;
    si->pwords = 0;
    si->entry = dec_block_index(cfg, cfg->func_start);
    if (si->entry < 0)
        si->entry = 0;
    si->adj_start = calloc((size_t)n + 1, sizeof *si->adj_start);
    si->pred_start = calloc((size_t)n + 1, sizeof *si->pred_start);
    si->idom = malloc((size_t)n * sizeof *si->idom);
    si->ipdom = malloc((size_t)n * sizeof *si->ipdom);
    si->reachable = calloc((size_t)n, 1);
    si->can_exit = calloc((size_t)n, 1);
    si->exit_edge = calloc((size_t)n, 1);
    si->visited = calloc((size_t)n, 1);
    si->loop_header = calloc((size_t)n, 1);
    si->cond_true = malloc((size_t)n * sizeof *si->cond_true);
    si->cond_false = malloc((size_t)n * sizeof *si->cond_false);
    si->jump_to = malloc((size_t)n * sizeof *si->jump_to);
    si->fall_to = malloc((size_t)n * sizeof *si->fall_to);
    si->switch_jt = malloc((size_t)n * sizeof *si->switch_jt);
    si->cond_true_ext = calloc((size_t)n, sizeof *si->cond_true_ext);
    si->jump_ext = calloc((size_t)n, sizeof *si->jump_ext);
    si->dom = calloc((size_t)n * (size_t)words, sizeof *si->dom);
    si->pdom = calloc((size_t)n * (size_t)words, sizeof *si->pdom);
    si->guard_trap = calloc((size_t)n, 1);
    si->ret_only = calloc((size_t)n, 1);
    si->ret_split = calloc((size_t)n, 1);
    si->bfs_seen = calloc((size_t)n, sizeof *si->bfs_seen);
    si->bfs_stack = malloc((size_t)n * sizeof *si->bfs_stack);
    si->search_mark_a = calloc((size_t)n, sizeof *si->search_mark_a);
    si->search_mark_b = calloc((size_t)n, sizeof *si->search_mark_b);
    si->search_dist_a = malloc((size_t)n * sizeof *si->search_dist_a);
    si->search_dist_b = malloc((size_t)n * sizeof *si->search_dist_b);
    si->ret_shared = calloc((size_t)n, 1);
    int *eu = NULL, *ev = NULL;
    size_t ne = 0, cape = 0;
    if (!si->adj_start || !si->pred_start || !si->idom || !si->ipdom
        || !si->reachable || !si->can_exit || !si->exit_edge || !si->visited
        || !si->loop_header || !si->cond_true || !si->cond_false || !si->jump_to
        || !si->fall_to || !si->switch_jt || !si->cond_true_ext || !si->jump_ext
        || !si->dom || !si->pdom || !si->guard_trap || !si->ret_only || !si->ret_split
        || !si->ret_shared
        || !si->bfs_seen || !si->bfs_stack
        || !si->search_mark_a || !si->search_mark_b
        || !si->search_dist_a || !si->search_dist_b)
        goto fail;
    for (int i = 0; i < n; ++i) {
        si->guard_trap[i] = (uint8_t)dec_block_is_abi_trap(cfg, i);
        si->ret_only[i] = (uint8_t)dec_block_is_return_tail(cfg, i, 0);
    }
    {
        int *indeg = calloc((size_t)n, sizeof *indeg);
        if (!indeg)
            goto fail;
        for (int i = 0; i < n; ++i) {
            const RBlock *rb = &cfg->blocks[i];
            for (uint8_t e = 0; e < rb->succ_count; ++e) {
                int v = dec_block_index(cfg, rb->succ_va[e]);
                if (v >= 0 && v < n)
                    indeg[v]++;
            }
        }
        for (int i = 0; i < n; ++i)
            si->ret_shared[i] = (uint8_t)(si->ret_only[i] && indeg[i] > 1
                                          && !dec_block_is_ret_only(cfg, i));
        free(indeg);
    }
    for (int i = 0; i < n; ++i)
        si->cond_true[i] = si->cond_false[i] = si->jump_to[i] = si->fall_to[i] = -1;
    for (int i = 0; i < n; ++i)
        si->switch_jt[i] = -1;
    for (int i = 0; i < n; ++i)
        si->idom[i] = si->ipdom[i] = -1;

    for (int i = 0; i < n; ++i) {
        const RBlock *b = &cfg->blocks[i];
        int tlist[260];
        int nt = 0;
        int jt_idx = -1;
        for (size_t j = 0; j < cfg->njtables; ++j) {
            if (cfg->jtables[j].from == b->start) {
                jt_idx = (int)j;
                si->switch_jt[i] = jt_idx;
                break;
            }
        }
        int skipped_trap_fall = 0;
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            uint64_t tva = b->succ_va[e];
            uint8_t k = b->succ_kind[e];
            int v = dec_block_index(cfg, tva);
            if (k == 1) {
                if ((v >= 0 && si->guard_trap[v])
                    || (v < 0 && dec_target_is_stack_chk_fail(tva))) {
                    skipped_trap_fall = 1;
                    continue;
                }
                si->fall_to[i] = v;
                si->cond_false[i] = v;
                if (v < 0) si->exit_edge[i] = 1;
            } else if (k == 2) {
                if ((v >= 0 && si->guard_trap[v])
                    || (v < 0 && dec_target_is_stack_chk_fail(tva)))
                    continue; /* compiler guard branch, not source control flow */
                si->cond_true[i] = v;
                if (v < 0) si->cond_true_ext[i] = tva;
            } else if (k == 3) {
                si->jump_to[i] = v;
                if (v < 0) {
                    si->jump_ext[i] = tva;
                    si->exit_edge[i] = 1;
                }
            } else if (k == 4) {
                si->exit_edge[i] = 1;
            }
            if (v >= 0 && si->ret_only[v] && !si->ret_shared[v]
                && b->succ_count == 1 && !b->unresolved_indirect
                && (k == 1 || k == 3) && v != i) {
                si->ret_split[v] = 1;
                si->exit_edge[i] = 1;
                if (k == 1) {
                    si->fall_to[i] = -1;
                    si->cond_false[i] = -1;
                } else {
                    si->jump_to[i] = -1;
                }
                continue;
            }
            if (v >= 0 && !si->ret_shared[v] && (k == 1 || k == 2)
                && dec_skip_ret_edge(cfg, (size_t)i, v)) {
                si->ret_split[v] = 1;
                si->exit_edge[i] = 1;
                continue;
            }
            if (v >= 0) {
                int seen = 0;
                for (int q = 0; q < nt; ++q) if (tlist[q] == v) { seen = 1; break; }
                if (!seen && nt < 260) tlist[nt++] = v;
            }
        }
        if (jt_idx >= 0) {
            const RJumpTable *jt = &cfg->jtables[jt_idx];
            for (uint32_t k = 0; k < jt->case_count; ++k) {
                uint64_t tva = jt->case_targets ? jt->case_targets[k] : 0;
                if (!tva) continue;
                int v = dec_block_index(cfg, tva);
                if (v < 0) continue;
                int seen = 0;
                for (int q = 0; q < nt; ++q) if (tlist[q] == v) { seen = 1; break; }
                if (!seen && nt < 260) tlist[nt++] = v;
            }
        }
        if (skipped_trap_fall && si->cond_true[i] >= 0) {
            si->jump_to[i] = si->cond_true[i];
            si->cond_true[i] = -1;
        }
        if (b->unresolved_indirect)
            si->exit_edge[i] = 1;
        if (nt == 0)
            si->exit_edge[i] = 1;
        for (int q = 0; q < nt; ++q) {
            if (ne == cape) {
                size_t nc = cape ? cape * 2 : 512;
                int *nu = realloc(eu, nc * sizeof *nu);
                if (!nu) goto fail;
                eu = nu;
                int *nv = realloc(ev, nc * sizeof *nv);
                if (!nv) goto fail;
                ev = nv;
                cape = nc;
            }
            eu[ne] = i;
            ev[ne] = tlist[q];
            ne++;
        }
    }
    int *en = calloc((size_t)n, sizeof *en);
    int *pn = calloc((size_t)n, sizeof *pn);
    if (!en || !pn) { free(en); free(pn); goto fail; }
    for (size_t e = 0; e < ne; ++e) { en[eu[e]]++; pn[ev[e]]++; }
    int a = 0, p = 0;
    for (int i = 0; i < n; ++i) {
        si->adj_start[i] = a;
        si->pred_start[i] = p;
        a += en[i];
        p += pn[i];
    }
    si->adj_start[n] = a;
    si->pred_start[n] = p;
    si->nadj = a;
    si->npred = p;
    si->adj_items = malloc((size_t)(a ? a : 1) * sizeof *si->adj_items);
    si->pred_items = malloc((size_t)(p ? p : 1) * sizeof *si->pred_items);
    if (!si->adj_items || !si->pred_items) { free(en); free(pn); goto fail; }
    for (int i = 0; i < n; ++i) { en[i] = si->adj_start[i]; pn[i] = si->pred_start[i]; }
    for (size_t e = 0; e < ne; ++e) {
        int u = eu[e], v = ev[e];
        si->adj_items[en[u]++] = v;
        si->pred_items[pn[v]++] = u;
    }
    free(en); free(pn); free(eu); free(ev); eu = ev = NULL;

    int *stack = malloc((size_t)(n + 1) * sizeof *stack);
    if (!stack) goto fail;
    int sp = 0;
    si->reachable[si->entry] = 1;
    stack[sp++] = si->entry;
    while (sp > 0) {
        int u = stack[--sp];
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (!si->reachable[v]) { si->reachable[v] = 1; stack[sp++] = v; }
        }
    }
    sp = 0;
    for (int i = 0; i < n; ++i) {
        if (si->reachable[i] && si->exit_edge[i]) {
            si->can_exit[i] = 1;
            stack[sp++] = i;
        }
    }
    while (sp > 0) {
        int u = stack[--sp];
        for (int e = si->pred_start[u]; e < si->pred_start[u + 1]; ++e) {
            int v = si->pred_items[e];
            if (si->reachable[v] && !si->can_exit[v]) {
                si->can_exit[v] = 1;
                stack[sp++] = v;
            }
        }
    }

    int *rpo_idx = malloc((size_t)(n + 1) * sizeof *rpo_idx);
    int *rpo_order = malloc((size_t)(n + 1) * sizeof *rpo_order);
    int *idom = malloc((size_t)(n + 1) * sizeof *idom);
    int *dfs_pos = malloc((size_t)(n + 1) * sizeof *dfs_pos);
    int *post = malloc((size_t)(n + 1) * sizeof *post);
    uint8_t *seen = calloc((size_t)(n + 1), 1);
    if (!rpo_idx || !rpo_order || !idom || !dfs_pos || !post || !seen) {
        free(rpo_idx); free(rpo_order); free(idom); free(dfs_pos); free(post);
        free(seen); free(stack); goto fail;
    }
    /* Forward RPO and immediate dominators (Cooper-Harvey-Kennedy). */
    for (int i = 0; i <= n; ++i) { rpo_idx[i] = -1; idom[i] = -1; }
    sp = 0;
    seen[si->entry] = 1;
    stack[sp] = si->entry;
    dfs_pos[sp] = si->adj_start[si->entry];
    sp++;
    int postn = 0;
    while (sp > 0) {
        int u = stack[sp - 1];
        int pos = dfs_pos[sp - 1];
        if (pos < si->adj_start[u + 1]) {
            int v = si->adj_items[pos];
            dfs_pos[sp - 1] = pos + 1;
            if (si->reachable[v] && !seen[v]) {
                seen[v] = 1;
                stack[sp] = v;
                dfs_pos[sp] = si->adj_start[v];
                sp++;
            }
        } else {
            post[postn++] = u;
            sp--;
        }
    }
    for (int i = 0; i < postn; ++i) {
        int node = post[postn - 1 - i];
        rpo_idx[node] = i;
        rpo_order[i] = node;
    }
    idom[si->entry] = si->entry;
    for (int pass = 0; pass < 256; ++pass) {
        int changed = 0;
        for (int oi = 1; oi < postn; ++oi) {
            int b = rpo_order[oi];
            int new_idom = -1;
            for (int e = si->pred_start[b]; e < si->pred_start[b + 1]; ++e) {
                int pr = si->pred_items[e];
                if (!si->reachable[pr] || idom[pr] < 0)
                    continue;
                if (new_idom < 0)
                    new_idom = pr;
                else
                    new_idom = dec_idom_intersect(pr, new_idom, idom, rpo_idx);
            }
            if (new_idom >= 0 && idom[b] != new_idom) {
                idom[b] = new_idom;
                changed = 1;
            }
        }
        if (!changed)
            break;
    }
    /* Dominator sets from the idom tree, in RPO (parent before child). */
    for (int oi = 0; oi < postn; ++oi) {
        int b = rpo_order[oi];
        uint64_t *row = si->dom + (size_t)b * words;
        if (b == si->entry) {
            si_set(row, b);
        } else if (idom[b] >= 0) {
            memcpy(row, si->dom + (size_t)idom[b] * words,
                   (size_t)words * sizeof *row);
            si_set(row, b);
        }
    }
    for (int i = 0; i < n; ++i) {
        si->idom[i] = (i == si->entry) ? -1 : idom[i];
        if (!si->reachable[i] || !si->can_exit[i])
            si->ipdom[i] = -1;
    }
    /* Post-dominators: dominators on the reversed CFG with a virtual exit. */
    memset(seen, 0, (size_t)(n + 1));
    for (int i = 0; i <= n; ++i) { rpo_idx[i] = -1; idom[i] = -1; }
    int exit_n = 0;
    for (int i = 0; i < n; ++i)
        if (si->reachable[i] && si->exit_edge[i])
            exit_n++;
    int *exit_list = malloc((size_t)(exit_n ? exit_n : 1) * sizeof *exit_list);
    if (!exit_list) {
        free(rpo_idx); free(rpo_order); free(idom); free(dfs_pos); free(post);
        free(seen); free(stack); goto fail;
    }
    int ei = 0;
    for (int i = 0; i < n; ++i)
        if (si->reachable[i] && si->exit_edge[i])
            exit_list[ei++] = i;
    sp = 0;
    seen[n] = 1;
    stack[sp] = n;
    dfs_pos[sp] = 0;
    sp++;
    postn = 0;
    while (sp > 0) {
        int u = stack[sp - 1];
        int next = -1;
        if (u == n) {
            int pos = dfs_pos[sp - 1];
            while (pos < exit_n) {
                int v = exit_list[pos++];
                dfs_pos[sp - 1] = pos;
                if (si->can_exit[v] && !seen[v]) { next = v; break; }
            }
        } else {
            int pos = dfs_pos[sp - 1];
            int end = si->pred_start[u + 1];
            while (pos < end) {
                int v = si->pred_items[pos++];
                dfs_pos[sp - 1] = pos;
                if (si->reachable[v] && si->can_exit[v] && !seen[v]) {
                    next = v;
                    break;
                }
            }
        }
        if (next >= 0) {
            seen[next] = 1;
            stack[sp] = next;
            dfs_pos[sp] = (next == n) ? 0 : si->pred_start[next];
            sp++;
        } else {
            post[postn++] = u;
            sp--;
        }
    }
    free(exit_list);
    for (int i = 0; i < postn; ++i) {
        int node = post[postn - 1 - i];
        rpo_idx[node] = i;
        rpo_order[i] = node;
    }
    idom[n] = n;
    for (int pass = 0; pass < 256; ++pass) {
        int changed = 0;
        for (int oi = 1; oi < postn; ++oi) {
            int b = rpo_order[oi];
            if (b >= n)
                continue;
            int new_idom = -1;
            for (int e = si->adj_start[b]; e < si->adj_start[b + 1]; ++e) {
                int s = si->adj_items[e];
                if (!si->reachable[s] || !si->can_exit[s] || idom[s] < 0)
                    continue;
                if (new_idom < 0)
                    new_idom = s;
                else
                    new_idom = dec_idom_intersect(s, new_idom, idom, rpo_idx);
            }
            if (si->exit_edge[b] && idom[n] >= 0) {
                if (new_idom < 0)
                    new_idom = n;
                else
                    new_idom = dec_idom_intersect(n, new_idom, idom, rpo_idx);
            }
            if (new_idom >= 0 && idom[b] != new_idom) {
                idom[b] = new_idom;
                changed = 1;
            }
        }
        if (!changed)
            break;
    }
    for (int i = 0; i < n; ++i) {
        if (!si->reachable[i] || !si->can_exit[i])
            continue;
        si->ipdom[i] = (idom[i] >= 0 && idom[i] < n) ? idom[i] : -1;
    }
    free(rpo_idx); free(rpo_order); free(idom); free(dfs_pos); free(post);
    free(seen);
    for (int u = 0; u < n; ++u) {
        if (!si->reachable[u]) continue;
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (v >= 0 && v < n && si->reachable[v]
                && si_bit(si->dom + (size_t)u * words, v))
                si->loop_header[v] = 1;
        }
    }
    free(stack);
    return 1;
fail:
    free(eu); free(ev);
    dec_struct_free(si);
    return 0;
}

static int dec_collect_loop(const StructInfo *si, int h, uint64_t *set)
{
    int n = si->n;
    int words = si->words;
    memset(set, 0, (size_t)words * sizeof(uint64_t));
    si_set(set, h);
    int *stack = malloc((size_t)n * sizeof *stack);
    if (!stack)
        return 0;
    int sp = 0;
    for (int e = si->pred_start[h]; e < si->pred_start[h + 1]; ++e) {
        int p = si->pred_items[e];
        if (p == h || !si->reachable[p]) continue;
        if (!si_bit(si->dom + (size_t)p * words, h)) continue;
        if (!si_bit(set, p)) {
            si_set(set, p);
            stack[sp++] = p;
        }
    }
    while (sp > 0) {
        int x = stack[--sp];
        for (int e = si->pred_start[x]; e < si->pred_start[x + 1]; ++e) {
            int p = si->pred_items[e];
            if (p == h || !si->reachable[p]) continue;
            if (si_bit(set, p)) continue;
            if (!si_bit(si->dom + (size_t)p * words, h)) continue;
            si_set(set, p);
            stack[sp++] = p;
        }
    }
    free(stack);
    return 1;
}

static int *dec_compute_loop_ipdom(const StructInfo *si, int h,
                                   const uint64_t *set)
{
    int n = si->n;
    int *res = malloc((size_t)n * sizeof *res);
    if (!res)
        return NULL;
    for (int i = 0; i < n; ++i)
        res[i] = -1;
    int *rpo_idx = malloc((size_t)(n + 1) * sizeof *rpo_idx);
    int *rpo_order = malloc((size_t)(n + 1) * sizeof *rpo_order);
    int *idom = malloc((size_t)(n + 1) * sizeof *idom);
    int *stack = malloc((size_t)(n + 1) * sizeof *stack);
    int *dfs = malloc((size_t)(n + 1) * sizeof *dfs);
    int *post = malloc((size_t)(n + 1) * sizeof *post);
    uint8_t *seen = calloc((size_t)n, 1);
    if (!rpo_idx || !rpo_order || !idom || !stack || !dfs || !post || !seen) {
        free(rpo_idx); free(rpo_order); free(idom); free(stack); free(dfs);
        free(post); free(seen); free(res);
        return NULL;
    }
    for (int i = 0; i < n; ++i) {
        rpo_idx[i] = -1;
        idom[i] = -1;
    }
    int sp = 0;
    seen[h] = 1;
    stack[sp] = h;
    dfs[sp] = si->pred_start[h];
    sp++;
    int postn = 0;
    while (sp > 0) {
        int u = stack[sp - 1];
        int pos = dfs[sp - 1];
        int end = si->pred_start[u + 1];
        int next = -1;
        while (pos < end) {
            int v = si->pred_items[pos++];
            dfs[sp - 1] = pos;
            if (v != h && si_bit(set, v) && !seen[v]) {
                next = v;
                break;
            }
        }
        if (next >= 0) {
            seen[next] = 1;
            stack[sp] = next;
            dfs[sp] = si->pred_start[next];
            sp++;
        } else {
            post[postn++] = u;
            sp--;
        }
    }
    for (int i = 0; i < postn; ++i) {
        int node = post[postn - 1 - i];
        rpo_idx[node] = i;
        rpo_order[i] = node;
    }
    idom[h] = h;
    for (int pass = 0; pass < 64; ++pass) {
        int changed = 0;
        for (int oi = 1; oi < postn; ++oi) {
            int b = rpo_order[oi];
            int new_idom = -1;
            for (int e = si->adj_start[b]; e < si->adj_start[b + 1]; ++e) {
                int s = si->adj_items[e];
                if (!si_bit(set, s) || idom[s] < 0)
                    continue;
                if (new_idom < 0)
                    new_idom = s;
                else
                    new_idom = dec_idom_intersect(s, new_idom, idom, rpo_idx);
            }
            if (new_idom >= 0 && idom[b] != new_idom) {
                idom[b] = new_idom;
                changed = 1;
            }
        }
        if (!changed)
            break;
    }
    for (int b = 0; b < n; ++b) {
        if (b == h || !si_bit(set, b))
            continue;
        if (idom[b] >= 0)
            res[b] = idom[b];
    }
    {
        int acc = -1;
        for (int e = si->adj_start[h]; e < si->adj_start[h + 1]; ++e) {
            int s = si->adj_items[e];
            if (s == h || !si_bit(set, s) || idom[s] < 0)
                continue;
            if (acc < 0)
                acc = idom[s];
            else
                acc = dec_idom_intersect(acc, idom[s], idom, rpo_idx);
        }
        if (acc >= 0)
            res[h] = acc;
    }
    free(rpo_idx); free(rpo_order); free(idom); free(stack); free(dfs);
    free(post); free(seen);
    return res;
}

static int dec_loop_after_block(const StructInfo *si, int h, const uint64_t *set)
{
    int after = -1;
    int multi = 0;
    for (int x = 0; x < si->n; ++x) {
        if (!si_bit(set, x)) continue;
        for (int e = si->adj_start[x]; e < si->adj_start[x + 1]; ++e) {
            int v = si->adj_items[e];
            if (si_bit(set, v)) continue;
            if (after < 0) after = v;
            else if (v != after) multi = 1;
        }
    }
    if (multi) {
        int ip = si->ipdom[h];
        if (ip >= 0 && !si_bit(set, ip))
            after = ip;
    }
    return after;
}

static void dec_push_label_line(uint64_t va)
{
    Buf b = {0};
    dec_label(&b, va);
    sline_push(va, (const char *)b.data, b.len, 1, va);
    free(b.data);
}

static void dec_push_goto_line(uint64_t va, uint64_t target)
{
    Buf b = {0};
    buf_lit(&b, "goto ");
    dec_label(&b, target);
    b.data[b.len - 1] = ';';
    size_t before = s_nlines;
    sline_push(va, (const char *)b.data, b.len, 0, target);
    if (s_nlines > before)
        s_lines[before].is_goto = 1;
    free(b.data);
}

static void dec_push_action(uint64_t va, int kind, uint64_t target)
{
    if (kind == 0) { sline_push(va, "break;", 6, 0, 0); return; }
    if (kind == 1) { sline_push(va, "continue;", 9, 0, 0); return; }
    if (kind == 2) { dec_push_goto_line(va, target); return; }
    if (kind == 3) {
        Buf b = {0};
        buf_lit(&b, "return ");
        dec_put_name(&b, target);
        buf_lit(&b, "(); /* tail call */");
        sline_push(va, (const char *)b.data, b.len, 0, 0);
        free(b.data);
    }
}

static void dec_push_if_action(uint64_t va, const Buf *cond, int negate,
                               int kind, uint64_t target)
{
    Buf b = {0};
    buf_lit(&b, "if (");
    if (negate) buf_lit(&b, "!(");
    buf_put(&b, cond->data, cond->len);
    if (negate) buf_lit(&b, ")");
    buf_lit(&b, ") ");
    uint64_t tgt = 0;
    if (kind == 0) buf_lit(&b, "break;");
    else if (kind == 1) buf_lit(&b, "continue;");
    else if (kind == 2) {
        buf_lit(&b, "goto ");
        dec_label(&b, target);
        b.data[b.len - 1] = ';';
        tgt = target;
    } else if (kind == 3) {
        buf_lit(&b, "return ");
        dec_put_name(&b, target);
        buf_lit(&b, "(); /* tail call */");
    }
    size_t before = s_nlines;
    sline_push(va, (const char *)b.data, b.len, 0, tgt);
    if (s_nlines > before && kind == 2)
        s_lines[before].is_goto = 1;
    free(b.data);
}

static void dec_push_brace_line(uint64_t va, const char *text)
{
    sline_push(va, text, strlen(text), 0, 0);
}

static int dec_lines_have_code(size_t from, size_t to)
{
    for (size_t i = from; i < to && i < s_nlines; ++i) {
        const SDecLine *l = &s_lines[i];
        if (l->is_label || !l->text || !l->text[0])
            continue;
        if (l->text[0] == '{' || (l->text[0] == '}' && l->text[1] == 0))
            continue;
        return 1;
    }
    return 0;
}

static int dec_body_terminates(size_t from, size_t to, int body_indent)
{
    for (size_t i = to; i-- > from;) {
        const SDecLine *l = &s_lines[i];
        if (!l->text || l->is_label)
            continue;
        if ((int)l->indent < body_indent)
            break;
        if ((int)l->indent > body_indent)
            continue;
        const char *t = l->text;
        if (!strncmp(t, "return", 6) || !strcmp(t, "break;")
            || !strcmp(t, "continue;") || !strncmp(t, "goto ", 5))
            return 1;
        return 0;
    }
    return 0;
}

static int dec_block_pred_count(const StructInfo *si, int b)
{
    if (!si || b < 0 || b >= si->n)
        return 0;
    return si->pred_start[b + 1] - si->pred_start[b];
}

static int dec_block_is_empty_trampoline(const StructInfo *si, int b)
{
    if (!si || b < 0 || b >= si->n)
        return 0;
    const RBlock *rb = &si->cfg->blocks[b];
    if (rb->unresolved_indirect || rb->succ_count != 1)
        return 0;
    if (rb->succ_kind[0] != 1 && rb->succ_kind[0] != 3)
        return 0;
    if (rb->insn_count == 0)
        return 0;
    for (uint32_t k = 0; k < rb->insn_count; ++k) {
        const RInsn *ri = &si->cfg->insns[rb->first_insn + k];
        const char *mn = ri->mnemonic;
        if (!strcmp(mn, "nop") || !strcmp(mn, "nopw") || !strcmp(mn, "nopl")
            || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32"))
            continue;
        if (!strcmp(mn, "jmp") && k + 1 == rb->insn_count)
            continue;
        return 0;
    }
    int nxt = si->jump_to[b] >= 0 ? si->jump_to[b] : si->fall_to[b];
    return nxt >= 0 && nxt != b;
}

static int dec_resolve_trampoline(const StructInfo *si, int start,
                                  const uint64_t *set)
{
    int cur = start;
    for (int guard = 0; cur >= 0 && guard < 32; ++guard) {
        if (set && si_bit(set, cur))
            break;
        if (!dec_block_is_empty_trampoline(si, cur))
            break;
        int nxt = si->jump_to[cur] >= 0 ? si->jump_to[cur] : si->fall_to[cur];
        if (nxt < 0 || nxt == cur)
            break;
        cur = nxt;
    }
    return cur;
}

static void dec_mark_trampolines(StructInfo *si, int start, int final_b)
{
    int cur = start;
    for (int guard = 0; cur >= 0 && cur != final_b && guard < 32; ++guard) {
        if (!dec_block_is_empty_trampoline(si, cur))
            break;
        if (dec_block_pred_count(si, cur) > 1)
            break;
        si->visited[cur] = 1;
        int nxt = si->jump_to[cur] >= 0 ? si->jump_to[cur] : si->fall_to[cur];
        if (nxt < 0 || nxt == cur)
            break;
        cur = nxt;
    }
}

static int dec_rollback_safe(const StructInfo *si, size_t from)
{
    for (size_t i = from; i < s_nlines; ++i) {
        if (!s_lines[i].is_label)
            continue;
        int bi = dec_block_index(si->cfg, s_lines[i].target_va);
        if (bi >= 0 && dec_block_pred_count(si, bi) > 1)
            return 0;
    }
    return 1;
}

static void dec_rollback_lines(size_t from)
{
    for (size_t i = from; i < s_nlines; ++i)
        free(s_lines[i].text);
    s_nlines = from;
}

static void dec_push_join_assign(DecCtx *dcx, uint64_t va,
                                 const DecJoin *join, int edge)
{
    if (!dcx || !join)
        return;
    Buf jl = {0};
    dec_expr_emit_prec(dcx, &jl, join->node, 0, 0);
    buf_lit(&jl, " = ");
    dec_expr_emit_prec(dcx, &jl, join->value[edge], 0, 0);
    buf_ch(&jl, ';');
    sline_push(va, (const char *)jl.data, jl.len, 0, 0);
    free(jl.data);
}

static void dec_branch_return_line(DecCtx *cx, int bi, int target_bi, Buf *out)
{
    DecState st;
    if (cx && bi >= 0 && (size_t)bi < cx->cfg->nblocks && cx->has[bi])
        st = cx->entry[bi];
    else
        dec_state_init_unknown(&st);
    if (cx && bi >= 0) {
        for (uint16_t j = 0; j < cx->njoins; ++j)
            if (cx->joins[j].block == bi)
                st.reg[cx->joins[j].reg] = cx->joins[j].node;
        dec_eval_block(cx, (size_t)bi, &st);
        int cur = target_bi;
        for (int depth = 0; cur >= 0 && depth < 4; ++depth) {
            if ((size_t)cur >= cx->cfg->nblocks)
                break;
            for (uint16_t j = 0; j < cx->njoins; ++j)
                if (cx->joins[j].block == cur)
                    st.reg[cx->joins[j].reg] = cx->joins[j].node;
            dec_eval_block(cx, (size_t)cur, &st);
            if (dec_block_is_ret_only(cx->cfg, cur))
                break;
            const RBlock *rb = &cx->cfg->blocks[cur];
            if (rb->succ_count != 1 || rb->unresolved_indirect
                || !dec_block_is_return_tail(cx->cfg, cur, 0))
                break;
            cur = dec_block_index(cx->cfg, rb->succ_va[0]);
            if (cur == target_bi)
                break;
        }
    }
    dec_put_return(out, cx, &st);
}

static int dec_struct_build(StructInfo *si, int start, int stop, int loop_hdr,
                            int loop_after, const uint64_t *loop_set, int at_header);

static void dec_push_if_open(uint64_t va, const Buf *cond)
{
    Buf line = {0};
    buf_lit(&line, "if (");
    buf_put(&line, cond->data, cond->len);
    buf_lit(&line, ") {");
    sline_push(va, (const char *)line.data, line.len, 0, 0);
    free(line.data);
}

static int dec_emit_branch_merge(StructInfo *si, int b, int t, int f, int merge,
                                 const DecBlockRender *br, uint64_t bva,
                                 int loop_hdr, int loop_after,
                                 const uint64_t *loop_set)
{
    (void)b;
    size_t hdr = s_nlines;
    dec_push_if_open(bva, &br->cond);
    s_indent++;
    int body_indent = s_indent;
    size_t tstart = s_nlines;
    dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
    s_indent--;
    int t_code = dec_lines_have_code(tstart, s_nlines);
    int t_term = t_code && dec_body_terminates(tstart, s_nlines, body_indent);
    if (!t_code && dec_rollback_safe(si, hdr)) {
        dec_rollback_lines(hdr);
        dec_push_if_open(bva, &br->cond_neg);
        s_indent++;
        size_t fstart = s_nlines;
        dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
        s_indent--;
        int f_code = dec_lines_have_code(fstart, s_nlines);
        dec_push_brace_line(bva, "}");
        if (!f_code && dec_rollback_safe(si, hdr))
            dec_rollback_lines(hdr);
        return merge;
    }
    if (t_term) {
        dec_push_brace_line(bva, "}");
        if (merge != f)
            dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
        return merge;
    }
    if (merge == f) {
        dec_push_brace_line(bva, "}");
        return merge;
    }
    size_t else_hdr = s_nlines;
    dec_push_brace_line(bva, "} else {");
    s_indent++;
    size_t fstart = s_nlines;
    dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
    s_indent--;
    int f_code = dec_lines_have_code(fstart, s_nlines);
    dec_push_brace_line(bva, "}");
    if (!f_code && dec_rollback_safe(si, else_hdr)) {
        dec_rollback_lines(else_hdr);
        dec_push_brace_line(bva, "}");
    }
    return merge;
}

static int dec_struct_emit_switch(StructInfo *si, int b, const DecBlockRender *br,
                                  int stop, int loop_hdr, int loop_after,
                                  const uint64_t *loop_set)
{
    const CFG *cfg = si->cfg;
    const RBlock *block = &cfg->blocks[b];
    if (br->switch_jt < 0 || (size_t)br->switch_jt >= cfg->njtables)
        return stop;
    const RJumpTable *jt = &cfg->jtables[br->switch_jt];
    uint64_t cva = br->branch_va ? br->branch_va : block->start;
    Buf line = {0};
    buf_lit(&line, "/* switch jump table ");
    buf_hex(&line, jt->table_base);
    buf_lit(&line, ", ");
    buf_dec(&line, jt->case_count);
    buf_lit(&line, " cases */");
    sline_push(cva, (const char *)line.data, line.len, 0, 0);
    buf_reset(&line);
    buf_lit(&line, "switch (");
    if (br->switch_expr)
        dec_expr_emit_prec(si->dcx, &line, br->switch_expr, 0, 0);
    else
        dec_put_canon_reg(&line, jt->index_reg);
    buf_lit(&line, ") {");
    sline_push(cva, (const char *)line.data, line.len, 0, 0);
    free(line.data);

    int merge = si->ipdom[b];
    if (merge == b)
        merge = -1;
    s_indent++;
    uint8_t emitted[256] = {0}; /* CFG recovery caps the table at 256 entries. */
    for (uint32_t cj = 0; cj < jt->case_count; ++cj) {
        if (emitted[cj])
            continue;
        uint64_t tva = jt->case_targets[cj];
        for (uint32_t k = cj; k < jt->case_count; ++k) {
            if (jt->case_targets[k] != tva)
                continue;
            emitted[k] = 1;
            Buf lbl = {0};
            buf_lit(&lbl, "case ");
            buf_dec(&lbl, k);
            buf_ch(&lbl, ':');
            sline_push(cva, (const char *)lbl.data, lbl.len, 0, 0);
            free(lbl.data);
        }
        int t = dec_block_index(cfg, tva);
        if (t < 0) {
            s_indent++;
            Buf jump = {0};
            buf_lit(&jump, "goto *(");
            buf_hex(&jump, tva);
            buf_lit(&jump, "); /* unresolved_jump */");
            sline_push(cva, (const char *)jump.data, jump.len, 0, 0);
            free(jump.data);
            s_indent--;
        } else if (t == merge || t == stop) {
            s_indent++;
            sline_push(cva, "break;", 6, 0, 0);
            s_indent--;
        } else if (si->visited[t] || (loop_hdr >= 0 && !si_bit(loop_set, t))) {
            s_indent++;
            dec_push_goto_line(cva, cfg->blocks[t].start);
            s_indent--;
        } else {
            size_t before = s_nlines;
            s_indent++;
            dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
            int terminated = 0;
            if (s_nlines > before && s_lines[s_nlines - 1].indent == s_indent) {
                const SDecLine *last = &s_lines[s_nlines - 1];
                terminated = !strncmp(last->text, "return", 6) || !strcmp(last->text, "break;")
                    || !strcmp(last->text, "continue;") || !strncmp(last->text, "goto ", 5);
            }
            if (!terminated)
                sline_push(cva, "break;", 6, 0, 0);
            s_indent--;
        }
    }
    s_indent--;
    dec_push_brace_line(cva, "}");
    return merge;
}

static int dec_struct_is_latch(const StructInfo *si, int x, int loop_hdr)
{
    if (!si || x < 0 || x >= si->n || loop_hdr < 0)
        return 0;
    for (int e = si->adj_start[x]; e < si->adj_start[x + 1]; ++e)
        if (si->adj_items[e] == loop_hdr)
            return 1;
    return 0;
}

static int dec_block_is_conditional(const StructInfo *si, int x)
{
    if (!si || x < 0 || x >= si->n)
        return 0;
    const RBlock *rb = &si->cfg->blocks[x];
    for (uint8_t e = 0; e < rb->succ_count; ++e)
        if (rb->succ_kind[e] == 2)
            return 1;
    return 0;
}

/* Bounded reachability restricted to the current loop region. Uses a
   generation-stamped scratch array so repeated queries stay O(region edges)
   without per-query allocation. */
static int dec_struct_can_reach(StructInfo *si, int from, int to,
                                const uint64_t *loop_set, int loop_hdr)
{
    if (!si || from < 0 || to < 0 || from >= si->n || to >= si->n)
        return 0;
    if (from == to)
        return 1;
    if (!si->bfs_seen || !si->bfs_stack)
        return 0;
    uint32_t gen = ++si->bfs_gen;
    if (gen == 0) {
        memset(si->bfs_seen, 0, (size_t)si->n * sizeof *si->bfs_seen);
        gen = ++si->bfs_gen;
    }
    int sp = 0;
    si->bfs_seen[from] = gen;
    si->bfs_stack[sp++] = from;
    int steps = 0;
    while (sp > 0 && steps++ < si->n * 2) {
        int u = si->bfs_stack[--sp];
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (v < 0 || v >= si->n || si->bfs_seen[v] == gen)
                continue;
            if (v == to)
                return 1;
            if (loop_set && loop_hdr >= 0) {
                if (!si_bit(loop_set, v))
                    continue;
            }
            si->bfs_seen[v] = gen;
            if (sp < si->n)
                si->bfs_stack[sp++] = v;
        }
    }
    return 0;
}

/* Follow a unique-successor chain from one arm looking for a shared exit
   reachable from the opposite arm. This coalesces tails when one path exits
   early and the other loops/breaks into the same continuation. */
static int dec_struct_merge_from_arm(StructInfo *si, int b, int arm, int other,
                                     int stop, const uint64_t *loop_set,
                                     int loop_hdr)
{
    int c = arm;
    for (int depth = 0; depth < si->n && c >= 0; ++depth) {
        if (c != b && !si->loop_header[c] && !si->ret_only[c]) {
            int is_stop = stop >= 0 && c == stop;
            if ((is_stop || dec_struct_can_reach(si, other, c, loop_set, loop_hdr))
                && (is_stop || !dec_struct_can_reach(si, c, b, NULL, -1)))
                return c;
        }
        if (stop >= 0 && c == stop)
            break;
        const RBlock *cb = &si->cfg->blocks[c];
        if (cb->succ_count != 1 || cb->unresolved_indirect
            || (cb->succ_kind[0] != 1 && cb->succ_kind[0] != 3))
            break;
        int nxt = dec_block_index(si->cfg, cb->succ_va[0]);
        if (nxt < 0 || nxt == c || nxt == b)
            break;
        c = nxt;
    }
    return -1;
}

/* Nearest common reachable non-return successor for a diamond whose paths
   exit early before reconverging. Used outside loops; loop regions handle
   shared suffix/latch candidates in dec_struct_branch_merge first. */
static int dec_struct_common_successor(StructInfo *si, int b, int t, int f,
                                       int loop_hdr)
{
    if (!si || loop_hdr >= 0 || t < 0 || f < 0)
        return -1;
    if (!si->search_mark_a || !si->search_mark_b
        || !si->search_dist_a || !si->search_dist_b || !si->bfs_stack)
        return -1;
    uint32_t gen = ++si->search_gen;
    if (gen > 0x7fffffffu) {
        memset(si->search_mark_a, 0, (size_t)si->n * sizeof *si->search_mark_a);
        memset(si->search_mark_b, 0, (size_t)si->n * sizeof *si->search_mark_b);
        si->search_gen = 2;
        gen = 1;
    }
    uint32_t ga = gen * 2u;
    uint32_t gb = gen * 2u + 1u;
    int sp = 0;
    si->search_mark_a[t] = ga;
    si->search_dist_a[t] = 0;
    si->bfs_stack[sp++] = t;
    for (int qh = 0; qh < sp && qh < si->n; ++qh) {
        int u = si->bfs_stack[qh];
        uint16_t nd = (uint16_t)(si->search_dist_a[u] + 1);
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (v < 0 || v >= si->n || si->search_mark_a[v] == ga)
                continue;
            si->search_mark_a[v] = ga;
            si->search_dist_a[v] = nd;
            if (sp < si->n)
                si->bfs_stack[sp++] = v;
        }
    }
    sp = 0;
    si->search_mark_b[f] = gb;
    si->search_dist_b[f] = 0;
    si->bfs_stack[sp++] = f;
    int best = -1, best_score = 0;
    for (int qh = 0; qh < sp && qh < si->n; ++qh) {
        int u = si->bfs_stack[qh];
        if (u != b && u != t && u != f
            && !si->ret_only[u] && !si->guard_trap[u] && !si->loop_header[u]
            && si->search_mark_a[u] == ga) {
            int score = (int)si->search_dist_a[u] + (int)si->search_dist_b[u];
            if (best < 0 || score < best_score || (score == best_score && u < best)) {
                best = u;
                best_score = score;
            }
        }
        uint16_t nd = (uint16_t)(si->search_dist_b[u] + 1);
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (v < 0 || v >= si->n || si->search_mark_b[v] == gb)
                continue;
            si->search_mark_b[v] = gb;
            si->search_dist_b[v] = nd;
            if (sp < si->n)
                si->bfs_stack[sp++] = v;
        }
    }
    if (best >= 0 && dec_struct_can_reach(si, best, b, NULL, -1))
        return -1;
    return best;
}

/* Select the region merge for a conditional branch. Postdominators handle
   ordinary diamonds; inside a loop, a continuation/latch block reachable
   from the opposite arm is also a valid merge and avoids emitting a shared
   loop suffix inside the first arm followed by a goto from the second. When
   early returns make postdominators unavailable, a shared successor chain
   from either arm coalesces the common exit. */
static int dec_struct_branch_merge(StructInfo *si, int b, int t, int f,
                                   int stop, int loop_hdr,
                                   const uint64_t *loop_set)
{
    int merge = si->ipdom[b];
    if (merge == b)
        merge = -1;
    if (loop_hdr >= 0 && loop_set) {
        int merge_ok = merge >= 0 && merge != loop_hdr
                    && si_bit(loop_set, merge);
        if (!merge_ok) {
            int t_in = t >= 0 && si_bit(loop_set, t);
            int f_in = f >= 0 && si_bit(loop_set, f);
            if (t_in && t != loop_hdr && f_in && f >= 0
                && dec_struct_is_latch(si, t, loop_hdr)
                && dec_struct_can_reach(si, f, t, loop_set, loop_hdr)) {
                merge = t;
            } else if (f_in && f != loop_hdr && t_in && t >= 0
                       && dec_struct_is_latch(si, f, loop_hdr)
                       && dec_struct_can_reach(si, t, f, loop_set, loop_hdr)) {
                merge = f;
            }
        }
    }
    if (merge < 0 && t >= 0 && f >= 0) {
        int cand = dec_struct_merge_from_arm(si, b, t, f, stop,
                                             loop_set, loop_hdr);
        if (cand < 0)
            cand = dec_struct_merge_from_arm(si, b, f, t, stop,
                                             loop_set, loop_hdr);
        if (cand < 0)
            cand = dec_struct_common_successor(si, b, t, f, loop_hdr);
        if (cand >= 0)
            merge = cand;
    }
    return merge;
}

static int dec_find_do_latch(const StructInfo *si, int h, const uint64_t *set,
                             int *exit_out)
{
    int latch = -1, latch_exit = -1;
    for (int x = 0; x < si->n; ++x) {
        if (!si_bit(set, x))
            continue;
        if (!dec_block_is_conditional(si, x))
            continue;
        int t = si->cond_true[x], f = si->cond_false[x];
        if (t < 0 || f < 0)
            return -1;
        int tin = si_bit(set, t), fin = si_bit(set, f);
        if (t == h || f == h) {
            int other = (t == h) ? f : t;
            if (si_bit(set, other))
                return -1;
            if (latch >= 0)
                return -1;
            latch = x;
            latch_exit = other;
            continue;
        }
        if (!tin && !si->ret_only[t])
            return -1;
        if (!fin && !si->ret_only[f])
            return -1;
    }
    if (latch < 0 || latch_exit < 0)
        return -1;
    for (int x = 0; x < si->n; ++x) {
        if (!si_bit(set, x) || x == latch)
            continue;
        for (int e = si->adj_start[x]; e < si->adj_start[x + 1]; ++e) {
            if (si->adj_items[e] == h)
                return -1;
        }
    }
    *exit_out = latch_exit;
    return latch;
}

static int dec_struct_emit_loop(StructInfo *si, int h)
{
    const CFG *cfg = si->cfg;
    uint64_t *set = calloc((size_t)si->words, sizeof *set);
    if (!set)
        return -1;
    if (!dec_collect_loop(si, h, set)) {
        free(set);
        return -1;
    }
    int after = dec_loop_after_block(si, h, set);
    uint64_t hva = cfg->blocks[h].start;
    int *old_lipdom = si->lipdom;
    int old_lipdom_hdr = si->lipdom_hdr;
    si->lipdom = dec_compute_loop_ipdom(si, h, set);
    si->lipdom_hdr = si->lipdom ? h : -1;
    /* Recognize a pure condition header as a while loop. */
    size_t snap = s_nlines;
    DecBlockRender br;
    memset(&br, 0, sizeof br);
    br.switch_jt = -1;
    dec_render_block(cfg, &cfg->blocks[h], &br, si->dcx);
    int header_lines = (int)(s_nlines - snap);
    if (br.has_cond && !br.has_switch && header_lines == 0) {
        int t = si->cond_true[h], f = si->cond_false[h];
        int tin = t >= 0 && si_bit(set, t);
        int fin = f >= 0 && si_bit(set, f);
        int in = -1, out = -1;
        if (tin && !fin) { in = t; out = f; }
        else if (fin && !tin) { in = f; out = t; }
        if (in >= 0 && in != h && out >= 0) {
            int out_res = dec_resolve_trampoline(si, out, set);
            if (out_res >= 0 && out_res != out) {
                if (after < 0 || out_res == after)
                    dec_mark_trampolines(si, out, out_res);
            }
            const Buf *cond = (t == in) ? &br.cond : &br.cond_neg;
            si->visited[h] = 1;
            dec_push_label_line(hva);
            Buf line = {0};
            buf_lit(&line, "while (");
            buf_put(&line, cond->data, cond->len);
            buf_lit(&line, ") {");
            sline_push(hva, (const char *)line.data, line.len, 0, 0);
            free(line.data);
            s_indent++;
            dec_struct_build(si, in, -1, h, after, set, 0);
            if (s_nlines > 0 && s_lines[s_nlines - 1].indent == (uint16_t)s_indent
                && !strcmp(s_lines[s_nlines - 1].text, "continue;")) {
                free(s_lines[s_nlines - 1].text);
                s_nlines--;
            }
            s_indent--;
            dec_push_brace_line(hva, "}");
            free(br.cond.data); free(br.cond_neg.data);
            free(set);
            free(si->lipdom);
            si->lipdom = old_lipdom;
            si->lipdom_hdr = old_lipdom_hdr;
            return after;
        }
    }
    for (size_t i = snap; i < s_nlines; ++i)
        free(s_lines[i].text);
    s_nlines = snap;
    free(br.cond.data); free(br.cond_neg.data);
    /* Recognize a single-latch loop as do/while. */
    int latch_exit = -1;
    int latch = dec_find_do_latch(si, h, set, &latch_exit);
    if (latch >= 0 && latch_exit >= 0) {
        if (latch == h) {
            size_t dsnap = s_nlines;
            si->visited[h] = 1;
            dec_push_label_line(hva);
            dec_push_brace_line(hva, "do {");
            s_indent++;
            DecBlockRender dbr;
            memset(&dbr, 0, sizeof dbr);
            dbr.switch_jt = -1;
            dec_render_block(cfg, &cfg->blocks[h], &dbr, si->dcx);
            if (dbr.has_cond && !dbr.has_switch) {
                const Buf *cc = (si->cond_true[h] == h) ? &dbr.cond : &dbr.cond_neg;
                s_indent--;
                Buf line = {0};
                buf_lit(&line, "} while (");
                buf_put(&line, cc->data, cc->len);
                buf_lit(&line, ");");
                sline_push(dbr.branch_va ? dbr.branch_va : hva,
                           (const char *)line.data, line.len, 0, 0);
                free(line.data);
                free(dbr.cond.data); free(dbr.cond_neg.data);
                free(set);
                free(si->lipdom);
                si->lipdom = old_lipdom;
                si->lipdom_hdr = old_lipdom_hdr;
                return latch_exit;
            }
            free(dbr.cond.data); free(dbr.cond_neg.data);
            s_indent--;
            for (size_t i = dsnap; i < s_nlines; ++i)
                free(s_lines[i].text);
            s_nlines = dsnap;
            si->visited[h] = 0;
        } else {
            size_t dsnap = s_nlines;
            dec_push_brace_line(hva, "do {");
            s_indent++;
            int save_latch = si->loop_latch;
            si->loop_latch = latch;
            dec_struct_build(si, h, latch, h, latch_exit, set, 1);
            si->loop_latch = save_latch;
            if (s_nlines > 0 && s_lines[s_nlines - 1].indent == (uint16_t)s_indent
                && !strcmp(s_lines[s_nlines - 1].text, "continue;")) {
                free(s_lines[s_nlines - 1].text);
                s_nlines--;
            }
            if (!si->visited[latch]) {
                si->visited[latch] = 1;
                uint64_t lva = cfg->blocks[latch].start;
                dec_push_label_line(lva);
                DecBlockRender lbr;
                memset(&lbr, 0, sizeof lbr);
                lbr.switch_jt = -1;
                dec_render_block(cfg, &cfg->blocks[latch], &lbr, si->dcx);
                if (lbr.has_cond && !lbr.has_switch) {
                    const Buf *cc = (si->cond_true[latch] == h)
                                  ? &lbr.cond : &lbr.cond_neg;
                    s_indent--;
                    Buf line = {0};
                    buf_lit(&line, "} while (");
                    buf_put(&line, cc->data, cc->len);
                    buf_lit(&line, ");");
                    sline_push(lbr.branch_va ? lbr.branch_va : lva,
                               (const char *)line.data, line.len, 0, 0);
                    free(line.data);
                    free(lbr.cond.data); free(lbr.cond_neg.data);
                    free(set);
                    free(si->lipdom);
                    si->lipdom = old_lipdom;
                    si->lipdom_hdr = old_lipdom_hdr;
                    return latch_exit;
                }
                free(lbr.cond.data); free(lbr.cond_neg.data);
            }
            s_indent--;
            (void)dsnap;
        }
    }
    /* Fallback: while (1) { ... } with explicit exits. */
    dec_push_brace_line(hva, "while (1) {");
    s_indent++;
    dec_struct_build(si, h, -1, h, after, set, 1);
    if (s_nlines > 0 && s_lines[s_nlines - 1].indent == (uint16_t)s_indent
        && !strcmp(s_lines[s_nlines - 1].text, "continue;")) {
        free(s_lines[s_nlines - 1].text);
        s_nlines--;
    }
    s_indent--;
    dec_push_brace_line(hva, "}");
    free(set);
    free(si->lipdom);
    si->lipdom = old_lipdom;
    si->lipdom_hdr = old_lipdom_hdr;
    return after;
}

static int dec_struct_build(StructInfo *si, int start, int stop, int loop_hdr,
                            int loop_after, const uint64_t *loop_set, int at_header)
{
    const CFG *cfg = si->cfg;
    int b = start;
    while (b >= 0) {
        if (si->guard_trap[b])
            return 0;
        if (loop_hdr >= 0 && si->loop_latch == b && b != loop_hdr) {
            sline_push(cfg->blocks[b].start, "continue;", 9, 0, 0);
            return 0;
        }
        if (stop >= 0 && b == stop)
            return 0;
        if (loop_hdr >= 0 && b == loop_hdr && !at_header) {
            sline_push(cfg->blocks[b].start, "continue;", 9, 0, 0);
            return 0;
        }
        if (loop_hdr >= 0 && !si_bit(loop_set, b)) {
            uint64_t va = cfg->blocks[b].start;
            if (b == loop_after)
                sline_push(va, "break;", 6, 0, 0);
            else
                dec_push_goto_line(va, va);
            return 0;
        }
        if (si->visited[b]) {
            uint64_t va = cfg->blocks[b].start;
            if (loop_hdr >= 0 && b == loop_hdr)
                sline_push(va, "continue;", 9, 0, 0);
            else
                dec_push_goto_line(va, va);
            return 0;
        }
        if (si->loop_header[b] && b != loop_hdr) {
            int after = dec_struct_emit_loop(si, b);
            b = after;
            at_header = 0;
            continue;
        }
        at_header = 0;
        si->visited[b] = 1;
        const RBlock *block = &cfg->blocks[b];
        dec_push_label_line(block->start);
        DecBlockRender br;
        dec_render_block(cfg, block, &br, si->dcx);
        if (br.has_switch) {
            int next = dec_struct_emit_switch(si, b, &br, stop, loop_hdr,
                                              loop_after, loop_set);
            free(br.cond.data); free(br.cond_neg.data);
            b = next;
            continue;
        }
        if (br.has_cond) {
            int t = si->cond_true[b];
            int f = si->cond_false[b];
            uint64_t bva = br.branch_va ? br.branch_va : block->start;
            int t_ret = t >= 0 && si->ret_only[t] && !si->ret_shared[t];
            int f_ret = f >= 0 && si->ret_only[f] && !si->ret_shared[f];
            if (G.arch == REX_ARCH_X86_64 && br.branch_direct && (t_ret || f_ret)) {
                Buf ret = {0}, ret2 = {0}, line = {0};
                dec_branch_return_line(si->dcx, b, t_ret ? t : f, &ret);
                const Buf *cond = t_ret ? &br.cond : &br.cond_neg;
                buf_lit(&line, "if (");
                buf_put(&line, cond->data, cond->len);
                buf_lit(&line, ") {");
                sline_push(bva, (const char *)line.data, line.len, 0, 0);
                s_indent++;
                sline_push_ex(bva, (const char *)ret.data, ret.len, 0, 0, 1);
                s_indent--;
                if (t_ret && f_ret) {
                    dec_branch_return_line(si->dcx, b, f, &ret2);
                    dec_push_brace_line(bva, "} else {");
                    s_indent++;
                    sline_push_ex(bva, (const char *)ret2.data, ret2.len, 0, 0, 1);
                    s_indent--;
                    dec_push_brace_line(bva, "}");
                    free(line.data); free(ret.data); free(ret2.data);
                    free(br.cond.data); free(br.cond_neg.data);
                    return 0;
                }
                dec_push_brace_line(bva, "}");
                free(line.data);
                free(ret.data);
                free(ret2.data);
                free(br.cond.data); free(br.cond_neg.data);
                b = t_ret ? f : t;
                continue;
            }
            int t_out = (loop_hdr >= 0) ? (t < 0 || !si_bit(loop_set, t)) : (t < 0);
            int f_out = (loop_hdr >= 0) ? (f < 0 || !si_bit(loop_set, f)) : (f < 0);
            if (loop_hdr >= 0 && (t_out || f_out)) {
                int kt = 4, kf = 4;
                uint64_t tt = 0, tf = 0;
                if (t >= 0) {
                    if (!si_bit(loop_set, t)) {
                        int rt = dec_resolve_trampoline(si, t, loop_set);
                        if (rt == loop_after) kt = 0;
                        else { kt = 2; tt = cfg->blocks[rt].start; }
                        dec_mark_trampolines(si, t, rt);
                    } else if (t == loop_hdr) {
                        kt = 1;
                    }
                } else if (br.branch_direct) {
                    kt = 3; tt = br.branch_target_va;
                }
                if (f >= 0) {
                    if (!si_bit(loop_set, f)) {
                        int rf = dec_resolve_trampoline(si, f, loop_set);
                        if (rf == loop_after) kf = 0;
                        else { kf = 2; tf = cfg->blocks[rf].start; }
                        dec_mark_trampolines(si, f, rf);
                    } else if (f == loop_hdr) {
                        kf = 1;
                    }
                }
                if (t_out && !f_out) {
                    if (kt != 4) dec_push_if_action(bva, &br.cond, 0, kt, tt);
                    int next = f;
                    free(br.cond.data); free(br.cond_neg.data);
                    b = next;
                    continue;
                }
                if (f_out && !t_out) {
                    if (kf != 4) dec_push_if_action(bva, &br.cond_neg, 0, kf, tf);
                    int next = t;
                    free(br.cond.data); free(br.cond_neg.data);
                    b = next;
                    continue;
                }
                if (kt == kf && ((kt == 0) || (kt == 1) || (kt == 2 && tt == tf)
                                 || (kt == 3 && tt == tf))) {
                    if (kt != 4) dec_push_action(bva, kt, tt);
                } else if (kt != 4 && kf != 4) {
                    Buf condline = {0};
                    buf_lit(&condline, "if (");
                    buf_put(&condline, br.cond.data, br.cond.len);
                    buf_lit(&condline, ") {");
                    sline_push(bva, (const char *)condline.data, condline.len, 0, 0);
                    free(condline.data);
                    s_indent++;
                    dec_push_action(bva, kt, tt);
                    s_indent--;
                    dec_push_brace_line(bva, "} else {");
                    s_indent++;
                    dec_push_action(bva, kf, tf);
                    s_indent--;
                    dec_push_brace_line(bva, "}");
                }
                free(br.cond.data); free(br.cond_neg.data);
                return 0;
            }
            if (t < 0) {
                if (br.branch_direct)
                    dec_push_if_action(bva, &br.cond, 0, 3, br.branch_target_va);
                int next = f;
                free(br.cond.data); free(br.cond_neg.data);
                b = next;
                continue;
            }
            if (f < 0) {
                int next = t;
                free(br.cond.data); free(br.cond_neg.data);
                b = next;
                continue;
            }
            int merge = si->ipdom[b];
            if (loop_hdr >= 0 && si->lipdom && si->lipdom_hdr == loop_hdr) {
                int lm = si->lipdom[b];
                if (lm >= 0)
                    merge = lm;
            }
            if (merge == b)
                merge = -1;
            const DecJoin *branch_join = NULL;
            if (si->dcx) {
                for (uint16_t j = 0; j < si->dcx->njoins; ++j) {
                    const DecJoin *cj = &si->dcx->joins[j];
                    if (cj->block == merge && cj->branch_pred < 2
                        && cj->pred[cj->branch_pred] == b) {
                        branch_join = cj;
                        break;
                    }
                }
            }
            if (branch_join && merge == f) {
                dec_push_if_open(bva, &br.cond);
                s_indent++;
                dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "} else {");
                s_indent++;
                dec_push_join_assign(si->dcx, bva, branch_join,
                                     branch_join->branch_pred);
                s_indent--;
                dec_push_brace_line(bva, "}");
                free(br.cond.data); free(br.cond_neg.data);
                b = merge;
                continue;
            }
            if (branch_join && merge == t) {
                dec_push_if_open(bva, &br.cond_neg);
                s_indent++;
                dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "} else {");
                s_indent++;
                dec_push_join_assign(si->dcx, bva, branch_join,
                                     branch_join->branch_pred);
                s_indent--;
                dec_push_brace_line(bva, "}");
                free(br.cond.data); free(br.cond_neg.data);
                b = merge;
                continue;
            }
            b = dec_emit_branch_merge(si, b, t, f, merge, &br, bva,
                                      loop_hdr, loop_after, loop_set);
            free(br.cond.data); free(br.cond_neg.data);
            if (b < 0)
                return 0;
            if (merge < 0)
                return 0;
            continue;
        }
        free(br.cond.data); free(br.cond_neg.data);
        int j = si->jump_to[b];
        if (j >= 0) {
            uint64_t jva = block->end;
            if (loop_hdr >= 0) {
                if (j == loop_hdr) {
                    sline_push(jva, "continue;", 9, 0, 0);
                    return 0;
                }
                if (!si_bit(loop_set, j)) {
                    if (j == loop_after)
                        sline_push(jva, "break;", 6, 0, 0);
                    else
                        dec_push_goto_line(jva, cfg->blocks[j].start);
                    return 0;
                }
            }
            if (stop >= 0 && j == stop)
                return 0;
            if (si->visited[j]) {
                dec_push_goto_line(jva, cfg->blocks[j].start);
                return 0;
            }
            b = j;
            continue;
        }
        int f = si->fall_to[b];
        if (f >= 0) {
            b = f;
            continue;
        }
        return 0;
    }
    return 0;
}

static int dec_line_compare_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void dec_block_hint(const CFG *cfg, uint64_t va, Buf *out)
{
    int bi = dec_block_index(cfg, va);
    if (bi < 0 || !cfg_ensure_handle())
        return;
    const RBlock *b = &cfg->blocks[bi];
    int got_any = 0;
    char first_raw[128];
    first_raw[0] = 0;
    for (uint32_t ii = 0; ii < b->insn_count && out->len < 80; ++ii) {
        const RInsn *ri = &cfg->insns[b->first_insn + ii];
        if (!strcmp(ri->mnemonic, "nop") || !strcmp(ri->mnemonic, "endbr64"))
            continue;
        if (!first_raw[0]) {
            snprintf(first_raw, sizeof first_raw, "%s%s%s", ri->mnemonic,
                     ri->operands[0] ? " " : "", ri->operands);
        }
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        if (insn_is_call(ci)) {
            if (out->len) buf_lit(out, "; ");
            buf_lit(out, "call ");
            int direct = 0;
            if (ci->detail && ci->detail->x86.op_count >= 1) {
                const cs_x86_op *op = &ci->detail->x86.operands[0];
                if (op->type == X86_OP_IMM) {
                    uint64_t tgt = (uint64_t)op->imm;
                    const uint8_t *nm = NULL;
                    size_t nl = 0;
                    if (find_name_for_target(tgt, &nm, &nl) && nl) {
                        dec_emit_ident_name(out, nm, nl);
                    } else {
                        dec_put_name(out, tgt);
                    }
                    direct = 1;
                } else if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP) {
                    uint64_t got = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
                    const GotRel *gr = got_lookup(got);
                    if (gr && gr->name) {
                        buf_put(out, gr->name, gr->name_len);
                        direct = 1;
                    }
                }
            }
            if (!direct) buf_lit(out, "*");
            buf_lit(out, "()");
            return;
        }
        if (!got_any && !strcmp(ri->mnemonic, "jmp")) continue;
        if (!got_any && ri->mnemonic[0] == 'j') continue;
        if (!got_any) {
            if (!strcmp(ri->mnemonic, "cmp") || !strcmp(ri->mnemonic, "test"))
                continue;
            buf_lit(out, ri->mnemonic);
            if (ri->operands[0]) {
                buf_ch(out, ' ');
                buf_lit(out, ri->operands);
            }
            got_any = 1;
        }
    }
    if (out->len == 0 && first_raw[0])
        buf_lit(out, first_raw);
}

static void sline_append_text(SDecLine *l, const char *suffix)
{
    size_t oldn = strlen(l->text);
    size_t add = strlen(suffix);
    char *next = realloc(l->text, oldn + add + 1);
    if (!next)
        return;
    memcpy(next + oldn, suffix, add + 1);
    l->text = next;
}

static void dec_annotate_gotos(const CFG *cfg)
{
    for (size_t i = 0; i < s_nlines; ++i) {
        SDecLine *l = &s_lines[i];
        if (!l->is_goto)
            continue;
        Buf hint = {0};
        dec_block_hint(cfg, l->target_va, &hint);
        if (hint.len) {
            buf_lit(&hint, "");
            Buf line = {0};
            buf_lit(&line, " /* target: ");
            buf_put(&line, hint.data, hint.len);
            buf_lit(&line, " */");
            buf_ch(&line, 0);
            sline_append_text(l, (const char *)line.data);
            free(line.data);
        }
        free(hint.data);
    }
}

static int dec_is_type_prefix(const char *t);
static int dec_is_ident_char(unsigned char c);

static void dec_collapse_single_line_ifs(void)
{
    if (!s_lines || s_nlines < 3)
        return;
    size_t w = 0;
    for (size_t i = 0; i < s_nlines; ) {
        if (i + 2 < s_nlines) {
            SDecLine *a = &s_lines[i];
            SDecLine *b = &s_lines[i + 1];
            SDecLine *c = &s_lines[i + 2];
            size_t alen = strlen(a->text);
            if (!a->is_label && !b->is_label && !c->is_label
                && !strcmp(c->text, "}")
                && a->text[0] == 'i' && a->text[1] == 'f' && a->text[2] == ' '
                && alen >= 2 && a->text[alen - 2] == ' ' && a->text[alen - 1] == '{'
                && b->indent == a->indent + 1 && c->indent == a->indent
                && !strchr(b->text, '{') && !strchr(b->text, '}')
                && !dec_is_type_prefix(b->text)) {
                size_t blen = strlen(b->text);
                char *joined = malloc(alen + blen + 3);
                if (joined) {
                    memcpy(joined, a->text, alen - 2);
                    joined[alen - 2] = ' ';
                    memcpy(joined + alen - 1, b->text, blen + 1);
                    free(a->text);
                    a->text = joined;
                    if (b->is_goto) {
                        a->target_va = b->target_va;
                        a->is_goto = 1;
                    }
                    a->synthetic |= b->synthetic;
                    free(b->text);
                    free(c->text);
                    s_lines[w++] = *a;
                    i += 3;
                    continue;
                }
            }
        }
        s_lines[w++] = s_lines[i++];
    }
    s_nlines = w;
}

static char *dec_invert_if_line(const char *text)
{
    size_t len = strlen(text);
    if (len < 8 || strncmp(text, "if (", 4) != 0
        || strcmp(text + len - 3, ") {") != 0)
        return NULL;
    size_t clen = len - 7;
    Buf b = {0};
    buf_lit(&b, "if (!(");
    buf_put(&b, text + 4, clen);
    buf_lit(&b, ")) {");
    buf_ch(&b, 0);
    if (b.failed) {
        free(b.data);
        return NULL;
    }
    return (char *)b.data;
}

/* Collapse empty if/else arms produced by no-op blocks. */
static void dec_collapse_empty_ifs(void)
{
    if (!s_lines || s_nlines < 2)
        return;
    for (int pass = 0; pass < 3; ++pass) {
        int changed = 0;
        size_t i = 0;
        while (i + 1 < s_nlines) {
            SDecLine *l = &s_lines[i];
            if (!l->is_label && l->text
                && strncmp(l->text, "if (", 4) == 0) {
                size_t len = strlen(l->text);
                if (len >= 8 && !strcmp(l->text + len - 3, ") {")
                    && s_lines[i + 1].indent == l->indent
                    && s_lines[i + 1].text
                    && !strcmp(s_lines[i + 1].text, "} else {")) {
                    size_t j = i + 2;
                    while (j < s_nlines
                           && !(s_lines[j].indent == l->indent
                                && s_lines[j].text
                                && !strcmp(s_lines[j].text, "}")))
                        j++;
                    if (j < s_nlines && dec_lines_have_code(i + 2, j)) {
                        char *nt = dec_invert_if_line(l->text);
                        if (nt) {
                            free(l->text);
                            l->text = nt;
                            free(s_lines[i + 1].text);
                            memmove(&s_lines[i + 1], &s_lines[i + 2],
                                    (s_nlines - i - 2) * sizeof(SDecLine));
                            s_nlines--;
                            changed = 1;
                            i++;
                            continue;
                        }
                    }
                }
            }
            l = &s_lines[i];
            if (!l->is_label && l->text && l->text[0] == '}'
                && strstr(l->text, "else")
                && s_lines[i + 1].indent == l->indent
                && s_lines[i + 1].text
                && !strcmp(s_lines[i + 1].text, "}")) {
                char *nt = malloc(2);
                if (nt) {
                    nt[0] = '}'; nt[1] = 0;
                    free(l->text);
                    l->text = nt;
                    free(s_lines[i + 1].text);
                    memmove(&s_lines[i + 1], &s_lines[i + 2],
                            (s_nlines - i - 2) * sizeof(SDecLine));
                    s_nlines--;
                    changed = 1;
                    i++;
                    continue;
                }
            }
            i++;
        }
        if (!changed)
            break;
    }
}


static char *dec_invert_if_header(const char *text)
{
    const char *prefix = "";
    size_t plen = 0;
    if (strncmp(text, "if (", 4) == 0) {
        prefix = "";
        plen = 0;
    } else if (strncmp(text, "} else if (", 11) == 0) {
        prefix = "} else ";
        plen = 7;
    } else {
        return NULL;
    }
    const char *head = text + plen;
    size_t len = strlen(head);
    if (len < 8 || strncmp(head, "if (", 4) != 0
        || strcmp(head + len - 3, ") {") != 0)
        return NULL;
    size_t clen = len - 7;
    Buf b = {0};
    buf_lit(&b, prefix);
    buf_lit(&b, "if (!(");
    buf_put(&b, head + 4, clen);
    buf_lit(&b, ")) {");
    buf_ch(&b, 0);
    if (b.failed) {
        free(b.data);
        return NULL;
    }
    return (char *)b.data;
}

static int dec_line_brace_delta(const char *t);

/* Flatten nested if-chains by swapping the then/else arms when the then arm
   is itself a single nested if statement. */
static void dec_format_else_if(void)
{
    if (!s_lines || s_nlines < 6)
        return;
    long budget = 400000;
    for (int pass = 0; pass < 6; ++pass) {
        int changed = 0;
        size_t i = 0;
        while (i + 5 < s_nlines && budget > 0) {
            SDecLine *hdr = &s_lines[i];
            if (hdr->is_label || !hdr->text
                || (strncmp(hdr->text, "if (", 4) != 0
                    && strncmp(hdr->text, "} else if (", 11) != 0)) {
                i++;
                continue;
            }
            size_t hlen = strlen(hdr->text);
            if (hlen < 8 || strcmp(hdr->text + hlen - 3, ") {") != 0) {
                i++;
                continue;
            }
            SDecLine *inner = &s_lines[i + 1];
            if (inner->is_label || !inner->text
                || inner->indent != hdr->indent + 1
                || strncmp(inner->text, "if (", 4) != 0) {
                i++;
                continue;
            }
            size_t ilen = strlen(inner->text);
            if (ilen < 8 || strcmp(inner->text + ilen - 3, ") {") != 0) {
                i++;
                continue;
            }
            int I = (int)hdr->indent;
            size_t j = i + 2;
            while (j < s_nlines) {
                if (--budget <= 0)
                    return;
                SDecLine *l = &s_lines[j];
                if (l->indent == (uint16_t)I && l->text
                    && strcmp(l->text, "} else {") == 0)
                    break;
                if (l->is_goto)
                    break;
                j++;
            }
            if (j + 2 >= s_nlines || j <= i + 2) {
                i++;
                continue;
            }
            if (s_lines[j].indent != (uint16_t)I
                || !s_lines[j].text
                || strcmp(s_lines[j].text, "} else {") != 0) {
                i++;
                continue;
            }
            SDecLine *nested_close = &s_lines[j - 1];
            if (nested_close->indent != (uint16_t)(I + 1)
                || !nested_close->text
                || strcmp(nested_close->text, "}") != 0) {
                i++;
                continue;
            }
            int depth = dec_line_brace_delta(inner->text);
            int span_ok = depth > 0;
            for (size_t q = i + 2; q < j && span_ok; ++q) {
                depth += dec_line_brace_delta(s_lines[q].text);
                if (q + 1 < j) {
                    if (depth <= 0)
                        span_ok = 0;
                } else if (depth != 0) {
                    span_ok = 0;
                }
            }
            if (!span_ok) {
                i++;
                continue;
            }
            size_t k = j + 1;
            while (k < s_nlines) {
                if (--budget <= 0)
                    return;
                SDecLine *l = &s_lines[k];
                if (l->indent == (uint16_t)I && l->text
                    && strcmp(l->text, "}") == 0)
                    break;
                if (l->is_goto || l->is_label)
                    break;
                k++;
            }
            if (k >= s_nlines || s_lines[k].indent != (uint16_t)I
                || !s_lines[k].text || strcmp(s_lines[k].text, "}") != 0) {
                i++;
                continue;
            }
            if (!dec_lines_have_code(j + 1, k)) {
                i++;
                continue;
            }
            int bad = 0;
            for (size_t q = i; q <= k; ++q) {
                if (s_lines[q].is_label || s_lines[q].is_goto) {
                    bad = 1;
                    break;
                }
            }
            if (bad) {
                i++;
                continue;
            }
            char *newhdr = dec_invert_if_header(hdr->text);
            if (!newhdr) {
                i++;
                continue;
            }
            Buf eb = {0};
            buf_lit(&eb, "} else ");
            buf_put(&eb, inner->text, ilen);
            buf_ch(&eb, 0);
            if (eb.failed) {
                free(eb.data);
                free(newhdr);
                i++;
                continue;
            }
            size_t ne = k - j - 1;
            size_t nn = j - i - 2;
            size_t total = ne + nn + 2;
            SDecLine *tmp = malloc(total * sizeof *tmp);
            if (!tmp) {
                free(eb.data);
                free(newhdr);
                return;
            }
            size_t w = 0;
            SDecLine hcopy = *hdr;
            free(hcopy.text);
            hcopy.text = newhdr;
            tmp[w++] = hcopy;
            for (size_t q = j + 1; q < k; ++q)
                tmp[w++] = s_lines[q];
            SDecLine ecopy = *inner;
            free(ecopy.text);
            ecopy.text = (char *)eb.data;
            ecopy.indent = (uint16_t)I;
            tmp[w++] = ecopy;
            for (size_t q = i + 2; q < j; ++q) {
                SDecLine c = s_lines[q];
                if (c.indent > 0)
                    c.indent--;
                tmp[w++] = c;
            }
            free(s_lines[j].text);
            free(s_lines[k].text);
            memcpy(&s_lines[i], tmp, w * sizeof *tmp);
            free(tmp);
            if (k - i + 1 > w) {
                memmove(&s_lines[i + w], &s_lines[k + 1],
                        (s_nlines - k - 1) * sizeof(SDecLine));
            }
            s_nlines = s_nlines - (k - i + 1) + w;
            changed = 1;
            i++;
        }
        if (!changed)
            break;
    }
}

typedef struct {
    uint64_t va;
    int line;
} DecLabelRef;

static int dec_label_ref_cmp(const void *a, const void *b)
{
    const DecLabelRef *x = a, *y = b;
    if (x->va < y->va) return -1;
    if (x->va > y->va) return 1;
    return 0;
}

/* Retarget gotos that land on an otherwise empty trampoline label. */
static void dec_collapse_goto_chains(void)
{
    if (!s_lines || s_nlines < 3)
        return;
    DecLabelRef *labels = malloc(s_nlines * sizeof *labels);
    if (!labels)
        return;
    size_t nl = 0;
    for (size_t i = 0; i < s_nlines; ++i)
        if (s_lines[i].is_label)
            labels[nl++] = (DecLabelRef){ .va = s_lines[i].target_va, .line = (int)i };
    if (nl == 0) {
        free(labels);
        return;
    }
    qsort(labels, nl, sizeof *labels, dec_label_ref_cmp);
    for (size_t i = 0; i < s_nlines; ++i) {
        SDecLine *g = &s_lines[i];
        if (!g->is_goto || !g->text || strncmp(g->text, "goto ", 5) != 0)
            continue;
        uint64_t target = g->target_va;
        for (int hop = 0; hop < 8; ++hop) {
            size_t lo = 0, hi = nl;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (labels[mid].va < target) lo = mid + 1;
                else hi = mid;
            }
            if (lo >= nl || labels[lo].va != target)
                break;
            int li = labels[lo].line;
            if (li + 1 >= (int)s_nlines)
                break;
            SDecLine *next = &s_lines[li + 1];
            if (next->is_label || !next->is_goto || !next->text
                || next->indent != s_lines[li].indent
                || next->target_va == target)
                break;
            target = next->target_va;
        }
        if (target == g->target_va)
            continue;
        Buf b = {0};
        buf_lit(&b, "goto ");
        dec_label(&b, target);
        b.data[b.len - 1] = ';';
        buf_ch(&b, 0);
        if (b.failed) {
            free(b.data);
            continue;
        }
        free(g->text);
        g->text = (char *)b.data;
        g->target_va = target;
        g->is_goto = 1;
    }
    free(labels);
}

static int dec_line_brace_delta(const char *t)
{
    int d = 0, in_str = 0, esc = 0;
    for (size_t i = 0; t && t[i]; ++i) {
        char c = t[i];
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == '"') { in_str = 1; continue; }
        if (c == '/' && (t[i + 1] == '*' || t[i + 1] == '/'))
            break;
        if (c == '{') d++;
        else if (c == '}') d--;
    }
    return d;
}

static int dec_find_matching_brace(int open_line, long *budget)
{
    const char *t = s_lines[open_line].text;
    int depth = t ? dec_line_brace_delta(t) : 0;
    if (depth <= 0)
        return -1;
    for (int j = open_line + 1; j < (int)s_nlines; ++j) {
        if (budget && --(*budget) <= 0)
            return -1;
        depth += dec_line_brace_delta(s_lines[j].text);
        if (depth <= 0)
            return j;
        if (depth < 0)
            return -1;
    }
    return -1;
}

/* Recognize simple counted loops with a single trailing update as for loops. */
static void dec_collapse_for_loops(void)
{
    if (!s_lines || s_nlines < 4)
        return;
    long budget = 200000;
    for (int pass = 0; pass < 4; ++pass) {
        int changed = 0;
        size_t i = 0;
        while (i + 3 < s_nlines && budget > 0) {
            SDecLine *wl = &s_lines[i];
            if (wl->is_label || !wl->text
                || strncmp(wl->text, "while (", 7) != 0) {
                i++;
                continue;
            }
            size_t wlen = strlen(wl->text);
            if (wlen < 10 || strcmp(wl->text + wlen - 3, ") {") != 0) {
                i++;
                continue;
            }
            if (i == 0) { i++; continue; }
            SDecLine *init = &s_lines[i - 1];
            if (init->is_label || !init->text || init->indent != wl->indent
                || init->text[0] == '{' || init->text[0] == '}') {
                i++;
                continue;
            }
            size_t ilen = strlen(init->text);
            if (ilen < 4 || init->text[ilen - 1] != ';'
                || dec_is_type_prefix(init->text) > 0
                || !strstr(init->text, " = ")) {
                i++;
                continue;
            }
            int close = dec_find_matching_brace((int)i, &budget);
            if (close < 0 || s_lines[close].indent != wl->indent
                || !s_lines[close].text || strcmp(s_lines[close].text, "}") != 0) {
                i++;
                continue;
            }
            int last = -1, has_cj = 0;
            for (int k = (int)i + 1; k < close; ++k) {
                if (--budget <= 0)
                    return;
                SDecLine *l = &s_lines[k];
                if (!l->text || l->is_label)
                    continue;
                if (l->indent == wl->indent + 1)
                    last = k;
                if (l->is_goto || !strcmp(l->text, "break;")
                    || !strcmp(l->text, "continue;")
                    || strstr(l->text, "goto ")) {
                    has_cj = 1;
                    break;
                }
            }
            if (has_cj || last < 0) { i++; continue; }
            SDecLine *inc = &s_lines[last];
            if (inc->indent != wl->indent + 1 || inc->is_label || !inc->text
                || inc->text[0] == '}' || dec_is_type_prefix(inc->text) > 0) {
                i++;
                continue;
            }
            size_t inclen = strlen(inc->text);
            if (inclen < 5 || inc->text[inclen - 1] != ';'
                || !strstr(inc->text, " = ")) {
                i++;
                continue;
            }
            char *eq = strstr(inc->text, " = ");
            size_t vlen = (size_t)(eq - inc->text);
            if (!vlen || vlen > 48) { i++; continue; }
            const char *cond = wl->text + 7;
            size_t clen = wlen - 10;
            if (!clen) { i++; continue; }
            int uses_var = 0;
            for (size_t p = 0; p + vlen <= clen; ++p) {
                if ((p == 0 || !dec_is_ident_char((unsigned char)cond[p - 1]))
                    && (p + vlen == clen
                        || !dec_is_ident_char((unsigned char)cond[p + vlen]))
                    && !strncmp(cond + p, inc->text, vlen)) {
                    uses_var = 1;
                    break;
                }
            }
            if (!uses_var) { i++; continue; }
            Buf nb = {0};
            buf_lit(&nb, "for (");
            buf_put(&nb, init->text, ilen - 1);
            buf_lit(&nb, "; ");
            buf_put(&nb, cond, clen);
            buf_lit(&nb, "; ");
            buf_put(&nb, inc->text, inclen - 1);
            buf_lit(&nb, ") {");
            buf_ch(&nb, 0);
            if (nb.failed) {
                free(nb.data);
                return;
            }
            free(init->text);
            init->text = (char *)nb.data;
            free(s_lines[last].text);
            memmove(&s_lines[last], &s_lines[last + 1],
                    (s_nlines - (size_t)last - 1) * sizeof(SDecLine));
            s_nlines--;
            free(s_lines[i].text);
            memmove(&s_lines[i], &s_lines[i + 1],
                    (s_nlines - i - 1) * sizeof(SDecLine));
            s_nlines--;
            changed = 1;
            i++;
        }
        if (!changed)
            break;
    }
}

static void dec_prune_lines(void)
{
    if (!s_lines || s_nlines == 0)
        return;
    uint8_t *dead = calloc(s_nlines, 1);
    if (!dead)
        return;
    for (size_t i = 0; i + 1 < s_nlines; ++i) {
        if (!s_lines[i].is_goto || strncmp(s_lines[i].text, "goto ", 5))
            continue;
        if (s_lines[i + 1].is_label
            && s_lines[i + 1].indent == s_lines[i].indent
            && s_lines[i + 1].target_va == s_lines[i].target_va)
            dead[i] = 1;
    }
    uint64_t *refs = malloc(s_nlines * sizeof *refs);
    size_t nr = 0;
    if (!refs) { free(dead); return; }
    for (size_t i = 0; i < s_nlines; ++i) {
        if (dead[i] || !s_lines[i].is_goto)
            continue;
        refs[nr++] = s_lines[i].target_va;
    }
    if (nr > 1)
        qsort(refs, nr, sizeof *refs, dec_line_compare_u64);
    size_t w = 0;
    for (size_t i = 0; i < s_nlines; ++i) {
        if (dead[i]) {
            free(s_lines[i].text);
            continue;
        }
        if (s_lines[i].is_label) {
            size_t lo = 0, hi = nr;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (refs[mid] < s_lines[i].target_va) lo = mid + 1;
                else hi = mid;
            }
            if (lo >= nr || refs[lo] != s_lines[i].target_va) {
                free(s_lines[i].text);
                continue;
            }
        }
        s_lines[w++] = s_lines[i];
    }
    s_nlines = w;
    free(refs);
    free(dead);
}

static void dec_emit_eh_annotations(const CFG *cfg)
{
    if (!cfg || !cfg->neh_edges)
        return;
    size_t n = cfg->neh_edges < 64 ? cfg->neh_edges : 64;
    for (size_t i = 0; i < n; ++i) {
        const REhEdge *ee = &cfg->eh_edges[i];
        Buf b = {0};
        buf_lit(&b, "/* eh_call_site ");
        buf_hex(&b, ee->call_site);
        buf_lit(&b, " -> ");
        buf_hex(&b, ee->landing_pad);
        buf_lit(&b, ": ");
        const char *role = ee->cleanup ? "eh_cleanup" : "eh_landing_pad";
        buf_lit(&b, role);
        if (ee->action) {
            buf_lit(&b, " action=");
            buf_dec(&b, ee->action);
        }
        if (ee->type_index) {
            buf_lit(&b, " type=");
            buf_i64(&b, ee->type_index);
        }
        buf_lit(&b, " */");
        sline_push_ex(ee->call_site, (const char *)b.data, b.len, 0, 0, 1);
        free(b.data);
    }
    if (cfg->neh_edges > n) {
        Buf b = {0};
        buf_lit(&b, "/* eh_call_site truncated: ");
        buf_dec(&b, (uint64_t)cfg->neh_edges - n);
        buf_lit(&b, " additional edges */");
        sline_push_ex(0, (const char *)b.data, b.len, 0, 0, 1);
        free(b.data);
    }
}

static int dec_is_type_prefix(const char *t)
{
    static const char *const prefs[] = {
        "u8 ", "u16 ", "u32 ", "u64 ", "i8 ", "i16 ", "i32 ", "i64 ",
        "void* ", "unsigned long long ", "unsigned int ", "int ", "long ",
        "BOOL ", "UINT ", "DWORD ", "LONG ", "ULONG ", "LONG_PTR ",
        "ULONG_PTR ", "SIZE_T ", "LRESULT ", "WPARAM ", "LPARAM ", "ATOM ",
        "COLORREF ", "HRESULT ", "WORD ", "BYTE ", "HWND ", "HDC ", "HMENU ",
        "HINSTANCE ", "HMODULE ", "HANDLE ", "HICON ", "HCURSOR ", "HBRUSH ",
        "HFONT ", "HGDIOBJ ", "HKEY ", "HMONITOR ", "HBITMAP ", "HPEN ",
        "LPVOID ", "LPCWSTR ", "LPWSTR ", "LPCSTR ", "LPSTR ", "RECT* ",
        "PAINTSTRUCT* ", "MSG* ", "WNDCLASSEXW* ", "POINT* ", "DWORD* ",
        "int* ", "WNDPROC ", "FARPROC ", "RECT ", "PAINTSTRUCT ", "POINT ",
        "MSG ", "WNDCLASSEXW "
    };
    for (size_t i = 0; i < sizeof prefs / sizeof prefs[0]; ++i) {
        size_t n = strlen(prefs[i]);
        if (!strncmp(t, prefs[i], n))
            return (int)n;
    }
    return 0;
}

/* Hoist materialized call temporaries to function scope and prepend local
   declarations. C99 scoping would otherwise hide loop/branch temporaries
   that feed values after the block; the original compiler kept them in
   function-scope locals/registers. */
static int dec_append_decl(char ***arr, size_t *n, size_t *cap, char *decl)
{
    if (!decl)
        return 0;
    if (*n == *cap) {
        size_t nc = *cap ? *cap * 2 : 32;
        char **next = realloc(*arr, nc * sizeof *next);
        if (!next) {
            free(decl);
            return 0;
        }
        *arr = next;
        *cap = nc;
    }
    (*arr)[(*n)++] = decl;
    return 1;
}

typedef struct {
    const char *name;
    uint8_t canon;
} DecRegAlias;

static const DecRegAlias dec_reg_aliases[] = {
    {"rax",0},{"eax",0},{"ax",0},{"al",0},{"ah",0},
    {"rbx",1},{"ebx",1},{"bx",1},{"bl",1},{"bh",1},
    {"rcx",2},{"ecx",2},{"cx",2},{"cl",2},{"ch",2},
    {"rdx",3},{"edx",3},{"dx",3},{"dl",3},{"dh",3},
    {"rsi",4},{"esi",4},{"si",4},{"sil",4},
    {"rdi",5},{"edi",5},{"di",5},{"dil",5},
    {"rbp",6},{"ebp",6},{"bp",6},{"bpl",6},
    {"rsp",7},{"esp",7},{"sp",7},{"spl",7},
    {"r8",8},{"r8d",8},{"r8w",8},{"r8b",8},
    {"r9",9},{"r9d",9},{"r9w",9},{"r9b",9},
    {"r10",10},{"r10d",10},{"r10w",10},{"r10b",10},
    {"r11",11},{"r11d",11},{"r11w",11},{"r11b",11},
    {"r12",12},{"r12d",12},{"r12w",12},{"r12b",12},
    {"r13",13},{"r13d",13},{"r13w",13},{"r13b",13},
    {"r14",14},{"r14d",14},{"r14w",14},{"r14b",14},
    {"r15",15},{"r15d",15},{"r15w",15},{"r15b",15},
};

static int dec_is_ident_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9') || c == '_';
}

/* Raw register fallbacks appear when value propagation loses a merged value;
   declare each referenced register-like identifier so emitted pseudocode stays
   valid C rather than relying on undeclared identifiers. */
static void dec_collect_register_decls(char ***arr, size_t *n, size_t *cap)
{
    uint8_t seen[sizeof dec_reg_aliases / sizeof dec_reg_aliases[0]];
    memset(seen, 0, sizeof seen);
    for (size_t li = 0; li < s_nlines; ++li) {
        const char *t = s_lines[li].text;
        if (!t || s_lines[li].is_label)
            continue;
        int in_str = 0, esc = 0;
        for (size_t i = 0; t[i]; ++i) {
            char c = t[i];
            if (in_str) {
                if (esc) esc = 0;
                else if (c == '\\') esc = 1;
                else if (c == '"') in_str = 0;
                continue;
            }
            if (c == '"') { in_str = 1; continue; }
            if (c == '/' && t[i + 1] == '*')
                break;
            if (!dec_is_ident_char((unsigned char)c))
                continue;
            size_t j = i;
            while (t[j] && dec_is_ident_char((unsigned char)t[j])) j++;
            size_t len = j - i;
            if (len <= 4) {
                for (size_t ai = 0; ai < sizeof dec_reg_aliases / sizeof dec_reg_aliases[0]; ++ai) {
                    const char *rn = dec_reg_aliases[ai].name;
                    if (strlen(rn) != len || memcmp(rn, t + i, len) != 0)
                        continue;
                    if (seen[ai]) break;
                    seen[ai] = 1;
                    int canon = dec_reg_aliases[ai].canon;
                    const char *canon_name = dec_canon_reg_names[canon];
                    if (len == strlen(canon_name)
                        && memcmp(canon_name, rn, len) == 0
                        && (dec_signature_param_mask & (1u << canon)))
                        break;
                    size_t dl = len + 6;
                    char *decl = malloc(dl);
                    if (decl) {
                        memcpy(decl, "u64 ", 4);
                        memcpy(decl + 4, rn, len);
                        decl[4 + len] = ';';
                        decl[5 + len] = 0;
                        dec_append_decl(arr, n, cap, decl);
                    }
                    break;
                }
            }
            i = j - 1;
        }
    }
}

/* Generated temporary names: legacy address-bearing call temps and the
   readable vN names assigned by the naming pass. */
static int dec_name_is_temp(const char *s, size_t len)
{
    if (!s || !len)
        return 0;
    if (len >= 6 && !strncmp(s, "tmp_0x", 6))
        return 1;
    if (s[0] != 'v' || len < 2 || len > 15)
        return 0;
    for (size_t i = 1; i < len; ++i)
        if (s[i] < '0' || s[i] > '9')
            return 0;
    return 1;
}

/* Hoist materialized call temporaries to function scope and prepend local
   declarations. C99 scoping would otherwise hide loop/branch temporaries
   that feed values after the block; the original compiler kept them in
   function-scope locals/registers. */
static void dec_add_literal_decl(char ***arr, size_t *n, size_t *cap,
                                 const char *text)
{
    if (!text)
        return;
    size_t len = strlen(text);
    char *copy = malloc(len + 1);
    if (!copy)
        return;
    memcpy(copy, text, len + 1);
    if (!dec_append_decl(arr, n, cap, copy))
        free(copy);
}

static void dec_emit_win_typedefs(char ***arr, size_t *n, size_t *cap)
{
    if (G.image_format != IMAGE_FMT_PE || !dec_win_typedef_mask)
        return;
    uint32_t m = dec_win_typedef_mask;
    if (m & DWT_BYTE)
        dec_add_literal_decl(arr, n, cap,
            "typedef unsigned char BYTE;");
    if (m & DWT_WORD)
        dec_add_literal_decl(arr, n, cap,
            "typedef unsigned short WORD;");
    if (m & DWT_UINT)
        dec_add_literal_decl(arr, n, cap,
            "typedef unsigned int DWORD, UINT, ATOM, COLORREF;");
    if (m & DWT_LONG)
        dec_add_literal_decl(arr, n, cap,
            "typedef int BOOL, LONG, HRESULT;");
    if (m & DWT_ULONG)
        dec_add_literal_decl(arr, n, cap,
            "typedef unsigned int ULONG;");
    if (m & DWT_LONGPTR)
        dec_add_literal_decl(arr, n, cap,
            "typedef long long LONG_PTR, LRESULT, LPARAM;");
    if (m & DWT_ULONGPTR)
        dec_add_literal_decl(arr, n, cap,
            "typedef unsigned long long ULONG_PTR, SIZE_T, WPARAM;");
    if (m & DWT_HANDLE)
        dec_add_literal_decl(arr, n, cap,
            "typedef void* HWND, HDC, HMENU, HINSTANCE, HMODULE, HANDLE, "
            "HICON, HCURSOR, HBRUSH, HFONT, HGDIOBJ, HKEY, HMONITOR, "
            "HBITMAP, HPEN, LPVOID, LPCWSTR, LPWSTR, LPCSTR, LPSTR, "
            "WNDPROC, FARPROC;");
    if (m & DWT_RECT)
        dec_add_literal_decl(arr, n, cap,
            "typedef struct { LONG left; LONG top; LONG right; "
            "LONG bottom; } RECT;");
    if (m & DWT_POINT)
        dec_add_literal_decl(arr, n, cap,
            "typedef struct { LONG x; LONG y; } POINT;");
    if (m & DWT_PAINTSTRUCT)
        dec_add_literal_decl(arr, n, cap,
            "typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; "
            "BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32]; } "
            "PAINTSTRUCT;");
    if (m & DWT_MSG)
        dec_add_literal_decl(arr, n, cap,
            "typedef struct { HWND hwnd; UINT message; WPARAM wParam; "
            "LPARAM lParam; DWORD time; POINT pt; DWORD lPrivate; } MSG;");
    if (m & DWT_WNDCLASSEXW)
        dec_add_literal_decl(arr, n, cap,
            "typedef struct { UINT cbSize; UINT style; WNDPROC lpfnWndProc; "
            "int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; "
            "HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; "
            "LPCWSTR lpszMenuName; LPCWSTR lpszClassName; "
            "HICON hIconSm; } WNDCLASSEXW;");
}

static void dec_prepend_local_decls(DecCtx *cx)
{
    if (!cx || !s_lines)
        return;
    if (G.arch != REX_ARCH_X86_64) {
        arch_prepend_decls(cx);
        return;
    }
    char **extra = NULL;
    size_t nextra = 0, capextra = 0;
    for (uint16_t j = 0; j < cx->njoins; ++j) {
        uint16_t id = cx->joins[j].node;
        Buf decl = {0};
        dec_put_type(&decl, cx->nodes[id].width / 8);
        buf_ch(&decl, ' ');
        dec_expr_emit_prec(cx, &decl, id, 0, 0);
        buf_lit(&decl, ";");
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (int i = 0; i < 16; ++i) {
        if (!dec_xmm_used[i] || (dec_xmm_param_mask & (1u << i)))
            continue;
        Buf decl = {0};
        buf_lit(&decl, dec_xmm_used[i] == 32 ? "float xmm" : "double xmm");
        buf_dec(&decl, (uint64_t)i);
        buf_ch(&decl, ';');
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (size_t i = 0; i < s_nlines; ++i) {
        SDecLine *l = &s_lines[i];
        if (l->is_label || !l->text)
            continue;
        int pre = dec_is_type_prefix(l->text);
        if (pre <= 0)
            continue;
        char *eq = strstr(l->text + pre, " = ");
        if (!eq)
            continue;
        char *name = l->text + pre;
        size_t nlen = (size_t)(eq - name);
        if (nlen == 0 || nlen > 64 || (name[0] >= '0' && name[0] <= '9'))
            continue;
        int simple_name = 1;
        for (size_t ni = 0; ni < nlen; ++ni)
            if (!dec_is_ident_char((unsigned char)name[ni])) {
                simple_name = 0;
                break;
            }
        if (!simple_name)
            continue;
        if (l->indent == 0)
            continue; /* keep top-level initialization inline */
        size_t tlen = (size_t)(name - l->text) - 1;
        char *decl = malloc(tlen + 1 + nlen + 2);
        if (!decl)
            continue;
        memcpy(decl, l->text, tlen);
        decl[tlen] = ' ';
        memcpy(decl + tlen + 1, name, nlen);
        decl[tlen + 1 + nlen] = ';';
        decl[tlen + 2 + nlen] = 0;
        size_t oldn = strlen(l->text);
        size_t rhs_off = (size_t)(eq + 3 - l->text);
        size_t rhs_len = oldn - rhs_off;
        char *nt = malloc(nlen + 3 + rhs_len + 1);
        if (!nt) {
            free(decl);
            continue;
        }
        if (!dec_append_decl(&extra, &nextra, &capextra, decl)) {
            free(nt);
            continue;
        }
        memcpy(nt, name, nlen);
        memcpy(nt + nlen, " = ", 3);
        memcpy(nt + nlen + 3, l->text + rhs_off, rhs_len);
        nt[nlen + 3 + rhs_len] = 0;
        free(l->text);
        l->text = nt;
    }
    dec_collect_register_decls(&extra, &nextra, &capextra);
    for (int c = 0; c < 16; ++c) {
        if (!(cx->promoted & (1u << c)) || !cx->preg_name[c][0])
            continue;
        Buf decl = {0};
        buf_lit(&decl, "u64 ");
        buf_lit(&decl, cx->preg_name[c]);
        buf_lit(&decl, ";");
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (int slot = 0; slot < 16; ++slot) {
        if (!cx->reg_alias_name[slot][0])
            continue;
        unsigned w = cx->reg_alias_width[slot];
        const char *ty = w >= 64 ? "u64" : w >= 32 ? "u32" : w >= 16 ? "u16" : "u8";
        Buf decl = {0};
        buf_lit(&decl, ty);
        buf_ch(&decl, ' ');
        buf_lit(&decl, cx->reg_alias_name[slot]);
        buf_lit(&decl, ";");
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (size_t gi = 0; gi < cx->nglobals; ++gi) {
        const DecGlobal *g = &cx->globals[gi];
        if (!g->valid || !g->width)
            continue;
        Buf decl = {0};
        buf_lit(&decl, "extern ");
        dec_put_type(&decl, g->width);
        char gname[40];
        snprintf(gname, sizeof gname, " g_%llx",
                 (unsigned long long)g->addr);
        buf_lit(&decl, gname);
        buf_lit(&decl, ";");
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (size_t fi = 0; fi < cx->nfunc_ptrs; ++fi) {
        Buf decl = {0};
        char fname[40];
        snprintf(fname, sizeof fname, "sub_%llx",
                 (unsigned long long)cx->func_ptrs[fi].addr);
        buf_lit(&decl, "extern u64 ");
        buf_lit(&decl, fname);
        buf_lit(&decl, "(void);");
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    for (size_t pi = 0; pi < cx->nprotos; ++pi) {
        Buf decl = {0};
        char sym[40];
        snprintf(sym, sizeof sym, "sub_%llx",
                 (unsigned long long)cx->protos[pi].addr);
        const DecFuncProto *pr = &cx->protos[pi];
        const char *rt = "u64";
        if (pr->kind == 2 && pr->ret && dec_ty_name(pr->ret)[0])
            rt = dec_ty_name(pr->ret);
        if (pr->kind == 1) {
            char alias[48];
            snprintf(alias, sizeof alias, "__rex_sub_%llx",
                     (unsigned long long)pr->addr);
            buf_lit(&decl, "extern u64 ");
            buf_lit(&decl, alias);
            buf_ch(&decl, '(');
            if (pr->nargs == 0)
                buf_lit(&decl, "void");
            for (unsigned k = 0; k < pr->nargs; ++k) {
                if (k) buf_lit(&decl, ", ");
                buf_lit(&decl, "u64");
            }
            buf_lit(&decl, ") __asm__(\"");
            buf_lit(&decl, sym);
            buf_lit(&decl, "\");");
        } else {
            buf_lit(&decl, "extern ");
            buf_lit(&decl, rt);
            buf_ch(&decl, ' ');
            buf_lit(&decl, sym);
            buf_ch(&decl, '(');
            if (pr->nargs == 0)
                buf_lit(&decl, "void");
            for (unsigned k = 0; k < pr->nargs; ++k) {
                if (k) buf_lit(&decl, ", ");
                buf_lit(&decl, "u64");
            }
            buf_lit(&decl, ");");
        }
        buf_ch(&decl, 0);
        if (decl.failed)
            free(decl.data);
        else
            dec_append_decl(&extra, &nextra, &capextra, (char *)decl.data);
    }
    if (G.image_format == IMAGE_FMT_PE) {
        for (size_t i = 0; i < dec_nlocals; ++i) {
            if (!cx->local_used[i])
                continue;
            uint8_t lcty = dec_ty_local_final((int)i);
            if (lcty)
                dec_note_win_type(lcty);
        }
    }
    char **pre = NULL;
    size_t npre = 0, cappe = 0;
    for (int c = 0; c < 16; ++c) {
        if (!(dec_gen_struct_used & (1u << c)) || !dec_gen_struct[c].valid)
            continue;
        const DecGenStruct *gs = &dec_gen_struct[c];
        Buf td = {0};
        buf_lit(&td, "typedef struct { ");
        for (int fi = 0; fi < gs->nfields; ++fi) {
            const char *ft = gs->fields[fi].size == 1 ? "u8"
                           : gs->fields[fi].size == 2 ? "u16"
                           : gs->fields[fi].size == 4 ? "u32" : "u64";
            buf_lit(&td, ft);
            buf_lit(&td, " field_");
            buf_dec(&td, (uint64_t)gs->fields[fi].off);
            buf_lit(&td, "; ");
        }
        buf_lit(&td, "} ");
        buf_lit(&td, gs->tname);
        buf_lit(&td, ";");
        buf_ch(&td, 0);
        if (td.failed)
            free(td.data);
        else
            dec_append_decl(&pre, &npre, &cappe, (char *)td.data);
    }
    dec_emit_win_typedefs(&pre, &npre, &cappe);
    size_t used = 0;
    for (size_t i = 0; i < dec_nlocals; ++i)
        if (cx->local_used[i])
            used++;
    if (!used && !nextra && !npre) {
        free(extra);
        free(pre);
        return;
    }
    size_t nd = used + npre + nextra;
    if (s_nlines + nd > s_caplines) {
        size_t nc = s_caplines ? s_caplines : 256;
        while (nc < s_nlines + nd)
            nc *= 2;
        SDecLine *next = realloc(s_lines, nc * sizeof *next);
        if (!next) {
            for (size_t i = 0; i < nextra; ++i) free(extra[i]);
            for (size_t i = 0; i < npre; ++i) free(pre[i]);
            free(extra);
            free(pre);
            return;
        }
        s_lines = next;
        s_caplines = nc;
    }
    memmove(s_lines + nd, s_lines, s_nlines * sizeof *s_lines);
    size_t k = 0;
    for (size_t i = 0; i < npre; ++i) {
        s_lines[k++] = (SDecLine){
            .va = cx->func_addr,
            .indent = 0,
            .is_label = 0,
            .synthetic = 1,
            .target_va = 0,
            .text = pre[i],
        };
    }
    free(pre);
    for (size_t i = 0; i < dec_nlocals; ++i) {
        if (!cx->local_used[i])
            continue;
        Buf b = {0};
        uint8_t lcty = dec_ty_local_final((int)i);
        const char *lctn = lcty ? dec_ty_name(lcty) : "";
        if (G.image_format == IMAGE_FMT_PE && lctn && *lctn)
            buf_lit(&b, lctn);
        else if (dec_win_struct_ty(lcty) && lctn && *lctn)
            buf_lit(&b, lctn);
        else
            dec_put_type(&b, dec_locals[i].size ? dec_locals[i].size : 1);
        buf_ch(&b, ' ');
        buf_lit(&b, "local_");
        buf_dec(&b, (uint64_t)dec_locals[i].off);
        buf_ch(&b, ';');
        char *copy = malloc(b.len + 1);
        if (copy) {
            memcpy(copy, b.data, b.len);
            copy[b.len] = 0;
        }
        free(b.data);
        s_lines[k++] = (SDecLine){
            .va = cx->func_addr,
            .indent = 0,
            .is_label = 0,
            .synthetic = 1,
            .target_va = 0,
            .text = copy,
        };
    }
    for (size_t i = 0; i < nextra; ++i) {
        s_lines[k++] = (SDecLine){
            .va = cx->func_addr,
            .indent = 0,
            .is_label = 0,
            .synthetic = 1,
            .target_va = 0,
            .text = extra[i],
        };
    }
    free(extra);
    s_nlines += nd;
}

/* Text-level temporary cleanup. These passes only consume already-lifted
   lines; they preserve evaluation order by refusing to move a side-effecting
   call across another call or non-trivial statement. */

static int dec_text_has_call(const char *t, size_t len)
{
    if (!t)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        char c = t[i];
        if (c == '"' || c == '\'') {
            char q = c;
            for (++i; i < len; ++i) {
                if (t[i] == '\\') { i++; continue; }
                if (t[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            for (i += 2; i + 1 < len && !(t[i] == '*' && t[i + 1] == '/'); ++i)
                ;
            i++;
            continue;
        }
        if (c == '(' && i + 1 < len && t[i + 1] == '*') {
            size_t j = i + 2;
            int depth = 1;
            for (; j < len; ++j) {
                if (t[j] == '(') depth++;
                else if (t[j] == ')' && --depth == 0) break;
            }
            while (j < len && (t[j] == ' ' || t[j] == '\t')) j++;
            if (j < len && t[j] == '(')
                return 1;
            continue;
        }
        if (!dec_is_ident_char((unsigned char)c))
            continue;
        size_t j = i;
        while (j < len && dec_is_ident_char((unsigned char)t[j])) j++;
        size_t n = j - i;
        if (n >= 1) {
            static const char *const kw[] = {
                "if", "while", "for", "switch", "return", "sizeof",
                "typeof", "_Alignof", "__attribute__", "defined"
            };
            int is_kw = 0;
            for (size_t k = 0; k < sizeof kw / sizeof kw[0]; ++k)
                if (strlen(kw[k]) == n && !memcmp(kw[k], t + i, n)) {
                    is_kw = 1;
                    break;
                }
            if (!is_kw) {
                size_t q = j;
                while (q < len && (t[q] == ' ' || t[q] == '\t')) q++;
                if (q < len && t[q] == '(')
                    return 1;
            }
        }
        i = j - 1;
    }
    return 0;
}

/* True when a complete call expression ends before limit in t. An open
   enclosing call (e.g. the argument list we are about to inline into) has
   not executed yet, so it does not count as an earlier side effect. */
static int dec_text_has_closed_call(const char *t, size_t limit)
{
    if (!t)
        return 0;
    size_t len = limit ? limit : strlen(t);
    int depth = 0;
    int call_depth[32];
    int ncalls = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = t[i];
        if (c == '"' || c == '\'') {
            char q = c;
            for (++i; i < len; ++i) {
                if (t[i] == '\\') { i++; continue; }
                if (t[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            for (i += 2; i + 1 < len && !(t[i] == '*' && t[i + 1] == '/'); ++i)
                ;
            i++;
            continue;
        }
        if (c == '(') {
            depth++;
            size_t q = i;
            while (q > 0 && (t[q - 1] == ' ' || t[q - 1] == '\t')) q--;
            int is_call = 0;
            if (q > 0 && dec_is_ident_char((unsigned char)t[q - 1])) {
                size_t s = q;
                while (s > 0 && dec_is_ident_char((unsigned char)t[s - 1])) s--;
                size_t n = q - s;
                static const char *const kw[] = {
                    "if", "while", "for", "switch", "return", "sizeof",
                    "typeof", "_Alignof", "__attribute__", "defined"
                };
                is_call = 1;
                for (size_t k = 0; k < sizeof kw / sizeof kw[0]; ++k)
                    if (strlen(kw[k]) == n && !memcmp(kw[k], t + s, n)) {
                        is_call = 0;
                        break;
                    }
            }
            if (is_call && ncalls < 32)
                call_depth[ncalls++] = depth;
            continue;
        }
        if (c == ')') {
            if (ncalls > 0 && call_depth[ncalls - 1] == depth)
                return 1;
            if (depth > 0) depth--;
        }
    }
    return 0;
}

static size_t dec_count_ident_in(const char *t, size_t len, const char *name,
                                 size_t nlen, size_t *first_pos)
{
    size_t count = 0;
    if (!t || !name || !nlen)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        char c = t[i];
        if (c == '"' || c == '\'') {
            char q = c;
            for (++i; i < len; ++i) {
                if (t[i] == '\\') { i++; continue; }
                if (t[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            for (i += 2; i + 1 < len && !(t[i] == '*' && t[i + 1] == '/'); ++i)
                ;
            i++;
            continue;
        }
        if (!dec_is_ident_char((unsigned char)c))
            continue;
        size_t j = i;
        while (j < len && dec_is_ident_char((unsigned char)t[j])) j++;
        int member = (i > 0 && t[i - 1] == '.')
                  || (i >= 2 && t[i - 2] == '-' && t[i - 1] == '>');
        if (!member && j - i == nlen && !memcmp(t + i, name, nlen)) {
            if (count == 0 && first_pos)
                *first_pos = i;
            count++;
        }
        i = j - 1;
    }
    return count;
}

static int dec_replace_ident(char **text, const char *name, size_t nlen,
                             const char *repl, size_t rlen)
{
    if (!text || !*text || !name || !nlen || !repl)
        return 0;
    const char *t = *text;
    size_t len = strlen(t);
    size_t count = 0, first = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = t[i];
        if (c == '"' || c == '\'') {
            char q = c;
            for (++i; i < len; ++i) {
                if (t[i] == '\\') { i++; continue; }
                if (t[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            for (i += 2; i + 1 < len && !(t[i] == '*' && t[i + 1] == '/'); ++i)
                ;
            i++;
            continue;
        }
        if (!dec_is_ident_char((unsigned char)c))
            continue;
        size_t j = i;
        while (j < len && dec_is_ident_char((unsigned char)t[j])) j++;
        if (j - i == nlen && !memcmp(t + i, name, nlen)) {
            if (!count)
                first = i;
            count++;
        }
        i = j - 1;
    }
    if (!count)
        return 0;
    size_t out_len = len + count * (rlen - nlen);
    char *nt = malloc(out_len + 1);
    if (!nt)
        return 0;
    size_t w = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = t[i];
        if (c == '"' || c == '\'') {
            char q = c;
            nt[w++] = c;
            for (++i; i < len; ++i) {
                nt[w++] = t[i];
                if (t[i] == '\\' && i + 1 < len) {
                    nt[w++] = t[++i];
                    continue;
                }
                if (t[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            nt[w++] = t[i++];
            nt[w++] = t[i];
            for (; i + 1 < len && !(t[i] == '*' && t[i + 1] == '/'); ++i)
                nt[w++] = t[i];
            if (i + 1 < len) {
                nt[w++] = t[i];
                nt[w++] = t[++i];
            }
            continue;
        }
        if (dec_is_ident_char((unsigned char)c)) {
            size_t j = i;
            while (j < len && dec_is_ident_char((unsigned char)t[j])) j++;
            int member = (i > 0 && t[i - 1] == '.')
                      || (i >= 2 && t[i - 2] == '-' && t[i - 1] == '>');
            if (!member && j - i == nlen && !memcmp(t + i, name, nlen)) {
                memcpy(nt + w, repl, rlen);
                w += rlen;
            } else {
                memcpy(nt + w, t + i, j - i);
                w += j - i;
            }
            i = j - 1;
            continue;
        }
        nt[w++] = c;
    }
    nt[w] = 0;
    free(*text);
    *text = nt;
    (void)first;
    return 1;
}

static int dec_parse_temp_def(const char *text, size_t *name_off,
                              size_t *name_len, size_t *rhs_off,
                              size_t *rhs_len)
{
    if (!text)
        return 0;
    int pre = dec_is_type_prefix(text);
    if (pre <= 0)
        return 0;
    size_t len = strlen(text);
    if (len < (size_t)pre + 4 || text[len - 1] != ';')
        return 0;
    const char *name = text + pre;
    const char *eq = strstr(name, " = ");
    if (!eq || eq <= name)
        return 0;
    size_t nl = (size_t)(eq - name);
    if (nl > 64 || !dec_name_is_temp(name, nl))
        return 0;
    for (size_t i = 0; i < nl; ++i)
        if (!dec_is_ident_char((unsigned char)name[i]))
            return 0;
    *name_off = (size_t)(name - text);
    *name_len = nl;
    *rhs_off = (size_t)(eq + 3 - text);
    *rhs_len = len - *rhs_off - 1;
    return 1;
}

static int dec_rhs_needs_parens(const char *rhs, size_t len)
{
    int depth = 0;
    int prev_operand = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = rhs[i];
        if (c == '"' || c == '\'') {
            char q = c;
            for (++i; i < len; ++i) {
                if (rhs[i] == '\\') { i++; continue; }
                if (rhs[i] == q) break;
            }
            prev_operand = 1;
            continue;
        }
        if (c == '/' && i + 1 < len && rhs[i + 1] == '*') {
            for (i += 2; i + 1 < len && !(rhs[i] == '*' && rhs[i + 1] == '/'); ++i)
                ;
            i++;
            continue;
        }
        if (c == '(' || c == '[') { depth++; prev_operand = 0; continue; }
        if (c == ')' || c == ']') { if (depth > 0) depth--; prev_operand = 1; continue; }
        if (depth > 0)
            continue;
        if (c == ' ' || c == '\t')
            continue;
        if (c == '-' && i + 1 < len && rhs[i + 1] == '>') {
            i++;
            prev_operand = 1;
            continue;
        }
        int op = (c == '?' || c == '+' || c == '-' || c == '*' || c == '/'
                  || c == '%' || c == '&' || c == '|' || c == '^'
                  || c == '<' || c == '>' || c == '=');
        if (op) {
            if (prev_operand)
                return 1;
            continue;
        }
        prev_operand = 1;
    }
    return 0;
}

static int dec_line_is_ignorable(const char *t)
{
    if (!t)
        return 1;
    while (*t == ' ' || *t == '\t')
        t++;
    size_t n = strlen(t);
    while (n && (t[n - 1] == ' ' || t[n - 1] == '\t' || t[n - 1] == '\n'))
        n--;
    if (!n)
        return 1;
    if (n >= 4 && !strncmp(t, "/*", 2) && t[n - 2] == '*' && t[n - 1] == '/')
        return 1;
    if (n >= 17 && !strncmp(t, "__readfsqword(", 14) && t[n - 2] == ')'
        && t[n - 1] == ';')
        return 1;
    return 0;
}

static int dec_use_is_whole_expr(const char *t, size_t at, size_t vlen)
{
    size_t len = strlen(t);
    size_t before = at;
    while (before && (t[before - 1] == ' ' || t[before - 1] == '\t'))
        before--;
    if (before && !(t[before - 1] == '=' || (before >= 6
        && !strncmp(t + before - 6, "return", 6))))
        return 0;
    size_t after = at + vlen;
    while (after < len && (t[after] == ' ' || t[after] == '\t'))
        after++;
    return after < len && (t[after] == ';' || t[after] == '{');
}

static int dec_fold_one_temp(size_t i, size_t name_off, size_t name_len,
                             size_t rhs_off, size_t rhs_len)
{
    const char *name = s_lines[i].text + name_off;
    const char *rhs = s_lines[i].text + rhs_off;
    size_t occ = 0, use_line = (size_t)-1, use_pos = 0;
    for (size_t j = 0; j < s_nlines; ++j) {
        if (j == i || !s_lines[j].text || s_lines[j].is_label)
            continue;
        size_t pos = 0;
        size_t c = dec_count_ident_in(s_lines[j].text, strlen(s_lines[j].text),
                                      name, name_len, &pos);
        if (!c)
            continue;
        occ += c;
        if (use_line == (size_t)-1) {
            use_line = j;
            use_pos = pos;
        }
    }
    if (occ != 1 || use_line <= i || !s_lines[use_line].text)
        return 0;
    if (s_lines[use_line].indent != s_lines[i].indent)
        return 0;
    int rhs_call = dec_text_has_call(rhs, rhs_len);
    if (use_line != i + 1) {
        if (rhs_call)
            return 0; /* keep call-site provenance and ordering */
        for (size_t k = i + 1; k < use_line; ++k)
            if (!dec_line_is_ignorable(s_lines[k].text))
                return 0;
    } else if (rhs_call) {
        const char *ut0 = s_lines[use_line].text;
        if (!dec_use_is_whole_expr(ut0, use_pos, name_len)
            || dec_text_has_closed_call(ut0, use_pos))
            return 0; /* keep side effects in source order */
    }
    char *ut = s_lines[use_line].text;
    int parens = dec_rhs_needs_parens(rhs, rhs_len)
        && !dec_use_is_whole_expr(ut, use_pos, name_len);
    size_t ulen = strlen(ut);
    size_t out_len = ulen - name_len + rhs_len + (parens ? 2 : 0);
    char *nt = malloc(out_len + 1);
    if (!nt)
        return 0;
    memcpy(nt, ut, use_pos);
    size_t w = use_pos;
    if (parens)
        nt[w++] = '(';
    memcpy(nt + w, rhs, rhs_len);
    w += rhs_len;
    if (parens)
        nt[w++] = ')';
    memcpy(nt + w, ut + use_pos + name_len, ulen - use_pos - name_len);
    w += ulen - use_pos - name_len;
    nt[w] = 0;
    free(ut);
    s_lines[use_line].text = nt;
    return 1;
}

static void dec_fold_call_temps(void)
{
    if (!s_lines || s_nlines < 2)
        return;
    for (int pass = 0; pass < 4; ++pass) {
        int changed = 0;
        size_t w = 0;
        for (size_t i = 0; i < s_nlines; ++i) {
            SDecLine cur = s_lines[i];
            if (!cur.text || cur.is_label || cur.is_goto) {
                s_lines[w++] = cur;
                continue;
            }
            size_t noff = 0, nlen = 0, roff = 0, rlen = 0;
            if (dec_parse_temp_def(cur.text, &noff, &nlen, &roff, &rlen)
                && dec_fold_one_temp(i, noff, nlen, roff, rlen)) {
                free(cur.text);
                changed = 1;
                continue;
            }
            s_lines[w++] = cur;
        }
        s_nlines = w;
        if (!changed)
            break;
    }
}

static void dec_prune_dead_temp_assignments(void)
{
    if (!s_lines || s_nlines < 1)
        return;
    for (size_t i = 0; i < s_nlines; ++i) {
        SDecLine *l = &s_lines[i];
        if (!l->text || l->is_label || l->is_goto)
            continue;
        size_t noff = 0, nlen = 0, roff = 0, rlen = 0;
        if (!dec_parse_temp_def(l->text, &noff, &nlen, &roff, &rlen))
            continue;
        const char *name = l->text + noff;
        int used = 0;
        for (size_t j = 0; j < s_nlines && !used; ++j) {
            if (j == i || !s_lines[j].text)
                continue;
            if (dec_count_ident_in(s_lines[j].text, strlen(s_lines[j].text),
                                   name, nlen, NULL))
                used = 1;
        }
        if (used)
            continue;
        /* Keep the call/expression for its side effects, drop the dead type. */
        char *nt = malloc(rlen + 2);
        if (!nt)
            continue;
        memcpy(nt, l->text + roff, rlen);
        nt[rlen] = ';';
        nt[rlen + 1] = 0;
        free(l->text);
        l->text = nt;
    }
}

static const char *dec_temp_type_base(const char *text, size_t type_len)
{
    while (type_len && (text[type_len - 1] == ' ' || text[type_len - 1] == '\t'))
        type_len--;
    struct { const char *ty; const char *name; } map[] = {
        {"HDC", "hdc"}, {"HWND", "hwnd"}, {"HINSTANCE", "hInstance"},
        {"HMODULE", "hModule"}, {"HICON", "hIcon"}, {"HCURSOR", "hCursor"},
        {"HBRUSH", "hBrush"}, {"HFONT", "font"}, {"HGDIOBJ", "hObject"},
        {"HMENU", "hMenu"}, {"HANDLE", "hHandle"}, {"HBITMAP", "hBitmap"},
        {"HPEN", "hPen"}, {"HKEY", "hKey"}, {"HMONITOR", "hMonitor"},
        {"RECT", "rc"}, {"PAINTSTRUCT", "ps"}, {"POINT", "pt"},
        {"MSG", "msg"}, {"WNDCLASSEXW", "wc"}, {"BOOL", "ok"},
        {"DWORD", "dw"}, {"UINT", "u"}, {"LRESULT", "lresult"},
        {"LPARAM", "lParam"}, {"WPARAM", "wParam"}, {"void*", "ptr"},
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; ++i) {
        if (strlen(map[i].ty) == type_len
            && !strncmp(text, map[i].ty, type_len))
            return map[i].name;
    }
    return NULL;
}

static void dec_rename_single_use_temps(void)
{
    if (!s_lines || s_nlines < 1 || !g_dec_ctx)
        return;
    for (size_t i = 0; i < s_nlines; ++i) {
        if (!s_lines[i].text || s_lines[i].is_label || s_lines[i].is_goto)
            continue;
        size_t noff = 0, nlen = 0, roff = 0, rlen = 0;
        if (!dec_parse_temp_def(s_lines[i].text, &noff, &nlen, &roff, &rlen))
            continue;
        char oldname[80];
        if (nlen >= sizeof oldname)
            continue;
        memcpy(oldname, s_lines[i].text + noff, nlen);
        oldname[nlen] = 0;
        const char *name = oldname;
        if (strncmp(name, "tmp_0x", 6))
            continue;
        size_t occ = 0, use_line = (size_t)-1, use_pos = 0;
        for (size_t j = 0; j < s_nlines; ++j) {
            if (j == i || !s_lines[j].text || s_lines[j].is_label)
                continue;
            size_t pos = 0;
            size_t c = dec_count_ident_in(s_lines[j].text,
                                          strlen(s_lines[j].text),
                                          name, nlen, &pos);
            if (c) {
                occ += c;
                if (use_line == (size_t)-1) {
                    use_line = j;
                    use_pos = pos;
                }
            }
        }
        if (occ != 1 || use_line == (size_t)-1)
            continue;
        char repl[40];
        const char *base = dec_temp_type_base(s_lines[i].text, noff);
        uint16_t tries = 0;
        while (tries < 1024) {
            if (base) {
                if (tries == 0)
                    snprintf(repl, sizeof repl, "%s", base);
                else
                    snprintf(repl, sizeof repl, "%s_%u", base,
                             (unsigned)tries + 1);
            } else {
                snprintf(repl, sizeof repl, "v%u",
                         (unsigned)g_dec_ctx->vname_next++);
            }
            int clash = 0;
            for (size_t j = 0; j < s_nlines && !clash; ++j) {
                if (!s_lines[j].text)
                    continue;
                if (dec_count_ident_in(s_lines[j].text,
                                       strlen(s_lines[j].text),
                                       repl, strlen(repl), NULL))
                    clash = 1;
            }
            if (!clash)
                break;
            tries++;
        }
        if (tries >= 1024)
            continue;
        size_t rl = strlen(repl);
        if (dec_replace_ident(&s_lines[use_line].text, name, nlen, repl, rl))
            dec_replace_ident(&s_lines[i].text, name, nlen, repl, rl);
        (void)use_pos;
    }
}

static int dec_structure_function(const CFG *cfg, uint64_t func_start, DecCtx *dcx)
{
    (void)func_start;
    if (dcx && dcx->promoted) {
        for (int c = 0; c < 16; ++c) {
            if (!(dcx->promoted & (1u << c)) || !dcx->preg_init[c])
                continue;
            const DecNode *init = &dcx->nodes[dcx->preg_init[c]];
            if (init->kind == DEX_REG || init->kind == DEX_PREG
                || init->kind == DEX_TEMP)
                continue; /* uninitialized incoming register, not a value */
            Buf line = {0};
            dec_expr_emit_prec(dcx, &line, dcx->preg[c], 0, 0);
            buf_lit(&line, " = ");
            dec_expr_emit_prec(dcx, &line, dcx->preg_init[c], 0, 0);
            buf_ch(&line, ';');
            sline_push(func_start, (const char *)line.data, line.len, 0, 0);
            free(line.data);
        }
    }
    StructInfo si;
    if (!dec_struct_prepare(cfg, &si))
        return 0;
    si.dcx = dcx;
    g_dec_ret_shared = si.ret_shared;
    g_dec_ret_shared_n = si.n;
    dec_struct_build(&si, si.entry, -1, -1, -1, NULL, 0);
    for (int i = 0; i < si.n; ++i) {
        if (si.reachable[i] && !si.visited[i] && !si.guard_trap[i]
            && !si.ret_only[i])
            dec_struct_build(&si, i, -1, -1, -1, NULL, 0);
    }
    dec_prune_lines();
    dec_collapse_empty_ifs();
    dec_format_else_if();
    dec_collapse_for_loops();
    dec_collapse_goto_chains();
    dec_collapse_single_line_ifs();
    dec_prune_lines();
    dec_annotate_gotos(cfg);
    g_dec_ret_shared = NULL;
    g_dec_ret_shared_n = 0;
    dec_struct_free(&si);
    return 1;
}

/* Infer which incoming SysV argument registers are actually read by the
   function and the largest access width before the register is overwritten.
   Optimized leaf functions often never spill their arguments, so scanning the
   entry values directly gives much smaller/typed fallback signatures. */
static void dec_infer_arg_signature(const CFG *cfg, uint8_t used[6],
                                    uint8_t width[6],
                                    const uint8_t ptr_hint[6])
{
    memset(used, 0, 6);
    memset(width, 0, 6);
    uint8_t soft_width[6] = {0};
    size_t nb = cfg->nblocks;
    if (!nb)
        return;
    size_t entry = 0;
    for (size_t i = 0; i < nb; ++i)
        if (cfg->blocks[i].start == cfg->func_start) {
            entry = i;
            break;
        }
    uint16_t argmask = 0;
    for (int ai = 0; ai < dec_arg_count; ++ai)
        argmask = (uint16_t)(argmask | (1u << dec_arg_regs[ai]));
    uint16_t *state = calloc(nb, sizeof *state);
    uint8_t *have = calloc(nb, 1);
    int *queue = malloc((nb * 8 + 16) * sizeof *queue);
    uint8_t *queued = calloc(nb, 1);
    if (!state || !have || !queue || !queued) {
        free(state); free(have); free(queue); free(queued);
        return;
    }
    state[entry] = argmask;
    have[entry] = 1;
    size_t qh = 0, qt = 0, qcap = nb * 8 + 16;
    queue[qt++] = (int)entry;
    queued[entry] = 1;
    int rounds = 0;
    while (qh < qt && rounds < 64) {
        size_t bi = (size_t)queue[qh++];
        queued[bi] = 0;
        if (qh == qt)
            rounds++;
        const RBlock *b = &cfg->blocks[bi];
        uint16_t mask = state[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            if (!ci->detail)
                continue;
            uint16_t use = 0, def = 0;
            dec_insn_use_def(ci, &use, &def);
            const cs_x86 *x = &ci->detail->x86;
            int is_lea = ci->id == X86_INS_LEA;
            int is_reg_move = (!strcmp(ci->mnemonic, "mov")
                               || !strcmp(ci->mnemonic, "movabs"))
                           && x->op_count >= 2
                           && x->operands[0].type == X86_OP_REG
                           && x->operands[1].type == X86_OP_REG;
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type == X86_OP_REG) {
                    int c = reg_canon_idx(op->reg);
                    if (c < 0 || !(argmask & (1u << c)) || !(mask & (1u << c))
                        || !(use & (1u << c)))
                        continue;
                    for (int ai = 0; ai < dec_arg_count; ++ai) {
                        if (dec_arg_regs[ai] != c)
                            continue;
                        used[ai] = 1;
                        unsigned w = (unsigned)op->size * 8u;
                        if (is_reg_move) {
                            if (w > soft_width[ai])
                                soft_width[ai] = (uint8_t)w;
                        } else if (w > width[ai]) {
                            width[ai] = (uint8_t)w;
                        }
                    }
                } else if (op->type == X86_OP_MEM) {
                    int regs[2] = { reg_canon_idx(op->mem.base),
                                    reg_canon_idx(op->mem.index) };
                    for (int q = 0; q < 2; ++q) {
                        int c = regs[q];
                        if (c < 0 || !(argmask & (1u << c))
                            || !(mask & (1u << c)) || !(use & (1u << c)))
                            continue;
                        for (int ai = 0; ai < dec_arg_count; ++ai) {
                            if (dec_arg_regs[ai] != c)
                                continue;
                            used[ai] = 1;
                            unsigned w = 64;
                            if (is_lea && x->op_count >= 1
                                && x->operands[0].type == X86_OP_REG)
                                w = (unsigned)x->operands[0].size * 8u;
                            if (w > width[ai])
                                width[ai] = (uint8_t)w;
                        }
                    }
                }
            }
            if ((insn_is_call(ci) || ci->id == X86_INS_JMP) && mask) {
                const DecKnownSig *csig = dec_ty_call_sig(ci);
                int fwd_n = 0;
                int fwd_var = 0;
                if (csig && csig->nargs > 0) {
                    fwd_n = csig->nargs;
                } else if (x->op_count >= 1
                           && x->operands[0].type == X86_OP_IMM) {
                    uint64_t ftgt = (uint64_t)x->operands[0].imm;
                    if (insn_is_call(ci) && !x86_direct_call_target(ci, &ftgt))
                        ftgt = (uint64_t)x->operands[0].imm;
                    fwd_n = dec_wrapper_arity(ftgt, &fwd_var, 0);
                    if (fwd_n > 0 && fwd_var)
                        fwd_n = 0; /* variadic wrapper count is a lower bound */
                }
                if (fwd_n > dec_arg_count)
                    fwd_n = dec_arg_count;
                for (int ai = 0; ai < fwd_n; ++ai) {
                    int c = dec_arg_regs[ai];
                    if (!(argmask & (1u << c)) || !(mask & (1u << c)))
                        continue;
                    used[ai] = 1;
                    unsigned w = 64;
                    if (csig && csig->arg[ai]) {
                        uint8_t aty = csig->arg[ai];
                        unsigned bytes = dec_ty_is_ptr(aty) ? 8 : dec_ty_bytes(aty);
                        if (bytes)
                            w = bytes * 8u;
                    }
                    if (w > width[ai])
                        width[ai] = (uint8_t)w;
                }
            }
            mask = (uint16_t)(mask & ~(def & argmask));
            if (!mask)
                break;
        }
        if (!mask)
            continue;
        int succ[260];
        int ns = dec_block_succs(cfg, bi, succ, 260);
        for (int k = 0; k < ns; ++k) {
            int si = succ[k];
            uint16_t out = mask;
            uint16_t merged = have[si] ? (uint16_t)(state[si] & out) : out;
            if (!have[si] || merged != state[si]) {
                state[si] = merged;
                have[si] = 1;
                if (!queued[si] && qt < qcap) {
                    queue[qt++] = si;
                    queued[si] = 1;
                }
            }
        }
    }
    for (int ai = 0; ai < 6; ++ai) {
        if (ai >= dec_arg_count) { used[ai] = 0; width[ai] = 0; continue; }
        if (used[ai] && !width[ai] && soft_width[ai])
            width[ai] = soft_width[ai];
        if (ptr_hint[ai] && (used[ai] || width[ai])) {
            used[ai] = 1;
            width[ai] = 64;
        }
        if (used[ai] && !width[ai])
            width[ai] = 64;
    }
    free(state);
    free(have);
    free(queue);
    free(queued);
}

static void dec_xmm_use_def(const cs_insn *ci, uint16_t *use, uint16_t *def)
{
    *use = 0;
    *def = 0;
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    const char *mn = ci->mnemonic;
    unsigned nop = x->op_count;
    if (!nop)
        return;
    uint16_t mask[8];
    for (unsigned i = 0; i < nop && i < 8; ++i) {
        int xi = x->operands[i].type == X86_OP_REG
               ? dec_xmm_index(x->operands[i].reg) : -1;
        mask[i] = xi >= 0 ? (uint16_t)(1u << xi) : 0;
    }
    if (!strncmp(mn, "ucomi", 5) || !strncmp(mn, "comi", 4)) {
        for (unsigned i = 0; i < nop && i < 8; ++i)
            *use |= mask[i];
        return;
    }
    if ((!strcmp(mn, "xorps") || !strcmp(mn, "xorpd") || !strcmp(mn, "pxor"))
        && nop >= 2 && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_REG
        && x->operands[0].reg == x->operands[1].reg) {
        *def = mask[0];
        return;
    }
    int read_dst = !strncmp(mn, "add", 3) || !strncmp(mn, "sub", 3)
                || !strncmp(mn, "mul", 3) || !strncmp(mn, "div", 3)
                || !strncmp(mn, "sqrt", 4);
    *def = mask[0];
    for (unsigned i = 1; i < nop && i < 8; ++i)
        *use |= mask[i];
    if (read_dst)
        *use |= mask[0];
}

static void dec_infer_fp_args(const CFG *cfg, uint8_t used[8], uint8_t width[8])
{
    memset(used, 0, 8);
    memset(width, 0, 8);
    size_t nb = cfg->nblocks;
    if (!nb || !cfg->ninsns)
        return;
    size_t entry = 0;
    for (size_t i = 0; i < nb; ++i)
        if (cfg->blocks[i].start == cfg->func_start) {
            entry = i;
            break;
        }
    uint16_t *state = calloc(nb, sizeof *state);
    uint8_t *have = calloc(nb, 1);
    int *queue = malloc((nb * 4 + 16) * sizeof *queue);
    uint8_t *queued = calloc(nb, 1);
    if (!state || !have || !queue || !queued) {
        free(state); free(have); free(queue); free(queued);
        return;
    }
    uint16_t candidates = G.image_format == IMAGE_FMT_PE ? 0x000f : 0x00ff;
    state[entry] = candidates;
    have[entry] = 1;
    size_t qh = 0, qt = 0, qcap = nb * 4 + 16;
    queue[qt++] = (int)entry;
    queued[entry] = 1;
    int rounds = 0;
    while (qh < qt && rounds < 64) {
        size_t bi = (size_t)queue[qh++];
        queued[bi] = 0;
        if (qh == qt) rounds++;
        const RBlock *b = &cfg->blocks[bi];
        uint16_t mask = state[bi];
        int varargs_save = dec_block_is_varargs_save(cfg, (int)bi);
        for (uint32_t k = 0; k < b->insn_count && mask && !varargs_save; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            uint16_t use = 0, def = 0;
            dec_xmm_use_def(ci, &use, &def);
            uint16_t live = (uint16_t)(use & mask);
            if (live) {
                size_t ml = strlen(ci->mnemonic);
                int is64 = ml && ci->mnemonic[ml - 1] == 'd';
                if (!strcmp(ci->mnemonic, "cvtsd2ss"))
                    is64 = 1;
                else if (!strcmp(ci->mnemonic, "cvtss2sd"))
                    is64 = 0;
                for (int r = 0; r < 8; ++r) {
                    if (!(live & (1u << r)))
                        continue;
                    used[r] = 1;
                    uint8_t w = is64 ? 64 : 32;
                    if (w > width[r]) width[r] = w;
                }
            }
            mask = (uint16_t)(mask & ~def);
        }
        if (!mask)
            continue;
        int succ[260];
        int ns = dec_block_succs(cfg, bi, succ, 260);
        for (int k = 0; k < ns; ++k) {
            int si = succ[k];
            uint16_t merged = have[si] ? (uint16_t)(state[si] & mask) : mask;
            if (!have[si] || merged != state[si]) {
                state[si] = merged;
                have[si] = 1;
                if (!queued[si] && qt < qcap) {
                    queue[qt++] = si;
                    queued[si] = 1;
                }
            }
        }
    }
    free(state);
    free(have);
    free(queue);
    free(queued);
}

static void dec_emit_var_json(Buf *out, int *first, const char *name,
                              size_t name_len, const char *type, size_t type_len,
                              const char *kind, int arg_index, int has_stack,
                              int64_t stack_offset, unsigned size)
{
    if (!*first) buf_ch(out, ',');
    *first = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_key(out, "name", &f);
    buf_json_str(out, (const uint8_t *)name, name_len);
    buf_key(out, "type", &f);
    buf_json_str(out, (const uint8_t *)type, type_len);
    buf_key(out, "kind", &f);
    buf_json_cstr(out, kind, strlen(kind));
    if (arg_index >= 0)
        buf_dec_field(out, "arg_index", (uint64_t)arg_index, &f);
    if (has_stack)
        buf_i64_field(out, "stack_offset", stack_offset, &f);
    if (size)
        buf_dec_field(out, "size", size, &f);
    buf_ch(out, '}');
}

static int dec_ctx_add_partial(DecCtx *cx, const char *reason, uint64_t at,
                               const char *detail)
{
    if (!cx)
        return 0;
    for (size_t i = 0; i < cx->npartials; ++i) {
        if (cx->partials[i].at == at
            && !strcmp(cx->partials[i].reason, reason))
            return 0;
    }
    if (cx->npartials >= DEC_MAX_PARTIAL)
        return 0;
    DecPartial *p = &cx->partials[cx->npartials++];
    p->at = at;
    snprintf(p->reason, sizeof p->reason, "%s", reason);
    snprintf(p->detail, sizeof p->detail, "%s", detail ? detail : "");
    return 1;
}

static void dec_put_json_evidence(Buf *out, const char *kind, uint64_t at,
                                  int has_at, const char *detail)
{
    int f = 1;
    buf_ch(out, '{');
    buf_key(out, "kind", &f);
    buf_json_cstr(out, kind, strlen(kind));
    if (has_at)
        buf_hex_field(out, "at", at, &f);
    buf_key(out, "detail", &f);
    buf_json_cstr(out, detail, strlen(detail));
    buf_ch(out, '}');
}

typedef struct {
    uint16_t conf;
    uint8_t status;
    uint8_t has;
} DecUncRow;

/* CFG instructions are stored in block-decode order, not global VA order,
   while blocks are sorted by address before decompilation. Resolve a line VA
   through the containing block and its ordered instruction slice. */
static int dec_cfg_insn_index_at(const CFG *cfg, uint64_t va)
{
    if (!cfg || !cfg->ninsns || !cfg->nblocks || !va)
        return -1;
    size_t lo = 0, hi = cfg->nblocks;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cfg->blocks[mid].start <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (!lo)
        return -1;
    const RBlock *b = &cfg->blocks[lo - 1];
    if (va < b->start || va >= b->end || !b->insn_count
        || b->first_insn >= cfg->ninsns)
        return -1;
    size_t ilo = 0, ihi = b->insn_count;
    if (b->first_insn + ihi > cfg->ninsns)
        ihi = cfg->ninsns - b->first_insn;
    while (ilo < ihi) {
        size_t mid = ilo + (ihi - ilo) / 2;
        if (cfg->insns[b->first_insn + mid].va < va)
            ilo = mid + 1;
        else
            ihi = mid;
    }
    if (ilo < ihi && cfg->insns[b->first_insn + ilo].va == va)
        return (int)(b->first_insn + ilo);
    return -1;
}

static DecUncRow *dec_build_unc_map(const CFG *cfg, const IRResult *ir)
{
    if (!cfg || !cfg->ninsns || !ir)
        return NULL;
    DecUncRow *map = malloc(cfg->ninsns * sizeof *map);
    if (!map)
        return NULL;
    for (size_t i = 0; i < cfg->ninsns; ++i) {
        map[i].conf = 1000;
        map[i].status = IR_LIFT_FULL;
        map[i].has = 0;
    }
    for (size_t i = 0; i < ir->nrows; ++i) {
        const IRRow *row = &ir->rows[i];
        if (row->insn_idx >= cfg->ninsns)
            continue;
        map[row->insn_idx].conf = row->node_confidence;
        map[row->insn_idx].status = row->lift_status;
        map[row->insn_idx].has = 1;
    }
    return map;
}

static void dec_line_provenance(const SDecLine *sl, const CFG *cfg,
                                const DecUncRow *unc, const DecCtx *cx,
                                const char **prov, unsigned *permille)
{
    const char *t = sl->text ? sl->text : "";
    unsigned conf = 1000;
    const char *p = "lifted";
    if (!strncmp(t, "/* unsupported:", 15)) {
        p = "unlifted";
        conf = 200;
    } else if (sl->is_goto) {
        p = "heuristic";
        conf = 550;
    } else if (sl->synthetic) {
        p = "synthetic";
        conf = 750;
    } else if (!strncmp(t, "/* undecodable */", 17)) {
        p = "unlifted";
        conf = 100;
    } else if (strstr(t, "goto *(")) {
        p = "heuristic";
        conf = 450;
    } else if (strstr(t, "flags_")) {
        p = "heuristic";
        conf = 500;
    } else if (strstr(t, "/* inferred")) {
        p = "inferred";
        conf = 700;
    }
    if (!sl->synthetic && sl->va && cfg && unc) {
        int idx = dec_cfg_insn_index_at(cfg, sl->va);
        if (idx >= 0 && unc[idx].has) {
            if (unc[idx].status == IR_LIFT_UNSUPPORTED) {
                if (conf > 200) { p = "unlifted"; conf = 200; }
            } else if (unc[idx].status == IR_LIFT_PARTIAL) {
                unsigned c = unc[idx].conf ? unc[idx].conf : 700;
                if (c < conf) conf = c;
                if (!strcmp(p, "lifted"))
                    p = "inferred";
            } else if (unc[idx].conf < conf) {
                conf = unc[idx].conf;
                if (conf < 900 && !strcmp(p, "lifted"))
                    p = "inferred";
            }
        }
        if (cx) {
            for (size_t pi = 0; pi < cx->npartials; ++pi) {
                const DecPartial *pp = &cx->partials[pi];
                if (pp->at != sl->va || pp->at == cx->func_addr)
                    continue;
                if (conf > 850) {
                    conf = 850;
                    if (!strcmp(p, "lifted"))
                        p = "inferred";
                }
            }
        }
    }
    if (conf > 1000) conf = 1000;
    *prov = p;
    *permille = conf;
}

static void dec_verify_add(DecVerify *v, const char *kind, uint64_t at,
                           const char *detail)
{
    if (!v || v->n >= DEC_MAX_VERIFY)
        return;
    for (size_t i = 0; i < v->n; ++i) {
        if (v->items[i].at == at && !strcmp(v->items[i].kind, kind)
            && !strcmp(v->items[i].detail, detail ? detail : ""))
            return;
    }
    DecVerifyFail *f = &v->items[v->n++];
    f->kind = kind;
    f->at = at;
    snprintf(f->detail, sizeof f->detail, "%s", detail ? detail : "");
}

static int dec_verify_ident_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9') || c == '_';
}

static int dec_verify_parse_uint(const char *s, size_t len, size_t *pos,
                                 uint64_t *out)
{
    size_t i = *pos;
    while (i < len && (s[i] == ' ' || s[i] == '\t'))
        i++;
    if (i < len && s[i] == '(')
        i++;
    while (i < len && (s[i] == ' ' || s[i] == '\t'))
        i++;
    uint64_t v = 0;
    int any = 0;
    if (i + 1 < len && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
        while (i < len) {
            int d;
            if (s[i] >= '0' && s[i] <= '9') d = s[i] - '0';
            else if (s[i] >= 'a' && s[i] <= 'f') d = s[i] - 'a' + 10;
            else if (s[i] >= 'A' && s[i] <= 'F') d = s[i] - 'A' + 10;
            else break;
            v = (v << 4) | (uint64_t)d;
            any = 1;
            i++;
        }
    } else {
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            v = v * 10 + (uint64_t)(s[i] - '0');
            any = 1;
            i++;
        }
    }
    if (!any)
        return 0;
    while (i < len && (s[i] == 'u' || s[i] == 'U' || s[i] == 'l' || s[i] == 'L'))
        i++;
    *pos = i;
    *out = v;
    return 1;
}

static int dec_verify_count_args(const char *s, size_t len, size_t open_pos,
                                 int *argc)
{
    if (open_pos >= len || s[open_pos] != '(')
        return 0;
    int depth = 0;
    int count = 1;
    int content = 0;
    int in_str = 0, esc = 0;
    for (size_t i = open_pos; i < len; ++i) {
        char c = s[i];
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            content = 1;
            continue;
        }
        if (c == '"') { in_str = 1; content = 1; continue; }
        if (c == '/' && i + 1 < len && s[i + 1] == '*') {
            const char *end = strstr(s + i + 2, "*/");
            if (!end) break;
            i = (size_t)(end - s) + 1;
            continue;
        }
        if (c == '(') {
            depth++;
            if (depth > 1) content = 1;
        } else if (c == ')') {
            depth--;
            if (depth == 0) {
                *argc = content ? count : 0;
                return 1;
            }
        } else if (c == ',' && depth == 1) {
            count++;
        } else if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            content = 1;
        }
    }
    return 0;
}

static int dec_verify_keyword(const char *name, size_t len)
{
    static const char *const kw[] = {
        "if", "else", "while", "for", "switch", "return", "sizeof", "case",
        "do", "goto", "break", "continue", "default", "void", "u8", "u16",
        "u32", "u64", "i8", "i16", "i32", "i64", "int", "char", "short",
        "long", "unsigned", "signed", "static", "extern", "const", "volatile",
    };
    for (size_t i = 0; i < sizeof kw / sizeof kw[0]; ++i)
        if (strlen(kw[i]) == len && !strncmp(kw[i], name, len))
            return 1;
    return 0;
}

static void dec_verify_line_checks(DecVerify *v, const SDecLine *sl)
{
    const char *t = sl && sl->text ? sl->text : "";
    size_t len = strlen(t);
    /* Impossible comparisons against a width-truncated unsigned cast. */
    for (size_t i = 0; i < len; ++i) {
        if (t[i] == '"') {
            i++;
            while (i < len && t[i] != '"') {
                if (t[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            continue;
        }
        if (t[i] == '/' && i + 1 < len && t[i + 1] == '*') {
            const char *end = strstr(t + i + 2, "*/");
            if (!end) break;
            i = (size_t)(end - t) + 1;
            continue;
        }
        if (t[i] != '(')
            continue;
        unsigned maxv = 0;
        size_t clen = 0;
        if (!strncmp(t + i, "(u32)", 5)) { maxv = 0xffffffffu; clen = 5; }
        else if (!strncmp(t + i, "(u16)", 5)) { maxv = 0xffffu; clen = 5; }
        else if (!strncmp(t + i, "(u8)", 4)) { maxv = 0xffu; clen = 4; }
        if (!clen) continue;
        size_t k = i + clen;
        while (k < len && (t[k] == ' ' || t[k] == '\t')) k++;
        if (k < len && t[k] == '(') {
            int depth = 1;
            k++;
            while (k < len && depth > 0) {
                if (t[k] == '(') depth++;
                else if (t[k] == ')') depth--;
                k++;
            }
        } else {
            while (k < len && dec_verify_ident_char((unsigned char)t[k])) k++;
        }
        while (k < len && (t[k] == ' ' || t[k] == '\t')) k++;
        int op = 0; /* 1 ==, 2 !=, 3 >, 4 >= */
        if (k + 1 < len && t[k] == '=' && t[k + 1] == '=') { op = 1; k += 2; }
        else if (k + 1 < len && t[k] == '!' && t[k + 1] == '=') { op = 2; k += 2; }
        else if (k + 1 < len && t[k] == '>' && t[k + 1] == '=') { op = 4; k += 2; }
        else if (k < len && t[k] == '>') { op = 3; k++; }
        if (!op) continue;
        uint64_t val = 0;
        size_t pos = k;
        if (!dec_verify_parse_uint(t, len, &pos, &val))
            continue;
        int bad = 0;
        if ((op == 1 || op == 2) && val > maxv) bad = 1;
        else if (op == 3 && val >= maxv) bad = 1;
        else if (op == 4 && val > maxv) bad = 1;
        if (bad) {
            char d[96];
            snprintf(d, sizeof d,
                     "constant 0x%llx exceeds cast width 0x%x",
                     (unsigned long long)val, maxv);
            dec_verify_add(v, "impossible_comparison", sl->va, d);
        }
    }
    /* Arity mismatches against known prototypes/import tables. */
    for (size_t i = 0; i < len; ) {
        char c = t[i];
        if (c == '"') {
            i++;
            while (i < len && t[i] != '"') {
                if (t[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len) i++;
            continue;
        }
        if (c == '/' && i + 1 < len && t[i + 1] == '*') {
            const char *end = strstr(t + i + 2, "*/");
            if (!end) break;
            i = (size_t)(end - t) + 2;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')) {
            i++;
            continue;
        }
        size_t j = i + 1;
        while (j < len && dec_verify_ident_char((unsigned char)t[j]))
            j++;
        size_t nlen = j - i;
        if (i > 0 && (dec_verify_ident_char((unsigned char)t[i - 1])
                      || t[i - 1] == '.'))
            { i = j; continue; }
        size_t k = j;
        while (k < len && (t[k] == ' ' || t[k] == '\t')) k++;
        if (k < len && t[k] == '(' && nlen < 120
            && !dec_verify_keyword(t + i, nlen)) {
            char name[128];
            memcpy(name, t + i, nlen);
            name[nlen] = 0;
            int max_only = 0;
            int ar = dec_known_arity((const uint8_t *)name, nlen, &max_only);
            if (ar >= 0) {
                int argc = 0;
                if (dec_verify_count_args(t, len, k, &argc)) {
                    if ((max_only && argc < ar) || (!max_only && argc != ar)) {
                        char d[110];
                        if (max_only)
                            snprintf(d, sizeof d,
                                     "call %s has %d args, prototype expects at least %d",
                                     name, argc, ar);
                        else
                            snprintf(d, sizeof d,
                                     "call %s has %d args, prototype expects %d",
                                     name, argc, ar);
                        dec_verify_add(v, "arity_mismatch", sl->va, d);
                    }
                }
            }
        }
        i = j;
    }
}

static int dec_verify_reachable_map(const CFG *cfg, int start, uint8_t *seen)
{
    if (!cfg || start < 0 || (size_t)start >= cfg->nblocks || !seen)
        return 0;
    int *queue = malloc(cfg->nblocks * sizeof *queue);
    if (!queue)
        return 0;
    size_t qh = 0, qt = 0;
    seen[start] = 1;
    queue[qt++] = start;
    while (qh < qt) {
        int u = (int)queue[qh++];
        int succ[260];
        int ns = dec_block_succs(cfg, (size_t)u, succ, 260);
        for (int k = 0; k < ns; ++k) {
            int s = succ[k];
            if (s < 0 || (size_t)s >= cfg->nblocks || seen[s])
                continue;
            seen[s] = 1;
            queue[qt++] = s;
        }
    }
    free(queue);
    return 1;
}

static int dec_verify_line_has_ident(const char *t, const char *name, size_t nl)
{
    if (!t || !name || !nl)
        return 0;
    size_t tl = strlen(t);
    for (size_t k = 0; k + nl <= tl; ++k) {
        if (dec_verify_ident_char((unsigned char)t[k + nl]))
            continue;
        if (k && (dec_verify_ident_char((unsigned char)t[k - 1]) || t[k - 1] == '.'))
            continue;
        if (!strncmp(t + k, name, nl))
            return 1;
    }
    return 0;
}

static int dec_verify_find_call_name(const CFG *cfg, const RCall *c,
                                     char *out, size_t cap, size_t *len_out)
{
    if (!cfg || !c || !out || cap < 8)
        return 0;
    if (c->name && c->name_len) {
        if (dec_name_looks_mangled(c->name, c->name_len)) {
            Buf b = {0};
            dec_emit_ident_name(&b, c->name, c->name_len);
            if (b.len) {
                size_t n = b.len < cap - 1 ? b.len : cap - 1;
                memcpy(out, b.data, n);
                out[n] = 0;
                *len_out = n;
                free(b.data);
                return 1;
            }
            free(b.data);
        }
        size_t n = c->name_len < cap - 1 ? c->name_len : cap - 1;
        memcpy(out, c->name, n);
        out[n] = 0;
        *len_out = n;
        return 1;
    }
    const uint8_t *tn = NULL;
    size_t tl = 0;
    if (dec_thunk_import_name(c->target, &tn, &tl) && tn && tl) {
        size_t n = tl < cap - 1 ? tl : cap - 1;
        memcpy(out, tn, n);
        out[n] = 0;
        *len_out = n;
        return 1;
    }
    if (plt_name_for_va(c->target, NULL, NULL, &tn, &tl) && tn && tl) {
        size_t n = tl < cap - 1 ? tl : cap - 1;
        memcpy(out, tn, n);
        out[n] = 0;
        *len_out = n;
        return 1;
    }
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (find_name_for_target(c->target, &nm, &nl) && nm && nl) {
        Buf b = {0};
        dec_emit_ident_name(&b, nm, nl);
        if (b.len) {
            size_t n = b.len < cap - 1 ? b.len : cap - 1;
            memcpy(out, b.data, n);
            out[n] = 0;
            *len_out = n;
            free(b.data);
            return 1;
        }
        free(b.data);
    }
    if (!c->target)
        return 0;
    int n = snprintf(out, cap, "sub_%llx",
                     (unsigned long long)c->target);
    if (n <= 0 || (size_t)n >= cap)
        return 0;
    *len_out = (size_t)n;
    return 1;
}

static size_t dec_verify_pseudo_end(const char *t, size_t len, size_t k)
{
    if (k < len && t[k] == 'v' && k + 1 < len
        && t[k + 1] >= '0' && t[k + 1] <= '9') {
        size_t e = k + 1;
        while (e < len && t[e] >= '0' && t[e] <= '9') e++;
        if (e >= len || !dec_verify_ident_char((unsigned char)t[e]))
            return e;
        return 0;
    }
    if (k + 5 < len && !strncmp(t + k, "join_", 5)
        && t[k + 5] >= '0' && t[k + 5] <= '9') {
        size_t e = k + 5;
        while (e < len && t[e] >= '0' && t[e] <= '9') e++;
        if (e >= len || !dec_verify_ident_char((unsigned char)t[e]))
            return e;
        return 0;
    }
    return 0;
}

static void dec_verify_uninit_pseudo(DecVerify *v)
{
    uint8_t assigned[64], declared[64];
    char names[64][32];
    size_t nnames = 0;
    memset(assigned, 0, sizeof assigned);
    memset(declared, 0, sizeof declared);
    /* Pass 1: collect declared pseudo identifiers and whether they receive
       an assignment anywhere in the function. */
    for (size_t i = 0; i < s_nlines; ++i) {
        const char *t = s_lines[i].text;
        if (!t || s_lines[i].is_label)
            continue;
        size_t len = strlen(t);
        for (size_t k = 0; k < len; ) {
            if (t[k] == '"') {
                k++;
                while (k < len && t[k] != '"') {
                    if (t[k] == '\\' && k + 1 < len) k++;
                    k++;
                }
                if (k < len) k++;
                continue;
            }
            if (t[k] == '/' && k + 1 < len && t[k + 1] == '*') {
                const char *end = strstr(t + k + 2, "*/");
                if (!end) break;
                k = (size_t)(end - t) + 2;
                continue;
            }
            if (k && (dec_verify_ident_char((unsigned char)t[k - 1])
                      || t[k - 1] == '.')) { k++; continue; }
            size_t e = dec_verify_pseudo_end(t, len, k);
            if (!e) { k++; continue; }
            size_t n = e - k;
            if (n >= sizeof names[0]) { k = e; continue; }
            int idx = -1;
            for (size_t q = 0; q < nnames; ++q)
                if (strlen(names[q]) == n && !strncmp(names[q], t + k, n))
                    { idx = (int)q; break; }
            if (idx < 0 && nnames < 64) {
                memcpy(names[nnames], t + k, n);
                names[nnames][n] = 0;
                idx = (int)nnames++;
            }
            if (idx >= 0) {
                size_t after = e;
                while (after < len && (t[after] == ' ' || t[after] == '\t'))
                    after++;
                if (s_lines[i].synthetic && after < len && t[after] == ';')
                    declared[idx] = 1;
                else if (after < len && t[after] == '='
                         && !(after + 1 < len && t[after + 1] == '='))
                    assigned[idx] = 1;
            }
            k = e;
        }
    }
    /* Pass 2: read of a declared, never-assigned pseudo variable is an
       uninitialized read. Strings/comments are not code. */
    for (size_t i = 0; i < s_nlines; ++i) {
        const char *t = s_lines[i].text;
        if (!t || s_lines[i].is_label || s_lines[i].synthetic)
            continue;
        if (!strncmp(t, "push ", 5) || !strncmp(t, "pop ", 4))
            continue; /* compiler stack alignment/callee-save noise */
        size_t len = strlen(t);
        for (size_t k = 0; k < len; ) {
            if (t[k] == '"') {
                k++;
                while (k < len && t[k] != '"') {
                    if (t[k] == '\\' && k + 1 < len) k++;
                    k++;
                }
                if (k < len) k++;
                continue;
            }
            if (t[k] == '/' && k + 1 < len && t[k + 1] == '*') {
                const char *end = strstr(t + k + 2, "*/");
                if (!end) break;
                k = (size_t)(end - t) + 2;
                continue;
            }
            if (k && (dec_verify_ident_char((unsigned char)t[k - 1])
                      || t[k - 1] == '.')) { k++; continue; }
            size_t e = dec_verify_pseudo_end(t, len, k);
            if (!e) { k++; continue; }
            size_t n = e - k;
            for (size_t q = 0; q < nnames; ++q) {
                if (strlen(names[q]) == n && !strncmp(names[q], t + k, n)
                    && declared[q] && !assigned[q]) {
                    char d[96];
                    snprintf(d, sizeof d, "%s read without a definition", names[q]);
                    dec_verify_add(v, "uninitialized_read", s_lines[i].va, d);
                    break;
                }
            }
            k = e;
        }
    }
}

/* Structural self-verification over emitted lines plus IR pass findings.
   Failures downgrade decompilation status via partial reasons. */
static void dec_verify_collect(const CFG *cfg, IRResult *ir,
                               DecVerify *v)
{
    if (!v) return;
    size_t nlines = s_nlines;
    uint64_t *labels = malloc((nlines ? nlines : 1) * sizeof *labels);
    size_t nlabels = 0;
    if (labels) {
        for (size_t i = 0; i < nlines; ++i)
            if (s_lines[i].is_label) labels[nlabels++] = s_lines[i].target_va;
        int has_labels = nlabels > 0;
        if (nlabels > 1)
            qsort(labels, nlabels, sizeof *labels, dec_line_compare_u64);
        for (size_t i = 1; i < nlabels; ++i) {
            if (labels[i] == labels[i - 1]) {
                dec_verify_add(v, "duplicate_label", labels[i],
                               "two emitted labels share one target");
                break;
            }
        }
        for (size_t i = 0; i < nlines; ++i) {
            if (!s_lines[i].is_goto) continue;
            uint64_t tgt = s_lines[i].target_va;
            size_t lo = 0, hi = nlabels;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (labels[mid] < tgt) lo = mid + 1;
                else hi = mid;
            }
            if (lo >= nlabels || labels[lo] != tgt)
                dec_verify_add(v, "dangling_goto", s_lines[i].va,
                               "goto target has no emitted label");
        }
        free(labels);
        if (has_labels && cfg && cfg->nblocks) {
            uint8_t *reach = calloc(cfg->nblocks, 1);
            int entry = dec_block_index(cfg, cfg->func_start);
            if (entry < 0) entry = 0;
            if (reach && dec_verify_reachable_map(cfg, entry, reach)) {
                for (size_t i = 0; i < nlines; ++i) {
                    if (!s_lines[i].is_label)
                        continue;
                    int bi = dec_block_index(cfg, s_lines[i].target_va);
                    if (bi >= 0 && !reach[bi]) {
                        char d[96];
                        snprintf(d, sizeof d,
                                 "label 0x%llx targets unreachable block",
                                 (unsigned long long)s_lines[i].target_va);
                        dec_verify_add(v, "unreachable_label", s_lines[i].va, d);
                    }
                }
            }
            free(reach);
        }
    }
    uint64_t unsupported = 0, unsupported_at = 0;
    for (size_t i = 0; i < nlines; ++i) {
        const char *t = s_lines[i].text ? s_lines[i].text : "";
        if (!strncmp(t, "/* unsupported:", 15)) {
            if (!unsupported) unsupported_at = s_lines[i].va;
            unsupported++;
        }
        dec_verify_line_checks(v, &s_lines[i]);
    }
    if (unsupported) {
        char d[96];
        snprintf(d, sizeof d, "%llu instruction(s) not lifted",
                 (unsigned long long)unsupported);
        dec_verify_add(v, "unsupported_instruction", unsupported_at, d);
    }
    dec_verify_uninit_pseudo(v);
    uint8_t *cfgreach = NULL;
    size_t cfnb = cfg ? cfg->nblocks : 0;
    int cfg_all_reach = 0;
    if (cfg && cfnb) {
        cfgreach = calloc(cfnb, 1);
        int *stack = malloc(cfnb * sizeof *stack);
        if (cfgreach && stack) {
            size_t entry = 0;
            for (size_t i = 0; i < cfnb; ++i)
                if (cfg->blocks[i].start == cfg->func_start) { entry = i; break; }
            size_t sp = 0;
            cfgreach[entry] = 1;
            stack[sp++] = (int)entry;
            while (sp) {
                int u = stack[--sp];
                int succ[260];
                int ns = dec_block_succs(cfg, (size_t)u, succ, 260);
                for (int k = 0; k < ns; ++k)
                    if (!cfgreach[succ[k]]) {
                        cfgreach[succ[k]] = 1;
                        stack[sp++] = succ[k];
                    }
            }
            size_t seen = 0;
            for (size_t i = 0; i < cfnb; ++i)
                if (cfgreach[i])
                    seen++;
            cfg_all_reach = (seen == cfnb);
        }
        free(stack);
    }
    /* Every reachable CFG call site should leave at least one emitted line. */
    if (cfg && cfg->ncalls) {
        uint64_t *line_vas = malloc((nlines ? nlines : 1) * sizeof *line_vas);
        size_t nvas = 0;
        if (line_vas) {
            for (size_t i = 0; i < nlines; ++i)
                line_vas[nvas++] = s_lines[i].va;
            if (nvas > 1)
                qsort(line_vas, nvas, sizeof *line_vas, dec_line_compare_u64);
        }
        size_t nb = cfnb;
        uint8_t *reach = cfgreach;
        size_t limit = cfg->ncalls < 256 ? cfg->ncalls : 256;
        for (size_t ci = 0; ci < limit; ++ci) {
            uint64_t site = cfg->calls[ci].site;
            if (reach) {
                size_t lo = 0, hi = nb;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (cfg->blocks[mid].start <= site) lo = mid + 1;
                    else hi = mid;
                }
                if (lo == 0 || site >= cfg->blocks[lo - 1].end)
                    continue;
                if (!reach[lo - 1])
                    continue;
            }
            int found = 0;
            if (line_vas) {
                size_t lo = 0, hi = nvas;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (line_vas[mid] < site) lo = mid + 1;
                    else hi = mid;
                }
                if (lo < nvas && line_vas[lo] == site)
                    found = 1;
            }
            const char *nm = NULL;
            size_t nl = 0;
            if (cfg->calls[ci].name && cfg->calls[ci].name_len) {
                nm = (const char *)cfg->calls[ci].name;
                nl = cfg->calls[ci].name_len;
            } else if (cfg->calls[ci].target) {
                const uint8_t *tnm = NULL;
                size_t tnl = 0;
                if (find_name_for_target(cfg->calls[ci].target, &tnm, &tnl)
                    && tnm && tnl) {
                    nm = (const char *)tnm;
                    nl = tnl;
                }
            }
            if (!found && nm && nl) {
                for (size_t i = 0; i < nlines && !found; ++i) {
                    const char *t = s_lines[i].text;
                    if (!t) continue;
                    size_t tl = strlen(t);
                    for (size_t k = 0; k + nl <= tl; ++k)
                        if (!memcmp(t + k, nm, nl)) { found = 1; break; }
                }
            }
            if (!found && cfg->calls[ci].direct && !cfg->calls[ci].tail) {
                char d[96];
                snprintf(d, sizeof d, "call at 0x%llx has no emitted line",
                         (unsigned long long)site);
                dec_verify_add(v, "dropped_side_effect", site, d);
            }
        }
        free(line_vas);
    }
    if (ir) {
        if (cfg_all_reach) {
            size_t w = 0;
            for (size_t i = 0; i < ir->nverify; ++i)
                if (strcmp(ir->verify[i].kind, "unreachable_block") != 0)
                    ir->verify[w++] = ir->verify[i];
            ir->nverify = w;
        }
        for (size_t i = 0; i < ir->nverify && v->n < DEC_MAX_VERIFY; ++i)
            dec_verify_add(v, ir->verify[i].kind, ir->verify[i].va,
                           ir->verify[i].detail);
    }
    free(cfgreach);
}

static void dec_verify_merge_ir(const DecVerify *v, IRResult *ir)
{
    if (!v || !ir) return;
    for (size_t i = 0; i < v->n && ir->nverify < 32; ++i) {
        int dup = 0;
        for (size_t j = 0; j < ir->nverify; ++j) {
            if (ir->verify[j].va == v->items[i].at
                && !strcmp(ir->verify[j].kind, v->items[i].kind)) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        if (ir->nverify == ir->capverify) {
            size_t nc = ir->capverify ? ir->capverify * 2 : 8;
            if (nc > 32) nc = 32;
            IRVerificationFailure *nf = realloc(ir->verify, nc * sizeof *nf);
            if (!nf) { ir->verify_truncated = 1; break; }
            ir->verify = nf;
            ir->capverify = nc;
        }
        IRVerificationFailure *f = &ir->verify[ir->nverify++];
        f->kind = v->items[i].kind;
        f->va = v->items[i].at;
        snprintf(f->detail, sizeof f->detail, "%s", v->items[i].detail);
    }
}

/* Recover a minimal field struct for an untyped pointer argument that is
   dereferenced at multiple constant offsets. Conservative: requires at least
   two distinct offsets, a direct unmodified argument base, and no DWARF/PE
   struct metadata. */
static void dec_infer_generic_structs(const CFG *cfg, uint64_t func_addr,
                                      int have_dwarf)
{
    memset(dec_gen_struct, 0, sizeof dec_gen_struct);
    dec_gen_struct_used = 0;
    if (!cfg || have_dwarf || G.image_format == IMAGE_FMT_PE
        || !cfg->nblocks || !cfg_ensure_handle())
        return;
    uint16_t written = 0;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            if (!ci->detail)
                continue;
            uint16_t use = 0, def = 0;
            dec_insn_use_def(ci, &use, &def);
            written = (uint16_t)(written | def);
        }
    }
    for (int ai = 0; ai < dec_arg_count; ++ai) {
        int c = dec_arg_regs[ai];
        if (c < 0 || c >= 16 || (written & (1u << c)))
            continue;
        DecGenStruct gs;
        memset(&gs, 0, sizeof gs);
        for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes;
                size_t clen = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                    continue;
                const cs_insn *ci = G.cfg_insn;
                if (!ci->detail)
                    continue;
                if (ci->id == X86_INS_LEA)
                    continue;
                const cs_x86 *x = &ci->detail->x86;
                for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                    const cs_x86_op *op = &x->operands[oi];
                    if (op->type != X86_OP_MEM
                        || op->mem.base == X86_REG_INVALID
                        || op->mem.index != X86_REG_INVALID
                        || reg_canon_idx(op->mem.base) != c)
                        continue;
                    int64_t disp = op->mem.disp;
                    if (disp < 0 || disp > 0x10000)
                        continue;
                    unsigned sz = op->size;
                    if (sz != 1 && sz != 2 && sz != 4 && sz != 8)
                        continue;
                    int found = -1;
                    for (int fi = 0; fi < gs.nfields; ++fi)
                        if (gs.fields[fi].off == (uint32_t)disp) {
                            found = fi;
                            break;
                        }
                    if (found >= 0) {
                        if (sz > gs.fields[found].size)
                            gs.fields[found].size = (uint8_t)sz;
                    } else if (gs.nfields < DEC_GEN_MAX_FIELDS) {
                        gs.fields[gs.nfields].off = (uint32_t)disp;
                        gs.fields[gs.nfields].size = (uint8_t)sz;
                        gs.nfields++;
                    }
                }
            }
        }
        if (gs.nfields < 2)
            continue;
        for (int i = 1; i < gs.nfields; ++i) {
            DecGenField f = gs.fields[i];
            int j = i;
            while (j > 0 && gs.fields[j - 1].off > f.off) {
                gs.fields[j] = gs.fields[j - 1];
                j--;
            }
            gs.fields[j] = f;
        }
        gs.valid = 1;
        snprintf(gs.tname, sizeof gs.tname, "sub_%llx_arg%d",
                 (unsigned long long)func_addr, ai);
        dec_gen_struct[c] = gs;
    }
}

static int emit_decompile_query(Buf *out, uint64_t va, uint64_t line_start, uint64_t line_limit)
{
    if (G.arch != REX_ARCH_X86_64)
        return emit_arch_decompile_query(out, va, line_start, line_limit);
    dec_abi_init();
    dec_naming_reset();
    dec_signature_param_mask = 0;
    dec_xmm_param_mask = 0;
    memset(dec_xmm_param_width, 0, sizeof dec_xmm_param_width);
    memset(dec_xmm_used, 0, sizeof dec_xmm_used);
    if (line_limit == 0) line_limit = 8192;
    if (line_limit > 8192 || line_start > (1ull << 24)
        || line_start > UINT64_MAX - line_limit)
        return AN_ERR_ARGS;
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
    memset(dec_alias_width, 0, sizeof dec_alias_width);
    memset(dec_xmm_alias_name, 0, sizeof dec_xmm_alias_name);
    dec_win_typedef_mask = 0;
    dec_ret_type[0] = 0;
    dec_nlocals = 0;
    RexFunc fcopy;
    if (!fast_resolve_func(va, &fcopy, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(fcopy.addr, fcopy.end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (fcopy.end == 0)
        fcopy.end = cfg.computed_end;
    if (cfg.nblocks > 1)
        qsort(cfg.blocks, cfg.nblocks, sizeof *cfg.blocks, rblock_compare);
    const size_t max_lines = (size_t)(line_start + line_limit);
    dec_page_start = (size_t)line_start;
    size_t nlines = 0;
    int truncated = 0;
    int first_line = 1;
    if (!cfg_ensure_handle()) {
        cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    uint8_t arg_pointer[6] = {0, 0, 0, 0, 0, 0};
    uint8_t ir_ret_width = 0;
    int clear_void = dec_cfg_void_clear_returns(&cfg);
    const int *arg_canon = dec_arg_regs;
    for (size_t ii = 0; ii < cfg.ninsns; ++ii) {
        const RInsn *ri = &cfg.insns[ii];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        if (!G.cfg_insn->detail)
            continue;
        const cs_x86 *x = &G.cfg_insn->detail->x86;
        int is_lea = G.cfg_insn->id == X86_INS_LEA;
        for (uint8_t oi = 0; oi < x->op_count; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            if (op->type == X86_OP_MEM && op->mem.base != X86_REG_INVALID) {
                int bi = reg_canon_idx(op->mem.base);
                if (!is_lea)
                    for (int ai = 0; ai < dec_arg_count; ++ai) {
                        if (bi == arg_canon[ai]) { arg_pointer[ai] = 1; break; }
                    }
                if (is_lea || op->mem.index == X86_REG_INVALID) {
                    int ok = (bi == 6 && op->mem.disp < 0)
                          || (bi == 7 && op->mem.disp > -0x20001 && op->mem.disp < 0x20001);
                    if (ok) {
                        int64_t off = op->mem.disp < 0 ? -op->mem.disp : op->mem.disp;
                        dec_local_add(off, is_lea ? 0 : op->size, op->mem.disp);
                    }
                }
            }
        }
    }
    IRResult dec_ir;
    memset(&dec_ir, 0, sizeof dec_ir);
    int have_dec_ir = 0;
    if (ir_analyze_cfg(&cfg, fcopy.addr, &dec_ir) == AN_OK) {
        have_dec_ir = 1;
        ir_passes_run(&cfg, fcopy.addr, &dec_ir);
        for (int ai = 0; ai < dec_arg_count; ++ai)
            if (dec_ir.pointer_args_mask & (1u << arg_canon[ai]))
                arg_pointer[ai] = 1;
        ir_ret_width = dec_ir.return_width;
    }
    if (dec_nlocals > 1)
        qsort(dec_locals, dec_nlocals, sizeof *dec_locals, dec_local_compare);
    dec_ty_scan(&cfg, fcopy.addr);
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_dec_field(out, "line_start", line_start, &first);
    buf_dec_field(out, "line_limit", line_limit, &first);
    buf_hex_field(out, "addr", fcopy.addr, &first);
    uint64_t end = fcopy.end > cfg.computed_end ? fcopy.end : cfg.computed_end;
    if (end) {
        buf_hex_field(out, "end", end, &first);
        buf_hex_field(out, "size", end - fcopy.addr, &first);
    }
    buf_key(out, "name", &first);
    emit_func_name(out, &fcopy);
    buf_bool_field(out, "symbol", fcopy.name != NULL && fcopy.name_len > 0, &first);
    buf_bool_field(out, "heuristic", 1, &first);
    Buf sig = {0};
    Buf param_vars = {0};
    int param_first = 1;
    const RexDwarfType *sp = NULL;
    DbgBlob dbg_info = {0};
    if (dbg_section(".debug_info", &dbg_info)) {
        ensure_dwarf_loaded();
        sp = dwarf_subprogram_at(fcopy.addr);
    }
    dec_infer_generic_structs(&cfg, fcopy.addr, sp != NULL);
    if (sp) {
        const RexDwarfType *meta = dwarf_metadata_type(sp);
        Buf rtype = {0};
        dwarf_type_label_into(meta->type_off, &rtype, 0);
        if (rtype.len) {
            buf_put(&sig, rtype.data, rtype.len);
            size_t rn = rtype.len < sizeof dec_ret_type - 1 ? rtype.len : sizeof dec_ret_type - 1;
            memcpy(dec_ret_type, rtype.data, rn);
            dec_ret_type[rn] = 0;
        } else {
            buf_lit(&sig, "u64");
        }
        free(rtype.data);
        buf_ch(&sig, ' ');
        char ann_fn[128];
        if (note_c_name_for_va(fcopy.addr, ann_fn, sizeof ann_fn))
            buf_lit(&sig, ann_fn);
        else if (fcopy.name && fcopy.name_len)
            dec_emit_ident_name(&sig, fcopy.name, fcopy.name_len);
        else
            dec_put_name(&sig, fcopy.addr);
        buf_ch(&sig, '(');
        int nparams = 0;
        for (size_t mi = 0; mi < meta->nmembers; ++mi) {
            const RexDwarfMember *m = &meta->members[mi];
            if (m->is_enumerator)
                continue;
            if (nparams) buf_lit(&sig, ", ");
            Buf ptype = {0};
            dwarf_type_label_into(m->type_off, &ptype, 0);
            const char *pt = ptype.len ? (const char *)ptype.data : "u64";
            size_t ptl = ptype.len ? ptype.len : 3;
            if (ptype.len)
                buf_put(&sig, ptype.data, ptype.len);
            else
                buf_lit(&sig, "u64");
            char vname_buf[32];
            const char *vname;
            size_t vname_len;
            if (m->name_len) {
                buf_ch(&sig, ' ');
                buf_put(&sig, m->name, m->name_len);
                vname = (const char *)m->name;
                vname_len = m->name_len;
            } else {
                buf_lit(&sig, " arg");
                buf_dec(&sig, (uint64_t)nparams);
                snprintf(vname_buf, sizeof vname_buf, "arg%d", nparams);
                vname = vname_buf;
                vname_len = strlen(vname);
            }
            unsigned vsize = m->has_type
                ? dwarf_type_width_bits(m->type_off) / 8u : 0;
            dec_emit_var_json(&param_vars, &param_first, vname, vname_len,
                              pt, ptl, "param", nparams, 0, 0, vsize);
            free(ptype.data);
            nparams++;
        }
        if (nparams == 0)
            buf_lit(&sig, "void");
        buf_ch(&sig, ')');
    } else {
        const char *rt = clear_void ? "void" :
                         ir_ret_width == 8 ? "u8" :
                         ir_ret_width == 16 ? "u16" :
                         ir_ret_width == 32 ? "u32" : "u64";
        if (G.image_format == IMAGE_FMT_PE && !clear_void
            && dec_ty_ev.ret_type_set && dec_ty_name(dec_ty_ev.ret_type)[0])
            rt = dec_ty_name(dec_ty_ev.ret_type);
        if (clear_void || ir_ret_width || (G.image_format == IMAGE_FMT_PE
                                           && dec_ty_ev.ret_type_set)) {
            snprintf(dec_ret_type, sizeof dec_ret_type, "%s", rt);
        }
        buf_lit(&sig, rt);
        buf_ch(&sig, ' ');
        char ann_fn[128];
        if (note_c_name_for_va(fcopy.addr, ann_fn, sizeof ann_fn))
            buf_lit(&sig, ann_fn);
        else if (fcopy.name && fcopy.name_len)
            dec_emit_ident_name(&sig, fcopy.name, fcopy.name_len);
        else
            dec_put_name(&sig, fcopy.addr);
        buf_ch(&sig, '(');
        static const char *const sysv_names[6] = {
            "rdi", "rsi", "rdx", "rcx", "r8", "r9"
        };
        static const char *const win_names[4] = {
            "rcx", "rdx", "r8", "r9"
        };
        const char *const *arg_names = G.image_format == IMAGE_FMT_PE
            ? win_names : sysv_names;
        uint8_t arg_used[6] = {0}, arg_width[6] = {0};
        uint8_t arg_final[6] = {0};
        char pe_names[6][48];
        memset(pe_names, 0, sizeof pe_names);
        dec_infer_arg_signature(&cfg, arg_used, arg_width, arg_pointer);
        for (int ai = 0; ai < dec_arg_count; ++ai) {
            if (!arg_used[ai])
                continue;
            uint8_t ft = dec_ty_arg_final(ai, arg_pointer[ai]);
            unsigned w = arg_width[ai];
            if (dec_ty_is_ptr(ft)) {
                w = 64;
            } else {
                uint8_t fb = dec_ty_bytes(ft);
                if (fb && fb * 8u < w)
                    w = fb * 8u;
                uint8_t hint = dec_ty_ev.arg_width_hint[ai];
                if (hint && hint * 8u < w)
                    w = hint * 8u;
            }
            if (!w)
                w = 64;
            arg_final[ai] = ft;
            arg_width[ai] = (uint8_t)w;
            int c = dec_arg_regs[ai];
            if (c >= 0 && c < 16)
                dec_alias_width[c] = (uint8_t)w;
        }
        uint8_t fp_used[8] = {0}, fp_width[8] = {0};
        dec_infer_fp_args(&cfg, fp_used, fp_width);
        for (int i = 0; i < 8; ++i) {
            if (!fp_used[i])
                continue;
            dec_xmm_param_mask = (uint8_t)(dec_xmm_param_mask | (1u << i));
            dec_xmm_param_width[i] = fp_width[i] == 32 ? 32 : 64;
        }
        for (int ai = 0; ai < dec_arg_count; ++ai)
            if (arg_used[ai])
                dec_signature_param_mask = (uint16_t)(dec_signature_param_mask
                                                      | (1u << dec_arg_regs[ai]));
        if (G.image_format == IMAGE_FMT_PE) {
            for (int ai = 0; ai < dec_arg_count; ++ai) {
                if (!arg_used[ai])
                    continue;
                const char *base = NULL;
                if (dec_ty_ev.arg_name_set[ai])
                    base = dec_ty_ev.arg_name[ai];
                if (!base || !*base)
                    base = dec_win_arg_default_name(arg_final[ai]);
                if (!base || !*base)
                    base = NULL;
                char candidate[48];
                if (!base)
                    snprintf(candidate, sizeof candidate, "arg%d", ai);
                else
                    snprintf(candidate, sizeof candidate, "%s", base);
                int dup = 0;
                for (int prev = 0; prev < ai; ++prev) {
                    if (arg_used[prev] && pe_names[prev][0]
                        && !strcmp(pe_names[prev], candidate)) {
                        dup = 1;
                        break;
                    }
                }
                if (dup) {
                    size_t l = strlen(candidate);
                    if (l + 3 < sizeof candidate)
                        snprintf(candidate + l, sizeof candidate - l, "_%d", ai + 1);
                }
                snprintf(pe_names[ai], sizeof pe_names[ai], "%s", candidate);
                int c = dec_arg_regs[ai];
                if (c >= 0 && c < 16) {
                    snprintf(dec_alias_buf[c], sizeof dec_alias_buf[c], "%s", pe_names[ai]);
                    dec_alias_name[c] = dec_alias_buf[c];
                }
            }
        }
        int emitted_args = 0;
        for (int ai = 0; ai < dec_arg_count; ++ai) {
            if (!arg_used[ai])
                continue;
            if (emitted_args) buf_lit(&sig, ", ");
            const char *aty = "u64";
            unsigned asize = 8;
            uint8_t ft = arg_final[ai];
            int is_ptr = ft && dec_ty_is_ptr(ft);
            if (G.image_format == IMAGE_FMT_PE) {
                if (ft && dec_ty_name(ft)[0]) {
                    aty = dec_ty_name(ft);
                    asize = dec_ty_bytes(ft) ? dec_ty_bytes(ft) : 8;
                } else if (is_ptr || arg_pointer[ai]) {
                    aty = "void*";
                    asize = 8;
                } else if (arg_width[ai] == 8) {
                    aty = "u8"; asize = 1;
                } else if (arg_width[ai] == 16) {
                    aty = "u16"; asize = 2;
                } else if (arg_width[ai] == 32) {
                    aty = "int"; asize = 4;
                } else {
                    aty = "u64"; asize = 8;
                }
                buf_lit(&sig, aty);
                buf_ch(&sig, ' ');
                buf_lit(&sig, pe_names[ai]);
            } else {
                int gc = dec_arg_regs[ai];
                const DecGenStruct *gs = (gc >= 0 && gc < 16
                                          && dec_gen_struct[gc].valid)
                                       ? &dec_gen_struct[gc] : NULL;
                if (gs) {
                    aty = gs->tname;
                    asize = 8;
                    dec_gen_struct_used |= 1u << gc;
                    buf_lit(&sig, gs->tname);
                    buf_lit(&sig, "* ");
                } else if (is_ptr || arg_pointer[ai]) {
                    aty = "void*";
                    asize = 8;
                    buf_lit(&sig, "void* ");
                } else if (arg_width[ai] == 8) {
                    aty = "u8";
                    asize = 1;
                    buf_lit(&sig, "u8 ");
                } else if (arg_width[ai] == 16) {
                    aty = "u16";
                    asize = 2;
                    buf_lit(&sig, "u16 ");
                } else if (arg_width[ai] == 32) {
                    aty = "u32";
                    asize = 4;
                    buf_lit(&sig, "u32 ");
                } else {
                    buf_lit(&sig, "u64 ");
                }
                buf_lit(&sig, arg_names[ai]);
            }
            const char *mty = aty;
            unsigned msize = asize;
            int gc_v = dec_arg_regs[ai];
            const DecGenStruct *gs_v = (G.image_format != IMAGE_FMT_PE
                                       && gc_v >= 0 && gc_v < 16
                                       && dec_gen_struct[gc_v].valid)
                                      ? &dec_gen_struct[gc_v] : NULL;
            char gty_v[56];
            if (gs_v) {
                snprintf(gty_v, sizeof gty_v, "%s*", gs_v->tname);
                mty = gty_v;
                msize = 8;
            } else if (is_ptr) {
                mty = dec_ty_name(ft);
                msize = 8;
            } else if (ft == DTY_BOOL) {
                mty = "bool";
                msize = 1;
            } else if (ft && !is_ptr && dec_ty_name(ft)[0]) {
                mty = dec_ty_name(ft);
                msize = dec_ty_bytes(ft) ? dec_ty_bytes(ft) : asize;
            }
            const char *pname = G.image_format == IMAGE_FMT_PE
                ? pe_names[ai] : arg_names[ai];
            dec_emit_var_json(&param_vars, &param_first, pname,
                              strlen(pname), mty, strlen(mty),
                              "param", emitted_args, 0, 0, msize);
            emitted_args++;
        }
        for (int i = 0; i < 8; ++i) {
            if (!(dec_xmm_param_mask & (1u << i)))
                continue;
            if (emitted_args) buf_lit(&sig, ", ");
            buf_lit(&sig, dec_xmm_param_width[i] == 32 ? "float " : "double ");
            buf_lit(&sig, "xmm");
            buf_dec(&sig, (uint64_t)i);
            char xn[16];
            snprintf(xn, sizeof xn, "xmm%d", i);
            const char *fty = dec_xmm_param_width[i] == 32 ? "float" : "double";
            dec_emit_var_json(&param_vars, &param_first, xn, strlen(xn),
                              fty, strlen(fty), "param", emitted_args, 0, 0,
                              dec_xmm_param_width[i] / 8u);
            emitted_args++;
        }
        if (!emitted_args)
            buf_lit(&sig, "void");
        buf_ch(&sig, ')');
    }
    if (sp) {
        const RexDwarfType *meta = dwarf_metadata_type(sp);
        size_t pi = 0, xi = 0;
        for (size_t mi = 0; mi < meta->nmembers; ++mi) {
            const RexDwarfMember *m = &meta->members[mi];
            if (m->is_enumerator)
                continue;
            Buf mt = {0};
            dwarf_type_label_into(m->type_off, &mt, 0);
            int is_fp = 0, fp_w = 64;
            if (mt.len && !memchr(mt.data, '*', mt.len)) {
                if (memmem(mt.data, mt.len, "double", 6) || memmem(mt.data, mt.len, "float", 5))
                    is_fp = 1;
                if (memmem(mt.data, mt.len, "float", 5))
                    fp_w = 32;
            }
            free(mt.data);
            if (is_fp) {
                if (xi >= 8)
                    continue;
                int xr = (int)xi++;
                dec_xmm_param_mask = (uint8_t)(dec_xmm_param_mask | (1u << xr));
                dec_xmm_param_width[xr] = (uint8_t)fp_w;
                if (m->name_len) {
                    size_t n = m->name_len < sizeof dec_xmm_alias_buf[xr] - 1
                             ? m->name_len : sizeof dec_xmm_alias_buf[xr] - 1;
                    memcpy(dec_xmm_alias_buf[xr], m->name, n);
                    dec_xmm_alias_buf[xr][n] = 0;
                } else {
                    snprintf(dec_xmm_alias_buf[xr], sizeof dec_xmm_alias_buf[xr], "arg%zu", pi);
                }
                dec_xmm_alias_name[xr] = dec_xmm_alias_buf[xr];
                pi++;
                continue;
            }
            if (pi >= 6)
                continue;
            int ci = dec_arg_regs[pi < (size_t)dec_arg_count ? pi : 0];
            if (m->name_len) {
                size_t n = m->name_len < sizeof dec_alias_buf[ci] - 1
                         ? m->name_len : sizeof dec_alias_buf[ci] - 1;
                memcpy(dec_alias_buf[ci], m->name, n);
                dec_alias_buf[ci][n] = 0;
            } else {
                snprintf(dec_alias_buf[ci], sizeof dec_alias_buf[ci], "arg%zu", pi);
            }
            dec_alias_name[ci] = dec_alias_buf[ci];
            dec_alias_struct[ci] = m->has_type ? dwarf_pointee_struct(m->type_off) : NULL;
            dec_alias_width[ci] = m->has_type
                ? (uint8_t)dwarf_type_width_bits(m->type_off) : 0;
            pi++;
        }
    }
    DecCtx *dcx = dec_ctx_prepare(&cfg, fcopy.addr, ir_ret_width);
    if (!dcx) {
        free(sig.data);
        free(param_vars.data);
        if (have_dec_ir) ir_result_free(&dec_ir);
        cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    if (dcx->ret_fp && !sp && sig.len > 4 && sig.data[0] == 'u') {
        size_t pos = 0;
        while (pos < sig.len && sig.data[pos] != ' ') pos++;
        if (pos < sig.len) {
            Buf fp_sig = {0};
            buf_lit(&fp_sig, "double");
            buf_put(&fp_sig, sig.data + pos, sig.len - pos);
            if (!fp_sig.failed) {
                free(sig.data);
                sig = fp_sig;
            } else {
                free(fp_sig.data);
            }
        }
    }
    buf_key(out, "signature", &first);
    buf_json_str(out, sig.data, sig.len);
    free(sig.data);
    buf_key(out, "lines", &first);
    buf_ch(out, '[');

    Buf line = {0}, tmp1 = {0}, tmp2 = {0}, condb = {0};
    (void)first_line; (void)nlines; (void)max_lines;
    if (!dec_structure_function(&cfg, fcopy.addr, dcx) || s_oom) {
        sline_free_all();
        dec_ctx_free_current();
        free(param_vars.data);
        if (have_dec_ir) ir_result_free(&dec_ir);
        cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    dec_emit_eh_annotations(&cfg);
    dec_fold_call_temps();
    dec_prune_dead_temp_assignments();
    dec_fold_call_temps();
    dec_rename_single_use_temps();
    dec_prepend_local_decls(dcx);
    DecUncRow *unc_map = dec_build_unc_map(&cfg, have_dec_ir ? &dec_ir : NULL);
    DecVerify dec_verify;
    memset(&dec_verify, 0, sizeof dec_verify);
    dec_verify_collect(&cfg, have_dec_ir ? &dec_ir : NULL, &dec_verify);
    for (size_t vi = 0; vi < dec_verify.n; ++vi)
        dec_ctx_add_partial(dcx, dec_verify.items[vi].kind,
                            dec_verify.items[vi].at,
                            dec_verify.items[vi].detail);
    {
        uint32_t gotos = 0;
        for (size_t li = 0; li < s_nlines; ++li)
            if (s_lines[li].is_goto)
                gotos++;
        dcx->unstructured_edges = gotos;
        if (gotos) {
            char detail[96];
            snprintf(detail, sizeof detail, "%u goto edge(s) retained", gotos);
            dec_ctx_add_partial(dcx, "unstructured_control_flow",
                                fcopy.addr, detail);
        }
        if (cfg.has_unresolved_jump)
            dec_ctx_add_partial(dcx, "unresolved_jump", fcopy.addr,
                                "indirect control flow target unresolved");
        if (cfg.stop && strcmp(cfg.stop_reason, "complete") != 0)
            dec_ctx_add_partial(dcx, "cfg_incomplete", fcopy.addr,
                                cfg.stop_reason[0] ? cfg.stop_reason : "cfg stopped");
        if (dcx->heuristic_arity_calls)
            dec_ctx_add_partial(dcx, "heuristic_arity", fcopy.addr,
                                "one or more call argument counts were inferred");
        if (dcx->unresolved_calls)
            dec_ctx_add_partial(dcx, "unresolved_indirect_call", fcopy.addr,
                                "one or more indirect call targets were unresolved");
    }
    if (notes_any_for_image()) {
        char entry_comment[1024];
        entry_comment[0] = 0;
        int entry_comment_used = 0;
        int have_entry_comment = note_lookup_va(fcopy.addr, 1, entry_comment,
                                                sizeof entry_comment)
                               && entry_comment[0];
        for (size_t li = 0; li < s_nlines; ++li) {
            SDecLine *sl = &s_lines[li];
            if (!sl->text || sl->is_label || sl->synthetic)
                continue;
            char note[1024];
            const char *prefix = NULL;
            if (note_lookup_va(sl->va, 1, note, sizeof note) && note[0]) {
                prefix = "";
                if (sl->va == fcopy.addr)
                    entry_comment_used = 1;
            } else if (note_lookup_va(sl->va, 3, note, sizeof note) && note[0])
                prefix = "bookmark: ";
            else if (note_lookup_va(sl->va, 2, note, sizeof note) && note[0])
                prefix = "type: ";
            if (!prefix && have_entry_comment && !entry_comment_used) {
                memcpy(note, entry_comment, sizeof note);
                note[sizeof note - 1] = 0;
                prefix = "";
                entry_comment_used = 1;
            }
            if (!prefix)
                continue;
            Buf cm = {0};
            buf_lit(&cm, " /* ");
            buf_lit(&cm, prefix);
            for (size_t k = 0; note[k] && cm.len < 900; ++k) {
                char c = note[k];
                if (c == '\n' || c == '\r' || c == '\t')
                    c = ' ';
                if (c == '*' && note[k + 1] == '/') {
                    buf_lit(&cm, "* /");
                    ++k;
                    continue;
                }
                buf_ch(&cm, c);
            }
            buf_lit(&cm, " */");
            if (cm.data && !cm.failed) {
                char *copy = malloc(cm.len + 1);
                if (copy) {
                    memcpy(copy, cm.data, cm.len);
                    copy[cm.len] = 0;
                    sline_append_text(sl, copy);
                    free(copy);
                }
            }
            free(cm.data);
        }
    }
    size_t total_lines = s_nlines;
    unsigned line_conf_min = 1000;
    unsigned line_low_n = 0;
    uint64_t line_low_va = 0;
    for (size_t li = 0; li < total_lines; ++li) {
        const char *p = "lifted";
        unsigned c = 1000;
        dec_line_provenance(&s_lines[li], &cfg, unc_map, dcx, &p, &c);
        if (s_lines[li].synthetic)
            continue;
        if (c < line_conf_min)
            line_conf_min = c;
        if (c <= 700 || !strcmp(p, "unlifted") || !strcmp(p, "heuristic")) {
            if (!line_low_n)
                line_low_va = s_lines[li].va;
            line_low_n++;
        }
    }
    if (line_low_n) {
        char detail[96];
        snprintf(detail, sizeof detail,
                 "%u low-confidence line(s), minimum %.2f",
                 line_low_n, (double)line_conf_min / 1000.0);
        dec_ctx_add_partial(dcx, "low_confidence_node", line_low_va, detail);
    }
    size_t page_start = line_start < total_lines ? (size_t)line_start : total_lines;
    size_t page_end = page_start + (size_t)line_limit;
    if (page_end > total_lines || page_end < page_start)
        page_end = total_lines;
    uint64_t emitted = (uint64_t)(page_end - page_start);
    int page_truncated = page_end < total_lines;
    Buf text = {0};
    for (size_t li = page_start; li < page_end; ++li) {
        if (li > page_start) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "va", s_lines[li].va, &f);
        buf_key(out, "text", &f);
        buf_reset(&text);
        for (unsigned sp = 0; sp < s_lines[li].indent * 2u; ++sp)
            buf_ch(&text, ' ');
        buf_lit(&text, s_lines[li].text);
        buf_json_str(out, text.data, text.len);
        if (s_lines[li].synthetic)
            buf_bool_field(out, "synthetic", 1, &f);
        const char *lprov = "lifted";
        unsigned lconf = 1000;
        dec_line_provenance(&s_lines[li], &cfg, unc_map, dcx, &lprov, &lconf);
        buf_key(out, "provenance", &f);
        buf_json_cstr(out, lprov, strlen(lprov));
        buf_key(out, "confidence", &f);
        char lcbuf[16];
        snprintf(lcbuf, sizeof lcbuf, "%.2f", (double)lconf / 1000.0);
        buf_lit(out, lcbuf);
        buf_ch(out, '}');
    }
    free(text.data);
    sline_free_all();
    buf_ch(out, ']');
    Buf local_vars = {0};
    int local_first = 1;
    for (size_t li = 0; li < dec_nlocals && li < DEC_MAX_LOCALS; ++li) {
        if (sp && !dcx->local_used[li])
            continue;
        char lname[32];
        snprintf(lname, sizeof lname, "local_%llu",
                 (unsigned long long)dec_locals[li].off);
        Buf ltype = {0};
        const char *lt = NULL;
        size_t ltlen = 0;
        unsigned lsize = dec_locals[li].size;
        uint8_t lc = dec_ty_local_final((int)li);
        if (lc == DTY_BOOL) {
            lt = "bool";
            ltlen = 4;
            lsize = 1;
        } else if (lc && dec_ty_is_ptr(lc)) {
            lt = dec_ty_name(lc);
            ltlen = strlen(lt);
            lsize = 8;
        } else if (lc && dec_ty_name(lc)[0]) {
            lt = dec_ty_name(lc);
            ltlen = strlen(lt);
            if (dec_ty_bytes(lc))
                lsize = dec_ty_bytes(lc);
        }
        if (!lt) {
            dec_put_type(&ltype, dec_locals[li].size);
            lt = ltype.data ? (const char *)ltype.data : "u8";
            ltlen = ltype.data ? ltype.len : 2;
        }
        dec_emit_var_json(&local_vars, &local_first, lname, strlen(lname),
                          lt, ltlen, "local", -1, 1,
                          dec_locals[li].stack_offset, lsize);
        free(ltype.data);
    }
    buf_key(out, "variables", &first);
    buf_ch(out, '[');
    if (param_vars.len)
        buf_put(out, param_vars.data, param_vars.len);
    if (param_vars.len && local_vars.len)
        buf_ch(out, ',');
    if (local_vars.len)
        buf_put(out, local_vars.data, local_vars.len);
    buf_ch(out, ']');
    free(param_vars.data);
    free(local_vars.data);
    buf_dec_field(out, "lines_emitted", emitted, &first);
    if (page_truncated)
        buf_dec_field(out, "next_line", line_start + emitted, &first);
    else
        buf_dec_field(out, "total_lines", (uint64_t)total_lines, &first);
    buf_key(out, "stop_reason", &first);
    if (page_truncated)
        buf_json_cstr(out, "line_limit", 10);
    else
        buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
    buf_bool_field(out, "truncated", page_truncated, &first);
    {
        int partial = dcx->npartials > 0;
        buf_key(out, "status", &first);
        buf_json_cstr(out, partial ? "partial" : "complete",
                      partial ? 7 : 8);
        buf_bool_field(out, "partial", partial, &first);
        buf_key(out, "partial_reasons", &first);
        buf_ch(out, '[');
        for (size_t pi = 0; pi < dcx->npartials; ++pi) {
            if (pi) buf_ch(out, ',');
            const DecPartial *pp = &dcx->partials[pi];
            int pf = 1;
            buf_ch(out, '{');
            buf_key(out, "reason", &pf);
            buf_json_cstr(out, pp->reason, strlen(pp->reason));
            buf_hex_field(out, "at", pp->at, &pf);
            buf_key(out, "detail", &pf);
            buf_json_cstr(out, pp->detail, strlen(pp->detail));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_key(out, "inferred", &first);
        buf_ch(out, '[');
        dec_put_json_evidence(out, "prototype", fcopy.addr, 1,
                              "prototype and parameter types inferred from use/API dataflow");
        buf_ch(out, ',');
        dec_put_json_evidence(out, "locals", fcopy.addr, 1,
                              "stack locals and struct types inferred from frame/API use");
        if (dcx->heuristic_arity_calls) {
            buf_ch(out, ',');
            dec_put_json_evidence(out, "call_arity", fcopy.addr, 1,
                                  "one or more call arities inferred heuristically");
        }
        buf_ch(out, ']');
        buf_key(out, "observed", &first);
        buf_ch(out, '[');
        dec_put_json_evidence(out, "abi", fcopy.addr, 1,
                              G.image_format == IMAGE_FMT_PE ? "win64-ms" : "sysv-amd64");
        buf_ch(out, ',');
        if (sp)
            dec_put_json_evidence(out, "dwarf_subprogram", fcopy.addr, 1,
                                  "DWARF prototype and parameter metadata");
        else
            dec_put_json_evidence(out, "cfg", fcopy.addr, 1,
                                  "decoded CFG blocks and instructions");
        buf_ch(out, ',');
        dec_put_json_evidence(out, "imports", 0, 0,
                              G.image_format == IMAGE_FMT_PE
                              ? "PE IAT/GOT slots resolved for direct and indirect calls"
                              : "PLT/GOT slots resolved for imported calls");
        buf_ch(out, ']');
        buf_key(out, "confidence", &first);
        buf_ch(out, '{');
        int cf = 1;
        double conf = 1.0;
        if (dcx->heuristic_arity_calls)
            conf -= 0.04 * (double)(dcx->heuristic_arity_calls < 8 ? dcx->heuristic_arity_calls : 8);
        if (dcx->unstructured_edges)
            conf -= 0.05 * (double)(dcx->unstructured_edges < 6 ? dcx->unstructured_edges : 6);
        if (dcx->unresolved_calls)
            conf -= 0.05 * (double)(dcx->unresolved_calls < 4 ? dcx->unresolved_calls : 4);
        if (dcx->live_unknown_values)
            conf -= 0.01 * (double)(dcx->live_unknown_values < 20 ? dcx->live_unknown_values : 20);
        if (cfg.has_unresolved_jump || cfg.stop)
            conf -= 0.15;
        if (dec_verify.n)
            conf -= 0.05 * (double)(dec_verify.n < 8 ? dec_verify.n : 8);
        if (have_dec_ir && dec_ir.unsupported_rows)
            conf -= 0.08 * (double)(dec_ir.unsupported_rows < 4 ? dec_ir.unsupported_rows : 4);
        double line_min = (double)line_conf_min / 1000.0;
        if (line_min < conf)
            conf = line_min;
        if (conf < 0.0) conf = 0.0;
        if (conf > 1.0) conf = 1.0;
        buf_key(out, "min", &cf);
        char cbuf[32];
        snprintf(cbuf, sizeof cbuf, "%.2f", conf);
        buf_lit(out, cbuf);
        buf_dec_field(out, "abi_assumed_calls", dcx->abi_assumed_calls, &cf);
        buf_dec_field(out, "heuristic_arity_calls", dcx->heuristic_arity_calls, &cf);
        buf_dec_field(out, "live_unknown_values", dcx->live_unknown_values, &cf);
        buf_dec_field(out, "unstructured_edges", dcx->unstructured_edges, &cf);
        buf_ch(out, '}');
        if (have_dec_ir) {
            dec_verify_merge_ir(&dec_verify, &dec_ir);
            int mf = 0;
            irp_emit_metrics(out, &cfg, &dec_ir, &mf);
        } else {
            buf_key(out, "verification", &first);
            buf_ch(out, '{');
            int vf = 1;
            buf_dec_field(out, "checks_run", 5, &vf);
            buf_bool_field(out, "failed", dec_verify.n > 0, &vf);
            buf_lit(out, ",\"failures\":[");
            for (size_t vi = 0; vi < dec_verify.n; ++vi) {
                if (vi) buf_ch(out, ',');
                buf_ch(out, '{');
                int ff = 1;
                buf_key(out, "kind", &ff);
                buf_json_cstr(out, dec_verify.items[vi].kind,
                              strlen(dec_verify.items[vi].kind));
                buf_hex_field(out, "at", dec_verify.items[vi].at, &ff);
                buf_key(out, "detail", &ff);
                buf_json_cstr(out, dec_verify.items[vi].detail,
                              strlen(dec_verify.items[vi].detail));
                buf_ch(out, '}');
            }
            buf_lit(out, "]}");
        }
        buf_key(out, "naming_policy", &first);
        buf_lit(out, "\"symbol>demangled>prototype>type>vN\"");
    }
    buf_ch(out, '}');
    free(unc_map);
    if (have_dec_ir) ir_result_free(&dec_ir);
    free(line.data);
    free(tmp1.data);
    free(tmp2.data);
    free(condb.data);
    dec_ctx_free_current();
    cfg_free(&cfg);
    dec_nlocals = 0;
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
    memset(dec_alias_width, 0, sizeof dec_alias_width);
    return AN_OK;
}


/* Bulk paginated decompilation over the sorted function table. Each item is a
   normal decompile object capped at line_limit; use its next_line with the
   single-function decompile query to continue very large functions. */
static int emit_decompile_all_query(Buf *out, uint64_t cursor, uint64_t limit,
                                    uint64_t line_limit)
{
    if (limit == 0) limit = 8;
    if (limit > 64) limit = 64;
    if (line_limit == 0) line_limit = 128;
    if (line_limit > 2048)
        return AN_ERR_ARGS;
    ensure_functions_expanded();
    size_t idx = 0;
    if (cursor) {
        size_t lo = 0, hi = G.nfuncs;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (G.funcs[mid].addr < cursor) lo = mid + 1;
            else hi = mid;
        }
        idx = lo;
    }
    buf_ch(out, '{');
    int first = 1;
    buf_dec_field(out, "schema_version", 1, &first);
    buf_hex_field(out, "cursor", cursor, &first);
    buf_dec_field(out, "line_limit", line_limit, &first);
    buf_key(out, "items", &first);
    buf_ch(out, '[');
    uint64_t emitted = 0;
    while (idx < G.nfuncs && emitted < limit) {
        Buf item = {0};
        int rc = emit_decompile_query(&item, G.funcs[idx].addr, 0, line_limit);
        if (rc == AN_OK && !item.failed && item.len > 0) {
            if (emitted) buf_ch(out, ',');
            buf_put(out, item.data, item.len);
            emitted++;
        }
        free(item.data);
        idx++;
    }
    buf_ch(out, ']');
    buf_dec_field(out, "count", emitted, &first);
    int has_more = idx < G.nfuncs;
    if (has_more) {
        buf_key(out, "next_cursor", &first);
        buf_hex_str(out, G.funcs[idx].addr);
    }
    buf_key(out, "stop_reason", &first);
    buf_json_cstr(out, has_more ? "page_limit" : "end", has_more ? 10 : 3);
    buf_ch(out, '}');
    return AN_OK;
}
