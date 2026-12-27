typedef struct {
    int valid;
    int kind; /* 0 = compare lhs vs rhs, 1 = result expression, 2 = bitwise test */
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
static const RexDwarfType *dec_alias_struct[16];
static char dec_ret_type[96];
typedef struct {
    int64_t off;
    uint8_t size;
} DecLocal;
static DecLocal dec_locals[64];
static size_t dec_nlocals;

static int dec_local_compare(const void *a, const void *b)
{
    const DecLocal *la = a, *lb = b;
    return la->off < lb->off ? -1 : la->off > lb->off ? 1 : 0;
}

static void dec_local_add(int64_t off, uint8_t size)
{
    if (off <= 0 || dec_nlocals >= 64)
        return;
    for (size_t i = 0; i < dec_nlocals; ++i) {
        if (dec_locals[i].off == off) {
            if (size > dec_locals[i].size)
                dec_locals[i].size = size;
            return;
        }
    }
    dec_locals[dec_nlocals++] = (DecLocal){ off, size ? size : 8 };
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
              || (base_idx == 7 && op->mem.disp > -0x1001 && op->mem.disp < 0x1001);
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

static int dec_string_at_va(uint64_t va, char *out, size_t cap, size_t *len_out)
{
    if (!va || cap < 2 || is_exec_va(va))
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 4)
        return 0;
    size_t limit = avail < 96 ? (size_t)avail : 96;
    size_t n = 0;
    int nul = 0;
    for (; n < limit; ++n) {
        uint8_t c = G.map[off + n];
        if (c == 0) { nul = 1; break; }
        if (c < 32 || c > 126)
            return 0;
        if (n + 1 < cap)
            out[n] = (char)c;
    }
    if (!nul || n < 4)
        return 0;
    if (n >= cap)
        n = cap - 1;
    out[n] = 0;
    if (len_out) *len_out = n;
    return 1;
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
        if (cand && dec_string_at_va(cand, tmp, sizeof tmp, &len)) {
            dec_append_quoted(line, tmp, len);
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
        if (eq) {
            buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") == ("); buf_lit(b, r); buf_ch(b, ')');
        } else if (ne) {
            buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") != ("); buf_lit(b, r); buf_ch(b, ')');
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
        if (eq) { buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") == 0"); return 1; }
        if (ne) { buf_lit(b, "("); buf_lit(b, l); buf_lit(b, ") != 0"); return 1; }
        if (sign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (nosign) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
        if (slt) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") < 0"); return 1; }
        if (sge) { buf_lit(b, "(i64)("); buf_lit(b, l); buf_lit(b, ") >= 0"); return 1; }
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
    uint64_t target_va;
    char *text;
} SDecLine;
static SDecLine *s_lines;
static size_t s_nlines, s_caplines;
static int s_indent;
static int s_oom;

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

static void dec_put_name(Buf *b, uint64_t target)
{
    const uint8_t *nm = NULL;
    size_t nl = 0;
    if (find_name_for_target(target, &nm, &nl) && nl > 0) {
        buf_put(b, nm, nl);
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
    uint64_t branch_va;
    uint64_t branch_target_va;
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

static void dec_render_block(const CFG *cfg, const RBlock *block, DecBlockRender *br)
{
    Buf line = {0}, tmp1 = {0}, tmp2 = {0}, condb = {0};
    int first_line = 1;
    size_t nlines = 0;
    size_t max_lines = SIZE_MAX;
    memset(br, 0, sizeof *br);
    br->switch_jt = -1;
    DCond cond;
    memset(&cond, 0, sizeof cond);
for (uint32_t ii = 0; ii < block->insn_count; ++ii) {
        const RInsn *ri = &cfg->insns[block->first_insn + ii];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn)) {
            buf_reset(&line);
            buf_lit(&line, "asm(\"");
            buf_lit(&line, ri->mnemonic);
            buf_lit(&line, " ");
            buf_lit(&line, ri->operands);
            buf_lit(&line, "\");");
            dec_emit_stmt(NULL, ri->va, &line, &first_line, &nlines, max_lines);
            continue;
        }
        const cs_insn *ci = G.cfg_insn;
        const char *mn = ci->mnemonic;
        const cs_x86 *x = &ci->detail->x86;
        unsigned nop = x->op_count;
        buf_reset(&line);

        if (!strcmp(mn, "nop") || !strcmp(mn, "endbr64") || !strcmp(mn, "endbr32")
            || !strcmp(mn, "nopw") || !strcmp(mn, "nopl") || !strcmp(mn, "data16")
            || !strcmp(mn, "vzeroupper")) {
            continue;
        }
        if ((!strncmp(mn, "mov", 3) || !strncmp(mn, "vmov", 4))
            && strcmp(mn, "movzx") && strcmp(mn, "movsx")
            && strcmp(mn, "movsxd")) {
            if (nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = ");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_ch(&line, ';');
            }
        } else if (!strcmp(mn, "lea") && nop >= 2) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 1);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = ");
            buf_put(&line, tmp2.data, tmp2.len);
            buf_ch(&line, ';');
        } else if (!strcmp(mn, "shrx") && nop >= 3) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
            Buf t3 = {0}; dec_render_op(&t3, &x->operands[2], ci, 0);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = (u64)(");
            buf_put(&line, tmp2.data, tmp2.len);
            buf_lit(&line, ") >> (");
            buf_put(&line, t3.data, t3.len);
            buf_lit(&line, ");");
            free(t3.data);
        } else if ((!strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) && nop >= 2) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = ");
            int srcsz = x->operands[1].size;
            if (!strcmp(mn, "movzx")) {
                buf_lit(&line, "(u64)(u");
                buf_dec(&line, (uint64_t)srcsz * 8);
                buf_lit(&line, ")(");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_ch(&line, ')');
            } else {
                buf_lit(&line, "(i64)(i");
                buf_dec(&line, (uint64_t)srcsz * 8);
                buf_lit(&line, ")(");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_ch(&line, ')');
            }
            buf_ch(&line, ';');
        } else if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "and")
                   || !strcmp(mn, "or") || !strcmp(mn, "xor") || !strcmp(mn, "pxor")
                   || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd") || !strcmp(mn, "shl")
                   || !strcmp(mn, "sal") || !strcmp(mn, "shr") || !strcmp(mn, "sar")
                   || !strcmp(mn, "rol") || !strcmp(mn, "ror")) {
            if (nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                const char *op = !strcmp(mn, "add") ? "+" : !strcmp(mn, "sub") ? "-" :
                                 !strcmp(mn, "and") ? "&" : !strcmp(mn, "or") ? "|" :
                                 (!strcmp(mn, "xor") || !strcmp(mn, "pxor")
                                  || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) ? "^" :
                                 !strcmp(mn, "sar") ? ">>" :
                                 !strcmp(mn, "shr") ? ">>" : !strcmp(mn, "rol") ? "<<<" :
                                 !strcmp(mn, "ror") ? ">>>" : "<<";
                if ((!strcmp(mn, "xor") || !strcmp(mn, "pxor")
                     || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd"))
                    && x->operands[0].type == X86_OP_REG
                    && x->operands[1].type == X86_OP_REG
                    && x->operands[0].reg == x->operands[1].reg) {
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = 0;");
                } else {
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = (");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ") ");
                    buf_lit(&line, op);
                    buf_lit(&line, " (");
                    buf_put(&line, tmp2.data, tmp2.len);
                    buf_lit(&line, ");");
                }
                /* After the assignment the destination text already holds
                   the result, so ZF/SF checks compare that value to zero. */
                if (!strcmp(mn, "add") || !strcmp(mn, "sub")
                    || !strcmp(mn, "and") || !strcmp(mn, "or") || !strcmp(mn, "xor")
                    || !strcmp(mn, "pxor") || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) {
                    cond.valid = 1;
                    cond.kind = 1;
                    dec_copy_buf(cond.lhs, sizeof cond.lhs, &tmp1);
                    cond.rhs[0] = 0;
                } else {
                    cond.valid = 0;
                }
            }
        } else if (!strcmp(mn, "inc") || !strcmp(mn, "dec") || !strcmp(mn, "neg") || !strcmp(mn, "not")) {
            if (nop >= 1) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                if (!strcmp(mn, "inc")) buf_lit(&line, " = (");
                else if (!strcmp(mn, "dec")) buf_lit(&line, " = (");
                else if (!strcmp(mn, "neg")) buf_lit(&line, " = -(");
                else buf_lit(&line, " = ~(");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, ");");
                if (!strcmp(mn, "inc")) {
                    /* fix to += 1 style for readability */
                    line.len = 0;
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = (");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ") + 1;");
                } else if (!strcmp(mn, "dec")) {
                    line.len = 0;
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, " = (");
                    buf_put(&line, tmp1.data, tmp1.len);
                    buf_lit(&line, ") - 1;");
                }
                cond.valid = 0;
            }
        } else if (!strcmp(mn, "cmp") || !strcmp(mn, "test")) {
            if (nop >= 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                cond.valid = 1;
                cond.kind = !strcmp(mn, "test") ? 2 : 0;
                dec_copy_buf(cond.lhs, sizeof cond.lhs, &tmp1);
                dec_copy_buf(cond.rhs, sizeof cond.rhs, &tmp2);
            }
            continue;
        } else if (!strcmp(mn, "jmp") || (mn[0] == 'j' && strcmp(mn, "jmp"))) {
            uint64_t target = 0;
            int direct = 0;
            if (nop >= 1 && x->operands[0].type == X86_OP_IMM) {
                target = (uint64_t)x->operands[0].imm;
                direct = 1;
            }
            if (!strcmp(mn, "jmp")) {
                if (direct) {
                    if (!cfg_has_block(cfg, target)) {
                        buf_lit(&line, "return ");
                        dec_put_name(&line, target);
                        buf_lit(&line, "; /* tail call */");
                    } else {
                        line.len = 0;
                    }
                } else {
                    const RJumpTable *jt = NULL;
                    for (size_t j = 0; j < cfg->njtables; ++j) {
                        if (cfg->jtables[j].site == ri->va) {
                            jt = &cfg->jtables[j];
                            break;
                        }
                    }
                    if (jt && jt->case_count && jt->case_targets) {
                        br->has_switch = 1;
                        br->switch_jt = (int)(jt - cfg->jtables);
                        br->branch_va = ri->va;
                        line.len = 0;
                    } else {
                        buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                        buf_lit(&line, "goto *(");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, "); /* unresolved_jump */");
                    }
                }
            } else {
                br->has_cond = 1;
                br->branch_va = ri->va;
                br->branch_target_va = target;
                buf_reset(&br->cond);
                buf_reset(&br->cond_neg);
                if (direct) {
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
                line.len = 0;
            }
        } else if (!strcmp(mn, "call")) {
            uint64_t target = 0;
            int direct = 0;
            if (nop >= 1 && x->operands[0].type == X86_OP_IMM) {
                target = (uint64_t)x->operands[0].imm;
                direct = 1;
            }
            const uint8_t *iname = NULL;
            size_t iname_len = 0;
            if (!direct && nop >= 1 && x->operands[0].type == X86_OP_MEM
                && x->operands[0].mem.base == X86_REG_RIP) {
                uint64_t got = (uint64_t)(ci->address + ci->size + (uint64_t)x->operands[0].mem.disp);
                const GotRel *gr = got_lookup(got);
                if (gr) {
                    iname = gr->name;
                    iname_len = gr->name_len;
                }
            }
            buf_lit(&line, "call ");
            if (direct) {
                dec_put_name(&line, target);
            } else if (iname) {
                buf_put(&line, iname, iname_len);
            } else {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_lit(&line, "*(");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_ch(&line, ')');
            }
            buf_lit(&line, "();");
            cond.valid = 0;
        } else if (!strcmp(mn, "ret") || !strcmp(mn, "retf")) {
            if (dec_ret_type[0] && strcmp(dec_ret_type, "void") != 0) {
                buf_lit(&line, "return (");
                buf_lit(&line, dec_ret_type);
                buf_lit(&line, ")rax;");
            } else {
                buf_lit(&line, "return rax;");
            }
        } else if (!strcmp(mn, "leave")) {
            buf_lit(&line, "rsp = rbp; rbp = *(u64*)rsp; rsp += 8;");
        } else if (!strcmp(mn, "push")) {
            if (nop >= 1) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_lit(&line, "rsp -= 8; *(u64*)rsp = ");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_ch(&line, ';');
            }
        } else if (!strcmp(mn, "pop")) {
            if (nop >= 1) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = *(u64*)rsp; rsp += 8;");
            }
        } else if (!strcmp(mn, "imul")) {
            if (nop == 2) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = (");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, ") * (");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_lit(&line, ");");
            } else if (nop == 3) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
                Buf t3 = {0}; dec_render_op(&t3, &x->operands[2], ci, 0);
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, " = (");
                buf_put(&line, tmp2.data, tmp2.len);
                buf_lit(&line, ") * (");
                buf_put(&line, t3.data, t3.len);
                buf_lit(&line, ");");
                free(t3.data);
            } else if (nop == 1) {
                buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                buf_lit(&line, "rax = rax * (");
                buf_put(&line, tmp1.data, tmp1.len);
                buf_lit(&line, ");");
            }
            cond.valid = 0;
        } else if (!strcmp(mn, "cqo") || !strcmp(mn, "cdq") || !strcmp(mn, "cwd")) {
            buf_lit(&line, "rdx = (i64)rax < 0 ? -1 : 0;");
        } else if (!strcmp(mn, "cdqe") || !strcmp(mn, "cwde")) {
            buf_lit(&line, "rax = (i64)(i32)rax;");
        } else if (!strcmp(mn, "xchg") && nop >= 2) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
            buf_lit(&line, "swap(");
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, ", ");
            buf_put(&line, tmp2.data, tmp2.len);
            buf_lit(&line, ");");
        } else if (!strncmp(mn, "set", 3) && nop >= 1) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = (");
            buf_reset(&condb);
            char jn[16];
            snprintf(jn, sizeof jn, "j%s", mn + 3);
            dec_build_cond(&cond, jn, &condb);
            buf_put(&line, condb.data, condb.len);
            buf_lit(&line, ") ? 1 : 0;");
        } else if (!strncmp(mn, "cmov", 4) && nop >= 2) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_reset(&tmp2); dec_render_op(&tmp2, &x->operands[1], ci, 0);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = (");
            char jn[16];
            snprintf(jn, sizeof jn, "j%s", mn + 4);
            buf_reset(&condb);
            dec_build_cond(&cond, jn, &condb);
            buf_put(&line, condb.data, condb.len);
            buf_lit(&line, ") ? (");
            buf_put(&line, tmp2.data, tmp2.len);
            buf_lit(&line, ") : (");
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, ");");
        } else if ((!strcmp(mn, "vpxor") || !strcmp(mn, "vxorps")
                    || !strcmp(mn, "vxorpd") || !strcmp(mn, "pxor")
                    || !strcmp(mn, "xorps") || !strcmp(mn, "xorpd")) && nop >= 3
                   && x->operands[0].type == X86_OP_REG
                   && x->operands[1].type == X86_OP_REG
                   && x->operands[2].type == X86_OP_REG
                   && x->operands[0].reg == x->operands[1].reg
                   && x->operands[0].reg == x->operands[2].reg) {
            buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
            buf_put(&line, tmp1.data, tmp1.len);
            buf_lit(&line, " = 0;");
        } else if (!strcmp(mn, "syscall") || !strcmp(mn, "sysenter") || !strcmp(mn, "int")) {
            buf_lit(&line, "syscall;");
            cond.valid = 0;
        } else if (!strcmp(mn, "ud2")) {
            buf_lit(&line, "__builtin_trap();");
        } else {
            /* Preserve unknown/unsupported instructions as explicit asm. */
            buf_lit(&line, "asm(\"");
            for (size_t k = 0; ri->mnemonic[k]; ++k) {
                char ch = ri->mnemonic[k];
                if (ch == '"' || ch == '\\') buf_ch(&line, '\\');
                buf_ch(&line, ch);
            }
            if (ri->operands[0]) {
                buf_ch(&line, ' ');
                for (size_t k = 0; ri->operands[k]; ++k) {
                    char ch = ri->operands[k];
                    if (ch == '"' || ch == '\\') buf_ch(&line, '\\');
                    buf_ch(&line, ch);
                }
            }
            buf_lit(&line, "\");");
        }
        if (line.len == 0) {
            /* Instruction was elided but may still have affected flags. */
            continue;
        }
        dec_annotate_strings(&line, ci);
        dec_annotate_cond(&line, &cond);
        dec_emit_stmt(NULL, ri->va, &line, &first_line, &nlines, max_lines);
    }
    free(line.data);
    free(tmp1.data);
    free(tmp2.data);
    free(condb.data);
}

/* Structured control-flow recovery                                         */

typedef struct {
    const CFG *cfg;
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

static int si_popcount(const uint64_t *bits, int words)
{
    int n = 0;
    for (int i = 0; i < words; ++i)
        n += __builtin_popcountll(bits[i]);
    return n;
}

static void si_fill_ones(uint64_t *bits, int words, int nbits)
{
    for (int i = 0; i < words; ++i)
        bits[i] = ~0ull;
    if (nbits & 63)
        bits[words - 1] &= (1ull << (nbits & 63)) - 1;
    else if (words > 0)
        bits[words - 1] = ~0ull;
    if ((nbits & 63) == 0 && words > 0 && nbits < words * 64)
        bits[words - 1] = ~0ull;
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
    memset(si, 0, sizeof *si);
}

static int dec_struct_prepare(const CFG *cfg, StructInfo *si)
{
    memset(si, 0, sizeof *si);
    int n = (int)cfg->nblocks;
    si->cfg = cfg;
    si->n = n;
    if (n <= 0)
        return 0;
    int words = (n + 63) / 64;
    int pwords = (n + 1 + 63) / 64;
    si->words = words;
    si->pwords = pwords;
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
    si->pdom = calloc(((size_t)n + 1) * (size_t)pwords, sizeof *si->pdom);
    int *eu = NULL, *ev = NULL;
    size_t ne = 0, cape = 0;
    if (!si->adj_start || !si->pred_start || !si->idom || !si->ipdom
        || !si->reachable || !si->can_exit || !si->exit_edge || !si->visited
        || !si->loop_header || !si->cond_true || !si->cond_false || !si->jump_to
        || !si->fall_to || !si->switch_jt || !si->cond_true_ext || !si->jump_ext
        || !si->dom || !si->pdom)
        goto fail;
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
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            uint64_t tva = b->succ_va[e];
            uint8_t k = b->succ_kind[e];
            int v = dec_block_index(cfg, tva);
            if (k == 1) {
                si->fall_to[i] = v;
                si->cond_false[i] = v;
                if (v < 0) si->exit_edge[i] = 1;
            } else if (k == 2) {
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
        if (b->unresolved_indirect)
            si->exit_edge[i] = 1;
        if (nt == 0)
            si->exit_edge[i] = 1;
        for (int q = 0; q < nt; ++q) {
            if (ne == cape) {
                size_t nc = cape ? cape * 2 : 512;
                int *nu = realloc(eu, nc * sizeof *nu);
                int *nv = realloc(ev, nc * sizeof *nv);
                if (!nu || !nv) { free(nu); free(nv); goto fail; }
                eu = nu; ev = nv; cape = nc;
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

    int *stack = malloc((size_t)n * sizeof *stack);
    uint64_t *tmpd = malloc((size_t)words * sizeof *tmpd);
    uint64_t *tmpp = malloc((size_t)pwords * sizeof *tmpp);
    if (!stack || !tmpd || !tmpp) { free(stack); free(tmpd); free(tmpp); goto fail; }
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

    for (int i = 0; i < n; ++i) {
        if (!si->reachable[i]) continue;
        si_fill_ones(si->dom + (size_t)i * words, words, n);
    }
    memset(si->dom + (size_t)si->entry * words, 0, (size_t)words * sizeof(uint64_t));
    si_set(si->dom + (size_t)si->entry * words, si->entry);
    for (int iter = 0; iter < 10000; ++iter) {
        int changed = 0;
        for (int b = 0; b < n; ++b) {
            if (!si->reachable[b] || b == si->entry) continue;
            si_fill_ones(tmpd, words, n);
            int first = 1;
            for (int e = si->pred_start[b]; e < si->pred_start[b + 1]; ++e) {
                int pr = si->pred_items[e];
                if (!si->reachable[pr]) continue;
                uint64_t *drow = si->dom + (size_t)pr * words;
                if (first) {
                    memcpy(tmpd, drow, (size_t)words * sizeof(uint64_t));
                    first = 0;
                } else {
                    for (int w = 0; w < words; ++w) tmpd[w] &= drow[w];
                }
            }
            if (first)
                memset(tmpd, 0, (size_t)words * sizeof(uint64_t));
            si_set(tmpd, b);
            uint64_t *brow = si->dom + (size_t)b * words;
            if (memcmp(brow, tmpd, (size_t)words * sizeof(uint64_t)) != 0) {
                memcpy(brow, tmpd, (size_t)words * sizeof(uint64_t));
                changed = 1;
            }
        }
        if (!changed) break;
    }
    for (int b = 0; b < n; ++b) {
        if (!si->reachable[b] || b == si->entry) { si->idom[b] = -1; continue; }
        uint64_t *brow = si->dom + (size_t)b * words;
        int best = -1, bestp = -1;
        for (int d = 0; d < n; ++d) {
            if (d == b || !si->reachable[d] || !si_bit(brow, d)) continue;
            int pop = si_popcount(si->dom + (size_t)d * words, words);
            if (pop > bestp) { bestp = pop; best = d; }
        }
        si->idom[b] = best;
    }
    uint64_t *exit_row = si->pdom + (size_t)n * pwords;
    si_set(exit_row, n);
    for (int b = 0; b < n; ++b) {
        if (!si->reachable[b] || !si->can_exit[b]) continue;
        si_fill_ones(si->pdom + (size_t)b * pwords, pwords, n + 1);
    }
    for (int iter = 0; iter < 10000; ++iter) {
        int changed = 0;
        for (int b = 0; b < n; ++b) {
            if (!si->reachable[b] || !si->can_exit[b]) continue;
            int first = 1;
            int empty = 0;
            if (si->exit_edge[b]) {
                memcpy(tmpp, exit_row, (size_t)pwords * sizeof(uint64_t));
                first = 0;
            }
            for (int e = si->adj_start[b]; e < si->adj_start[b + 1]; ++e) {
                int v = si->adj_items[e];
                if (!si->reachable[v]) continue;
                if (!si->can_exit[v]) {
                    memset(tmpp, 0, (size_t)pwords * sizeof(uint64_t));
                    first = 0;
                    empty = 1;
                    break;
                }
                uint64_t *srow = si->pdom + (size_t)v * pwords;
                if (first) {
                    memcpy(tmpp, srow, (size_t)pwords * sizeof(uint64_t));
                    first = 0;
                } else {
                    for (int w = 0; w < pwords; ++w) tmpp[w] &= srow[w];
                }
            }
            (void)empty;
            if (first)
                memset(tmpp, 0, (size_t)pwords * sizeof(uint64_t));
            si_set(tmpp, b);
            uint64_t *brow = si->pdom + (size_t)b * pwords;
            if (memcmp(brow, tmpp, (size_t)pwords * sizeof(uint64_t)) != 0) {
                memcpy(brow, tmpp, (size_t)pwords * sizeof(uint64_t));
                changed = 1;
            }
        }
        if (!changed) break;
    }
    for (int b = 0; b < n; ++b) {
        si->ipdom[b] = -1;
        if (!si->reachable[b] || !si->can_exit[b]) continue;
        uint64_t *brow = si->pdom + (size_t)b * pwords;
        if (!si_bit(brow, n)) continue;
        int best = -1, bestp = -1;
        for (int d = 0; d <= n; ++d) {
            if (d == b || !si_bit(brow, d)) continue;
            const uint64_t *drow = d == n ? exit_row : si->pdom + (size_t)d * pwords;
            int pop = si_popcount(drow, pwords);
            if (pop > bestp) { bestp = pop; best = d; }
        }
        si->ipdom[b] = (best >= 0 && best < n) ? best : -1;
    }
    for (int u = 0; u < n; ++u) {
        if (!si->reachable[u]) continue;
        for (int e = si->adj_start[u]; e < si->adj_start[u + 1]; ++e) {
            int v = si->adj_items[e];
            if (v >= 0 && v < n && si->reachable[v]
                && si_bit(si->dom + (size_t)u * words, v))
                si->loop_header[v] = 1;
        }
    }
    free(stack); free(tmpd); free(tmpp);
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
    sline_push(va, (const char *)b.data, b.len, 0, target);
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
    sline_push(va, (const char *)b.data, b.len, 0, tgt);
    free(b.data);
}

static void dec_push_brace_line(uint64_t va, const char *text)
{
    sline_push(va, text, strlen(text), 0, 0);
}

static int dec_struct_build(StructInfo *si, int start, int stop, int loop_hdr,
                            int loop_after, const uint64_t *loop_set, int at_header);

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
    dec_put_canon_reg(&line, jt->index_reg);
    buf_lit(&line, ") {");
    sline_push(cva, (const char *)line.data, line.len, 0, 0);
    free(line.data);

    int merge = si->ipdom[b];
    if (merge == b)
        merge = -1;
    s_indent++;
    uint32_t cj = 0;
    while (cj < jt->case_count) {
        uint64_t tva = jt->case_targets ? jt->case_targets[cj] : 0;
        uint32_t cj2 = cj + 1;
        while (cj2 < jt->case_count && jt->case_targets
               && jt->case_targets[cj2] == tva)
            cj2++;
        for (uint32_t k = cj; k < cj2; ++k) {
            Buf lbl = {0};
            buf_lit(&lbl, "case ");
            buf_dec(&lbl, k);
            buf_ch(&lbl, ':');
            sline_push(cva, (const char *)lbl.data, lbl.len, 0, 0);
            free(lbl.data);
        }
        if (!tva) {
            s_indent++;
            sline_push(cva, "break;", 6, 0, 0);
            s_indent--;
        } else {
            int t = dec_block_index(cfg, tva);
            if (t < 0) {
                s_indent++;
                dec_push_action(cva, 3, tva);
                s_indent--;
            } else if ((merge >= 0 && t == merge)
                       || (stop >= 0 && t == stop)) {
                s_indent++;
                sline_push(cva, "break;", 6, 0, 0);
                s_indent--;
            } else if (loop_hdr >= 0 && !si_bit(loop_set, t)) {
                s_indent++;
                dec_push_goto_line(cva, cfg->blocks[t].start);
                s_indent--;
            } else if (si->visited[t]) {
                s_indent++;
                dec_push_goto_line(cva, cfg->blocks[t].start);
                s_indent--;
            } else {
                size_t before = s_nlines;
                s_indent++;
                dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
                int terminated = 0;
                if (s_nlines > before) {
                    const char *last = s_lines[s_nlines - 1].text;
                    if (!strncmp(last, "return", 6) || !strncmp(last, "break", 5)
                        || !strncmp(last, "continue", 8) || !strncmp(last, "goto", 4)
                        || !strcmp(last, "}"))
                        terminated = 1;
                }
                if (!terminated)
                    sline_push(cva, "break;", 6, 0, 0);
                s_indent--;
            }
        }
        cj = cj2;
    }
    s_indent--;
    dec_push_brace_line(cva, "}");
    return merge;
}

static int dec_struct_emit_loop(StructInfo *si, int h)
{
    uint64_t *set = calloc((size_t)si->words, sizeof *set);
    if (!set)
        return -1;
    if (!dec_collect_loop(si, h, set)) {
        free(set);
        return -1;
    }
    int after = dec_loop_after_block(si, h, set);
    uint64_t hva = si->cfg->blocks[h].start;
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
    return after;
}

static int dec_struct_build(StructInfo *si, int start, int stop, int loop_hdr,
                            int loop_after, const uint64_t *loop_set, int at_header)
{
    const CFG *cfg = si->cfg;
    int b = start;
    while (b >= 0) {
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
        dec_render_block(cfg, block, &br);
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
            int t_out = (loop_hdr >= 0) ? (t < 0 || !si_bit(loop_set, t)) : (t < 0);
            int f_out = (loop_hdr >= 0) ? (f < 0 || !si_bit(loop_set, f)) : (f < 0);
            if (loop_hdr >= 0 && (t_out || f_out)) {
                int kt = 4, kf = 4;
                uint64_t tt = 0, tf = 0;
                if (t >= 0) {
                    if (!si_bit(loop_set, t)) {
                        if (t == loop_after) kt = 0;
                        else { kt = 2; tt = cfg->blocks[t].start; }
                    } else if (t == loop_hdr) {
                        kt = 1;
                    }
                } else if (br.branch_target_va) {
                    kt = 3; tt = br.branch_target_va;
                }
                if (f >= 0) {
                    if (!si_bit(loop_set, f)) {
                        if (f == loop_after) kf = 0;
                        else { kf = 2; tf = cfg->blocks[f].start; }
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
                if (br.branch_target_va)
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
            if (merge == b)
                merge = -1;
            if (merge == f) {
                Buf condline = {0};
                buf_lit(&condline, "if (");
                buf_put(&condline, br.cond.data, br.cond.len);
                buf_lit(&condline, ") {");
                sline_push(bva, (const char *)condline.data, condline.len, 0, 0);
                free(condline.data);
                s_indent++;
                dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "}");
                free(br.cond.data); free(br.cond_neg.data);
                b = merge;
                continue;
            }
            if (merge == t) {
                Buf condline = {0};
                buf_lit(&condline, "if (");
                buf_put(&condline, br.cond_neg.data, br.cond_neg.len);
                buf_lit(&condline, ") {");
                sline_push(bva, (const char *)condline.data, condline.len, 0, 0);
                free(condline.data);
                s_indent++;
                dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "}");
                free(br.cond.data); free(br.cond_neg.data);
                b = merge;
                continue;
            }
            if (merge >= 0) {
                Buf condline = {0};
                buf_lit(&condline, "if (");
                buf_put(&condline, br.cond.data, br.cond.len);
                buf_lit(&condline, ") {");
                sline_push(bva, (const char *)condline.data, condline.len, 0, 0);
                free(condline.data);
                s_indent++;
                dec_struct_build(si, t, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "} else {");
                s_indent++;
                dec_struct_build(si, f, merge, loop_hdr, loop_after, loop_set, 0);
                s_indent--;
                dec_push_brace_line(bva, "}");
                free(br.cond.data); free(br.cond_neg.data);
                b = merge;
                continue;
            }
            Buf condline = {0};
            buf_lit(&condline, "if (");
            buf_put(&condline, br.cond.data, br.cond.len);
            buf_lit(&condline, ") {");
            sline_push(bva, (const char *)condline.data, condline.len, 0, 0);
            free(condline.data);
            s_indent++;
            dec_struct_build(si, t, -1, loop_hdr, loop_after, loop_set, 0);
            s_indent--;
            dec_push_brace_line(bva, "} else {");
            s_indent++;
            dec_struct_build(si, f, -1, loop_hdr, loop_after, loop_set, 0);
            s_indent--;
            dec_push_brace_line(bva, "}");
            free(br.cond.data); free(br.cond_neg.data);
            return 0;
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
                        buf_put(out, nm, nl);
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
        if (l->is_label || l->target_va == 0 || !strstr(l->text, "goto "))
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
                && !strchr(b->text, '{') && !strchr(b->text, '}')) {
                size_t blen = strlen(b->text);
                char *joined = malloc(alen + blen + 3);
                if (joined) {
                    memcpy(joined, a->text, alen - 2);
                    joined[alen - 2] = ' ';
                    memcpy(joined + alen - 1, b->text, blen + 1);
                    free(a->text);
                    a->text = joined;
                    if (b->target_va)
                        a->target_va = b->target_va;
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

static void dec_prune_lines(void)
{
    if (!s_lines || s_nlines == 0)
        return;
    uint8_t *dead = calloc(s_nlines, 1);
    if (!dead)
        return;
    for (size_t i = 0; i + 1 < s_nlines; ++i) {
        if (s_lines[i].is_label || s_lines[i].target_va == 0)
            continue;
        if (s_lines[i + 1].is_label
            && s_lines[i + 1].target_va == s_lines[i].target_va)
            dead[i] = 1;
    }
    uint64_t *refs = malloc(s_nlines * sizeof *refs);
    size_t nr = 0;
    if (!refs) { free(dead); return; }
    for (size_t i = 0; i < s_nlines; ++i) {
        if (dead[i] || s_lines[i].is_label || s_lines[i].target_va == 0)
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
        if (s_lines[i].is_label && s_lines[i].target_va != 0) {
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

static int dec_structure_function(const CFG *cfg, uint64_t func_start)
{
    (void)func_start;
    StructInfo si;
    if (!dec_struct_prepare(cfg, &si))
        return 0;
    dec_struct_build(&si, si.entry, -1, -1, -1, NULL, 0);
    for (int i = 0; i < si.n; ++i) {
        if (!si.visited[i])
            dec_struct_build(&si, i, -1, -1, -1, NULL, 0);
    }
    dec_prune_lines();
    dec_collapse_single_line_ifs();
    dec_prune_lines();
    dec_annotate_gotos(cfg);
    dec_struct_free(&si);
    return 1;
}

static int emit_decompile_query(Buf *out, uint64_t va, uint64_t line_start, uint64_t line_limit)
{
    if (line_limit == 0) line_limit = 8192;
    if (line_limit > 8192 || line_start > (1ull << 24)
        || line_start > UINT64_MAX - line_limit)
        return AN_ERR_ARGS;
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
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
    static const int arg_canon[6] = { 5, 4, 3, 2, 8, 9 };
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
        for (uint8_t oi = 0; oi < x->op_count; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            if (op->type == X86_OP_MEM && op->mem.base != X86_REG_INVALID) {
                int bi = reg_canon_idx(op->mem.base);
                for (int ai = 0; ai < 6; ++ai) {
                    if (bi == arg_canon[ai]) { arg_pointer[ai] = 1; break; }
                }
                if (op->mem.index == X86_REG_INVALID && op->mem.disp != 0) {
                    int ok = (bi == 6 && op->mem.disp < 0)
                          || (bi == 7 && op->mem.disp > -0x1001 && op->mem.disp < 0x1001);
                    if (ok) {
                        int64_t off = op->mem.disp < 0 ? -op->mem.disp : op->mem.disp;
                        dec_local_add(off, op->size);
                    }
                }
            }
        }
    }
    {
        IRResult irres;
        if (ir_analyze_cfg(&cfg, fcopy.addr, &irres) == AN_OK) {
            for (int ai = 0; ai < 6; ++ai)
                if (irres.pointer_args_mask & (1u << arg_canon[ai]))
                    arg_pointer[ai] = 1;
            ir_ret_width = irres.return_width;
            ir_result_free(&irres);
        }
    }
    if (dec_nlocals > 1)
        qsort(dec_locals, dec_nlocals, sizeof *dec_locals, dec_local_compare);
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
    buf_key(out, "signature", &first);
    Buf sig = {0};
    const RexDwarfType *sp = NULL;
    DbgBlob dbg_info = {0};
    if (dbg_section(".debug_info", &dbg_info)) {
        ensure_dwarf_loaded();
        sp = dwarf_subprogram_at(fcopy.addr);
    }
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
        if (fcopy.name && fcopy.name_len)
            buf_put(&sig, fcopy.name, fcopy.name_len);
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
            if (ptype.len)
                buf_put(&sig, ptype.data, ptype.len);
            else
                buf_lit(&sig, "u64");
            free(ptype.data);
            if (m->name_len) {
                buf_ch(&sig, ' ');
                buf_put(&sig, m->name, m->name_len);
            } else {
                buf_lit(&sig, " arg");
                buf_dec(&sig, (uint64_t)nparams);
            }
            nparams++;
        }
        if (nparams == 0)
            buf_lit(&sig, "void");
        buf_ch(&sig, ')');
    } else {
        const char *rt = ir_ret_width == 8 ? "u8" :
                         ir_ret_width == 16 ? "u16" :
                         ir_ret_width == 32 ? "u32" : "u64";
        if (ir_ret_width) {
            snprintf(dec_ret_type, sizeof dec_ret_type, "%s", rt);
        }
        buf_lit(&sig, rt);
        buf_ch(&sig, ' ');
        if (fcopy.name && fcopy.name_len)
            buf_put(&sig, fcopy.name, fcopy.name_len);
        else
            dec_put_name(&sig, fcopy.addr);
        buf_ch(&sig, '(');
        static const char *const arg_names[6] = {
            "rdi", "rsi", "rdx", "rcx", "r8", "r9"
        };
        for (int ai = 0; ai < 6; ++ai) {
            if (ai) buf_lit(&sig, ", ");
            buf_lit(&sig, arg_pointer[ai] ? "void* " : "u64 ");
            buf_lit(&sig, arg_names[ai]);
        }
        buf_ch(&sig, ')');
    }
    buf_json_str(out, sig.data, sig.len);
    free(sig.data);
    if (sp) {
        const RexDwarfType *meta = dwarf_metadata_type(sp);
        static const int arg_regs[6] = { 5, 4, 3, 2, 8, 9 };
        size_t pi = 0;
        for (size_t mi = 0; mi < meta->nmembers && pi < 6; ++mi) {
            const RexDwarfMember *m = &meta->members[mi];
            if (m->is_enumerator)
                continue;
            int ci = arg_regs[pi];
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
            pi++;
        }
    }
    buf_key(out, "lines", &first);
    buf_ch(out, '[');

    Buf line = {0}, tmp1 = {0}, tmp2 = {0}, condb = {0};
    for (size_t li = 0; li < dec_nlocals; ++li) {
        buf_reset(&line);
        dec_put_type(&line, dec_locals[li].size);
        buf_ch(&line, ' ');
        buf_lit(&line, "local_");
        buf_dec(&line, (uint64_t)dec_locals[li].off);
        buf_lit(&line, ";");
        dec_emit_stmt(NULL, fcopy.addr, &line, &first_line, &nlines, max_lines);
    }
    dec_structure_function(&cfg, fcopy.addr);
    dec_emit_eh_annotations(&cfg);
    size_t total_lines = s_nlines;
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
        buf_ch(out, '}');
    }
    free(text.data);
    sline_free_all();
    buf_ch(out, ']');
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
    buf_ch(out, '}');
    free(line.data);
    free(tmp1.data);
    free(tmp2.data);
    free(condb.data);
    cfg_free(&cfg);
    dec_nlocals = 0;
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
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
