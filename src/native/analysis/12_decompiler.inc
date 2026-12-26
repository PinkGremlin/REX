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

static int dec_emit_stmt(Buf *out, uint64_t va, const Buf *text,
                         int *first_line, size_t *nlines, size_t max_lines)
{
    size_t idx = *nlines;
    if (idx >= max_lines)
        return 0;
    (*nlines)++;
    if (idx < dec_page_start)
        return 1;
    if (!*first_line)
        buf_ch(out, ',');
    *first_line = 0;
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "va", va, &f);
    buf_key(out, "text", &f);
    buf_json_str(out, text->data, text->len);
    buf_ch(out, '}');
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
        buf_lit(&sig, "u64 ");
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
    for (size_t li = 0; li < dec_nlocals && !truncated; ++li) {
        buf_reset(&line);
        dec_put_type(&line, dec_locals[li].size);
        buf_ch(&line, ' ');
        buf_lit(&line, "local_");
        buf_dec(&line, (uint64_t)dec_locals[li].off);
        buf_lit(&line, ";");
        if (!dec_emit_stmt(out, fcopy.addr, &line, &first_line, &nlines, max_lines))
            truncated = 1;
    }
    for (size_t bi = 0; bi < cfg.nblocks && !truncated; ++bi) {
        const RBlock *block = &cfg.blocks[bi];
        buf_reset(&line);
        dec_label(&line, block->start);
        if (!dec_emit_stmt(out, block->start, &line, &first_line, &nlines, max_lines)) {
            truncated = 1;
            break;
        }
        DCond cond;
        memset(&cond, 0, sizeof cond);
        for (uint32_t ii = 0; ii < block->insn_count && !truncated; ++ii) {
            const RInsn *ri = &cfg.insns[block->first_insn + ii];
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
                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines)) truncated = 1;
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
                        if (cfg_has_block(&cfg, target)) {
                            buf_lit(&line, "goto ");
                            dec_label(&line, target);
                            line.data[line.len - 1] = ';';
                        } else {
                            buf_lit(&line, "return ");
                            dec_put_name(&line, target);
                            buf_lit(&line, "; /* tail call */");
                        }
                    } else {
                        const RJumpTable *jt = NULL;
                        for (size_t j = 0; j < cfg.njtables; ++j) {
                            if (cfg.jtables[j].site == ri->va) {
                                jt = &cfg.jtables[j];
                                break;
                            }
                        }
                        if (jt && jt->case_count && jt->case_targets) {
                            cond.valid = 0;
                            buf_reset(&line);
                            buf_lit(&line, "/* switch jump table ");
                            buf_hex(&line, jt->table_base);
                            buf_lit(&line, ", ");
                            buf_dec(&line, jt->case_count);
                            buf_lit(&line, " cases */");
                            if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                truncated = 1;
                            if (!truncated) {
                                buf_reset(&line);
                                buf_lit(&line, "switch (");
                                dec_put_canon_reg(&line, jt->index_reg);
                                buf_lit(&line, ") {");
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            for (uint32_t cj = 0; cj < jt->case_count && !truncated; ++cj) {
                                buf_reset(&line);
                                buf_lit(&line, "  case ");
                                buf_dec(&line, (uint64_t)cj);
                                buf_lit(&line, ": ");
                                uint64_t tgt = jt->case_targets[cj];
                                if (tgt) {
                                    buf_lit(&line, "goto ");
                                    dec_label(&line, tgt);
                                    line.data[line.len - 1] = ';';
                                } else {
                                    buf_lit(&line, "break;");
                                }
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            if (!truncated) {
                                buf_reset(&line);
                                buf_ch(&line, '}');
                                if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines))
                                    truncated = 1;
                            }
                            line.len = 0;
                            continue;
                        }
                        buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                        buf_lit(&line, "goto *(");
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ");");
                    }
                } else {
                    buf_lit(&line, "if (");
                    if (direct) {
                        buf_reset(&condb);
                        dec_build_cond(&cond, mn, &condb);
                        buf_put(&line, condb.data, condb.len);
                    } else {
                        buf_lit(&line, "flags_");
                        buf_lit(&line, mn);
                        buf_lit(&line, "()");
                    }
                    buf_lit(&line, ") goto ");
                    if (direct && cfg_has_block(&cfg, target)) {
                        dec_label(&line, target);
                        line.data[line.len - 1] = ';';
                    } else if (direct) {
                        buf_lit(&line, "L_unknown;");
                    } else {
                        buf_lit(&line, "*(");
                        buf_reset(&tmp1); dec_render_op(&tmp1, &x->operands[0], ci, 0);
                        buf_put(&line, tmp1.data, tmp1.len);
                        buf_lit(&line, ");");
                    }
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
            if (!dec_emit_stmt(out, ri->va, &line, &first_line, &nlines, max_lines)) {
                truncated = 1;
                break;
            }
        }
        /* Explicit fallthrough edge when the next sorted block differs. */
        if (!truncated && block->succ_count > 0 && bi + 1 < cfg.nblocks) {
            for (uint8_t e = 0; e < block->succ_count; ++e) {
                if (block->succ_kind[e] == 1
                    && block->succ_va[e] != cfg.blocks[bi + 1].start) {
                    buf_reset(&line);
                    buf_lit(&line, "goto ");
                    dec_label(&line, block->succ_va[e]);
                    line.data[line.len - 1] = ';';
                    if (!dec_emit_stmt(out, block->end, &line, &first_line, &nlines, max_lines)) {
                        truncated = 1;
                        break;
                    }
                    break;
                }
            }
        }
    }
    buf_ch(out, ']');
    uint64_t emitted = nlines > line_start ? (uint64_t)(nlines - (size_t)line_start) : 0;
    if (emitted > line_limit)
        emitted = line_limit;
    buf_dec_field(out, "lines_emitted", emitted, &first);
    if (truncated)
        buf_dec_field(out, "next_line", line_start + emitted, &first);
    else
        buf_dec_field(out, "total_lines", (uint64_t)nlines, &first);
    buf_key(out, "stop_reason", &first);
    if (truncated)
        buf_json_cstr(out, "line_limit", 10);
    else
        buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
    buf_bool_field(out, "truncated", truncated, &first);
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
