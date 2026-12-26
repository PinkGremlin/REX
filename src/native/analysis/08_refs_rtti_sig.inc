/* Indexed references (linear sweep + function attribution)                  */

static int ref_kind_for_insn(const cs_insn *insn, uint64_t target, uint8_t *kind)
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
            *kind = 2; /* immediate/branch */
            return 1;
        }
    }
    return 0;
}

static const RexSec *section_for_va(uint64_t va)
{
    load_sections();
    if (!G.secs)
        return NULL;
    for (size_t i = 0; i < G.shnum; ++i) {
        const RexSec *s = &G.secs[i];
        if (s->flags & 2) {
            if (va >= s->addr && va - s->addr < s->size)
                return s;
        }
    }
    return NULL;
}

typedef struct {
    int rows;
    int limit;
    int truncated;
    int scan_limited;
    int nseen;
    uint64_t seen[512];
} DataRefState;

static int emit_data_ref_row(Buf *out, DataRefState *st, uint64_t from,
                             const char *kind,
                             const uint8_t *symbol, size_t symbol_len,
                             const RexSec *relsec, const RexSec *srcsec,
                             const RexSec *targetsec)
{
    if (st->rows >= st->limit) {
        st->truncated = 1;
        return 0;
    }
    for (int i = 0; i < st->nseen; ++i) {
        if (st->seen[i] == from)
            return 0;
    }
    if (st->rows) buf_ch(out, ',');
    buf_ch(out, '{');
    int f = 1;
    buf_hex_field(out, "from", from, &f);
    buf_key(out, "kind", &f);
    buf_json_cstr(out, kind, strlen(kind));
    if (symbol && symbol_len)
        buf_str_field(out, "symbol", symbol, symbol_len, &f);
    if (relsec && relsec->name_len)
        buf_str_field(out, "relocation_section", relsec->name, relsec->name_len, &f);
    if (srcsec && srcsec->name_len)
        buf_str_field(out, "source_section", srcsec->name, srcsec->name_len, &f);
    if (targetsec && targetsec->name_len)
        buf_str_field(out, "target_section", targetsec->name, targetsec->name_len, &f);
    buf_ch(out, '}');
    if (st->nseen < (int)(sizeof st->seen / sizeof st->seen[0]))
        st->seen[st->nseen++] = from;
    st->rows++;
    return 1;
}

/* References from data are relocation metadata (RELA/REL/RELR) plus direct
   absolute pointer values stored in allocated non-executable sections. */
static int emit_data_refs(Buf *out, uint64_t target, int limit)
{
    load_sections();
    DataRefState st;
    memset(&st, 0, sizeof st);
    st.limit = limit;
    buf_ch(out, '[');
    const RexSec *targetsec = section_for_va(target);
    if (G.sec_valid && G.secs) {
        for (size_t si = 0; si < G.shnum && !st.truncated; ++si) {
            const RexSec *rs = &G.secs[si];
            if (rs->type == 4 || rs->type == 9) {
                int rela = rs->type == 4;
                uint64_t esz = rela ? 24 : 16;
                if (rs->off > G.size || rs->size > G.size - rs->off)
                    continue;
                if ((rs->entsize != 0 && rs->entsize != esz) || rs->size % esz)
                    continue;
                const RexSec *symsec = NULL;
                const uint8_t *strtab = NULL;
                uint64_t strsz = 0, nsyms = 0;
                symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms);
                const RexSec *rel_targetsec = section_by_index(rs->info);
                uint64_t n = rs->size / esz;
                for (uint64_t j = 0; j < n && !st.truncated; ++j) {
                    const uint8_t *p = G.map + rs->off + j * esz;
                    uint64_t roff = rex_rd64(p);
                    uint64_t info = rex_rd64(p + 8);
                    uint32_t rtype = (uint32_t)(info & 0xffffffffu);
                    int64_t addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
                    if (!rela) {
                        uint64_t voff = 0, avail = 0;
                        if (va_to_file(roff, &voff, &avail) && avail >= 8)
                            addend = (int64_t)rex_rd64(G.map + voff);
                    }
                    if ((rtype == 8 || rtype == 37) && (uint64_t)addend == target) {
                        emit_data_ref_row(out, &st, roff, "relative_relocation",
                                          NULL, 0, rs, NULL, rel_targetsec);
                        continue;
                    }
                    uint32_t symidx = (uint32_t)(info >> 32);
                    RexSym sym;
                    if (symsec && symidx != 0
                        && symbol_at(G.map + symsec->off, nsyms, symidx, &sym)
                        && sym.value == target) {
                        const uint8_t *nm = NULL;
                        size_t nl = 0;
                        str_at(strtab, (size_t)strsz, sym.name_off, &nm, &nl);
                        emit_data_ref_row(out, &st, roff, "symbol_relocation",
                                          nm, nl, rs, NULL, rel_targetsec);
                    }
                }
            } else if (rs->type == 19 && rs->off <= G.size
                       && rs->size <= G.size - rs->off) {
                /* SHT_RELR: even entries give a base address; odd entries are
                   63-bit bitmaps over following 8-byte slots. */
                uint64_t n = rs->size / 8;
                uint64_t loc = 0;
                int have_base = 0;
                for (uint64_t j = 0; j < n && !st.truncated; ++j) {
                    uint64_t e = rex_rd64(G.map + rs->off + j * 8);
                    if (!(e & 1)) {
                        loc = e;
                        have_base = 1;
                        uint64_t foff = 0, avail = 0;
                        if (va_to_file(loc, &foff, &avail) && avail >= 8
                            && rex_rd64(G.map + foff) == target) {
                            emit_data_ref_row(out, &st, loc, "relative_relocation",
                                              NULL, 0, rs, NULL, targetsec);
                        }
                        loc += 8;
                    } else if (have_base) {
                        for (unsigned bit = 1; bit < 64 && !st.truncated; ++bit) {
                            if (e & (1ull << bit)) {
                                uint64_t where = loc + (uint64_t)(bit - 1) * 8;
                                uint64_t foff = 0, avail = 0;
                                if (va_to_file(where, &foff, &avail) && avail >= 8
                                    && rex_rd64(G.map + foff) == target) {
                                    emit_data_ref_row(out, &st, where,
                                                      "relative_relocation",
                                                      NULL, 0, rs, NULL, targetsec);
                                }
                            }
                        }
                        loc += 63 * 8;
                    }
                }
            }
        }
    }
    if (!st.truncated && target != 0) {
        uint64_t budget = 64ull * 1024 * 1024;
        for (size_t si = 0; si < G.shnum && !st.truncated; ++si) {
            const RexSec *sc = &G.secs[si];
            if (!(sc->flags & 2) || (sc->flags & 4) || sc->type == 8)
                continue;
            if (sc->size < 8 || sc->off > G.size || sc->size > G.size - sc->off)
                continue;
            if (budget < 8) {
                st.scan_limited = 1;
                break;
            }
            uint64_t len = sc->size;
            if (len > budget) {
                len = budget & ~7ull;
                st.scan_limited = 1;
            }
            uint64_t off = sc->off, va = sc->addr;
            while (len >= 8 && (va & 7)) {
                va++;
                off++;
                len--;
            }
            for (uint64_t p = 0; p + 8 <= len; p += 8) {
                uint64_t val = rex_rd64(G.map + off + p);
                if (val != target)
                    continue;
                if (!emit_data_ref_row(out, &st, va + p, "pointer", NULL, 0,
                                       NULL, sc, targetsec))
                    break;
            }
            budget -= sc->size < budget ? sc->size : budget;
        }
    }
    buf_ch(out, ']');
    if (st.truncated)
        buf_lit(out, ",\"data_refs_truncated\":true");
    if (st.scan_limited)
        buf_lit(out, ",\"data_scan_limited\":true");
    return st.rows;
}

static int emit_refs_query(Buf *out, uint64_t target, uint64_t cursor, uint64_t limit)
{
    if (limit == 0 || limit > AN_MAX_XREFS)
        return AN_ERR_ARGS;
    if (!cfg_ensure_handle())
        return AN_ERR_OOM;
    load_phdrs();
    buf_lit(out, "{\"schema_version\":1,\"target\":\"");
    buf_hex(out, target);
    buf_lit(out, "\",");
    const RexSec *ts = section_for_va(target);
    if (ts) {
        buf_lit(out, "\"section\":");
        buf_json_str(out, ts->name, ts->name_len);
        buf_lit(out, ",");
    }
    const uint8_t *tnm = NULL;
    size_t tnl = 0;
    if (find_name_for_target(target, &tnm, &tnl)) {
        buf_lit(out, "\"symbol\":");
        buf_json_str(out, tnm, tnl);
        buf_lit(out, ",");
    }
    buf_lit(out, "\"items\":[");
    uint64_t rows = 0;
    uint64_t next_cursor = 0;
    int has_next = 0;
    uint64_t global_va_limit = cursor;
    if (G.ph_valid) {
        for (uint32_t pi = 0; pi < G.phnum && !has_next; ++pi) {
            const RexPhdr *p = &G.phdrs[pi];
            if (p->type != 1 || !(p->flags & 1) || p->filesz == 0)
                continue;
            if (p->off > G.size || p->filesz > G.size - p->off)
                continue;
            const uint8_t *ptr = G.map + p->off;
            size_t left = (size_t)p->filesz;
            uint64_t va = p->vaddr;
            while (left > 0) {
                uint64_t insn_va = va;
                const uint8_t *before = ptr;
                uint64_t addr = va;
                if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                    if (cs_errno(G.cfg_handle) != CS_ERR_OK)
                        cfg_reset_handle();
                    break;
                }
                (void)before;
                va = addr;
                if (insn_va < global_va_limit) {
                    /* cursor skips earlier addresses on continuation */
                    continue;
                }
                uint8_t kind = 0;
                if (ref_kind_for_insn(G.cfg_insn, target, &kind)) {
                    if (rows >= limit) {
                        has_next = 1;
                        next_cursor = insn_va;
                        break;
                    }
                    if (rows) buf_ch(out, ',');
                    buf_ch(out, '{');
                    int rf = 1;
                    buf_hex_field(out, "from", insn_va, &rf);
                    uint64_t foff = 0, avail = 0;
                    if (va_to_file(insn_va, &foff, &avail))
                        buf_hex_field(out, "file_offset", foff, &rf);
                    const char *mn_end = memchr(G.cfg_insn->mnemonic, 0, sizeof G.cfg_insn->mnemonic);
                    const char *op_end = memchr(G.cfg_insn->op_str, 0, sizeof G.cfg_insn->op_str);
                    size_t mn_len = mn_end ? (size_t)(mn_end - G.cfg_insn->mnemonic) : 0;
                    size_t op_len = op_end ? (size_t)(op_end - G.cfg_insn->op_str) : 0;
                    buf_key(out, "mnemonic", &rf);
                    buf_json_str(out, (const uint8_t *)G.cfg_insn->mnemonic, mn_len);
                    buf_key(out, "operands", &rf);
                    buf_json_str(out, (const uint8_t *)G.cfg_insn->op_str, op_len);
                    buf_key(out, "kind", &rf);
                    const char *kn = kind == 1 ? "rip_relative" : kind == 2 ? "immediate" : "absolute_memory";
                    buf_json_cstr(out, kn, strlen(kn));
                    RexFunc ff;
                    if (fast_resolve_func(insn_va, &ff, 0)) {
                        buf_hex_field(out, "function", ff.addr, &rf);
                        buf_key(out, "function_name", &rf);
                        emit_func_name(out, &ff);
                    }
                    buf_ch(out, '}');
                    rows++;
                }
            }
        }
    }
    buf_lit(out, "],\"data_refs\":");
    emit_data_refs(out, target, 512);
    buf_lit(out, ",\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, has_next ? "page_limit" : "end");
    buf_ch(out, '"');
    if (has_next) {
        buf_lit(out, ",\"next_cursor\":\"");
        buf_hex(out, next_cursor);
        buf_ch(out, '"');
    }
    buf_ch(out, '}');
    return AN_OK;
}

typedef struct {
    uint64_t loc;
    uint64_t target;
} RttiRel;
typedef struct {
    uint64_t addr;
    const uint8_t *name;
    size_t name_len;
} RttiSym;
typedef struct {
    uint64_t slot;
    uint64_t target;
    const uint8_t *name;
    size_t name_len;
} RttiMethod;

static int rtti_rel_compare(const void *a, const void *b)
{
    const RttiRel *ra = a, *rb = b;
    if (ra->loc < rb->loc) return -1;
    if (ra->loc > rb->loc) return 1;
    return 0;
}

static int rtti_sym_compare(const void *a, const void *b)
{
    const RttiSym *sa = a, *sb = b;
    if (sa->addr < sb->addr) return -1;
    if (sa->addr > sb->addr) return 1;
    return 0;
}

static int rtti_rel_find(const RttiRel *rels, size_t n, uint64_t loc, uint64_t *target)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rels[mid].loc < loc) lo = mid + 1; else hi = mid;
    }
    if (lo < n && rels[lo].loc == loc) {
        *target = rels[lo].target;
        return 1;
    }
    return 0;
}

static const RttiSym *rtti_sym_find(const RttiSym *syms, size_t n, uint64_t addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (syms[mid].addr < addr) lo = mid + 1; else hi = mid;
    }
    if (lo < n && syms[lo].addr == addr)
        return &syms[lo];
    return NULL;
}

static uint64_t rtti_resolve_ptr(const RttiRel *rels, size_t nrels, uint64_t va)
{
    uint64_t t = 0;
    if (rtti_rel_find(rels, nrels, va, &t))
        return t;
    uint64_t off = 0, avail = 0;
    if (va_to_file(va, &off, &avail) && avail >= 8)
        return rex_rd64(G.map + off);
    return 0;
}

static int rtti_parse_relocs(RttiRel **out, size_t *nout)
{
    load_sections();
    RttiRel *rels = NULL;
    size_t n = 0, cap = 0;
    if (!G.sec_valid || !G.secs) {
        *out = NULL;
        *nout = 0;
        return 1;
    }
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *rs = &G.secs[si];
        if (rs->type != 4 && rs->type != 9)
            continue;
        int rela = rs->type == 4;
        uint64_t esz = rela ? 24 : 16;
        if (rs->off > G.size || rs->size > G.size - rs->off)
            continue;
        if ((rs->entsize && rs->entsize != esz) || rs->size % esz)
            continue;
        const RexSec *symsec = NULL;
        const uint8_t *strtab = NULL;
        uint64_t strsz = 0, nsyms = 0;
        symtab_for_reloc(rs, &symsec, &strtab, &strsz, &nsyms);
        uint64_t cnt = rs->size / esz;
        for (uint64_t j = 0; j < cnt; ++j) {
            const uint8_t *p = G.map + rs->off + j * esz;
            uint64_t loc = rex_rd64(p);
            uint64_t info = rex_rd64(p + 8);
            uint32_t rtype = (uint32_t)(info & 0xffffffffu);
            uint32_t symidx = (uint32_t)(info >> 32);
            int64_t addend = rela ? (int64_t)rex_rd64(p + 16) : 0;
            if (!rela) {
                uint64_t foff = 0, avail = 0;
                if (va_to_file(loc, &foff, &avail) && avail >= 8)
                    addend = (int64_t)rex_rd64(G.map + foff);
            }
            uint64_t target = 0;
            if (rtype == 8 || rtype == 37) {
                target = (uint64_t)addend;
            } else if (symsec && symidx && symidx < nsyms) {
                RexSym sym;
                if (symbol_at(G.map + symsec->off, nsyms, symidx, &sym)
                    && sym.value != 0) {
                    target = sym.value + (uint64_t)addend;
                }
            }
            if (!target)
                continue;
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 256;
                RttiRel *nr = realloc(rels, nc * sizeof *nr);
                if (!nr) { free(rels); return 0; }
                rels = nr;
                cap = nc;
            }
            rels[n++] = (RttiRel){ loc, target };
        }
    }
    if (n > 1)
        qsort(rels, n, sizeof *rels, rtti_rel_compare);
    *out = rels;
    *nout = n;
    return 1;
}

static int rtti_collect_symbols(RttiSym **out, size_t *nout)
{
    load_sections();
    RttiSym *syms = NULL;
    size_t n = 0, cap = 0;
    if (!G.sec_valid || !G.secs) {
        *out = NULL;
        *nout = 0;
        return 1;
    }
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != 24 || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t cnt = ss->size / 24;
        for (uint64_t i = 0; i < cnt; ++i) {
            const uint8_t *p = G.map + ss->off + i * 24;
            uint8_t ty = p[4] & 15;
            if (ty != 0 && ty != 1 && ty != 2 && ty != 10)
                continue;
            uint16_t shndx = rex_rd16(p + 6);
            if (shndx == 0)
                continue;
            uint64_t val = rex_rd64(p + 8);
            if (!val)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size,
                   rex_rd32(p), &nm, &nl);
            if (!nl)
                continue;
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 256;
                RttiSym *ns = realloc(syms, nc * sizeof *ns);
                if (!ns) { free(syms); return 0; }
                syms = ns;
                cap = nc;
            }
            syms[n++] = (RttiSym){ val, nm, nl };
        }
    }
    if (n > 1)
        qsort(syms, n, sizeof *syms, rtti_sym_compare);
    *out = syms;
    *nout = n;
    return 1;
}

static int rtti_demangle_name(const uint8_t *nm, size_t nl, Buf *out)
{
    if (nl < 4 || nm[0] != '_' || nm[1] != 'Z' || nm[2] != 'T')
        return 0;
    Buf mangled = {0};
    buf_lit(&mangled, "_Z");
    buf_put(&mangled, nm + 4, nl - 4);
    int ok = demangle_symbol(mangled.data, mangled.len, out);
    free(mangled.data);
    return ok;
}

static int rtti_read_string_va(uint64_t va, const uint8_t **str, size_t *len)
{
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail == 0)
        return 0;
    const uint8_t *p = G.map + off;
    size_t n = 0;
    while (n < avail && n < 256 && p[n]) {
        if (p[n] < 0x20 || p[n] > 0x7e)
            return 0;
        n++;
    }
    if (n < 2 || n >= 256 || n >= avail || p[n] != 0)
        return 0;
    *str = p;
    *len = n;
    return 1;
}

static void sig_hash_bytes(uint64_t *h, const void *data, size_t n)
{
    const uint8_t *p = data;
    uint64_t x = *h;
    for (size_t i = 0; i < n; ++i) {
        x ^= p[i];
        x *= 1099511628211ull;
    }
    *h = x;
}

static void sig_hash_u64(uint64_t *h, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; ++i)
        b[i] = (uint8_t)(v >> (i * 8));
    sig_hash_bytes(h, b, 8);
}

static int sig_compute_function(const RexFunc *f, uint64_t *hash, uint32_t *insns_out,
                                uint32_t *bytes_out)
{
    if (!f || f->addr == 0 || !is_exec_va(f->addr) || !cfg_ensure_handle())
        return 0;
    uint64_t foff = 0, avail = 0;
    if (!va_to_file(f->addr, &foff, &avail) || avail < 1)
        return 0;
    size_t max_bytes = avail;
    if (f->end > f->addr && f->end - f->addr < 512)
        max_bytes = (size_t)(f->end - f->addr);
    if (max_bytes > 256)
        max_bytes = 256;
    const uint8_t *ptr = G.map + foff;
    size_t left = max_bytes;
    uint64_t addr = f->addr;
    uint64_t h = 1469598103934665603ull;
    uint32_t ni = 0, nb = 0;
    while (left > 0 && ni < 64) {
        size_t before = left;
        if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
            if (cs_errno(G.cfg_handle) != CS_ERR_OK) {
                cfg_reset_handle();
                break;
            }
            break;
        }
        const cs_insn *ci = G.cfg_insn;
        uint32_t used = (uint32_t)(before - left);
        nb += used;
        ni++;
        const char *mn = ci->mnemonic;
        sig_hash_bytes(&h, mn, strlen(mn));
        uint8_t zero = 0;
        sig_hash_bytes(&h, &zero, 1);
        if (!ci->detail)
            continue;
        const cs_x86 *x = &ci->detail->x86;
        uint8_t opn = x->op_count;
        sig_hash_bytes(&h, &opn, 1);
        int is_branch = ci->id == X86_INS_CALL || ci->id == X86_INS_JMP
            || (ci->id >= X86_INS_JA && ci->id <= X86_INS_JLE);
        for (uint8_t oi = 0; oi < x->op_count; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            uint8_t kind = (uint8_t)op->type;
            sig_hash_bytes(&h, &kind, 1);
            if (op->type == X86_OP_REG) {
                int ci_idx = reg_canon_idx(op->reg);
                uint8_t r = ci_idx < 0 ? 0xff : (uint8_t)ci_idx;
                uint8_t sz = op->size > 255 ? 0 : (uint8_t)op->size;
                sig_hash_bytes(&h, &r, 1);
                sig_hash_bytes(&h, &sz, 1);
            } else if (op->type == X86_OP_MEM) {
                int bi = op->mem.base == X86_REG_RIP ? 100 :
                         op->mem.base == X86_REG_INVALID ? 101 : reg_canon_idx(op->mem.base);
                int xi = op->mem.index == X86_REG_INVALID ? 101 : reg_canon_idx(op->mem.index);
                uint8_t bs = bi < 0 ? 0xff : (uint8_t)bi;
                uint8_t xs = xi < 0 ? 0xff : (uint8_t)xi;
                uint8_t scale = op->mem.scale > 255 ? 0 : (uint8_t)op->mem.scale;
                uint8_t dispkind = op->mem.disp == 0 ? 0 :
                                   (op->mem.disp > 0 && op->mem.disp < 0x1000 ? 1 : 2);
                sig_hash_bytes(&h, &bs, 1);
                sig_hash_bytes(&h, &xs, 1);
                sig_hash_bytes(&h, &scale, 1);
                sig_hash_bytes(&h, &dispkind, 1);
                uint8_t sz = op->size > 255 ? 0 : (uint8_t)op->size;
                sig_hash_bytes(&h, &sz, 1);
            } else if (op->type == X86_OP_IMM) {
                uint8_t sz = op->size > 255 ? 0 : (uint8_t)op->size;
                sig_hash_bytes(&h, &sz, 1);
                if (is_branch) {
                    uint64_t v = 0xfffffffffffffffeull;
                    sig_hash_u64(&h, v);
                } else if (op->imm >= -128 && op->imm <= 255) {
                    sig_hash_u64(&h, (uint64_t)op->imm);
                } else {
                    sig_hash_u64(&h, 0xffffffffffffffffull);
                }
            }
        }
    }
    if (ni == 0)
        return 0;
    sig_hash_u64(&h, ni);
    sig_hash_u64(&h, nb);
    *hash = h;
    *insns_out = ni;
    *bytes_out = nb;
    return 1;
}

static int emit_sig_query(Buf *out, uint64_t mode, uint64_t limit, const uint8_t *db, size_t db_len)
{
    if (limit == 0 || limit > 65536)
        limit = 4096;
    ensure_funcs_loaded();
    if (mode == 0) {
        /* Generate a signature database. */
        Buf filebuf = {0}, json = {0};
        size_t written = 0;
        uint64_t rows = 0;
        int truncated = 0;
        for (size_t i = 0; i < G.nfuncs; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (!f->name || f->name_len == 0)
                continue;
            uint64_t h = 0;
            uint32_t ni = 0, nb = 0;
            if (!sig_compute_function(f, &h, &ni, &nb))
                continue;
            int skip_name = 0;
            for (size_t k = 0; k < f->name_len; ++k) {
                if (f->name[k] <= 32 || f->name[k] == '\n' || f->name[k] == 0) {
                    skip_name = 1;
                    break;
                }
            }
            if (skip_name)
                continue;
            if (rows >= limit) { truncated = 1; break; }
            if (db_len) {
                char line[400];
                int n = snprintf(line, sizeof line, "%016llx %u ",
                                 (unsigned long long)h, ni);
                if (n > 0 && (size_t)n < sizeof line - f->name_len - 2) {
                    memcpy(line + n, f->name, f->name_len);
                    n += (int)f->name_len;
                    line[n++] = '\n';
                    buf_put(&filebuf, (const uint8_t *)line, (size_t)n);
                    written++;
                }
            } else {
                if (rows) buf_ch(&json, ',');
                buf_lit(&json, "{\"signature\":\"");
                buf_hex(&json, h);
                buf_lit(&json, "\",\"instructions\":");
                buf_dec(&json, ni);
                buf_lit(&json, ",\"name\":");
                buf_json_str(&json, f->name, f->name_len);
                buf_ch(&json, '}');
            }
            rows++;
        }
        if (db_len) {
            int fd = open((const char *)db, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (fd < 0) {
                free(filebuf.data);
                free(json.data);
                return AN_ERR_IO;
            }
            const char *hdr = "# REXSIG1\n";
            ssize_t wr = write(fd, hdr, strlen(hdr));
            size_t off = 0;
            while (wr >= 0 && off < filebuf.len) {
                ssize_t n = write(fd, filebuf.data + off, filebuf.len - off);
                if (n <= 0) break;
                off += (size_t)n;
            }
            close(fd);
            buf_lit(out, "{\"schema_version\":1,\"mode\":\"make\",\"signatures\":");
            buf_dec(out, written);
            buf_lit(out, ",\"truncated\":");
            buf_lit(out, truncated ? "true" : "false");
            buf_ch(out, '}');
        } else {
            buf_lit(out, "{\"schema_version\":1,\"mode\":\"make\",\"items\":[");
            buf_put(out, json.data, json.len);
            buf_lit(out, "],\"truncated\":");
            buf_lit(out, truncated ? "true" : "false");
            buf_ch(out, '}');
        }
        free(filebuf.data);
        free(json.data);
        return AN_OK;
    }
    if (db_len == 0 || !db)
        return AN_ERR_ARGS;
    int fd = open((const char *)db, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return AN_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || st.st_size > 64 * 1024 * 1024) {
        close(fd);
        return AN_ERR_IO;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t *buf = malloc(fsz + 1);
    if (!buf) { close(fd); return AN_ERR_OOM; }
    size_t got = 0;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != fsz) { free(buf); return AN_ERR_IO; }
    buf[fsz] = 0;
    typedef struct { uint64_t hash; uint32_t insns; char name[256]; } SigEnt;
    SigEnt *ents = NULL;
    size_t nents = 0, capents = 0;
    size_t pos = 0;
    while (pos < fsz) {
        size_t eol = pos;
        while (eol < fsz && buf[eol] != '\n') eol++;
        size_t line_end = eol;
        if (eol < fsz) eol++;
        if (pos >= line_end || buf[pos] == '#') { pos = eol; continue; }
        size_t p = pos;
        uint64_t h = 0;
        int hd = 0;
        while (p < line_end) {
            int ch = buf[p];
            int v;
            if (ch >= '0' && ch <= '9') v = ch - '0';
            else if (ch >= 'a' && ch <= 'f') v = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') v = ch - 'A' + 10;
            else break;
            h = (h << 4) | (uint64_t)v;
            hd++;
            p++;
        }
        if (hd == 0) { pos = eol; continue; }
        while (p < line_end && buf[p] == ' ') p++;
        uint32_t ni = 0;
        while (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
            ni = ni * 10 + (uint32_t)(buf[p] - '0');
            p++;
        }
        while (p < line_end && buf[p] == ' ') p++;
        size_t nl = line_end - p;
        if (nl > 0 && nl < 256) {
            if (nents == capents) {
                size_t nc = capents ? capents * 2 : 256;
                SigEnt *ne = realloc(ents, nc * sizeof *ne);
                if (!ne) break;
                ents = ne;
                capents = nc;
            }
            SigEnt *e = &ents[nents++];
            e->hash = h;
            e->insns = ni;
            memcpy(e->name, buf + p, nl);
            e->name[nl] = 0;
        }
        pos = eol;
    }
    free(buf);
    buf_lit(out, "{\"schema_version\":1,\"mode\":\"match\",\"items\":[");
    uint64_t rows = 0;
    int truncated = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        uint64_t h = 0;
        uint32_t ni = 0, nb = 0;
        if (!sig_compute_function(f, &h, &ni, &nb))
            continue;
        const char *match = NULL;
        for (size_t k = 0; k < nents; ++k) {
            if (ents[k].hash == h && ents[k].insns == ni) {
                match = ents[k].name;
                break;
            }
        }
        if (!match)
            continue;
        if (rows >= limit) { truncated = 1; break; }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int jf = 1;
        buf_hex_field(out, "addr", f->addr, &jf);
        buf_key(out, "name", &jf);
        emit_func_name(out, f);
        buf_key(out, "matched_name", &jf);
        buf_json_cstr(out, match, strlen(match));
        buf_lit(out, ",\"signature\":\"");
        buf_hex(out, h);
        buf_ch(out, '\"');
        buf_ch(out, '}');
        rows++;
    }
    buf_lit(out, "],\"truncated\":");
    buf_lit(out, truncated ? "true" : "false");
    buf_lit(out, ",\"database_entries\":");
    buf_dec(out, nents);
    buf_ch(out, '}');
    free(ents);
    return AN_OK;
}

static int emit_vtables_query(Buf *out, uint64_t limit)
{
    if (limit == 0 || limit > 256)
        limit = 64;
    ensure_funcs_loaded();
    RttiRel *rels = NULL;
    size_t nrels = 0;
    if (!rtti_parse_relocs(&rels, &nrels)) {
        free(rels);
        return AN_ERR_OOM;
    }
    RttiSym *syms = NULL;
    size_t nsyms = 0;
    if (!rtti_collect_symbols(&syms, &nsyms)) {
        free(rels);
        free(syms);
        return AN_ERR_OOM;
    }
    buf_lit(out, "{\"schema_version\":1,\"items\":[");
    uint64_t rows = 0, total = 0;
    int truncated = 0;
    uint64_t seen[256];
    size_t nseen = 0;
    /* 1. Explicit _ZTV symbols. */
    for (size_t i = 0; i < nsyms; ++i) {
        if (syms[i].name_len < 4 || memcmp(syms[i].name, "_ZTV", 4) != 0)
            continue;
        uint64_t va = syms[i].addr;
        int dup = 0;
        for (size_t k = 0; k < nseen; ++k) if (seen[k] == va) { dup = 1; break; }
        if (dup) continue;
        if (nseen < 256) seen[nseen++] = va;
        uint64_t typeinfo = rtti_resolve_ptr(rels, nrels, va + 8);
        Buf cls = {0};
        if (!rtti_demangle_name(syms[i].name, syms[i].name_len, &cls)) {
            buf_lit(&cls, "");
        }
        RttiMethod methods[128];
        size_t nm = 0;
        uint64_t slot = va + 16;
        for (size_t mi = 0; mi < 128; ++mi, slot += 8) {
            uint64_t target = rtti_resolve_ptr(rels, nrels, slot);
            if (!target || !is_exec_va(target))
                break;
            const RttiSym *ms = rtti_sym_find(syms, nsyms, target);
            methods[nm++] = (RttiMethod){ slot, target,
                                          ms ? ms->name : NULL,
                                          ms ? ms->name_len : 0 };
        }
        if (nm == 0 && total > 0)
            continue;
        total++;
        if (rows >= limit) {
            truncated = 1;
            free(cls.data);
            continue;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "addr", va, &f);
        if (typeinfo) buf_hex_field(out, "typeinfo", typeinfo, &f);
        if (cls.len) buf_str_field(out, "class", cls.data, cls.len, &f);
        buf_key(out, "source", &f);
        buf_json_cstr(out, "symbol", 6);
        buf_key(out, "methods", &f);
        buf_ch(out, '[');
        for (size_t k = 0; k < nm; ++k) {
            if (k) buf_ch(out, ',');
            buf_ch(out, '{');
            int mf = 1;
            buf_hex_field(out, "target", methods[k].target, &mf);
            if (methods[k].name && methods[k].name_len)
                buf_str_field(out, "name", methods[k].name, methods[k].name_len, &mf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_ch(out, '}');
        rows++;
        free(cls.data);
    }
    /* 2. Stripped relocation heuristic: typeinfo pointer at vtable+8. */
    for (size_t ri = 0; ri < nrels; ++ri) {
        uint64_t loc = rels[ri].loc;
        uint64_t ti = rels[ri].target;
        if (loc < 8 || (loc & 7) != 0 || is_exec_va(ti))
            continue;
        uint64_t nameptr = rtti_resolve_ptr(rels, nrels, ti + 8);
        const uint8_t *sname = NULL;
        size_t snlen = 0;
        if (!nameptr || !rtti_read_string_va(nameptr, &sname, &snlen))
            continue;
        Buf mangled = {0}, cls = {0};
        buf_lit(&mangled, "_Z");
        buf_put(&mangled, sname, snlen);
        int dm_ok = demangle_symbol(mangled.data, mangled.len, &cls);
        free(mangled.data);
        if (!dm_ok || !cls.len) { free(cls.data); continue; }
        uint64_t va = loc - 8;
        int dup = 0;
        for (size_t k = 0; k < nseen; ++k) if (seen[k] == va) { dup = 1; break; }
        if (dup) { free(cls.data); continue; }
        RttiMethod methods[128];
        size_t nm = 0;
        uint64_t slot = va + 16;
        for (size_t mi = 0; mi < 128; ++mi, slot += 8) {
            uint64_t target = rtti_resolve_ptr(rels, nrels, slot);
            if (!target || !is_exec_va(target))
                break;
            const RttiSym *ms = rtti_sym_find(syms, nsyms, target);
            methods[nm++] = (RttiMethod){ slot, target,
                                          ms ? ms->name : NULL,
                                          ms ? ms->name_len : 0 };
        }
        if (nm == 0) { free(cls.data); continue; }
        if (nseen < 256) seen[nseen++] = va;
        total++;
        if (rows >= limit) {
            truncated = 1;
            free(cls.data);
            continue;
        }
        if (rows) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_hex_field(out, "addr", va, &f);
        buf_hex_field(out, "typeinfo", ti, &f);
        buf_str_field(out, "class", cls.data, cls.len, &f);
        buf_key(out, "source", &f);
        buf_json_cstr(out, "relocation", 10);
        buf_key(out, "methods", &f);
        buf_ch(out, '[');
        for (size_t k = 0; k < nm; ++k) {
            if (k) buf_ch(out, ',');
            buf_ch(out, '{');
            int mf = 1;
            buf_hex_field(out, "target", methods[k].target, &mf);
            if (methods[k].name && methods[k].name_len)
                buf_str_field(out, "name", methods[k].name, methods[k].name_len, &mf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_ch(out, '}');
        rows++;
        free(cls.data);
    }
    buf_lit(out, "],\"count\":");
    buf_dec(out, total);
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, truncated ? "true" : "false");
    buf_ch(out, '}');
    free(rels);
    free(syms);
    return AN_OK;
}

