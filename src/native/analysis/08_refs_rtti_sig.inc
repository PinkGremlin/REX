/* Indexed references (linear sweep + function attribution)                  */

static int ref_kind_for_insn(const cs_insn *insn, uint64_t target, uint8_t *kind)
{
    return arch_insn_ref_kind(insn, target, kind);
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

enum {
    TGT_UNKNOWN = 0,
    TGT_FUNCTION,
    TGT_CODE,
    TGT_STRING,
    TGT_GLOBAL,
    TGT_TYPEINFO,
    TGT_TYPE_NAME,
    TGT_VTABLE,
    TGT_RODATA,
    TGT_DATA,
    TGT_BSS,
    TGT_IMPORT,
    TGT_LIBRARY,
};

typedef struct {
    uint8_t kind;
    const uint8_t *name;
    size_t name_len;
    const uint8_t *library;
    size_t library_len;
} TargetInfo;

static const char *target_kind_str(uint8_t kind)
{
    switch (kind) {
    case TGT_FUNCTION: return "function";
    case TGT_CODE: return "code";
    case TGT_STRING: return "string";
    case TGT_GLOBAL: return "global";
    case TGT_TYPEINFO: return "typeinfo";
    case TGT_TYPE_NAME: return "type_name";
    case TGT_VTABLE: return "vtable";
    case TGT_RODATA: return "rodata";
    case TGT_DATA: return "data";
    case TGT_BSS: return "bss";
    case TGT_IMPORT: return "import";
    case TGT_LIBRARY: return "library";
    default: return "unknown";
    }
}

static int xref_read_printable_string(uint64_t va, const uint8_t **str, size_t *len)
{
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 4)
        return 0;
    const uint8_t *p = G.map + off;
    size_t max = avail < 512 ? (size_t)avail : 512;
    size_t n = 0;
    while (n < max && p[n] && p[n] >= 0x20 && p[n] <= 0x7e)
        n++;
    if (n < 4)
        return 0;
    /* Long messages may be concatenated/truncated in .rodata; accept a
       printable run if it terminates at NUL, non-printable bytes, or the
       section window limit. */
    if (n < max && p[n] != 0) {
        uint8_t c = p[n];
        if (c >= 0x20 && c <= 0x7e)
            return 0;
    }
    *str = p;
    *len = n > 160 ? 160 : n;
    return 1;
}

static int xref_symbol_exact(uint64_t va, const uint8_t **name, size_t *len,
                             uint8_t *type_out, uint8_t *binding_out)
{
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 0;
    int found = 0;
    uint8_t best_bind = 0;
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t count = ss->size / syment;
        const uint8_t *tab = G.map + ss->off;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t *p = tab + i * syment;
            uint8_t info = elf_sym_info(p);
            uint8_t ty = info & 15;
            if (ty == 0 || ty == 3 || ty == 4)
                continue;
            if (elf_sym_shndx(p) == 0 || elf_sym_value(p) != va)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size, elf_sym_name(p), &nm, &nl);
            if (!nl)
                continue;
            uint8_t bind = info >> 4;
            if (!found || bind > best_bind) {
                *name = nm;
                *len = nl;
                if (type_out) *type_out = ty;
                if (binding_out) *binding_out = bind;
                best_bind = bind;
                found = 1;
            }
        }
    }
    return found;
}

static void classify_target_va(uint64_t va, TargetInfo *ti)
{
    memset(ti, 0, sizeof *ti);
    ti->kind = TGT_UNKNOWN;
    if (!va)
        return;
    if (!is_exec_va(va)) {
        const RexImportSlot *imp = import_find_slot(va);
        if (imp) {
            ti->kind = TGT_IMPORT;
            ti->name = imp->name;
            ti->name_len = imp->name_len;
            ti->library = imp->library;
            ti->library_len = imp->library_len;
            return;
        }
    }
    if (is_exec_va(va)) {
        RexFunc ff;
        if (fast_resolve_func(va, &ff, 0) && ff.addr == va) {
            ti->kind = TGT_FUNCTION;
            ti->name = ff.name;
            ti->name_len = ff.name_len;
        } else {
            ti->kind = TGT_CODE;
        }
        return;
    }
    const uint8_t *sym = NULL;
    size_t sl = 0;
    uint8_t sty = 0;
    int have_sym = xref_symbol_exact(va, &sym, &sl, &sty, NULL);
    if (have_sym) {
        if (sl >= 4 && memcmp(sym, "_ZTV", 4) == 0) {
            ti->kind = TGT_VTABLE;
            ti->name = sym;
            ti->name_len = sl;
            return;
        }
        if (sl >= 4 && memcmp(sym, "_ZTI", 4) == 0) {
            ti->kind = TGT_TYPEINFO;
            ti->name = sym;
            ti->name_len = sl;
            return;
        }
        if (sl >= 4 && memcmp(sym, "_ZTS", 4) == 0) {
            ti->kind = TGT_TYPE_NAME;
            ti->name = sym;
            ti->name_len = sl;
            return;
        }
        if (sty == 2 || sty == 10) {
            ti->kind = TGT_FUNCTION;
            ti->name = sym;
            ti->name_len = sl;
            return;
        }
    }
    const uint8_t *str = NULL;
    size_t strl = 0;
    if (xref_read_printable_string(va, &str, &strl)) {
        ti->kind = TGT_STRING;
        ti->name = str;
        ti->name_len = strl;
        return;
    }
    if (have_sym) {
        ti->kind = TGT_GLOBAL;
        ti->name = sym;
        ti->name_len = sl;
        return;
    }
    const RexSec *sc = section_for_va(va);
    if (sc) {
        if (sc->type == 8)
            ti->kind = TGT_BSS;
        else if (sc->flags & 1)
            ti->kind = TGT_DATA;
        else
            ti->kind = TGT_RODATA;
    }
}

typedef struct {
    int loaded;
    int ok;
    uint64_t start;
    uint64_t end;
    CFG cfg;
} XrefCfgCache;

static void xref_cfg_cache_free(XrefCfgCache *c)
{
    if (c->loaded)
        cfg_free(&c->cfg);
    memset(c, 0, sizeof *c);
}

static int xref_cfg_cache_get(XrefCfgCache *c, const RexFunc *ff)
{
    if (c->loaded && c->start == ff->addr)
        return c->ok;
    if (c->loaded)
        cfg_free(&c->cfg);
    memset(c, 0, sizeof *c);
    c->loaded = 1;
    c->start = ff->addr;
    c->end = ff->end;
    if (cfg_parse(ff->addr, ff->end, &c->cfg) && c->cfg.nblocks > 0) {
        c->ok = 1;
        return 1;
    }
    cfg_free(&c->cfg);
    return 0;
}

static int xref_cfg_has_insn(const CFG *cfg, uint64_t va)
{
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        if (va < b->start || va >= b->end)
            continue;
        uint32_t lo = 0, hi = b->insn_count;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            uint64_t iva = cfg->insns[b->first_insn + mid].va;
            if (iva < va) lo = mid + 1; else hi = mid;
        }
        return lo < b->insn_count
            && cfg->insns[b->first_insn + lo].va == va;
    }
    return 0;
}

static const RInsn *xref_cfg_insn_at(const CFG *cfg, uint64_t va)
{
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        if (va < b->start || va >= b->end)
            continue;
        for (uint32_t i = 0; i < b->insn_count; ++i) {
            const RInsn *ri = &cfg->insns[b->first_insn + i];
            if (ri->va == va)
                return ri;
        }
    }
    return NULL;
}

static int xref_functions_cover_exec(void)
{
    if (G.funcs_expanded)
        return 1;
    load_sections();
    if (!G.sec_valid || !G.secs)
        return 1;
    uint64_t exec = 0;
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *sc = &G.secs[si];
        if ((sc->flags & 4) && sc->type != 8)
            exec += sc->size;
    }
    if (!exec)
        return 1;
    uint64_t covered = 0, cur = 0;
    int have = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (!(f->source & (FUNC_SRC_SYMBOL | FUNC_SRC_EH_FRAME | FUNC_SRC_PLT
                           | FUNC_SRC_CALL | FUNC_SRC_ADDR | FUNC_SRC_GAP)))
            continue; /* seed ranges with unknown ends are not coverage proof */
        uint64_t a = f->addr;
        uint64_t e = f->end > f->addr ? f->end : f->addr;
        if (!analyze_is_code_va(a))
            continue;
        if (have && e <= cur)
            continue;
        if (have && a < cur)
            a = cur;
        if (!have || a > cur)
            cur = a;
        if (e > cur) {
            covered += e - cur;
            cur = e;
        }
        have = 1;
    }
    return covered * 100 >= exec * 94;
}

static int xref_cfg_find_switch(const CFG *cfg, uint64_t site, uint64_t target,
                                const RJumpTable **jt_out, uint32_t *case_idx)
{
    for (size_t j = 0; j < cfg->njtables; ++j) {
        const RJumpTable *jt = &cfg->jtables[j];
        if (jt->site != site)
            continue;
        for (uint32_t k = 0; k < jt->case_count; ++k) {
            if (jt->case_targets[k] == target) {
                if (jt_out) *jt_out = jt;
                if (case_idx) *case_idx = k;
                return 1;
            }
        }
    }
    return 0;
}

static const char *ref_role_for_operand(int is_call, int is_uncond_jump,
                                        int is_jump, int outside, uint8_t target_kind)
{
    if (is_call) return "call";
    if (is_uncond_jump) return outside ? "tail_call" : "jump";
    if (is_jump) return "conditional_jump";
    return (target_kind == TGT_FUNCTION || target_kind == TGT_CODE)
        ? "code_reference" : "data_reference";
}

static void emit_ref_row(Buf *out, uint64_t insn_va, const char *mn, size_t mn_len,
                         const char *op, size_t op_len, const char *kind,
                         const char *role, const TargetInfo *ti, int validated,
                         const RexFunc *ff, int have_ff, const RJumpTable *jt,
                         uint32_t case_idx, int has_switch, int is_virtual,
                         uint8_t confidence, uint64_t vtable, uint32_t vslot)
{
    buf_ch(out, '{');
    int rf = 1;
    buf_hex_field(out, "from", insn_va, &rf);
    uint64_t foff = 0, avail = 0;
    if (va_to_file(insn_va, &foff, &avail))
        buf_hex_field(out, "file_offset", foff, &rf);
    buf_key(out, "mnemonic", &rf);
    buf_json_str(out, (const uint8_t *)mn, mn_len);
    buf_key(out, "operands", &rf);
    buf_json_str(out, (const uint8_t *)op, op_len);
    buf_key(out, "kind", &rf);
    buf_json_cstr(out, kind, strlen(kind));
    buf_key(out, "role", &rf);
    buf_json_cstr(out, role, strlen(role));
    buf_key(out, "target_kind", &rf);
    const char *tk = target_kind_str(ti->kind);
    buf_json_cstr(out, tk, strlen(tk));
    if (ti->name && ti->name_len)
        buf_str_field(out, "target_name", ti->name, ti->name_len, &rf);
    if (ti->library && ti->library_len)
        buf_str_field(out, "target_library", ti->library, ti->library_len, &rf);
    if (have_ff && ff->addr) {
        buf_hex_field(out, "function", ff->addr, &rf);
        buf_key(out, "function_name", &rf);
        emit_func_name(out, ff);
    }
    buf_bool_field(out, "validated", validated, &rf);
    if (has_switch && jt) {
        buf_hex_field(out, "table", jt->table_base, &rf);
        buf_hex_field(out, "table_entry",
                      jt->table_base + (uint64_t)case_idx * jt->entry_size, &rf);
        buf_dec_field(out, "case_index", case_idx, &rf);
    }
    if (is_virtual) {
        buf_key(out, "confidence", &rf);
        const char *cs = call_confidence_str(confidence);
        buf_json_cstr(out, cs, strlen(cs));
        if (vtable)
            buf_hex_field(out, "vtable", vtable, &rf);
        buf_dec_field(out, "vtable_slot", vslot, &rf);
    }
    buf_ch(out, '}');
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
                             const char *kind, const TargetInfo *ti,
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
    buf_key(out, "role", &f);
    buf_json_cstr(out, "data_reference", 14);
    buf_key(out, "target_kind", &f);
    const char *tk = target_kind_str(ti ? ti->kind : TGT_UNKNOWN);
    buf_json_cstr(out, tk, strlen(tk));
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
    TargetInfo ti;
    classify_target_va(target, &ti);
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
                        emit_data_ref_row(out, &st, roff, "relative_relocation", &ti,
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
                        emit_data_ref_row(out, &st, roff, "symbol_relocation", &ti,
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
                            emit_data_ref_row(out, &st, loc, "relative_relocation", &ti,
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
                                                      "relative_relocation", &ti,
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
                if (!emit_data_ref_row(out, &st, va + p, "pointer", &ti, NULL, 0,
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

typedef struct {
    uint64_t from;
    uint64_t file_off;
    char mn[40];
    size_t mn_len;
    char op[160];
    size_t op_len;
    const char *kind;
    const char *role;
    int validated;
    int has_switch;
    uint64_t table;
    uint32_t entry_size;
    uint32_t case_index;
    uint8_t is_virtual;
    uint8_t confidence;
    uint64_t vtable;
    uint32_t vtable_slot;
} XrefHit;

typedef struct {
    uint64_t start;
    uint64_t end;
    size_t func_idx;
} XrefRange;

typedef struct {
    uint64_t start;
    uint64_t end;
} XrefIv;

static int xref_hit_cmp(const void *a, const void *b)
{
    const XrefHit *ha = a, *hb = b;
    if (ha->from < hb->from) return -1;
    if (ha->from > hb->from) return 1;
    if (ha->has_switch != hb->has_switch) return ha->has_switch ? -1 : 1;
    return strcmp(ha->role, hb->role);
}

static int xref_iv_cmp(const void *a, const void *b)
{
    const XrefIv *ia = a, *ib = b;
    if (ia->start < ib->start) return -1;
    if (ia->start > ib->start) return 1;
    return 0;
}

static int xref_ranges_build(XrefRange **out, size_t *nout)
{
    load_phdrs();
    ensure_funcs_loaded();
    XrefIv iv[64];
    size_t niv = 0;
    if (G.ph_valid) {
        for (uint32_t i = 0; i < G.phnum && niv < 64; ++i) {
            const RexPhdr *p = &G.phdrs[i];
            if (p->type != 1 || !(p->flags & 1) || p->filesz == 0)
                continue;
            if (p->off > G.size || p->filesz > G.size - p->off)
                continue;
            if (p->filesz > UINT64_MAX - p->vaddr)
                continue;
            iv[niv++] = (XrefIv){ p->vaddr, p->vaddr + p->filesz };
        }
    }
    if (!niv) {
        *out = NULL;
        *nout = 0;
        return 1;
    }
    if (niv > 1)
        qsort(iv, niv, sizeof *iv, xref_iv_cmp);
    size_t merged = 0;
    for (size_t i = 0; i < niv; ++i) {
        if (merged && iv[i].start <= iv[merged - 1].end) {
            if (iv[i].end > iv[merged - 1].end)
                iv[merged - 1].end = iv[i].end;
        } else {
            iv[merged++] = iv[i];
        }
    }
    niv = merged;
    size_t cap = G.nfuncs * 2 + 32;
    XrefRange *r = malloc(cap * sizeof *r);
    if (!r)
        return 0;
    size_t n = 0;
    for (size_t ii = 0; ii < niv; ++ii) {
        uint64_t cur = iv[ii].start;
        for (size_t fi = 0; fi < G.nfuncs; ++fi) {
            const RexFunc *f = &G.funcs[fi];
            if (f->addr < iv[ii].start || f->addr >= iv[ii].end)
                continue;
            if (f->end <= f->addr)
                continue;
            uint64_t s = f->addr;
            uint64_t e = f->end < iv[ii].end ? f->end : iv[ii].end;
            if (s < cur) s = cur;
            if (e <= s)
                continue;
            if (n + 2 > cap) {
                cap = cap * 2 + 2;
                XrefRange *nr = realloc(r, cap * sizeof *nr);
                if (!nr) { free(r); return 0; }
                r = nr;
            }
            if (s > cur)
                r[n++] = (XrefRange){ cur, s, SIZE_MAX };
            r[n++] = (XrefRange){ s, e, fi };
            cur = e;
        }
        if (cur < iv[ii].end) {
            if (n == cap) {
                cap *= 2;
                XrefRange *nr = realloc(r, cap * sizeof *nr);
                if (!nr) { free(r); return 0; }
                r = nr;
            }
            r[n++] = (XrefRange){ cur, iv[ii].end, SIZE_MAX };
        }
    }
    /* Sort by start (functions may have been added out of interval order). */
    for (size_t i = 1; i < n; ++i) {
        XrefRange key = r[i];
        size_t j = i;
        while (j > 0 && r[j - 1].start > key.start) {
            r[j] = r[j - 1];
            j--;
        }
        r[j] = key;
    }
    *out = r;
    *nout = n;
    return 1;
}

static int xref_scan_indirect_jmp(const cs_insn *ci)
{
    if (!arch_is_x86() || ci->id != X86_INS_JMP || !ci->size)
        return 0;
    const uint8_t *b = ci->bytes;
    unsigned k = 0;
    while (k < ci->size) {
        uint8_t c = b[k];
        if (c == 0x66 || c == 0x67 || c == 0xf0 || c == 0xf2 || c == 0xf3
            || c == 0x2e || c == 0x36 || c == 0x3e || c == 0x26
            || c == 0x64 || c == 0x65) {
            k++;
            continue;
        }
        break;
    }
    if (k >= ci->size)
        return 0;
    return b[k] != 0xe9 && b[k] != 0xeb;
}

static int xref_scan_maybe_target(const cs_insn *ci, uint64_t target, uint64_t next)
{
    if (!ci->size || target == next)
        return 1;
    const uint8_t *b = ci->bytes;
    uint32_t sz = ci->size;
    uint32_t diff = (uint32_t)(target - next);
    uint32_t low = (uint32_t)target;
    for (uint32_t k = 0; k + 4 <= sz; ++k) {
        uint32_t v = (uint32_t)b[k] | ((uint32_t)b[k + 1] << 8)
                   | ((uint32_t)b[k + 2] << 16) | ((uint32_t)b[k + 3] << 24);
        if (v == diff || v == low)
            return 1;
    }
    if (sz >= 8) {
        for (uint32_t k = 0; k + 8 <= sz; ++k) {
            uint64_t v = (uint64_t)b[k] | ((uint64_t)b[k + 1] << 8)
                       | ((uint64_t)b[k + 2] << 16) | ((uint64_t)b[k + 3] << 24)
                       | ((uint64_t)b[k + 4] << 32) | ((uint64_t)b[k + 5] << 40)
                       | ((uint64_t)b[k + 6] << 48) | ((uint64_t)b[k + 7] << 56);
            if (v == target)
                return 1;
        }
    }
    int64_t sd = (int64_t)(target - next);
    if (sd >= -128 && sd <= 127) {
        uint8_t want = (uint8_t)(int8_t)sd;
        for (uint32_t k = 0; k < sz; ++k)
            if (b[k] == want)
                return 1;
    }
    return 0;
}

static int xref_raw_function_maybe(const RexFunc *f, uint64_t target,
                                   uint8_t target_kind, int *need_switch,
                                   int *need_vcall)
{
    *need_switch = 0;
    if (need_vcall) *need_vcall = 0;
    if (!f || f->end <= f->addr)
        return 0;
    if (G.arch != REX_ARCH_X86_64)
        return 1;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(f->addr, &off, &avail) || !avail)
        return 0;
    uint64_t len = f->end - f->addr;
    if (len > avail) len = avail;
    if (len < 1 || len > (256ull << 20))
        return 0;
    const uint8_t *b = G.map + off;
    uint32_t low = (uint32_t)target;
    uint64_t base = target - f->addr;
    int switch_ok = (target_kind == TGT_FUNCTION || target_kind == TGT_CODE);
    for (uint64_t p = 0; p < len; ++p) {
        if (p + 4 <= len) {
            uint32_t v = (uint32_t)b[p] | ((uint32_t)b[p + 1] << 8)
                       | ((uint32_t)b[p + 2] << 16) | ((uint32_t)b[p + 3] << 24);
            if (v == low)
                return 1;
            uint32_t need = (uint32_t)(base - 4 - p);
            if (v == need || v == need - 1 || v == need - 2
                || v == need - 4 || v == need - 8)
                return 1;
        }
        if (p + 8 <= len) {
            uint64_t v = (uint64_t)b[p] | ((uint64_t)b[p + 1] << 8)
                       | ((uint64_t)b[p + 2] << 16) | ((uint64_t)b[p + 3] << 24)
                       | ((uint64_t)b[p + 4] << 32) | ((uint64_t)b[p + 5] << 40)
                       | ((uint64_t)b[p + 6] << 48) | ((uint64_t)b[p + 7] << 56);
            if (v == target)
                return 1;
        }
        /* RIP-relative rel8 / disp8 at the end of an instruction. */
        int64_t sd = (int64_t)(target - (f->addr + p + 1));
        if (sd >= -128 && sd <= 127 && (int8_t)b[p] == (int8_t)sd)
            return 1;
        if (switch_ok && p + 1 < len && b[p] == 0xff) {
            if ((b[p + 1] >= 0xe0 && b[p + 1] <= 0xe7)
                || b[p + 1] == 0x24)
                *need_switch = 1;
            if (need_vcall && ((b[p + 1] >> 3) & 7) == 2)
                *need_vcall = 1;
        }
    }
    return 0;
}

static int xref_hit_from_cfg(CFG *cfg, const RexFunc *f, uint64_t target,
                             uint64_t alias_target,
                             const TargetInfo *tinfo, uint64_t global_va_limit,
                             XrefHit **hits_out, size_t *nhits_out)
{
    XrefHit *hits = NULL;
    size_t nhits = 0, caphits = 0;
    for (size_t j = 0; j < cfg->njtables; ++j) {
        const RJumpTable *jt = &cfg->jtables[j];
        for (uint32_t k = 0; k < jt->case_count; ++k) {
            if (jt->case_targets[k] != target)
                continue;
            const RInsn *sri = xref_cfg_insn_at(cfg, jt->site);
            if (!sri)
                continue;
            if (nhits == caphits) {
                size_t nc = caphits ? caphits * 2 : 8;
                XrefHit *nh = realloc(hits, nc * sizeof *nh);
                if (!nh) break;
                hits = nh;
                caphits = nc;
            }
            XrefHit *h = &hits[nhits++];
            memset(h, 0, sizeof *h);
            h->from = jt->site;
            h->file_off = sri->file_off;
            h->mn_len = strnlen(sri->mnemonic, sizeof h->mn);
            if (h->mn_len >= sizeof h->mn) h->mn_len = sizeof h->mn - 1;
            memcpy(h->mn, sri->mnemonic, h->mn_len);
            h->op_len = strnlen(sri->operands, sizeof h->op);
            if (h->op_len >= sizeof h->op) h->op_len = sizeof h->op - 1;
            memcpy(h->op, sri->operands, h->op_len);
            h->kind = "switch_table";
            h->role = "switch_table";
            h->validated = 1;
            h->has_switch = 1;
            h->table = jt->table_base;
            h->entry_size = jt->entry_size;
            h->case_index = k;
        }
    }
    for (size_t ii = 0; ii < cfg->ninsns; ++ii) {
        const RInsn *ri = &cfg->insns[ii];
        if (ri->va < global_va_limit)
            continue;
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        uint8_t op_kind = 0;
        if (!ref_kind_for_insn(ci, target, &op_kind)
            && !(alias_target && ref_kind_for_insn(ci, alias_target, &op_kind)))
            continue;
        int is_switch_site = 0;
        for (size_t hi = 0; hi < nhits; ++hi)
            if (hits[hi].from == ri->va && hits[hi].has_switch) {
                is_switch_site = 1;
                break;
            }
        if (is_switch_site)
            continue;
        int is_call = arch_insn_is_call(ci);
        int is_jump = arch_insn_is_jump(ci);
        int is_uncond = arch_insn_is_uncond_jmp(ci);
        int outside = f->end > f->addr
            ? (target < f->addr || target >= f->end)
            : (target != f->addr);
        const char *kind = op_kind == 1 ? "rip_relative"
            : op_kind == 2 ? "immediate" : "absolute_memory";
        const char *role = ref_role_for_operand(is_call, is_uncond, is_jump,
                                                outside, tinfo->kind);
        if (nhits == caphits) {
            size_t nc = caphits ? caphits * 2 : 8;
            XrefHit *nh = realloc(hits, nc * sizeof *nh);
            if (!nh) break;
            hits = nh;
            caphits = nc;
        }
        XrefHit *h = &hits[nhits++];
        memset(h, 0, sizeof *h);
        h->from = ri->va;
        h->file_off = ri->file_off;
        const char *mn_end = memchr(ci->mnemonic, 0, sizeof ci->mnemonic);
        const char *op_end = memchr(ci->op_str, 0, sizeof ci->op_str);
        h->mn_len = mn_end ? (size_t)(mn_end - ci->mnemonic) : 0;
        h->op_len = op_end ? (size_t)(op_end - ci->op_str) : 0;
        if (h->mn_len >= sizeof h->mn) h->mn_len = sizeof h->mn - 1;
        if (h->op_len >= sizeof h->op) h->op_len = sizeof h->op - 1;
        memcpy(h->mn, ci->mnemonic, h->mn_len);
        memcpy(h->op, ci->op_str, h->op_len);
        h->kind = kind;
        h->role = role;
        h->validated = 1;
    }
    if (nhits > 1)
        qsort(hits, nhits, sizeof *hits, xref_hit_cmp);
    *hits_out = hits;
    *nhits_out = nhits;
    return 1;
}

typedef struct {
    char mn[40];
    size_t mn_len;
    char op[160];
    size_t op_len;
    uint8_t op_kind;
} CachedInsnInfo;

static int xref_decode_cached_insn(uint64_t va, uint64_t target, CachedInsnInfo *out)
{
    memset(out, 0, sizeof *out);
    if (!cfg_ensure_handle())
        return 0;
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 1)
        return 0;
    const uint8_t *cp = G.map + off;
    size_t clen = avail < 15 ? (size_t)avail : 15;
    uint64_t a = va;
    if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
        return 0;
    const cs_insn *ci = G.cfg_insn;
    const char *me = memchr(ci->mnemonic, 0, sizeof ci->mnemonic);
    const char *oe = memchr(ci->op_str, 0, sizeof ci->op_str);
    size_t ml = me ? (size_t)(me - ci->mnemonic) : 0;
    size_t ol = oe ? (size_t)(oe - ci->op_str) : 0;
    if (ml >= sizeof out->mn) ml = sizeof out->mn - 1;
    if (ol >= sizeof out->op) ol = sizeof out->op - 1;
    memcpy(out->mn, ci->mnemonic, ml);
    out->mn_len = ml;
    memcpy(out->op, ci->op_str, ol);
    out->op_len = ol;
    uint8_t k = 0;
    if (ref_kind_for_insn(ci, target, &k))
        out->op_kind = k;
    return 1;
}

static void emit_cached_refs_items(RefGraphView *gv, Buf *out,
                                   const TargetInfo *tinfo, uint64_t target,
                                   uint64_t cursor, uint64_t limit,
                                   uint64_t *rows_out, uint64_t *next_cursor,
                                   int *has_next)
{
    uint64_t rows = 0;
    size_t nn = (size_t)gv->hdr->nedges;
    size_t lo = 0, hi = nn;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const RefGraphEdge *e = graph_view_edge_at(gv, mid);
        if (!e) break;
        if (e->target < target) lo = mid + 1; else hi = mid;
    }
    for (size_t i = lo; i < nn; ++i) {
        const RefGraphEdge *e = graph_view_edge_at(gv, i);
        if (!e || e->target != target)
            break;
        if (!e->func || !is_exec_va(e->source))
            continue;
        if (e->source < cursor)
            continue;
        if (rows >= limit) {
            *has_next = 1;
            *next_cursor = e->source;
            break;
        }
        CachedInsnInfo ci;
        xref_decode_cached_insn(e->source, target, &ci);
        uint32_t role_id = e->info & 0xffu;
        const char *role = graph_role_str(role_id);
        const char *kind = "cached";
        int is_virtual = 0;
        uint8_t conf = (uint8_t)((e->info >> 28) & 3u);
        uint64_t vtable = 0;
        uint32_t vslot = 0;
        int has_switch = 0;
        RJumpTable jt;
        memset(&jt, 0, sizeof jt);
        uint32_t case_idx = 0;
        if (role_id == GR_SWITCH_TABLE) {
            kind = "switch_table";
            has_switch = 1;
            jt.table_base = e->aux;
            jt.entry_size = e->reserved ? (uint8_t)e->reserved : 4;
            case_idx = graph_edge_case_index(e);
        } else if (role_id == GR_VIRTUAL_CALL) {
            kind = "virtual_call";
            role = "virtual_call";
            is_virtual = 1;
            vtable = e->aux;
            vslot = e->reserved;
        } else if (ci.op_kind == 1) {
            kind = "rip_relative";
        } else if (ci.op_kind == 2) {
            kind = "immediate";
        } else if (ci.op_kind == 3) {
            kind = "absolute_memory";
        } else if (role_id == GR_INDIRECT_CALL) {
            kind = "resolved_indirect_call";
        } else if (role_id == GR_EH_CALL_SITE) {
            kind = "eh_call_site";
        }
        RexFunc ff;
        int have_ff = 0;
        if (fast_resolve_func(e->func, &ff, 1)) {
            have_ff = 1;
        } else {
            memset(&ff, 0, sizeof ff);
            ff.addr = e->func;
        }
        if (rows) buf_ch(out, ',');
        emit_ref_row(out, e->source, ci.mn, ci.mn_len, ci.op, ci.op_len,
                     kind, role, tinfo, graph_edge_validated(e),
                     &ff, have_ff, has_switch ? &jt : NULL, case_idx,
                     has_switch, is_virtual, conf, vtable, vslot);
        rows++;
    }
    *rows_out = rows;
}

static int find_va_by_symbol_name(const uint8_t *name, size_t name_len,
                                  int ignore_case, uint64_t *va_out)
{
    if (!name || !name_len)
        return 0;
    load_sections();
    if (G.sec_valid && G.secs) {
        uint32_t syment = elf_sym_entsize();
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t si = 0; si < G.shnum; ++si) {
                const RexSec *ss = &G.secs[si];
                if (ss->type != 2 && ss->type != 11)
                    continue;
                if (ss->entsize != syment || ss->off > G.size
                    || ss->size > G.size - ss->off)
                    continue;
                const RexSec *strsec = section_by_index(ss->link);
                if (!strsec || strsec->type != 3 || strsec->off > G.size
                    || strsec->size > G.size - strsec->off)
                    continue;
                uint64_t count = ss->size / syment;
                if (count > 131072) count = 131072;
                const uint8_t *tab = G.map + ss->off;
                const uint8_t *str = G.map + strsec->off;
                for (uint64_t i = 0; i < count; ++i) {
                    const uint8_t *p = tab + i * syment;
                    uint16_t shndx = rex_rd16(p + 6);
                    if (shndx == 0)
                        continue;
                    const uint8_t *nm = NULL;
                    size_t nl = 0;
                    str_at(str, (size_t)strsec->size, rex_rd32(p), &nm, &nl);
                    if (!nl || !imp_name_eq(nm, nl, name, name_len,
                                            pass == 1 || ignore_case))
                        continue;
                    uint64_t eff = symbol_value_va(shndx, elf_sym_value(p));
                    if (eff) {
                        *va_out = eff;
                        return 1;
                    }
                }
            }
        }
    }
    if (G.image_format == IMAGE_FMT_PE || G.image_format == IMAGE_FMT_MACHO) {
        pe_build_exports();
        for (size_t i = 0; i < G.npe_exports; ++i) {
            const RexPeSym *s2 = &G.pe_exports[i];
            if (imp_name_eq(s2->name, s2->name_len, name, name_len, ignore_case)) {
                *va_out = s2->va;
                return 1;
            }
        }
    }
    return 0;
}

static int emit_refs_query(Buf *out, uint64_t target, uint64_t cursor,
                           uint64_t limit, const uint8_t *name,
                           size_t name_len)
{
    if (limit == 0 || limit > AN_MAX_XREFS)
        return AN_ERR_ARGS;
    if (!cfg_ensure_handle() || !scan_ensure_handle())
        return AN_ERR_OOM;
    load_phdrs();
    ensure_funcs_loaded();
    if (!target && name_len > 0) {
        const RexImportSlot *imp = NULL;
        if (!resolve_named_target(name, name_len, &target, &imp, NULL, NULL)) {
            if (!find_va_by_symbol_name(name, name_len, 0, &target)
                && !find_va_by_symbol_name(name, name_len, 1, &target))
                return AN_ERR_NOT_FOUND;
        }
    }
    if (!xref_functions_cover_exec())
        ensure_functions_expanded();
    TargetInfo tinfo;
    classify_target_va(target, &tinfo);
    uint64_t alias_target = 0;
    if (tinfo.kind == TGT_IMPORT) {
        const RexImportSlot *timp = import_find_slot(target);
        if (timp && timp->has_stub)
            alias_target = timp->stub;
    }
    RefGraphView gv;
    int cache_ok = alias_target ? 0 : graph_view_open(&gv);
    int target_is_vmethod = 0;
    if (!cache_ok && (tinfo.kind == TGT_FUNCTION || tinfo.kind == TGT_CODE)
        && tinfo.name && tinfo.name_len >= 2
        && tinfo.name[0] == '_' && tinfo.name[1] == 'Z')
        target_is_vmethod = analysis_target_in_vtable(target);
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
    buf_lit(out, "\"target_kind\":");
    const char *tks = target_kind_str(tinfo.kind);
    buf_json_cstr(out, tks, strlen(tks));
    if (tinfo.name && tinfo.name_len) {
        buf_lit(out, ",\"target_name\":");
        buf_json_str(out, tinfo.name, tinfo.name_len);
    }
    if (tinfo.library && tinfo.library_len) {
        buf_lit(out, ",\"target_library\":");
        buf_json_str(out, tinfo.library, tinfo.library_len);
    }
    char cache_path[4096];
    graph_cache_current_path(cache_path, sizeof cache_path);
    buf_lit(out, ",\"cache_hit\":");
    buf_lit(out, cache_ok ? "true" : "false");
    buf_lit(out, ",\"cache_source\":");
    buf_lit(out, cache_ok ? "\"graph_cache\"" : "\"cfg_scan\"");
    buf_lit(out, ",\"cache_path\":");
    buf_json_cstr(out, cache_path, strlen(cache_path));
    if (cache_ok) {
        buf_lit(out, ",\"cache_version\":");
        buf_dec(out, gv.hdr->version);
        buf_lit(out, ",\"cache_pages\":");
        buf_dec(out, gv.hdr->node_pages + gv.hdr->edge_pages
                      + gv.hdr->out_pages + gv.hdr->name_pages + gv.hdr->fp_pages);
    }
    buf_lit(out, ",\"items\":[");
    uint64_t rows = 0;
    uint64_t next_cursor = 0;
    int has_next = 0;
    int cfg_limited = 0;
    uint64_t cfg_budget = 64ull * 1024 * 1024;
    uint64_t global_va_limit = cursor;
    if (cache_ok) {
        emit_cached_refs_items(&gv, out, &tinfo, target, cursor, limit,
                               &rows, &next_cursor, &has_next);
        graph_view_close(&gv);
    } else for (size_t fi = 0; fi < G.nfuncs && !has_next; ++fi) {
        if (analysis_time_exceeded()) { cfg_limited = 1; break; }
        const RexFunc *f = &G.funcs[fi];
        if (!f->addr || f->end <= f->addr || f->end <= global_va_limit)
            continue;
        int need_switch = 0, need_vcall = 0;
        int maybe = xref_raw_function_maybe(f, target, tinfo.kind, &need_switch,
                                            &need_vcall);
        if (!maybe && alias_target) {
            int ns2 = 0, nv2 = 0;
            maybe = xref_raw_function_maybe(f, alias_target, tinfo.kind,
                                            &ns2, &nv2);
            if (ns2) need_switch = 1;
            if (nv2) need_vcall = 1;
        }
        if (!maybe && !need_switch && !(target_is_vmethod && need_vcall))
            continue;
        uint64_t fsz = f->end - f->addr;
        if (fsz > cfg_budget) {
            cfg_limited = 1;
            continue;
        }
        cfg_budget -= fsz;
        CFG cfg;
        if (!cfg_parse(f->addr, f->end, &cfg) || cfg.nblocks == 0) {
            cfg_free(&cfg);
            continue;
        }
        XrefHit *hits = NULL;
        size_t nhits = 0;
        xref_hit_from_cfg(&cfg, f, target, alias_target, &tinfo,
                          global_va_limit, &hits, &nhits);
        if (target_is_vmethod && need_vcall) {
            VCallResult vc;
            if (analysis_resolve_indirect_calls(&cfg, f->addr, &vc) == AN_OK) {
                size_t cap = nhits;
                for (size_t vi = 0; vi < vc.nitems; ++vi) {
                    const VCallEdge *ve = &vc.items[vi];
                    if (ve->target != target || ve->site < global_va_limit)
                        continue;
                    const RInsn *sri = xref_cfg_insn_at(&cfg, ve->site);
                    if (!sri)
                        continue;
                    XrefHit *nh = realloc(hits, (nhits + 1) * sizeof *nh);
                    if (!nh) break;
                    hits = nh;
                    XrefHit *h = &hits[nhits++];
                    memset(h, 0, sizeof *h);
                    h->from = ve->site;
                    h->file_off = sri->file_off;
                    h->mn_len = strnlen(sri->mnemonic, sizeof h->mn);
                    if (h->mn_len >= sizeof h->mn) h->mn_len = sizeof h->mn - 1;
                    memcpy(h->mn, sri->mnemonic, h->mn_len);
                    h->op_len = strnlen(sri->operands, sizeof h->op);
                    if (h->op_len >= sizeof h->op) h->op_len = sizeof h->op - 1;
                    memcpy(h->op, sri->operands, h->op_len);
                    h->kind = ve->confidence == ICONF_VTABLE
                        ? "virtual_call" : "table_call";
                    h->role = "virtual_call";
                    h->validated = 1;
                    h->is_virtual = 1;
                    h->confidence = ve->confidence;
                    h->vtable = ve->vtable;
                    h->vtable_slot = ve->slot;
                    (void)cap;
                }
                if (nhits > 1)
                    qsort(hits, nhits, sizeof *hits, xref_hit_cmp);
                analysis_vcall_result_free(&vc);
            }
        }
        cfg_free(&cfg);
        for (size_t hi = 0; hi < nhits; ++hi) {
            const XrefHit *h = &hits[hi];
            if (h->from < global_va_limit)
                continue;
            if (hi > 0 && hits[hi - 1].from == h->from && hits[hi - 1].has_switch)
                continue;
            if (rows >= limit) {
                has_next = 1;
                next_cursor = h->from;
                break;
            }
            if (rows) buf_ch(out, ',');
            emit_ref_row(out, h->from, h->mn, h->mn_len, h->op, h->op_len,
                         h->kind, h->role, &tinfo, h->validated, f, 1,
                         h->has_switch ? &(RJumpTable){ .table_base = h->table,
                             .entry_size = (uint8_t)h->entry_size } : NULL,
                         h->case_index, h->has_switch, h->is_virtual,
                         h->confidence, h->vtable, h->vtable_slot);
            rows++;
        }
        free(hits);
    }
    buf_lit(out, "],\"data_refs\":");
    emit_data_refs(out, target, 512);
    if (cfg_limited)
        buf_lit(out, ",\"cfg_scan_limited\":true");
    if (g_timed_out)
        buf_lit(out, ",\"timed_out\":true");
    buf_lit(out, ",\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, g_timed_out ? "timeout" : has_next ? "page_limit" : "end");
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
    uint32_t syment = elf_sym_entsize();
    for (size_t si = 0; si < G.shnum; ++si) {
        const RexSec *ss = &G.secs[si];
        if (ss->type != 2 && ss->type != 11)
            continue;
        if (ss->entsize != syment || ss->off > G.size || ss->size > G.size - ss->off)
            continue;
        const RexSec *strsec = section_by_index(ss->link);
        if (!strsec || strsec->type != 3 || strsec->off > G.size
            || strsec->size > G.size - strsec->off)
            continue;
        uint64_t cnt = ss->size / syment;
        for (uint64_t i = 0; i < cnt; ++i) {
            const uint8_t *p = G.map + ss->off + i * syment;
            uint8_t ty = elf_sym_info(p) & 15;
            if (ty != 0 && ty != 1 && ty != 2 && ty != 10)
                continue;
            uint16_t shndx = elf_sym_shndx(p);
            if (shndx == 0)
                continue;
            uint64_t val = elf_sym_value(p);
            if (!val)
                continue;
            const uint8_t *nm = NULL;
            size_t nl = 0;
            str_at(G.map + strsec->off, (size_t)strsec->size,
                   elf_sym_name(p), &nm, &nl);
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

#define FLIRT_SIG_MAX 8192u
#define FLIRT_TAIL_MAX 64u
#define AN_MAX_FLIRT_ENTRIES 16384u
#define FLIRT_DB_BYTE_BUDGET (16ull * 1024 * 1024)

typedef struct {
    uint8_t *bytes;
    uint8_t *mask;
    uint32_t len;
    uint32_t min_len;
    uint32_t max_len;
    uint8_t tail_bytes[FLIRT_TAIL_MAX];
    uint8_t tail_mask[FLIRT_TAIL_MAX];
    uint32_t tail_len;
    uint32_t crc32;
    uint8_t has_crc;
    uint8_t wildcard;
    uint64_t hash;
    char name[256];
} FlirtSig;

static void flirt_sig_free(FlirtSig *s)
{
    if (!s) return;
    free(s->bytes);
    free(s->mask);
    s->bytes = NULL;
    s->mask = NULL;
    s->len = 0;
}

static void flirt_db_free(FlirtSig *ents, size_t n)
{
    if (!ents) return;
    for (size_t i = 0; i < n; ++i)
        flirt_sig_free(&ents[i]);
    free(ents);
}

static uint32_t flirt_crc32(const uint8_t *p, size_t n)
{
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= p[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
    return ~crc;
}

static uint64_t flirt_hash(const FlirtSig *sig)
{
    uint64_t h = 1469598103934665603ull;
    h ^= sig->len; h *= 1099511628211ull;
    h ^= sig->min_len; h *= 1099511628211ull;
    h ^= sig->max_len; h *= 1099511628211ull;
    h ^= sig->has_crc; h *= 1099511628211ull;
    h ^= sig->crc32; h *= 1099511628211ull;
    h ^= sig->tail_len; h *= 1099511628211ull;
    for (uint32_t i = 0; i < sig->tail_len; ++i) {
        uint8_t b = sig->tail_mask[i] ? sig->tail_bytes[i] : 0;
        h ^= b; h *= 1099511628211ull;
        h ^= sig->tail_mask[i] ? 1u : 0u; h *= 1099511628211ull;
    }
    for (uint32_t i = 0; i < sig->len; ++i) {
        uint8_t b = sig->mask[i] ? sig->bytes[i] : 0;
        h ^= b; h *= 1099511628211ull;
        h ^= sig->mask[i] ? 1u : 0u; h *= 1099511628211ull;
    }
    return h;
}

static int flirt_mask_range(uint8_t *mask, uint32_t len, uint64_t off, unsigned size)
{
    if (off >= len || size == 0)
        return 0;
    uint64_t end = off + size;
    if (end > len) end = len;
    for (uint64_t i = off; i < end; ++i)
        mask[i] = 0;
    return 1;
}

static int flirt_build(const RexFunc *f, FlirtSig *sig)
{
    memset(sig, 0, sizeof *sig);
    if (!f || f->addr == 0 || !is_exec_va(f->addr) || !cfg_ensure_handle())
        return 0;
    uint64_t foff = 0, avail = 0;
    if (!va_to_file(f->addr, &foff, &avail) || avail < 1)
        return 0;
    uint64_t fn_len = 0;
    if (f->end > f->addr)
        fn_len = f->end - f->addr;
    uint64_t plen = fn_len ? fn_len : avail;
    if (plen > FLIRT_SIG_MAX)
        plen = FLIRT_SIG_MAX;
    if (plen < 4 || plen > avail)
        return 0;
    sig->len = (uint32_t)plen;
    sig->min_len = fn_len > 0 ? (uint32_t)(fn_len > 0xffffffffull ? 0xffffffffu : fn_len) : 0;
    sig->max_len = sig->min_len;
    sig->bytes = calloc((size_t)plen, 1);
    sig->mask = calloc((size_t)plen, 1);
    if (!sig->bytes || !sig->mask) {
        flirt_sig_free(sig);
        return 0;
    }
    memcpy(sig->bytes, G.map + foff, (size_t)plen);
    memset(sig->mask, 1, (size_t)plen);
    const uint8_t *ptr = G.map + foff;
    size_t left = (size_t)plen;
    uint64_t addr = f->addr;
    while (left > 0) {
        uint64_t insn_va = addr;
        size_t before = left;
        if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
            if (cs_errno(G.cfg_handle) != CS_ERR_OK)
                cfg_reset_handle();
            break;
        }
        const cs_insn *ci = G.cfg_insn;
        uint64_t off = insn_va - f->addr;
        if (!ci->detail)
            continue;
        if (arch_is_x86()) {
            const cs_x86 *x = &ci->detail->x86;
            const cs_x86_encoding *enc = &x->encoding;
            int is_branch = ci->id == X86_INS_CALL || ci->id == X86_INS_JMP
                || (ci->id >= X86_INS_JA && ci->id <= X86_INS_JLE);
            if (is_branch && enc->imm_size)
                flirt_mask_range(sig->mask, sig->len, off + enc->imm_offset, enc->imm_size);
            int rip_mem = 0, abs_mem = 0, big_imm = 0;
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_x86_op *op = &x->operands[oi];
                if (op->type == X86_OP_MEM) {
                    if (op->mem.base == X86_REG_RIP)
                        rip_mem = 1;
                    else if (op->mem.base == X86_REG_INVALID
                             && op->mem.index == X86_REG_INVALID)
                        abs_mem = 1;
                } else if (op->type == X86_OP_IMM && !is_branch) {
                    if (op->imm > 0xffffff || op->imm < -0x1000000)
                        big_imm = 1;
                }
            }
            if ((rip_mem || abs_mem) && enc->disp_size)
                flirt_mask_range(sig->mask, sig->len, off + enc->disp_offset, enc->disp_size);
            if (big_imm && enc->imm_size)
                flirt_mask_range(sig->mask, sig->len, off + enc->imm_offset, enc->imm_size);
        } else if (arch_insn_is_call(ci) || arch_insn_is_jump(ci)) {
            /* Neutralize PC-relative branch fields for cross-image matching. */
            flirt_mask_range(sig->mask, sig->len, off, ci->size);
        }
        (void)before;
    }
    /* CRC is computed over masked pattern bytes (address/relocation bytes
       neutralized), so the same compiled function matches across images. */
    uint8_t *crcbuf = malloc((size_t)plen);
    if (crcbuf) {
        for (uint32_t i = 0; i < sig->len; ++i)
            crcbuf[i] = sig->mask[i] ? sig->bytes[i] : 0;
        sig->crc32 = flirt_crc32(crcbuf, sig->len);
        sig->has_crc = 1;
        free(crcbuf);
    }
    if (fn_len > 256 && fn_len <= FLIRT_SIG_MAX) {
        uint32_t tlen = fn_len < FLIRT_TAIL_MAX ? (uint32_t)fn_len : FLIRT_TAIL_MAX;
        sig->tail_len = tlen;
        uint64_t toff = fn_len - tlen;
        for (uint32_t i = 0; i < tlen; ++i) {
            sig->tail_bytes[i] = sig->bytes[toff + i];
            sig->tail_mask[i] = sig->mask[toff + i];
        }
    }
    sig->hash = flirt_hash(sig);
    return 1;
}

static int flirt_match_sig(const FlirtSig *sig, const uint8_t *bytes,
                           uint32_t total_len, uint64_t avail)
{
    if (sig->min_len || sig->max_len) {
        if (sig->min_len && total_len < sig->min_len)
            return 0;
        if (sig->max_len && total_len > sig->max_len)
            return 0;
    }
    if (avail < sig->len)
        return 0;
    for (uint32_t i = 0; i < sig->len; ++i) {
        if (sig->mask[i] && sig->bytes[i] != bytes[i])
            return 0;
    }
    if (sig->has_crc && sig->len) {
        uint8_t *tmp = malloc(sig->len);
        if (tmp) {
            for (uint32_t i = 0; i < sig->len; ++i)
                tmp[i] = sig->mask[i] ? bytes[i] : 0;
            uint32_t crc = flirt_crc32(tmp, sig->len);
            free(tmp);
            if (crc != sig->crc32)
                return 0;
        }
    }
    if (sig->tail_len) {
        uint32_t tlen = sig->tail_len;
        if (total_len < tlen || avail < total_len)
            return 0;
        const uint8_t *tail = bytes + total_len - tlen;
        for (uint32_t i = 0; i < tlen; ++i)
            if (sig->tail_mask[i] && sig->tail_bytes[i] != tail[i])
                return 0;
    }
    return 1;
}

static void flirt_put_hex_bytes(Buf *b, const uint8_t *p, uint32_t n, const uint8_t *mask)
{
    static const char hx[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; ++i) {
        if (mask && !mask[i]) {
            buf_ch(b, '?');
            buf_ch(b, '?');
        } else {
            buf_ch(b, hx[p[i] >> 4]);
            buf_ch(b, hx[p[i] & 15]);
        }
    }
}

static int flirt_hex_val(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int flirt_db_cmp(const void *a, const void *b)
{
    const FlirtSig *sa = a, *sb = b;
    if (sa->hash < sb->hash) return -1;
    if (sa->hash > sb->hash) return 1;
    return 0;
}

static int flirt_parse_wild_pattern(const uint8_t *pat, size_t plen_chars,
                                    uint8_t *bytes, uint8_t *mask, uint32_t maxlen,
                                    uint32_t *out_len)
{
    if (plen_chars & 1) return 0;
    uint32_t n = (uint32_t)(plen_chars / 2);
    if (n == 0 || n > maxlen) return 0;
    for (uint32_t k = 0; k < n; ++k) {
        uint8_t a = pat[k * 2], b = pat[k * 2 + 1];
        if (a == '?' || b == '?') {
            mask[k] = 0;
            bytes[k] = 0;
            if (a != '?' && flirt_hex_val(a) < 0) return 0;
            if (b != '?' && flirt_hex_val(b) < 0) return 0;
        } else {
            int hi = flirt_hex_val(a), lo = flirt_hex_val(b);
            if (hi < 0 || lo < 0) return 0;
            mask[k] = 1;
            bytes[k] = (uint8_t)((hi << 4) | lo);
        }
    }
    *out_len = n;
    return 1;
}

static void flirt_buf_u32(Buf *b, uint32_t v)
{
    uint8_t x[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    buf_put(b, x, 4);
}

static void flirt_buf_pack_bits(Buf *b, const uint8_t *mask, uint32_t n)
{
    uint8_t acc = 0;
    uint32_t bit = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (mask[i]) acc |= (uint8_t)(1u << bit);
        bit++;
        if (bit == 8) { buf_ch(b, (char)acc); acc = 0; bit = 0; }
    }
    if (bit) buf_ch(b, (char)acc);
}

static void flirt_buf_put_sig_binary(Buf *b, const FlirtSig *s)
{
    flirt_buf_u32(b, s->min_len);
    flirt_buf_u32(b, s->max_len);
    flirt_buf_u32(b, s->len);
    flirt_buf_u32(b, s->tail_len);
    flirt_buf_u32(b, s->crc32);
    uint32_t flags = (s->has_crc ? 1u : 0u) | (s->wildcard ? 2u : 0u);
    flirt_buf_u32(b, flags);
    uint32_t nl = (uint32_t)strlen(s->name);
    flirt_buf_u32(b, nl);
    buf_put(b, s->name, nl);
    buf_put(b, s->bytes, s->len);
    flirt_buf_pack_bits(b, s->mask, s->len);
    if (s->tail_len) {
        buf_put(b, s->tail_bytes, s->tail_len);
        flirt_buf_pack_bits(b, s->tail_mask, s->tail_len);
    }
}

static int flirt_parse_binary_db(const uint8_t *buf, size_t fsz,
                                 FlirtSig **out_ents, size_t *out_n,
                                 int *out_truncated)
{
    *out_ents = NULL;
    *out_n = 0;
    *out_truncated = 0;
    if (fsz < 16 || memcmp(buf, "REXSIGB1", 8) != 0)
        return 0;
    uint32_t ver = rex_rd32(buf + 8);
    uint32_t count = rex_rd32(buf + 12);
    if (ver != 1 || count > AN_MAX_FLIRT_ENTRIES) {
        *out_truncated = 1;
        return 0;
    }
    size_t cap = 0, n = 0;
    FlirtSig *ents = NULL;
    size_t pos = 16;
    uint64_t budget = 0;
    int truncated = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 28 > fsz) { truncated = 1; break; }
        const uint8_t *p = buf + pos;
        uint32_t min_len = rex_rd32(p);
        uint32_t max_len = rex_rd32(p + 4);
        uint32_t plen = rex_rd32(p + 8);
        uint32_t tlen = rex_rd32(p + 12);
        uint32_t crc = rex_rd32(p + 16);
        uint32_t flags = rex_rd32(p + 20);
        uint32_t nl = rex_rd32(p + 24);
        pos += 28;
        if (!plen || plen > FLIRT_SIG_MAX || tlen > FLIRT_TAIL_MAX
            || nl == 0 || nl >= 256) { truncated = 1; break; }
        size_t pbytes = plen + (plen + 7) / 8;
        size_t tbytes = tlen ? tlen + (tlen + 7) / 8 : 0;
        if (nl > fsz - pos || pbytes > fsz - pos - nl
            || tbytes > fsz - pos - nl - pbytes) { truncated = 1; break; }
        uint64_t use = plen + tlen;
        if (budget + use > FLIRT_DB_BYTE_BUDGET
            || n >= AN_MAX_FLIRT_ENTRIES) {
            truncated = 1;
            break;
        }
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 256;
            if (nc > AN_MAX_FLIRT_ENTRIES) nc = AN_MAX_FLIRT_ENTRIES;
            FlirtSig *ne = realloc(ents, nc * sizeof *ne);
            if (!ne) { flirt_db_free(ents, n); return 0; }
            ents = ne;
            cap = nc;
        }
        FlirtSig *s = &ents[n];
        memset(s, 0, sizeof *s);
        s->min_len = min_len;
        s->max_len = max_len;
        s->len = plen;
        s->tail_len = tlen;
        s->crc32 = crc;
        s->has_crc = (uint8_t)(flags & 1u);
        s->wildcard = (uint8_t)((flags >> 1) & 1u);
        s->bytes = calloc(plen, 1);
        s->mask = calloc(plen, 1);
        if (!s->bytes || !s->mask) {
            flirt_sig_free(s);
            flirt_db_free(ents, n);
            return 0;
        }
        const uint8_t *namep = buf + pos;
        const uint8_t *patp = namep + nl;
        memcpy(s->name, namep, nl);
        s->name[nl] = 0;
        memcpy(s->bytes, patp, plen);
        const uint8_t *mbits = patp + plen;
        for (uint32_t k = 0; k < plen; ++k)
            s->mask[k] = (uint8_t)((mbits[k >> 3] >> (k & 7)) & 1u);
        if (tlen) {
            const uint8_t *tp = patp + pbytes;
            memcpy(s->tail_bytes, tp, tlen);
            const uint8_t *tmb = tp + tlen;
            for (uint32_t k = 0; k < tlen; ++k)
                s->tail_mask[k] = (uint8_t)((tmb[k >> 3] >> (k & 7)) & 1u);
        }
        s->hash = flirt_hash(s);
        pos += nl + pbytes + tbytes;
        budget += use;
        n++;
    }
    if (n > 1)
        qsort(ents, n, sizeof *ents, flirt_db_cmp);
    *out_ents = ents;
    *out_n = n;
    *out_truncated = truncated;
    return 1;
}

static int flirt_parse_text_db(const uint8_t *buf, size_t fsz,
                               FlirtSig **out_ents, size_t *out_n,
                               int *out_truncated)
{
    FlirtSig *ents = NULL;
    size_t nents = 0, capents = 0;
    int db_truncated = 0;
    uint64_t budget = 0;
    size_t pos = 0;
    while (pos < fsz) {
        size_t eol = pos;
        while (eol < fsz && buf[eol] != '\n') eol++;
        size_t line_end = eol;
        if (line_end > pos && buf[line_end - 1] == '\r') line_end--;
        if (eol < fsz) eol++;
        size_t p = pos;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        if (p >= line_end || buf[p] == '#') { pos = eol; continue; }
        uint32_t min_len = 0, max_len = 0;
        if (buf[p] == '*') {
            p++;
            min_len = max_len = 0;
        } else {
            uint64_t a = 0;
            size_t ds = p;
            while (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
                a = a * 10 + (uint64_t)(buf[p] - '0'); p++;
            }
            if (p == ds) { pos = eol; continue; }
            if (p < line_end && buf[p] == '-') {
                p++;
                uint64_t b = 0;
                ds = p;
                while (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
                    b = b * 10 + (uint64_t)(buf[p] - '0'); p++;
                }
                if (p == ds || b < a) { pos = eol; continue; }
                min_len = (uint32_t)a;
                max_len = (uint32_t)b;
            } else {
                min_len = max_len = (uint32_t)a;
            }
        }
        while (p < line_end && buf[p] == ' ') p++;
        uint64_t plen = 0;
        size_t ds = p;
        while (p < line_end && buf[p] >= '0' && buf[p] <= '9') {
            plen = plen * 10 + (uint64_t)(buf[p] - '0'); p++;
        }
        if (p == ds || plen == 0 || plen > FLIRT_SIG_MAX) { pos = eol; continue; }
        while (p < line_end && buf[p] == ' ') p++;
        uint32_t crc = 0;
        int has_crc = 0;
        uint8_t tail_bytes[FLIRT_TAIL_MAX], tail_mask[FLIRT_TAIL_MAX];
        memset(tail_bytes, 0, sizeof tail_bytes);
        memset(tail_mask, 0, sizeof tail_mask);
        uint32_t tail_len = 0;
        for (;;) {
            if (p + 4 <= line_end && memcmp(buf + p, "crc=", 4) == 0) {
                p += 4;
                size_t cs = p;
                uint32_t v = 0;
                while (p < line_end && buf[p] != ' ') {
                    int h = flirt_hex_val(buf[p]);
                    if (h < 0 || p - cs >= 8) { cs = p + 1; break; }
                    v = (v << 4) | (uint32_t)h;
                    p++;
                }
                if (p > cs) { crc = v; has_crc = 1; }
                while (p < line_end && buf[p] == ' ') p++;
                continue;
            }
            if (p + 5 <= line_end && memcmp(buf + p, "tail=", 5) == 0) {
                p += 5;
                size_t ts = p;
                while (p < line_end && buf[p] != ' ') p++;
                size_t tl = p - ts;
                if (tl && !(tl & 1)) {
                    uint32_t outl = 0;
                    if (flirt_parse_wild_pattern(buf + ts, tl, tail_bytes,
                                                 tail_mask, FLIRT_TAIL_MAX, &outl))
                        tail_len = outl;
                }
                while (p < line_end && buf[p] == ' ') p++;
                continue;
            }
            break;
        }
        if (p >= line_end) { pos = eol; continue; }
        uint8_t *pat_bytes = NULL, *pat_mask = NULL;
        int wildcard_form = 0;
        char namebuf[256];
        size_t nl = 0;
        const uint8_t *t1 = buf + p;
        size_t t1_len = 0;
        while (p + t1_len < line_end && t1[t1_len] != ' ') t1_len++;
        size_t after_t1 = p + t1_len;
        while (after_t1 < line_end && buf[after_t1] == ' ') after_t1++;
        int mask_form = 0;
        if (t1_len == plen && after_t1 + plen * 2 <= line_end) {
            int allmask = 1;
            for (size_t k = 0; k < t1_len; ++k)
                if (t1[k] != '0' && t1[k] != '1') { allmask = 0; break; }
            if (allmask && (after_t1 + plen * 2 == line_end
                            || buf[after_t1 + plen * 2] == ' ')) {
                mask_form = 1;
                pat_bytes = calloc((size_t)plen, 1);
                pat_mask = calloc((size_t)plen, 1);
                if (!pat_bytes || !pat_mask) { free(pat_bytes); free(pat_mask); break; }
                const uint8_t *hex = buf + after_t1;
                int bad = 0;
                for (uint32_t k = 0; k < plen; ++k) {
                    pat_mask[k] = t1[k] == '1';
                    int hi = flirt_hex_val(hex[k * 2]);
                    int lo = flirt_hex_val(hex[k * 2 + 1]);
                    if (hi < 0 || lo < 0) { bad = 1; break; }
                    pat_bytes[k] = (uint8_t)((hi << 4) | lo);
                }
                if (bad) { free(pat_bytes); free(pat_mask); pos = eol; continue; }
                p = after_t1 + plen * 2;
                while (p < line_end && buf[p] == ' ') p++;
                if (p >= line_end) { free(pat_bytes); free(pat_mask); pos = eol; continue; }
                nl = line_end - p;
                if (nl == 0 || nl >= sizeof namebuf) { free(pat_bytes); free(pat_mask); pos = eol; continue; }
                memcpy(namebuf, buf + p, nl);
                namebuf[nl] = 0;
            }
        }
        if (!mask_form) {
            wildcard_form = 1;
            uint8_t *pathex = malloc((size_t)plen * 2);
            if (!pathex) { pos = eol; continue; }
            size_t chars = 0;
            size_t at = p;
            int badpat = 0;
            for (;;) {
                size_t ts = at;
                while (at < line_end && buf[at] != ' ') at++;
                size_t tl = at - ts;
                if (!tl || (tl & 1) || chars + tl > (size_t)plen * 2) {
                    badpat = 1; break;
                }
                memcpy(pathex + chars, buf + ts, tl);
                chars += tl;
                if (chars == (size_t)plen * 2) break;
                while (at < line_end && buf[at] == ' ') at++;
                if (at >= line_end) { badpat = 1; break; }
            }
            if (badpat || chars != (size_t)plen * 2) {
                free(pathex); pos = eol; continue;
            }
            while (at < line_end && buf[at] == ' ') at++;
            if (at >= line_end) { free(pathex); pos = eol; continue; }
            pat_bytes = calloc((size_t)plen, 1);
            pat_mask = calloc((size_t)plen, 1);
            if (!pat_bytes || !pat_mask) { free(pathex); free(pat_bytes); free(pat_mask); break; }
            uint32_t outl = 0;
            if (!flirt_parse_wild_pattern(pathex, chars, pat_bytes, pat_mask,
                                          (uint32_t)plen, &outl)) {
                free(pathex); free(pat_bytes); free(pat_mask); pos = eol; continue;
            }
            free(pathex);
            nl = line_end - at;
            if (nl == 0 || nl >= sizeof namebuf) {
                free(pat_bytes); free(pat_mask); pos = eol; continue;
            }
            memcpy(namebuf, buf + at, nl);
            namebuf[nl] = 0;
        }
        if (budget + plen + tail_len > FLIRT_DB_BYTE_BUDGET
            || nents >= AN_MAX_FLIRT_ENTRIES) {
            db_truncated = 1;
            free(pat_bytes); free(pat_mask); pos = eol; continue;
        }
        if (nents == capents) {
            size_t nc = capents ? capents * 2 : 256;
            if (nc > AN_MAX_FLIRT_ENTRIES) nc = AN_MAX_FLIRT_ENTRIES;
            FlirtSig *ne = realloc(ents, nc * sizeof *ne);
            if (!ne) { free(pat_bytes); free(pat_mask); break; }
            ents = ne;
            capents = nc;
        }
        FlirtSig *e = &ents[nents++];
        memset(e, 0, sizeof *e);
        e->bytes = pat_bytes;
        e->mask = pat_mask;
        e->len = (uint32_t)plen;
        e->min_len = min_len;
        e->max_len = max_len;
        e->wildcard = (uint8_t)wildcard_form;
        e->has_crc = (uint8_t)has_crc;
        e->crc32 = crc;
        e->tail_len = tail_len;
        memcpy(e->tail_bytes, tail_bytes, sizeof tail_bytes);
        memcpy(e->tail_mask, tail_mask, sizeof tail_mask);
        memcpy(e->name, namebuf, nl);
        e->name[nl] = 0;
        e->hash = flirt_hash(e);
        budget += plen + tail_len;
        pos = eol;
    }
    if (nents > 1)
        qsort(ents, nents, sizeof *ents, flirt_db_cmp);
    *out_ents = ents;
    *out_n = nents;
    *out_truncated = db_truncated;
    return 1;
}

static int emit_sig_query(Buf *out, uint64_t mode, uint64_t limit, const uint8_t *db, size_t db_len)
{
    if (limit == 0 || limit > 65536)
        limit = 4096;
    ensure_funcs_loaded();
    if (mode == 0 || mode == 2) {
        Buf filebuf = {0}, json = {0}, bin = {0};
        uint64_t written = 0;
        int truncated = 0;
        int binary_out = mode == 2;
        if (binary_out) {
            buf_lit(&bin, "REXSIGB1");
            uint8_t hz[8] = {0};
            buf_put(&bin, hz, 8);
        }
        for (size_t i = 0; i < G.nfuncs; ++i) {
            const RexFunc *f = &G.funcs[i];
            if (!f->name || f->name_len == 0)
                continue;
            FlirtSig sig;
            if (!flirt_build(f, &sig))
                continue;
            int skip_name = 0;
            for (size_t k = 0; k < f->name_len; ++k) {
                if (f->name[k] <= 32 || f->name[k] == '\n' || f->name[k] == 0) {
                    skip_name = 1; break;
                }
            }
            if (skip_name || f->name_len >= sizeof sig.name) {
                flirt_sig_free(&sig);
                continue;
            }
            memcpy(sig.name, f->name, f->name_len);
            sig.name[f->name_len] = 0;
            if (written >= limit) {
                truncated = 1;
                flirt_sig_free(&sig);
                break;
            }
            if (db_len && binary_out) {
                if (bin.len > (64ull << 20)) {
                    truncated = 1;
                    flirt_sig_free(&sig);
                    break;
                }
                flirt_buf_put_sig_binary(&bin, &sig);
            } else if (db_len) {
                if (sig.min_len == 0 && sig.max_len == 0)
                    buf_ch(&filebuf, '*');
                else if (sig.min_len == sig.max_len)
                    buf_dec(&filebuf, sig.min_len);
                else {
                    buf_dec(&filebuf, sig.min_len);
                    buf_ch(&filebuf, '-');
                    buf_dec(&filebuf, sig.max_len);
                }
                buf_ch(&filebuf, ' ');
                buf_dec(&filebuf, sig.len);
                buf_ch(&filebuf, ' ');
                if (sig.has_crc) {
                    char cb[24];
                    snprintf(cb, sizeof cb, "crc=%08x", sig.crc32);
                    buf_lit(&filebuf, cb);
                    buf_ch(&filebuf, ' ');
                }
                if (sig.tail_len) {
                    buf_lit(&filebuf, "tail=");
                    flirt_put_hex_bytes(&filebuf, sig.tail_bytes, sig.tail_len,
                                        sig.tail_mask);
                    buf_ch(&filebuf, ' ');
                }
                for (uint32_t k = 0; k < sig.len; ++k)
                    buf_ch(&filebuf, sig.mask[k] ? '1' : '0');
                buf_ch(&filebuf, ' ');
                static const char hx[] = "0123456789abcdef";
                for (uint32_t k = 0; k < sig.len; ++k) {
                    buf_ch(&filebuf, hx[sig.bytes[k] >> 4]);
                    buf_ch(&filebuf, hx[sig.bytes[k] & 15]);
                }
                buf_ch(&filebuf, ' ');
                buf_put(&filebuf, f->name, f->name_len);
                buf_ch(&filebuf, '\n');
            } else {
                if (written) buf_ch(&json, ',');
                buf_lit(&json, "{\"format\":\"flirt-bytes\",\"signature\":\"");
                if (sig.len <= 1024)
                    flirt_put_hex_bytes(&json, sig.bytes, sig.len, sig.mask);
                else {
                    flirt_put_hex_bytes(&json, sig.bytes, 1024, sig.mask);
                    buf_lit(&json, "...");
                }
                buf_lit(&json, "\",\"length\":");
                buf_dec(&json, sig.len);
                buf_lit(&json, ",\"total_length\":");
                buf_dec(&json, sig.max_len);
                buf_lit(&json, ",\"total_length_min\":");
                buf_dec(&json, sig.min_len);
                buf_lit(&json, ",\"total_length_max\":");
                buf_dec(&json, sig.max_len);
                if (sig.has_crc) {
                    buf_lit(&json, ",\"crc32\":\"");
                    char cb[16];
                    snprintf(cb, sizeof cb, "%08x", sig.crc32);
                    buf_lit(&json, cb);
                    buf_ch(&json, '"');
                }
                if (sig.tail_len) {
                    buf_lit(&json, ",\"tail_length\":");
                    buf_dec(&json, sig.tail_len);
                }
                buf_lit(&json, ",\"name\":");
                buf_json_str(&json, f->name, f->name_len);
                buf_ch(&json, '}');
            }
            written++;
            flirt_sig_free(&sig);
        }
        if (db_len) {
            int fd;
            if (binary_out) {
                if (bin.len >= 16) {
                    bin.data[8] = 1;
                    bin.data[9] = 0; bin.data[10] = 0; bin.data[11] = 0;
                    uint32_t cnt = (uint32_t)written;
                    bin.data[12] = (uint8_t)cnt;
                    bin.data[13] = (uint8_t)(cnt >> 8);
                    bin.data[14] = (uint8_t)(cnt >> 16);
                    bin.data[15] = (uint8_t)(cnt >> 24);
                }
                fd = open((const char *)db, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (fd >= 0) {
                    size_t off = 0;
                    while (off < bin.len) {
                        ssize_t n = write(fd, bin.data + off, bin.len - off);
                        if (n <= 0) break;
                        off += (size_t)n;
                    }
                    close(fd);
                }
            } else {
                fd = open((const char *)db, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (fd >= 0) {
                    const char *hdr = "# REXSIG3 flirt-bytes\n";
                    write(fd, hdr, strlen(hdr));
                    size_t off = 0;
                    while (off < filebuf.len) {
                        ssize_t n = write(fd, filebuf.data + off, filebuf.len - off);
                        if (n <= 0) break;
                        off += (size_t)n;
                    }
                    close(fd);
                }
            }
            buf_lit(out, "{\"schema_version\":1,\"mode\":\"make\",\"format\":\"flirt-bytes\",\"container\":");
            buf_lit(out, binary_out ? "\"REXSIGB1\"" : "\"REXSIG3\"");
            buf_lit(out, ",\"signatures\":");
            buf_dec(out, written);
            buf_lit(out, ",\"truncated\":");
            buf_lit(out, truncated ? "true" : "false");
            buf_ch(out, '}');
        } else {
            buf_lit(out, "{\"schema_version\":1,\"mode\":\"make\",\"format\":\"flirt-bytes\",\"items\":[");
            buf_put(out, json.data, json.len);
            buf_lit(out, "],\"truncated\":");
            buf_lit(out, truncated ? "true" : "false");
            buf_ch(out, '}');
        }
        free(filebuf.data);
        free(json.data);
        free(bin.data);
        return AN_OK;
    }
    if (db_len == 0 || !db)
        return AN_ERR_ARGS;
    int fd = open((const char *)db, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return AN_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0
        || st.st_size > 128 * 1024 * 1024) {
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
    FlirtSig *ents = NULL;
    size_t nents = 0;
    int db_truncated = 0;
    int is_binary = fsz >= 8 && memcmp(buf, "REXSIGB1", 8) == 0;
    int loaded = is_binary
        ? flirt_parse_binary_db(buf, fsz, &ents, &nents, &db_truncated)
        : flirt_parse_text_db(buf, fsz, &ents, &nents, &db_truncated);
    free(buf);
    if (!loaded) {
        flirt_db_free(ents, nents);
        return AN_ERR_IO;
    }
    size_t *wild = NULL;
    size_t nwild = 0;
    if (nents) {
        wild = malloc(nents * sizeof *wild);
        if (!wild) { flirt_db_free(ents, nents); return AN_ERR_OOM; }
        for (size_t i = 0; i < nents; ++i)
            if (ents[i].wildcard)
                wild[nwild++] = i;
    }
    buf_lit(out, "{\"schema_version\":1,\"mode\":\"match\",\"format\":\"flirt-bytes\",\"container\":");
    buf_lit(out, is_binary ? "\"REXSIGB1\"" : "\"REXSIG3\"");
    buf_lit(out, ",\"items\":[");
    uint64_t rows = 0;
    int truncated = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        FlirtSig tsig;
        if (!flirt_build(f, &tsig))
            continue;
        uint64_t foff = 0, avail = 0;
        va_to_file(f->addr, &foff, &avail);
        const uint8_t *raw = G.map + foff;
        uint32_t cand_total = f->end > f->addr
            ? (uint32_t)((f->end - f->addr) > 0xffffffffull ? 0xffffffffu : (f->end - f->addr))
            : tsig.max_len;
        const FlirtSig *match = NULL;
        if (nents) {
            size_t lo = 0, hi = nents;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (ents[mid].hash < tsig.hash) lo = mid + 1; else hi = mid;
            }
            for (size_t k = lo; k < nents && ents[k].hash <= tsig.hash; ++k) {
                if (ents[k].hash == tsig.hash
                    && flirt_match_sig(&ents[k], raw, cand_total, avail)) {
                    match = &ents[k];
                    break;
                }
            }
            if (!match) {
                for (size_t wi = 0; wi < nwild; ++wi) {
                    const FlirtSig *e = &ents[wild[wi]];
                    if (flirt_match_sig(e, raw, cand_total, avail)) {
                        match = e;
                        break;
                    }
                }
            }
        }
        flirt_sig_free(&tsig);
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
        buf_json_cstr(out, match->name, strlen(match->name));
        buf_lit(out, ",\"signature\":\"");
        if (match->len <= 1024)
            flirt_put_hex_bytes(out, match->bytes, match->len, match->mask);
        else {
            flirt_put_hex_bytes(out, match->bytes, 1024, match->mask);
            buf_lit(out, "...");
        }
        buf_ch(out, '"');
        buf_dec_field(out, "matched_length", match->len, &jf);
        if (match->has_crc)
            buf_hex_field(out, "crc32", match->crc32, &jf);
        if (match->tail_len)
            buf_dec_field(out, "tail_length", match->tail_len, &jf);
        buf_ch(out, '}');
        rows++;
    }
    buf_lit(out, "],\"truncated\":");
    buf_lit(out, truncated ? "true" : "false");
    buf_lit(out, ",\"database_entries\":");
    buf_dec(out, nents);
    buf_lit(out, ",\"database_truncated\":");
    buf_lit(out, db_truncated ? "true" : "false");
    buf_ch(out, '}');
    free(wild);
    flirt_db_free(ents, nents);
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

