/* Indirect-call resolution: constant pointers, vtables and call tables */

typedef struct {
    uint64_t va;
    const uint8_t *name;
    size_t name_len;
} IndirectVtable;

typedef struct {
    int loaded;
    int syms_loaded;
    RttiRel *rels;
    size_t nrels;
    RttiSym *syms;
    size_t nsyms;
    IndirectVtable *vtables;
    size_t nvtables;
    uint64_t dev, ino, size;
    int64_t mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
} IndirectCache;

static IndirectCache g_indirect_cache;

static void analysis_indirect_cache_reset(void)
{
    free(g_indirect_cache.rels);
    free(g_indirect_cache.syms);
    free(g_indirect_cache.vtables);
    memset(&g_indirect_cache, 0, sizeof g_indirect_cache);
}

static int indirect_vtable_cmp(const void *a, const void *b)
{
    const IndirectVtable *va = a, *vb = b;
    return va->va < vb->va ? -1 : va->va > vb->va ? 1 : 0;
}

static int indirect_cache_identity_ok(void)
{
    return g_indirect_cache.dev == G.identity_dev
        && g_indirect_cache.ino == G.identity_ino
        && g_indirect_cache.size == G.size
        && g_indirect_cache.mtime_sec == G.identity_mtime_sec
        && g_indirect_cache.mtime_nsec == G.identity_mtime_nsec
        && g_indirect_cache.ctime_sec == G.identity_ctime_sec
        && g_indirect_cache.ctime_nsec == G.identity_ctime_nsec;
}

static int indirect_cache_ensure_rels(void)
{
    if (g_indirect_cache.loaded) {
        if (indirect_cache_identity_ok())
            return 1;
        analysis_indirect_cache_reset();
    }
    g_indirect_cache.loaded = 1;
    g_indirect_cache.dev = G.identity_dev;
    g_indirect_cache.ino = G.identity_ino;
    g_indirect_cache.size = G.size;
    g_indirect_cache.mtime_sec = G.identity_mtime_sec;
    g_indirect_cache.mtime_nsec = G.identity_mtime_nsec;
    g_indirect_cache.ctime_sec = G.identity_ctime_sec;
    g_indirect_cache.ctime_nsec = G.identity_ctime_nsec;
    rtti_parse_relocs(&g_indirect_cache.rels, &g_indirect_cache.nrels);
    return 1;
}

static int indirect_cache_ensure(void)
{
    if (!indirect_cache_ensure_rels())
        return 0;
    if (g_indirect_cache.syms_loaded)
        return 1;
    g_indirect_cache.syms_loaded = 1;
    rtti_collect_symbols(&g_indirect_cache.syms, &g_indirect_cache.nsyms);
    size_t cap = 0;
    for (size_t i = 0; i < g_indirect_cache.nsyms; ++i) {
        const RttiSym *s = &g_indirect_cache.syms[i];
        if (s->name_len < 4 || memcmp(s->name, "_ZTV", 4) != 0)
            continue;
        if (g_indirect_cache.nvtables == cap) {
            size_t nc = cap ? cap * 2 : 16;
            IndirectVtable *nv = realloc(g_indirect_cache.vtables,
                                         nc * sizeof *nv);
            if (!nv) break;
            g_indirect_cache.vtables = nv;
            cap = nc;
        }
        g_indirect_cache.vtables[g_indirect_cache.nvtables++] =
            (IndirectVtable){ s->addr, s->name, s->name_len };
    }
    /* Stripped vtable heuristic: a typeinfo pointer at vtable+8 whose +8
       field names a printable C++ type string. */
    for (size_t i = 0; i < g_indirect_cache.nrels; ++i) {
        uint64_t loc = g_indirect_cache.rels[i].loc;
        uint64_t ti = g_indirect_cache.rels[i].target;
        if (loc < 8 || (loc & 7) || is_exec_va(ti) || !ti)
            continue;
        uint64_t vt = loc - 8;
        int dup = 0;
        for (size_t k = 0; k < g_indirect_cache.nvtables; ++k)
            if (g_indirect_cache.vtables[k].va == vt) { dup = 1; break; }
        if (dup)
            continue;
        uint64_t nameptr = 0;
        if (!analysis_resolve_data_pointer(ti + 8, &nameptr) || !nameptr)
            continue;
        const uint8_t *sname = NULL;
        size_t snlen = 0;
        if (!rtti_read_string_va(nameptr, &sname, &snlen))
            continue;
        if (g_indirect_cache.nvtables == cap) {
            size_t nc = cap ? cap * 2 : 16;
            IndirectVtable *nv = realloc(g_indirect_cache.vtables,
                                         nc * sizeof *nv);
            if (!nv) break;
            g_indirect_cache.vtables = nv;
            cap = nc;
        }
        g_indirect_cache.vtables[g_indirect_cache.nvtables++] =
            (IndirectVtable){ vt, NULL, 0 };
    }
    if (g_indirect_cache.nvtables > 1)
        qsort(g_indirect_cache.vtables, g_indirect_cache.nvtables,
              sizeof *g_indirect_cache.vtables, indirect_vtable_cmp);
    return 1;
}

static int analysis_resolve_data_pointer(uint64_t va, uint64_t *out)
{
    if (!va || !out)
        return 0;
    if (!indirect_cache_ensure_rels())
        return 0;
    uint64_t t = 0;
    if (rtti_rel_find(g_indirect_cache.rels, g_indirect_cache.nrels, va, &t)) {
        *out = t;
        return t != 0;
    }
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 8)
        return 0;
    *out = rex_rd64(G.map + off);
    return 1;
}

static int analysis_vtable_slot_of(uint64_t slot_va, uint64_t *vtable_out,
                                   uint32_t *slot_out)
{
    if (!slot_va)
        return 0;
    if (!indirect_cache_ensure())
        return 0;
    size_t n = g_indirect_cache.nvtables;
    if (!n)
        return 0;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_indirect_cache.vtables[mid].va <= slot_va) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0)
        return 0;
    const IndirectVtable *vt = &g_indirect_cache.vtables[lo - 1];
    if (slot_va < vt->va + 16)
        return 0;
    uint64_t off = slot_va - (vt->va + 16);
    if ((off & 7) || off > 256 * 8)
        return 0;
    uint64_t tgt = 0;
    if (!analysis_resolve_data_pointer(slot_va, &tgt) || !is_exec_va(tgt))
        return 0;
    if (vtable_out) *vtable_out = vt->va;
    if (slot_out) *slot_out = (uint32_t)off;
    return 1;
}

static int analysis_target_in_vtable(uint64_t target)
{
    if (!target || !indirect_cache_ensure())
        return 0;
    size_t n = g_indirect_cache.nvtables;
    if (n > 2048) n = 2048;
    for (size_t vi = 0; vi < n; ++vi) {
        uint64_t vt = g_indirect_cache.vtables[vi].va;
        for (uint32_t mi = 0; mi < 128; ++mi) {
            uint64_t tgt = 0;
            if (!analysis_resolve_data_pointer(vt + 16 + (uint64_t)mi * 8, &tgt))
                break;
            if (!tgt || !is_exec_va(tgt))
                break;
            if (tgt == target)
                return 1;
        }
    }
    return 0;
}

static uint64_t indirect_vtable_for_class(const uint8_t *cls, size_t clen)
{
    if (!cls || !clen || clen > 200)
        return 0;
    for (size_t i = 0; i < clen; ++i) {
        uint8_t c = cls[i];
        if (!(c == '_' || c >= '0' && c <= '9'
              || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'))
            return 0;
    }
    char name[256];
    int n = snprintf(name, sizeof name, "_ZTV%zu", clen);
    if (n < 0 || (size_t)n + clen >= sizeof name)
        return 0;
    memcpy(name + n, cls, clen);
    size_t total = (size_t)n + clen;
    for (size_t i = 0; i < g_indirect_cache.nsyms; ++i) {
        const RttiSym *s = &g_indirect_cache.syms[i];
        if (s->name_len == total && memcmp(s->name, name, total) == 0)
            return s->addr;
    }
    return 0;
}

static int indirect_pointee_class(uint64_t type_off, const uint8_t **cls,
                                  size_t *clen)
{
    const RexDwarfType *t = dwarf_type_by_off(type_off);
    for (int depth = 0; t && depth < 8; ++depth) {
        if (t->tag == 0x02 || t->tag == 0x13 || t->tag == 0x17) {
            if (t->has_name && t->name_len) {
                *cls = t->name;
                *clen = t->name_len;
                return 1;
            }
            return 0;
        }
        if (t->tag == 0x0f || t->tag == 0x10 || t->tag == 0x26
            || t->tag == 0x35 || t->tag == 0x16 || t->tag == 0x37) {
            t = t->has_type ? dwarf_type_by_off(t->type_off) : NULL;
            continue;
        }
        if (t->has_origin) {
            t = dwarf_type_by_off(t->origin_off);
            continue;
        }
        return 0;
    }
    return 0;
}

static int indirect_param_class(const RexDwarfType *sp, int want_param,
                                const uint8_t **cls, size_t *clen)
{
    if (!sp || want_param < 0)
        return 0;
    const RexDwarfType *meta = dwarf_metadata_type(sp);
    if (!meta)
        return 0;
    int pi = 0;
    for (size_t i = 0; i < meta->nmembers; ++i) {
        const RexDwarfMember *m = &meta->members[i];
        if (m->is_enumerator)
            continue;
        if (pi == want_param)
            return m->has_type && indirect_pointee_class(m->type_off, cls, clen);
        pi++;
    }
    return 0;
}

static void vcall_add(VCallResult *res, uint64_t site, uint64_t target,
                      uint64_t vtable, uint32_t slot, uint8_t confidence,
                      uint8_t kind)
{
    if (!site || !target)
        return;
    for (size_t i = 0; i < res->nitems; ++i) {
        VCallEdge *e = &res->items[i];
        if (e->site == site && e->target == target
            && e->confidence == confidence)
            return;
    }
    if (res->nitems == res->capitems) {
        size_t nc = res->capitems ? res->capitems * 2 : 8;
        if (nc > 256) { res->truncated = 1; return; }
        VCallEdge *vi = realloc(res->items, nc * sizeof *vi);
        if (!vi) { res->truncated = 1; return; }
        res->items = vi;
        res->capitems = nc;
    }
    res->items[res->nitems++] = (VCallEdge){
        .site = site,
        .target = target,
        .vtable = vtable,
        .slot = slot,
        .confidence = confidence,
        .kind = kind,
    };
}

static int indirect_origin_param_index(uint32_t orig_mask)
{
    static const int arg_regs[6] = { 5, 4, 3, 2, 8, 9 };
    for (int pi = 0; pi < 6; ++pi)
        if (orig_mask & (1u << arg_regs[pi]))
            return pi;
    return -1;
}

/* Resolve function-pointer table calls: track a lea/immediate base and a
   mov through an indexed memory operand immediately preceding an indirect
   call in the same basic block. */
static int indirect_try_table_call(const CFG *cfg, uint64_t site,
                                   uint64_t *targets, size_t max_targets,
                                   size_t *ntargets)
{
    *ntargets = 0;
    if (!cfg_ensure_handle())
        return 0;
    const RBlock *blk = NULL;
    uint32_t call_pos = 0;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        if (site < b->start || site >= b->end)
            continue;
        for (uint32_t k = 0; k < b->insn_count; ++k)
            if (cfg->insns[b->first_insn + k].va == site) {
                blk = b;
                call_pos = k;
                break;
            }
        if (blk) break;
    }
    if (!blk)
        return 0;
    uint64_t reg_addr[16];
    struct { uint8_t valid; uint64_t base; uint32_t scale; uint8_t size; } tab[16];
    memset(reg_addr, 0, sizeof reg_addr);
    memset(tab, 0, sizeof tab);
    uint32_t start = call_pos > 24 ? call_pos - 24 : 0;
    for (uint32_t k = start; k <= call_pos; ++k) {
        const RInsn *ri = &cfg->insns[blk->first_insn + k];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        if (!ci->detail)
            continue;
        const cs_x86 *x = &ci->detail->x86;
        int is_call = ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_CALL);
        if (is_call) {
            if (k != call_pos)
                continue;
            int tgt_reg = -1;
            uint64_t mbase = 0;
            int have_mbase = 0;
            uint32_t scale = 8;
            uint8_t esize = 8;
            int have_table = 0;
            if (x->op_count < 1)
                return 0;
            const cs_x86_op *op = &x->operands[0];
            if (op->type == X86_OP_REG) {
                tgt_reg = reg_canon_idx(op->reg);
                if (tgt_reg >= 0 && tab[tgt_reg].valid) {
                    mbase = tab[tgt_reg].base;
                    scale = tab[tgt_reg].scale;
                    esize = tab[tgt_reg].size;
                    have_table = 1;
                }
            } else if (op->type == X86_OP_MEM && op->mem.index != X86_REG_INVALID) {
                uint64_t base = 0;
                int ok = 0;
                if (op->mem.base == X86_REG_RIP) {
                    base = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
                    ok = 1;
                } else if (op->mem.base == X86_REG_INVALID) {
                    base = (uint64_t)op->mem.disp;
                    ok = 1;
                } else {
                    int bi = reg_canon_idx(op->mem.base);
                    if (bi >= 0 && reg_addr[bi]) {
                        base = reg_addr[bi] + (uint64_t)op->mem.disp;
                        ok = 1;
                    }
                }
                if (ok) {
                    mbase = base;
                    scale = op->mem.scale ? (uint32_t)op->mem.scale
                                          : (uint32_t)op->size;
                    esize = (uint8_t)op->size;
                    have_mbase = 1;
                }
            }
            if (!have_table && !have_mbase)
                return 0;
            if (esize != 8 || scale == 0)
                return 0;
            for (size_t i = 0; i < 16 && i < max_targets; ++i) {
                uint64_t ptr = 0;
                if (!analysis_resolve_data_pointer(mbase + (uint64_t)i * scale, &ptr)
                    || !is_exec_va(ptr))
                    break;
                int dup = 0;
                for (size_t j = 0; j < *ntargets; ++j)
                    if (targets[j] == ptr) { dup = 1; break; }
                if (!dup)
                    targets[(*ntargets)++] = ptr;
            }
            return *ntargets > 0;
        }
        if (x->op_count < 1 || x->operands[0].type != X86_OP_REG)
            continue;
        int dr = reg_canon_idx(x->operands[0].reg);
        if (dr < 0)
            continue;
        if (ci->id == X86_INS_LEA && x->op_count >= 2
            && x->operands[1].type == X86_OP_MEM
            && x->operands[1].mem.base == X86_REG_RIP
            && x->operands[1].mem.index == X86_REG_INVALID) {
            reg_addr[dr] = (uint64_t)(ci->address + ci->size
                                      + (uint64_t)x->operands[1].mem.disp);
            memset(&tab[dr], 0, sizeof tab[dr]);
            continue;
        }
        if (ci->id == X86_INS_MOV && x->op_count >= 2) {
            const cs_x86_op *src = &x->operands[1];
            if (src->type == X86_OP_IMM) {
                reg_addr[dr] = (uint64_t)src->imm;
                memset(&tab[dr], 0, sizeof tab[dr]);
                continue;
            }
            if (src->type == X86_OP_REG) {
                int sr = reg_canon_idx(src->reg);
                if (sr >= 0) {
                    reg_addr[dr] = reg_addr[sr];
                    tab[dr] = tab[sr];
                    continue;
                }
            }
            if (src->type == X86_OP_MEM
                && src->mem.index != X86_REG_INVALID) {
                uint64_t base = 0;
                int ok = 0;
                if (src->mem.base == X86_REG_RIP) {
                    base = (uint64_t)(ci->address + ci->size
                                      + (uint64_t)src->mem.disp);
                    ok = 1;
                } else if (src->mem.base == X86_REG_INVALID) {
                    base = (uint64_t)src->mem.disp;
                    ok = 1;
                } else {
                    int br = reg_canon_idx(src->mem.base);
                    if (br >= 0 && reg_addr[br]) {
                        base = reg_addr[br] + (uint64_t)src->mem.disp;
                        ok = 1;
                    }
                }
                if (ok && src->size == 8) {
                    tab[dr].valid = 1;
                    tab[dr].base = base;
                    tab[dr].scale = src->mem.scale ? (uint32_t)src->mem.scale : 8;
                    tab[dr].size = 8;
                    reg_addr[dr] = 0;
                    continue;
                }
            }
            memset(&tab[dr], 0, sizeof tab[dr]);
            reg_addr[dr] = 0;
        }
    }
    return 0;
}

static int analysis_resolve_indirect_calls(const CFG *cfg, uint64_t func_addr,
                                           VCallResult *out)
{
    memset(out, 0, sizeof *out);
    if (!cfg || !cfg->ninsns)
        return AN_OK;
    IRResult ir;
    if (ir_analyze_cfg(cfg, func_addr, &ir) != AN_OK)
        return AN_ERR_OOM;
    int have_vtable_candidate = 0;
    for (size_t i = 0; i < ir.nrows; ++i)
        if (ir.rows[i].call_vtable_candidate) {
            have_vtable_candidate = 1;
            break;
        }
    const RexDwarfType *sp = NULL;
    if (have_vtable_candidate) {
        ensure_dwarf_loaded();
        sp = dwarf_subprogram_at(func_addr);
    }
    for (size_t i = 0; i < ir.nrows; ++i) {
        const IRRow *row = &ir.rows[i];
        if (row->insn_idx >= cfg->ninsns)
            continue;
        uint64_t site = cfg->insns[row->insn_idx].va;
        if (row->has_call_target && row->indirect_call_target) {
            uint8_t conf = row->call_confidence == ICONF_VTABLE
                ? ICONF_VTABLE : ICONF_EXACT;
            vcall_add(out, site, row->call_target,
                      row->call_vtable, (uint32_t)row->call_slot,
                      conf, conf == ICONF_VTABLE ? 1 : 0);
            continue;
        }
        if (!row->call_vtable_candidate)
            continue;
        int pi = indirect_origin_param_index(row->call_origin);
        if (pi < 0 || !sp)
            continue;
        const uint8_t *cls = NULL;
        size_t clen = 0;
        if (!indirect_param_class(sp, pi, &cls, &clen))
            continue;
        if (!indirect_cache_ensure())
            continue;
        uint64_t vt = indirect_vtable_for_class(cls, clen);
        if (!vt)
            continue;
        int32_t off = row->call_slot;
        if (off < 0 || off > 256 * 8 || (off & 7))
            continue;
        uint64_t target = 0;
        if (!analysis_resolve_data_pointer(vt + 16 + (uint64_t)off, &target)
            || !is_exec_va(target))
            continue;
        vcall_add(out, site, target, vt, (uint32_t)off,
                  ICONF_VTABLE, 1);
    }
    /* Heuristic function-pointer table calls for unresolved sites. */
    for (size_t ci = 0; ci < cfg->ncalls; ++ci) {
        const RCall *c = &cfg->calls[ci];
        if (c->direct || c->import || c->target)
            continue;
        int have = 0;
        for (size_t i = 0; i < out->nitems; ++i)
            if (out->items[i].site == c->site) { have = 1; break; }
        if (have)
            continue;
        uint64_t targets[16];
        size_t nt = 0;
        if (indirect_try_table_call(cfg, c->site, targets, 16, &nt)) {
            for (size_t k = 0; k < nt; ++k)
                vcall_add(out, c->site, targets[k], 0, 0,
                          ICONF_HEURISTIC, 2);
        }
    }
    ir_result_free(&ir);
    if (out->nitems > 1) {
        /* deterministic order by site then target */
        for (size_t i = 1; i < out->nitems; ++i) {
            VCallEdge key = out->items[i];
            size_t j = i;
            while (j > 0
                   && (out->items[j - 1].site > key.site
                       || (out->items[j - 1].site == key.site
                           && out->items[j - 1].target > key.target))) {
                out->items[j] = out->items[j - 1];
                j--;
            }
            out->items[j] = key;
        }
    }
    return AN_OK;
}

static void analysis_vcall_result_free(VCallResult *r)
{
    free(r->items);
    memset(r, 0, sizeof *r);
}
