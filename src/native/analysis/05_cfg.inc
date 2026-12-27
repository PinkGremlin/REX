/* CFG builder                                                               */

typedef struct {
    uint64_t *items;
    size_t count, cap;
    uint64_t *keys;
    size_t hcap;
    int has_zero;
} WorkList;

static inline size_t va_hash_slot(uint64_t va, size_t cap)
{
    return (size_t)((va * 11400714819323198485ull) >> 32) & (cap - 1);
}

static int wl_rehash(WorkList *w, size_t nc)
{
    uint64_t *nk = calloc(nc, sizeof *nk);
    if (!nk)
        return 0;
    for (size_t i = 0; i < w->count; ++i) {
        uint64_t v = w->items[i];
        if (!v)
            continue;
        size_t pos = va_hash_slot(v, nc);
        while (nk[pos]) pos = (pos + 1) & (nc - 1);
        nk[pos] = v;
    }
    free(w->keys);
    w->keys = nk;
    w->hcap = nc;
    return 1;
}

static int wl_contains(const WorkList *w, uint64_t va)
{
    if (!va)
        return w->has_zero;
    if (!w->keys) {
        for (size_t i = 0; i < w->count; ++i)
            if (w->items[i] == va)
                return 1;
        return 0;
    }
    size_t pos = va_hash_slot(va, w->hcap);
    while (w->keys[pos]) {
        if (w->keys[pos] == va)
            return 1;
        pos = (pos + 1) & (w->hcap - 1);
    }
    return 0;
}

static void wl_free(WorkList *w)
{
    free(w->items);
    free(w->keys);
    memset(w, 0, sizeof *w);
}

static int wl_push(WorkList *w, uint64_t va)
{
    if (wl_contains(w, va))
        return 1;
    if (!w->keys) {
        if (!wl_rehash(w, 128))
            return 0;
    } else if ((w->count + 1) * 2 >= w->hcap) {
        if (!wl_rehash(w, w->hcap * 2))
            return 0;
    }
    if (w->count >= AN_MAX_CFG_BLOCKS + 1)
        return 0;
    if (w->count == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 64;
        if (nc > AN_MAX_CFG_BLOCKS + 1)
            nc = AN_MAX_CFG_BLOCKS + 1;
        if (nc <= w->cap)
            return 0;
        uint64_t *next = realloc(w->items, nc * sizeof *next);
        if (!next)
            return 0;
        w->items = next;
        w->cap = nc;
    }
    if (va) {
        size_t pos = va_hash_slot(va, w->hcap);
        while (w->keys[pos]) pos = (pos + 1) & (w->hcap - 1);
        w->keys[pos] = va;
    } else {
        w->has_zero = 1;
    }
    w->items[w->count++] = va;
    return 1;
}

static int cfg_block_hash_rehash(CFG *cfg, size_t nc)
{
    uint64_t *nk = calloc(nc, sizeof *nk);
    uint32_t *nv = malloc(nc * sizeof *nv);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return 0;
    }
    for (size_t i = 0; i < cfg->nblocks; ++i) {
        uint64_t v = cfg->blocks[i].start;
        if (!v)
            continue;
        size_t pos = va_hash_slot(v, nc);
        while (nk[pos]) pos = (pos + 1) & (nc - 1);
        nk[pos] = v;
        nv[pos] = (uint32_t)i;
    }
    free(cfg->block_hash_keys);
    free(cfg->block_hash_vals);
    cfg->block_hash_keys = nk;
    cfg->block_hash_vals = nv;
    cfg->block_hash_cap = nc;
    return 1;
}

static void cfg_block_hash_put(CFG *cfg, uint64_t start, uint32_t idx)
{
    if (!start)
        return;
    if (!cfg->block_hash_keys) {
        if (!cfg_block_hash_rehash(cfg, 64))
            return;
    } else if ((cfg->nblocks + 1) * 2 >= cfg->block_hash_cap) {
        if (!cfg_block_hash_rehash(cfg, cfg->block_hash_cap * 2))
            return;
    }
    size_t pos = va_hash_slot(start, cfg->block_hash_cap);
    while (cfg->block_hash_keys[pos]) {
        if (cfg->block_hash_keys[pos] == start) {
            cfg->block_hash_vals[pos] = idx;
            return;
        }
        pos = (pos + 1) & (cfg->block_hash_cap - 1);
    }
    cfg->block_hash_keys[pos] = start;
    cfg->block_hash_vals[pos] = idx;
}

static int cfg_block_index(const CFG *cfg, uint64_t start)
{
    if (!start || !cfg->block_hash_keys) {
        for (size_t i = 0; i < cfg->nblocks; ++i)
            if (cfg->blocks[i].start == start)
                return (int)i;
        return -1;
    }
    size_t pos = va_hash_slot(start, cfg->block_hash_cap);
    while (cfg->block_hash_keys[pos]) {
        if (cfg->block_hash_keys[pos] == start) {
            uint32_t idx = cfg->block_hash_vals[pos];
            if (idx < cfg->nblocks && cfg->blocks[idx].start == start)
                return (int)idx;
            return -1;
        }
        pos = (pos + 1) & (cfg->block_hash_cap - 1);
    }
    return -1;
}

static void cfg_bsorted_insert(CFG *cfg, uint32_t idx)
{
    if (cfg->nbsorted == cfg->capbsorted) {
        size_t nc = cfg->capbsorted ? cfg->capbsorted * 2 : 32;
        uint32_t *next = realloc(cfg->bsorted, nc * sizeof *next);
        if (!next)
            return;
        cfg->bsorted = next;
        cfg->capbsorted = nc;
    }
    uint64_t start = cfg->blocks[idx].start;
    size_t lo = 0, hi = cfg->nbsorted;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cfg->blocks[cfg->bsorted[mid]].start < start)
            lo = mid + 1;
        else
            hi = mid;
    }
    memmove(&cfg->bsorted[lo + 1], &cfg->bsorted[lo],
            (cfg->nbsorted - lo) * sizeof *cfg->bsorted);
    cfg->bsorted[lo] = idx;
    cfg->nbsorted++;
}

static void cfg_bsorted_remove(CFG *cfg, uint32_t idx)
{
    for (size_t i = 0; i < cfg->nbsorted; ++i) {
        if (cfg->bsorted[i] == idx) {
            memmove(&cfg->bsorted[i], &cfg->bsorted[i + 1],
                    (cfg->nbsorted - i - 1) * sizeof *cfg->bsorted);
            cfg->nbsorted--;
            return;
        }
    }
}

static int cfg_cmp_rehash(CFG *cfg, size_t nc)
{
    uint64_t *nk = calloc(nc, sizeof *nk);
    uint32_t *nv = calloc(nc, sizeof *nv);
    if (!nk || !nv) {
        free(nk);
        free(nv);
        return 0;
    }
    if (cfg->cmp_keys) {
        for (size_t i = 0; i < cfg->cmp_hash_cap; ++i) {
            if (!cfg->cmp_keys[i])
                continue;
            size_t pos = va_hash_slot(cfg->cmp_keys[i], nc);
            while (nk[pos]) pos = (pos + 1) & (nc - 1);
            nk[pos] = cfg->cmp_keys[i];
            nv[pos] = cfg->cmp_vals[i];
        }
    }
    free(cfg->cmp_keys);
    free(cfg->cmp_vals);
    cfg->cmp_keys = nk;
    cfg->cmp_vals = nv;
    cfg->cmp_hash_cap = nc;
    return 1;
}

static uint16_t *cfg_cmp_ensure(CFG *cfg, uint64_t target)
{
    if (!target)
        return NULL;
    if (!cfg->cmp_keys) {
        if (!cfg_cmp_rehash(cfg, 64))
            return NULL;
    } else if ((cfg->ncmp_entries + 1) * 2 >= cfg->cmp_hash_cap) {
        if (!cfg_cmp_rehash(cfg, cfg->cmp_hash_cap * 2))
            return NULL;
    }
    size_t pos = va_hash_slot(target, cfg->cmp_hash_cap);
    while (cfg->cmp_keys[pos]) {
        if (cfg->cmp_keys[pos] == target)
            return &cfg->cmp_entries[cfg->cmp_vals[pos] * 16];
        pos = (pos + 1) & (cfg->cmp_hash_cap - 1);
    }
    if (cfg->ncmp_entries == cfg->capcmp_entries) {
        size_t nc = cfg->capcmp_entries ? cfg->capcmp_entries * 2 : 32;
        uint16_t *next = realloc(cfg->cmp_entries, nc * 16 * sizeof *next);
        if (!next)
            return NULL;
        cfg->cmp_entries = next;
        cfg->capcmp_entries = nc;
    }
    uint32_t idx = (uint32_t)cfg->ncmp_entries++;
    uint16_t *e = &cfg->cmp_entries[idx * 16];
    memset(e, 0, 16 * sizeof *e);
    cfg->cmp_keys[pos] = target;
    cfg->cmp_vals[pos] = idx;
    return e;
}

static const uint16_t *cfg_cmp_find(const CFG *cfg, uint64_t target)
{
    if (!cfg->cmp_keys || !cfg->cmp_hash_cap)
        return NULL;
    size_t pos = va_hash_slot(target, cfg->cmp_hash_cap);
    while (cfg->cmp_keys[pos]) {
        if (cfg->cmp_keys[pos] == target)
            return &cfg->cmp_entries[(size_t)cfg->cmp_vals[pos] * 16];
        pos = (pos + 1) & (cfg->cmp_hash_cap - 1);
    }
    return NULL;
}

static void cfg_add_edge(CFG *cfg, RBlock *b, uint64_t target, uint8_t kind);

/* Split a block when a discovered branch target lands on an instruction in
   its interior. The prefix falls through to the new suffix block. */
static int cfg_split_at(CFG *cfg, uint64_t target)
{
    size_t max_blocks = cfg->light ? 1024u : AN_MAX_CFG_BLOCKS;
    if (cfg->nblocks >= max_blocks) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "block_limit");
        return 0;
    }
    if (cfg->nbsorted == 0)
        return 0;
    size_t lo = 0, hi = cfg->nbsorted;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cfg->blocks[cfg->bsorted[mid]].start < target)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    RBlock *b = &cfg->blocks[cfg->bsorted[lo - 1]];
    if (target <= b->start || target >= b->end)
        return 0;
    uint32_t first = b->first_insn;
    uint32_t count = b->insn_count;
    uint32_t k = 0;
    int found = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (cfg->insns[first + i].va == target) {
            k = first + i;
            found = 1;
            break;
        }
    }
    if (!found)
        return 0;
    RBlock suffix = *b;
    suffix.start = target;
    suffix.first_insn = k;
    suffix.insn_count = (first + count) - k;
    uint64_t old_end = b->end;
    b->end = target;
    b->insn_count = k - first;
    b->succ_count = 0;
    b->succ_va[0] = b->succ_va[1] = 0;
    b->succ_kind[0] = b->succ_kind[1] = 0;
    b->unresolved_indirect = 0;
    cfg_add_edge(cfg, b, target, 1);
    suffix.end = old_end;
    if (cfg->nblocks == cfg->capblocks) {
        size_t nc = cfg->capblocks ? cfg->capblocks * 2 : 16;
        RBlock *next = realloc(cfg->blocks, nc * sizeof *next);
        if (!next)
            return 0;
        cfg->blocks = next;
        cfg->capblocks = nc;
    }
    uint32_t sidx = (uint32_t)cfg->nblocks;
    cfg->blocks[cfg->nblocks++] = suffix;
    cfg_block_hash_put(cfg, target, sidx);
    cfg_bsorted_insert(cfg, sidx);
    return 1;
}

static RBlock *cfg_new_block(CFG *cfg, uint64_t start)
{
    size_t max_blocks = cfg->light ? 1024u : AN_MAX_CFG_BLOCKS;
    if (cfg->nblocks >= max_blocks) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "block_limit");
        return NULL;
    }
    if (cfg->nblocks == cfg->capblocks) {
        size_t nc = cfg->capblocks ? cfg->capblocks * 2 : 16;
        RBlock *next = realloc(cfg->blocks, nc * sizeof *next);
        if (!next) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            return NULL;
        }
        cfg->blocks = next;
        cfg->capblocks = nc;
    }
    RBlock *b = &cfg->blocks[cfg->nblocks++];
    memset(b, 0, sizeof *b);
    b->start = start;
    b->end = start;
    b->first_insn = (uint32_t)cfg->ninsns;
    uint32_t bidx = (uint32_t)(cfg->nblocks - 1);
    cfg_block_hash_put(cfg, start, bidx);
    cfg_bsorted_insert(cfg, bidx);
    return b;
}

static RInsn *cfg_add_insn(CFG *cfg)
{
    if (cfg->ninsns == AN_MAX_CFG_INSNS) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "instruction_limit");
        return NULL;
    }
    if (cfg->ninsns == cfg->capinsns) {
        size_t nc = cfg->capinsns ? cfg->capinsns * 2 : 64;
        RInsn *next = realloc(cfg->insns, nc * sizeof *next);
        if (!next) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            return NULL;
        }
        cfg->insns = next;
        cfg->capinsns = nc;
    }
    return &cfg->insns[cfg->ninsns++];
}

static RJtOp *cfg_add_jtop(CFG *cfg)
{
    if (cfg->njtops == AN_MAX_CFG_INSNS) {
        cfg->stop = 1;
        snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "instruction_limit");
        return NULL;
    }
    if (cfg->njtops == cfg->capjtops) {
        size_t nc = cfg->capjtops ? cfg->capjtops * 2 : 64;
        RJtOp *next = realloc(cfg->jtops, nc * sizeof *next);
        if (!next) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            return NULL;
        }
        cfg->jtops = next;
        cfg->capjtops = nc;
    }
    return &cfg->jtops[cfg->njtops++];
}

static RCall *cfg_new_call(CFG *cfg, uint64_t site, uint64_t target, int direct)
{
    if (cfg->ncalls >= 4096)
        return NULL;
    if (cfg->ncalls == cfg->capcalls) {
        size_t nc = cfg->capcalls ? cfg->capcalls * 2 : 32;
        RCall *next = realloc(cfg->calls, nc * sizeof *next);
        if (!next)
            return NULL;
        cfg->calls = next;
        cfg->capcalls = nc;
    }
    RCall *c = &cfg->calls[cfg->ncalls++];
    memset(c, 0, sizeof *c);
    c->site = site;
    c->target = target;
    c->direct = (uint8_t)direct;
    return c;
}

static void cfg_add_call(CFG *cfg, uint64_t site, uint64_t target, int direct)
{
    cfg_new_call(cfg, site, target, direct);
}

static void cfg_add_import_call(CFG *cfg, uint64_t site, uint64_t got,
                                const uint8_t *name, size_t name_len, int tail)
{
    RCall *c = cfg_new_call(cfg, site, got, 0);
    if (!c)
        return;
    c->name = name;
    c->name_len = name_len;
    c->import = 1;
    c->tail = (uint8_t)tail;
}

static void cfg_add_edge(CFG *cfg, RBlock *b, uint64_t target, uint8_t kind)
{
    (void)cfg;
    for (size_t i = 0; i < b->succ_count; ++i)
        if (b->succ_va[i] == target)
            return;
    if (b->succ_count < 2) {
        b->succ_va[b->succ_count] = target;
        b->succ_kind[b->succ_count] = kind;
        b->succ_count++;
    }
}

static inline int reg_canon_idx(unsigned reg)
{
    switch (reg) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX:
    case X86_REG_AL: case X86_REG_AH: return 0;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX:
    case X86_REG_BL: case X86_REG_BH: return 1;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX:
    case X86_REG_CL: case X86_REG_CH: return 2;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX:
    case X86_REG_DL: case X86_REG_DH: return 3;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI:
    case X86_REG_SIL: return 4;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI:
    case X86_REG_DIL: return 5;
    case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP:
    case X86_REG_BPL: return 6;
    case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP:
    case X86_REG_SPL: return 7;
    case X86_REG_R8: case X86_REG_R8D: case X86_REG_R8W:
    case X86_REG_R8B: return 8;
    case X86_REG_R9: case X86_REG_R9D: case X86_REG_R9W:
    case X86_REG_R9B: return 9;
    case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W:
    case X86_REG_R10B: return 10;
    case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W:
    case X86_REG_R11B: return 11;
    case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W:
    case X86_REG_R12B: return 12;
    case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W:
    case X86_REG_R13B: return 13;
    case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W:
    case X86_REG_R14B: return 14;
    case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W:
    case X86_REG_R15B: return 15;
    default: return -1;
    }
}

static int jt_is_mov_id(unsigned id)
{
    return id == X86_INS_MOV || id == X86_INS_MOVABS
        || id == X86_INS_MOVSXD || id == X86_INS_MOVSX || id == X86_INS_MOVZX;
}

static void jt_set_mem_desc(const cs_insn *ci, const cs_x86_op *op, RJtOp *o)
{
    if (op->mem.base == X86_REG_RIP) {
        o->mem_base = JTM_RIP;
        uint64_t next = ci->address + ci->size;
        o->val = next + (uint64_t)op->mem.disp;
        uint64_t disp_off = ci->detail ? ci->detail->x86.encoding.disp_offset : 0;
        uint64_t field = disp_off && disp_off + 4 <= ci->size
            ? ci->address + disp_off : ci->size >= 4 ? next - 4 : next;
        uint64_t resolved = 0;
        if (etrel_rip_target(ci->address, field, next, &resolved))
            o->val = resolved;
    } else if (op->mem.base == X86_REG_INVALID) {
        o->mem_base = JTM_ABS;
        o->val = (uint64_t)op->mem.disp;
    } else {
        int bi = reg_canon_idx(op->mem.base);
        if (bi >= 0) {
            o->mem_base = (uint8_t)bi;
            o->val = (uint64_t)op->mem.disp;
        } else {
            o->mem_base = JTM_UNKNOWN;
        }
    }
}

static void jt_classify(const cs_insn *ci, RJtOp *o)
{
    memset(o, 0, sizeof *o);
    o->kind = JTO_NOP;
    o->dst = 0xff;
    o->src_reg = 0xff;
    o->mem_index = 0xff;
    o->mem_base = JTM_UNKNOWN;
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    const unsigned id = ci->id;
    if (id == X86_INS_JMP && x->op_count >= 1
        && x->operands[0].type != X86_OP_IMM)
        o->indirect_jmp = 1;
    if (id == X86_INS_CMP || id == X86_INS_SUB) {
        if (x->op_count >= 2 && x->operands[0].type == X86_OP_REG
            && x->operands[1].type == X86_OP_IMM) {
            int ri = reg_canon_idx(x->operands[0].reg);
            if (ri >= 0) {
                o->kind = id == X86_INS_CMP ? JTO_CMP : JTO_SUB;
                o->dst = (uint8_t)ri;
                o->val = (uint64_t)x->operands[1].imm;
                return;
            }
        }
        if (id == X86_INS_SUB && x->op_count >= 1
            && x->operands[0].type == X86_OP_REG) {
            int di = reg_canon_idx(x->operands[0].reg);
            if (di >= 0) { o->kind = JTO_CLEAR; o->dst = (uint8_t)di; }
        }
        return;
    }
    if (id == X86_INS_LEA && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_MEM) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        o->kind = JTO_LEA;
        o->dst = (uint8_t)di;
        jt_set_mem_desc(ci, &x->operands[1], o);
        return;
    }
    if (jt_is_mov_id(id) && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        o->dst = (uint8_t)di;
        const cs_x86_op *src = &x->operands[1];
        if (src->type == X86_OP_MEM && src->mem.index == X86_REG_INVALID) {
            uint64_t bound = 0;
            if (id == X86_INS_MOVZX || id == X86_INS_MOVSX) {
                if (src->size == 1) bound = 256;
                else if (src->size == 2) bound = 65536;
            }
            o->kind = JTO_MOV_NOIDX;
            o->val = bound;
            return;
        }
        if (src->type == X86_OP_IMM) {
            o->kind = JTO_MOV_IMM;
            o->val = (uint64_t)src->imm;
            return;
        }
        if (src->type == X86_OP_REG) {
            o->kind = JTO_MOV_REG;
            int si = reg_canon_idx(src->reg);
            o->src_reg = si >= 0 ? (uint8_t)si : 0xff;
            return;
        }
        if (src->type == X86_OP_MEM && src->mem.index != X86_REG_INVALID) {
            int ix = reg_canon_idx(src->mem.index);
            jt_set_mem_desc(ci, src, o);
            if (ix >= 0 && o->mem_base != JTM_UNKNOWN) {
                o->kind = JTO_MOV_MEM_IDX;
                o->mem_index = (uint8_t)ix;
                o->mem_size = (uint8_t)src->size;
                o->mem_scale = (uint8_t)(src->mem.scale ? src->mem.scale : src->size);
                o->sign_extend = (uint8_t)(id == X86_INS_MOVSXD || id == X86_INS_MOVSX);
                return;
            }
            o->kind = JTO_MOV_OTHER;
            return;
        }
        o->kind = JTO_MOV_OTHER;
        return;
    }
    if (id == X86_INS_AND) {
        if (x->op_count >= 2 && x->operands[0].type == X86_OP_REG
            && x->operands[1].type == X86_OP_IMM) {
            int di = reg_canon_idx(x->operands[0].reg);
            if (di >= 0) {
                o->kind = JTO_AND;
                o->dst = (uint8_t)di;
                o->val = (uint64_t)x->operands[1].imm;
            }
            return;
        }
    } else if (id == X86_INS_ADD && x->op_count >= 2
               && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        o->kind = JTO_ADD;
        o->dst = (uint8_t)di;
        if (x->operands[1].type == X86_OP_REG) {
            o->src_type = 1;
            int si = reg_canon_idx(x->operands[1].reg);
            o->src_reg = si >= 0 ? (uint8_t)si : 0xff;
        } else if (x->operands[1].type == X86_OP_IMM) {
            o->src_type = 2;
            o->val = (uint64_t)x->operands[1].imm;
        }
        return;
    } else if (id == X86_INS_CALL || id == X86_INS_SYSCALL) {
        o->kind = JTO_CALL;
        return;
    }
    if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG) {
        int not_write;
        switch (id) {
        case X86_INS_CMP: case X86_INS_TEST: case X86_INS_PUSH:
        case X86_INS_JMP: case X86_INS_CALL: case X86_INS_RET:
        case X86_INS_NOP: case X86_INS_ENDBR64:
            not_write = 1;
            break;
        default:
            not_write = insn_has_group(ci, CS_GRP_JUMP);
            break;
        }
        if (!not_write) {
            int di = reg_canon_idx(x->operands[0].reg);
            if (di >= 0) {
                o->kind = JTO_CLEAR;
                o->dst = (uint8_t)di;
            }
        }
    }
}

static int jt_base_from_desc(const RJtOp *o, const JTReg regs[16], uint64_t *base)
{
    if (o->mem_base == JTM_RIP || o->mem_base == JTM_ABS) {
        *base = o->val;
        return 1;
    }
    if (o->mem_base < 16) {
        if (regs[o->mem_base].kind != 1)
            return 0;
        *base = regs[o->mem_base].addr + o->val;
        return 1;
    }
    return 0;
}

static void jt_step(const RJtOp *o, JTReg regs[16], int reg_bound[16],
                    int *lastcmp_reg, int64_t *lastcmp_val)
{
    switch (o->kind) {
    case JTO_CMP: {
        *lastcmp_reg = o->dst;
        *lastcmp_val = (int64_t)o->val;
        reg_bound[o->dst] = (o->val <= 255) ? (int)o->val + 1 : 0;
        return;
    }
    case JTO_SUB: {
        *lastcmp_reg = o->dst;
        *lastcmp_val = (int64_t)o->val;
        reg_bound[o->dst] = 0;
        regs[o->dst].kind = 0;
        return;
    }
    case JTO_LEA: {
        uint64_t addr = 0;
        int ok = jt_base_from_desc(o, regs, &addr);
        memset(&regs[o->dst], 0, sizeof regs[o->dst]);
        reg_bound[o->dst] = 0;
        if (ok) {
            regs[o->dst].kind = 1;
            regs[o->dst].addr = addr;
        }
        return;
    }
    case JTO_MOV_IMM: {
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        nr.kind = 1;
        nr.addr = o->val;
        regs[o->dst] = nr;
        reg_bound[o->dst] = 0;
        return;
    }
    case JTO_MOV_REG: {
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        if (o->src_reg < 16) {
            nr = regs[o->src_reg];
            reg_bound[o->dst] = reg_bound[o->src_reg];
        } else {
            reg_bound[o->dst] = 0;
        }
        regs[o->dst] = nr;
        return;
    }
    case JTO_MOV_NOIDX: {
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        regs[o->dst] = nr;
        reg_bound[o->dst] = (int)o->val;
        return;
    }
    case JTO_MOV_MEM_IDX: {
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        uint64_t base = 0;
        int ix = o->mem_index;
        if (ix < 16 && jt_base_from_desc(o, regs, &base)) {
            nr.kind = 2;
            nr.entry_size = o->mem_size;
            nr.scale = o->mem_scale;
            nr.sign_extend = o->sign_extend;
            nr.index_reg = (uint8_t)ix;
            nr.bound = (uint16_t)(reg_bound[ix] > 0 ? reg_bound[ix]
                                  : (*lastcmp_reg == ix ? (int)*lastcmp_val + 1 : 0));
            nr.addr = base;
        }
        regs[o->dst] = nr;
        reg_bound[o->dst] = 0;
        return;
    }
    case JTO_MOV_OTHER: {
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        regs[o->dst] = nr;
        reg_bound[o->dst] = 0;
        return;
    }
    case JTO_AND: {
        memset(&regs[o->dst], 0, sizeof regs[o->dst]);
        reg_bound[o->dst] = (o->val <= 255) ? (int)o->val + 1 : 0;
        return;
    }
    case JTO_ADD: {
        int di = o->dst;
        if (o->src_type == 1 && o->src_reg < 16
            && regs[di].kind == 2 && regs[o->src_reg].kind == 1) {
            regs[di].kind = 3;
            regs[di].add_base = regs[o->src_reg].addr;
            return;
        }
        if (o->src_type == 1 && o->src_reg < 16
            && regs[di].kind == 1 && regs[o->src_reg].kind == 2) {
            /* LLVM/GCC may add a table-loaded relative offset into the
               base register (`add base, loaded_offset`) instead of adding
               the base into the loaded register. */
            uint64_t base = regs[di].addr;
            JTReg tmp = regs[o->src_reg];
            tmp.kind = 3;
            tmp.add_base = base;
            regs[di] = tmp;
            reg_bound[di] = reg_bound[o->src_reg];
            return;
        }
        if (o->src_type == 2 && regs[di].kind == 1) {
            regs[di].addr += o->val;
            return;
        }
        regs[di].kind = 0;
        reg_bound[di] = 0;
        return;
    }
    case JTO_CALL: {
        for (int ri = 0; ri < 16; ++ri) {
            if (ri == 1 || ri == 6 || ri == 7 || ri >= 12)
                continue;
            memset(&regs[ri], 0, sizeof regs[ri]);
            reg_bound[ri] = 0;
        }
        *lastcmp_reg = -1;
        *lastcmp_val = 0;
        return;
    }
    case JTO_CLEAR: {
        regs[o->dst].kind = 0;
        reg_bound[o->dst] = 0;
        return;
    }
    default:
        return;
    }
}

static int cfg_add_jumptable(CFG *cfg, uint64_t from, uint64_t site, uint64_t base,
                             uint8_t index_reg, uint8_t entry_size,
                             uint64_t *targets, uint32_t count,
                             uint64_t *cases, uint32_t case_count)
{
    if (count == 0 || cfg->njtables >= 256)
        return 0;
    if (cfg->njtables == cfg->capjtables) {
        size_t nc = cfg->capjtables ? cfg->capjtables * 2 : 4;
        RJumpTable *next = realloc(cfg->jtables, nc * sizeof *next);
        if (!next)
            return 0;
        cfg->jtables = next;
        cfg->capjtables = nc;
    }
    uint64_t *copy = malloc(count * sizeof *copy);
    uint64_t *case_copy = case_count ? malloc(case_count * sizeof *case_copy) : NULL;
    if (!copy || (case_count && !case_copy)) {
        free(copy);
        free(case_copy);
        return 0;
    }
    memcpy(copy, targets, count * sizeof *copy);
    if (case_count)
        memcpy(case_copy, cases, case_count * sizeof *case_copy);
    RJumpTable *t = &cfg->jtables[cfg->njtables++];
    memset(t, 0, sizeof *t);
    t->from = from;
    t->site = site;
    t->table_base = base;
    t->index_reg = index_reg;
    t->entry_size = entry_size;
    t->count = count;
    t->case_count = case_count;
    t->targets = copy;
    t->case_targets = case_copy;
    return 1;
}

static void cfg_note_unresolved_jump(CFG *cfg, uint64_t block_va,
                                      uint64_t site, const char *mn,
                                      const char *op, const char *reason)
{
    if (!cfg || !site)
        return;
    for (size_t i = 0; i < cfg->nunresolved_jumps; ++i) {
        if (cfg->unresolved_jumps[i].site == site) {
            cfg->unresolved_jumps[i].resolved = 0;
            return;
        }
    }
    if (cfg->nunresolved_jumps >= 64) {
        cfg->unresolved_truncated = 1;
        return;
    }
    if (cfg->nunresolved_jumps == cfg->capunresolved_jumps) {
        size_t nc = cfg->capunresolved_jumps ? cfg->capunresolved_jumps * 2 : 4;
        RUnresolvedJump *nu = realloc(cfg->unresolved_jumps, nc * sizeof *nu);
        if (!nu) { cfg->unresolved_truncated = 1; return; }
        cfg->unresolved_jumps = nu;
        cfg->capunresolved_jumps = nc;
    }
    RUnresolvedJump *u = &cfg->unresolved_jumps[cfg->nunresolved_jumps++];
    memset(u, 0, sizeof *u);
    u->site = site;
    u->block = block_va;
    if (mn) {
        size_t n = strlen(mn);
        if (n >= sizeof u->mnemonic) n = sizeof u->mnemonic - 1;
        memcpy(u->mnemonic, mn, n);
    }
    if (op) {
        size_t n = strlen(op);
        if (n >= sizeof u->operands) n = sizeof u->operands - 1;
        memcpy(u->operands, op, n);
    }
    if (reason) {
        size_t n = strlen(reason);
        if (n >= sizeof u->reason) n = sizeof u->reason - 1;
        memcpy(u->reason, reason, n);
    }
}

static void cfg_mark_unresolved_resolved(CFG *cfg, uint64_t site)
{
    if (!cfg)
        return;
    for (size_t i = 0; i < cfg->nunresolved_jumps; ++i)
        if (cfg->unresolved_jumps[i].site == site)
            cfg->unresolved_jumps[i].resolved = 1;
}

static int cfg_try_jumptable(CFG *cfg, const cs_insn *ci, RBlock *b,
                             const JTReg regs[16], const int reg_bound[16],
                             int lastcmp_reg, int64_t lastcmp_val,
                             WorkList *wl, uint64_t start, uint64_t hard_end)
{
    if (!ci->detail || ci->detail->x86.op_count < 1)
        return 0;
    const cs_x86_op *op = &ci->detail->x86.operands[0];
    int index_reg = -1;
    uint64_t table_base = 0;
    unsigned entry_size = 0, scale = 0;
    int sign_extend = 0, has_add = 0;
    uint64_t add_base = 0;
    int bound = 0;
    if (op->type == X86_OP_REG) {
        int ri = reg_canon_idx(op->reg);
        if (ri < 0)
            return 0;
        const JTReg *r = &regs[ri];
        if (r->kind != 2 && r->kind != 3)
            return 0;
        index_reg = r->index_reg;
        table_base = r->addr;
        entry_size = r->entry_size;
        scale = r->scale;
        sign_extend = r->sign_extend;
        bound = r->bound;
        if (r->kind == 3) {
            has_add = 1;
            add_base = r->add_base;
        }
    } else if (op->type == X86_OP_MEM) {
        if (op->mem.index == X86_REG_INVALID)
            return 0;
        index_reg = reg_canon_idx(op->mem.index);
        if (index_reg < 0)
            return 0;
        if (op->mem.base == X86_REG_RIP) {
            uint64_t next = ci->address + ci->size;
            table_base = next + (uint64_t)op->mem.disp;
            uint64_t disp_off = ci->detail->x86.encoding.disp_offset;
            uint64_t field = disp_off && disp_off + 4 <= ci->size
                ? ci->address + disp_off : ci->size >= 4 ? next - 4 : next;
            uint64_t resolved = 0;
            if (etrel_rip_target(ci->address, field, next, &resolved))
                table_base = resolved;
        } else if (op->mem.base == X86_REG_INVALID) {
            table_base = (uint64_t)op->mem.disp;
        } else {
            int bi = reg_canon_idx(op->mem.base);
            if (bi < 0 || regs[bi].kind != 1)
                return 0;
            table_base = regs[bi].addr + (uint64_t)op->mem.disp;
        }
        entry_size = op->size;
        scale = op->mem.scale ? (unsigned)op->mem.scale : entry_size;
        sign_extend = 0;
        bound = index_reg >= 0 && index_reg < 16 ? reg_bound[index_reg] : 0;
    } else {
        return 0;
    }
    if (entry_size != 1 && entry_size != 2 && entry_size != 4 && entry_size != 8)
        return 0;
    if (scale == 0)
        scale = entry_size;
    if (bound < 0 && lastcmp_reg == index_reg && lastcmp_val >= 0 && lastcmp_val <= 255)
        bound = (int)lastcmp_val + 1;
    else if (bound == 0 && lastcmp_reg == index_reg && lastcmp_val >= 0 && lastcmp_val <= 255)
        bound = (int)lastcmp_val + 1;
    if (bound > 256)
        return 0;
    if (bound <= 0)
        bound = 256; /* probe contiguous table entries until a target leaves the function */
    uint32_t count = (uint32_t)bound;
    uint64_t targets[256];
    uint64_t cases[256];
    memset(cases, 0, sizeof cases);
    uint32_t ntargets = 0, ncases = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t foff = 0, avail = 0;
        uint64_t loc = table_base + (uint64_t)i * scale;
        if (!va_to_file(loc, &foff, &avail) || avail < entry_size)
            break;
        uint64_t entry = entry_size == 1 ? (uint64_t)G.map[foff]
                       : entry_size == 2 ? (uint64_t)rex_rd16(G.map + foff)
                       : entry_size == 4 ? (uint64_t)rex_rd32(G.map + foff)
                       : rex_rd64(G.map + foff);
        uint64_t relocated = 0;
        if (G.e_type == 1 && etrel_resolve_field_value(loc, &relocated))
            entry = relocated;
        if (sign_extend) {
            if (entry_size == 1)
                entry = (uint64_t)(int64_t)(int8_t)(uint8_t)entry;
            else if (entry_size == 2)
                entry = (uint64_t)(int64_t)(int16_t)(uint16_t)entry;
            else if (entry_size == 4)
                entry = (uint64_t)(int64_t)(int32_t)(uint32_t)entry;
        }
        uint64_t target = has_add ? add_base + entry : entry;
        if (target < start || (hard_end && target >= hard_end) || !is_exec_va(target))
            break;
        cases[i] = target;
        ncases = i + 1;
        int dup = 0;
        for (uint32_t k = 0; k < ntargets; ++k)
            if (targets[k] == target) { dup = 1; break; }
        if (!dup)
            targets[ntargets++] = target;
    }
    if (ntargets == 0)
        return 0;
    if (!cfg_add_jumptable(cfg, b->start, ci->address, table_base,
                           index_reg < 0 ? 0xff : (uint8_t)index_reg,
                           (uint8_t)entry_size,
                           targets, ntargets, cases, ncases))
        return 0;
    for (uint32_t i = 0; i < ntargets; ++i) {
        if (!wl_push(wl, targets[i])) {
            cfg->stop = 1;
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
            break;
        }
    }
    return 1;
}

static int insn_imm_target(const cs_insn *insn, uint64_t *target)
{
    if (!insn || !insn->detail)
        return 0;
    if (!arch_is_x86())
        return arch_insn_imm_target(insn, target);
    if (insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_IMM)
        return 0;
    *target = (uint64_t)op->imm;
    uint64_t next = insn->address + insn->size;
    uint64_t off = insn->detail->x86.encoding.imm_offset;
    uint64_t field = off && off + 4 <= insn->size
        ? insn->address + off : insn->size >= 4 ? next - 4 : next;
    uint64_t resolved = 0;
    if (G.coff_object && coff_reloc_target(insn->address, field, &resolved)) {
        *target = resolved;
    } else if (etrel_rip_target(insn->address, field, next, &resolved)) {
        *target = resolved;
    } else if (G.e_type == 1 && arch_insn_is_call(insn) && *target == next) {
        return 0; /* PIC thunk call to the next instruction */
    }
    return 1;
}

static int insn_rip_mem_target(const cs_insn *insn, uint64_t *target)
{
    if (!insn || !insn->detail || !arch_is_x86())
        return 0;
    if (insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_MEM || op->mem.base != X86_REG_RIP)
        return 0;
    uint64_t next = insn->address + insn->size;
    *target = next + (uint64_t)op->mem.disp;
    uint64_t disp_off = insn->detail->x86.encoding.disp_offset;
    uint64_t field = disp_off && disp_off + 4 <= insn->size
        ? insn->address + disp_off : insn->size >= 4 ? next - 4 : next;
    uint64_t resolved = 0;
    if (etrel_rip_target(insn->address, field, next, &resolved))
        *target = resolved;
    return 1;
}

static int insn_is_call(const cs_insn *insn)
{
    if (!arch_is_x86())
        return arch_insn_is_call(insn);
    return insn->id == X86_INS_CALL || insn_has_group(insn, CS_GRP_CALL);
}

/* Known no-return imports. A call to one of these terminates the basic block
   (no fallthrough), preventing cold error/assert code or neighbouring
   functions from being parsed as reachable code. */
static int cfg_noreturn_name(const uint8_t *nm, size_t nl)
{
    if (!nm || !nl)
        return 0;
    static const char *const names[] = {
        "exit", "_exit", "_Exit", "abort", "quick_exit", "thrd_exit",
        "pthread_exit", "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk",
        "__stack_chk_fail", "__stack_chk_fail_local", "__chk_fail",
        "__assert_fail", "__assert_perror_fail", "__fortify_fail",
        "__cxa_throw", "__cxa_rethrow", "_Unwind_Resume", "__forced_unwind",
        "err", "errx", "verr", "verrx",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        size_t n = strlen(names[i]);
        if (nl == n && memcmp(nm, names[i], n) == 0)
            return 1;
    }
    return 0;
}

static int cfg_target_is_noreturn(uint64_t target)
{
    /* An ordinary local symbol named "exit" is not ABI evidence. Avoid
       scanning sections on every direct call; only exact import entries count. */
    load_plts();
    size_t lo = 0, hi = G.nplts;
    if (!hi || target < G.plts[0].stub || target > G.plts[hi - 1].stub)
        return 0;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (G.plts[mid].stub < target)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < G.nplts && G.plts[lo].stub == target
        && cfg_noreturn_name(G.plts[lo].name, G.plts[lo].name_len);
}

static int insn_is_ret(const cs_insn *insn)
{
    if (!arch_is_x86())
        return arch_insn_is_ret(insn);
    return insn->id == X86_INS_RET || insn->id == X86_INS_RETF
        || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETD
        || insn->id == X86_INS_IRETQ || insn_has_group(insn, CS_GRP_RET);
}

static int insn_is_unconditional_jmp(const cs_insn *insn)
{
    if (!arch_is_x86())
        return arch_insn_is_uncond_jmp(insn);
    return insn->id == X86_INS_JMP;
}

static int insn_is_jump(const cs_insn *insn)
{
    if (!arch_is_x86())
        return arch_insn_is_jump(insn);
    return insn_has_group(insn, CS_GRP_JUMP);
}

static int insn_is_terminal(const cs_insn *insn)
{
    if (!arch_is_x86())
        return arch_insn_is_terminal(insn);
    return insn->id == X86_INS_UD2 || insn->id == X86_INS_HLT
        || insn->id == X86_INS_INT3 || insn->id == X86_INS_RET
        || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETQ;
}

/* True when target is inside the current function's allowed code range. */
static int cfg_target_in_function(uint64_t start, uint64_t end, uint64_t target)
{
    if (target < start)
        return 0;
    if (end && target >= end)
        return 0;
    if (target != start) {
        /* Another discovered function start is a tail call, not a local block. */
        if (G.call_starts_loaded && call_start_exists(target))
            return 0;
        if (!end) {
            uint64_t es = 0, ee = 0;
            if (eh_lookup(target, &es, &ee) && es != start)
                return 0;
        }
    }
    return 1;
}

typedef struct {
    JTReg regs[16];
    int bound[16];
    int lastcmp_reg;
    int64_t lastcmp_val;
} JTState;

static int jt_reg_same(const JTReg *a, const JTReg *b)
{
    return a->kind == b->kind && a->entry_size == b->entry_size
        && a->scale == b->scale && a->sign_extend == b->sign_extend
        && a->index_reg == b->index_reg && a->bound == b->bound
        && a->addr == b->addr && a->add_base == b->add_base;
}

static int jt_state_same(const JTState *a, const JTState *b)
{
    for (int i = 0; i < 16; ++i) {
        if (a->bound[i] != b->bound[i] || !jt_reg_same(&a->regs[i], &b->regs[i]))
            return 0;
    }
    return a->lastcmp_reg == b->lastcmp_reg
        && a->lastcmp_val == b->lastcmp_val;
}

static void jt_state_join(JTState *dst, const JTState *src)
{
    for (int i = 0; i < 16; ++i) {
        if (dst->bound[i] != src->bound[i])
            dst->bound[i] = 0;
        if (!jt_reg_same(&dst->regs[i], &src->regs[i]))
            memset(&dst->regs[i], 0, sizeof dst->regs[i]);
    }
    if (dst->lastcmp_reg != src->lastcmp_reg || dst->lastcmp_val != src->lastcmp_val) {
        dst->lastcmp_reg = -1;
        dst->lastcmp_val = 0;
    }
}

static void cfg_jt_simulate_block(const CFG *cfg, const RBlock *block,
                                  const JTState *in, JTState *out, WorkList *wl,
                                  uint64_t start, uint64_t hard_end,
                                  int resolve, int *resolved_out)
{
    *out = *in;
    for (uint32_t ii = 0; ii < block->insn_count; ++ii) {
        size_t idx = block->first_insn + ii;
        const RJtOp *jo = &cfg->jtops[idx];
        jt_step(jo, out->regs, out->bound, &out->lastcmp_reg, &out->lastcmp_val);
        if (!resolve || wl == NULL || !jo->indirect_jmp)
            continue;
        const RInsn *ri = &cfg->insns[idx];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t iva = ri->va;
        if (cfg->light) {
            uint64_t moff = 0, mavail = 0;
            if (!va_to_file(iva, &moff, &mavail) || mavail < clen)
                continue;
            cp = G.map + moff;
        }
        uint64_t a = iva;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        if (!insn_is_unconditional_jmp(ci) || ci->detail->x86.op_count < 1)
            continue;
        const cs_x86_op *op = &ci->detail->x86.operands[0];
        if (op->type == X86_OP_IMM)
            continue;
        int exists = 0;
        for (size_t j = 0; j < cfg->njtables; ++j) {
            if (cfg->jtables[j].site == iva) { exists = 1; break; }
        }
        if (exists)
            continue;
        if (cfg_try_jumptable((CFG *)cfg, ci, (RBlock *)block, out->regs,
                              out->bound, out->lastcmp_reg, out->lastcmp_val,
                              wl, start, hard_end)) {
            if (resolved_out) (*resolved_out)++;
            cfg_mark_unresolved_resolved((CFG *)cfg, iva);
            for (size_t j = 0; j < cfg->njtables; ++j) {
                if (cfg->jtables[j].site == iva) {
                    ((RBlock *)block)->unresolved_indirect = 0;
                    break;
                }
            }
        }
    }
}

static int cfg_ensure_jtops(CFG *cfg)
{
    if (cfg->jtops && cfg->njtops == cfg->ninsns)
        return 1;
    free(cfg->jtops);
    cfg->jtops = NULL;
    cfg->njtops = cfg->capjtops = 0;
    if (cfg->ninsns == 0)
        return 1;
    cfg->jtops = calloc(cfg->ninsns, sizeof *cfg->jtops);
    if (!cfg->jtops)
        return 0;
    cfg->capjtops = cfg->njtops = cfg->ninsns;
    for (size_t i = 0; i < cfg->ninsns; ++i) {
        const RInsn *ri = &cfg->insns[i];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            jt_classify(G.cfg_insn, &cfg->jtops[i]);
    }
    return 1;
}

static int cfg_resolve_jumptables(CFG *cfg, WorkList *wl, uint64_t start, uint64_t hard_end)
{
    if (!cfg_ensure_jtops(cfg))
        return 0;
    size_t n = cfg->nblocks;
    if (n == 0 || n > AN_MAX_CFG_BLOCKS + 1)
        return 0;
    typedef struct { uint64_t start; int idx; } BlkRef;
    BlkRef *refs = malloc(n * sizeof *refs);
    JTState *in = calloc(n, sizeof *in);
    JTState *out = calloc(n, sizeof *out);
    uint8_t *have = calloc(n, 1);
    uint8_t *queued = calloc(n, 1);
    int *queue = malloc(n * sizeof *queue);
    if (!refs || !in || !out || !have || !queued || !queue) {
        free(refs); free(in); free(out); free(have); free(queued); free(queue);
        return 0;
    }
    for (size_t i = 0; i < n; ++i) {
        refs[i].start = cfg->blocks[i].start;
        refs[i].idx = (int)i;
    }
    /* insertion sort is fine for the modest block counts here */
    for (size_t i = 1; i < n; ++i) {
        BlkRef key = refs[i];
        size_t j = i;
        while (j > 0 && refs[j - 1].start > key.start) {
            refs[j] = refs[j - 1];
            j--;
        }
        refs[j] = key;
    }
    #define BLK_FIND(VA, OUT) do { \
        uint64_t _va = (VA); int _lo = 0, _hi = (int)n - 1, _res = -1; \
        while (_lo <= _hi) { \
            int _mid = _lo + ((_hi - _lo) >> 1); \
            if (refs[_mid].start == _va) { _res = refs[_mid].idx; break; } \
            if (refs[_mid].start < _va) _lo = _mid + 1; else _hi = _mid - 1; \
        } \
        (OUT) = _res; \
    } while (0)
    int entry = -1;
    BLK_FIND(start, entry);
    if (entry < 0)
        entry = 0;
    size_t qn = 0, qhead = 0;
    queued[entry] = 1;
    queue[qn++] = entry;
    size_t pops = 0;
    const size_t max_pops = n * 64 + 4096;
    while (qhead < qn && pops < max_pops) {
        int b = queue[qhead++];
        size_t qi = (size_t)(qhead % (qn ? qn : 1));
        queued[b] = 0;
        pops++;
        cfg_jt_simulate_block(cfg, &cfg->blocks[b], &in[b], &out[b], NULL, start, hard_end, 0, NULL);
        /* propagate to normal internal successors */
        const RBlock *blk = &cfg->blocks[b];
        for (uint8_t e = 0; e < blk->succ_count; ++e) {
            if (blk->succ_kind[e] == 4) continue;
            int s = -1;
            BLK_FIND(blk->succ_va[e], s);
            if (s < 0) continue;
            int changed = 0;
            if (!have[s]) {
                in[s] = out[b];
                have[s] = 1;
                changed = 1;
            } else {
                JTState merged = in[s];
                jt_state_join(&merged, &out[b]);
                if (!jt_state_same(&merged, &in[s])) {
                    in[s] = merged;
                    changed = 1;
                }
            }
            if (changed && !queued[s]) {
                if (qn == n) {
                    /* queue can revisit; compact if it grows */
                    qhead = 0; qn = 0;
                    for (size_t z = 0; z < n; ++z) queued[z] = 0;
                    /* re-enqueue all blocks that have state; conservatively */
                    for (size_t z = 0; z < n; ++z)
                        if (have[z]) { queue[qn++] = (int)z; queued[z] = 1; }
                }
                queued[s] = 1;
                if (qn < n) queue[qn++] = s;
                else { /* fallback: re-seed later */ }
            }
        }
        /* propagate through already recovered jump tables */
        for (size_t j = 0; j < cfg->njtables; ++j) {
            if (cfg->jtables[j].from != blk->start) continue;
            for (uint32_t k = 0; k < cfg->jtables[j].count; ++k) {
                int s = -1;
                BLK_FIND(cfg->jtables[j].targets[k], s);
                if (s < 0) continue;
                int changed = 0;
                if (!have[s]) { in[s] = out[b]; have[s] = 1; changed = 1; }
                else {
                    JTState merged = in[s];
                    jt_state_join(&merged, &out[b]);
                    if (!jt_state_same(&merged, &in[s])) { in[s] = merged; changed = 1; }
                }
                if (changed && !queued[s]) {
                    if (qn == n) {
                        qhead = 0; qn = 0;
                        for (size_t z = 0; z < n; ++z) queued[z] = 0;
                        for (size_t z = 0; z < n; ++z)
                            if (have[z]) { queue[qn++] = (int)z; queued[z] = 1; }
                    }
                    queued[s] = 1;
                    if (qn < n) queue[qn++] = s;
                }
            }
        }
    }
    int resolved = 0;
    for (size_t b = 0; b < n; ++b) {
        if (!have[b]) continue;
        JTState outb;
        cfg_jt_simulate_block(cfg, &cfg->blocks[b], &in[b], &outb, wl, start, hard_end, 1, &resolved);
    }
    cfg->has_unresolved_jump = 0;
    for (size_t i = 0; i < n; ++i) {
        if (cfg->blocks[i].unresolved_indirect)
            cfg->has_unresolved_jump = 1;
    }
    #undef BLK_FIND
    free(refs); free(in); free(out); free(have); free(queued); free(queue);
    return resolved;
}

static int cfg_parse_mode(uint64_t start, uint64_t end, CFG *cfg, int light);
static int cfg_parse(uint64_t start, uint64_t end, CFG *cfg)
{
    return cfg_parse_mode(start, end, cfg, 0);
}
static int cfg_parse_light(uint64_t start, uint64_t end, CFG *cfg)
{
    return cfg_parse_mode(start, end, cfg, 1);
}
static void cfg_attach_eh(CFG *cfg, uint64_t start)
{
    if (!cfg || cfg->eh_parsed)
        return;
    cfg->eh_parsed = 1;
    RexFde fde;
    if (!eh_fde_start_lookup(start, &fde) || !fde.has_lsda || !fde.lsda)
        return;
    LsdaInfo li;
    if (!lsda_parse_for_fde(&fde, &li)) {
        lsda_info_free(&li);
        return;
    }
    for (size_t i = 0; i < li.nedges; ++i) {
        const LsdaEdge *le = &li.edges[i];
        if (!le->landing_pad || !is_exec_va(le->landing_pad))
            continue;
        uint64_t call_va = 0;
        for (size_t ci = 0; ci < cfg->ncalls; ++ci) {
            uint64_t site = cfg->calls[ci].site;
            if (site >= le->range_start && site < le->range_end) {
                call_va = site;
                break;
            }
        }
        if (!call_va && le->range_start >= start && is_exec_va(le->range_start))
            call_va = le->range_start;
        if (!call_va)
            continue;
        if (cfg->neh_edges == cfg->capeh_edges) {
            size_t nc = cfg->capeh_edges ? cfg->capeh_edges * 2 : 4;
            REhEdge *ne = realloc(cfg->eh_edges, nc * sizeof *ne);
            if (!ne) { cfg->eh_truncated = 1; break; }
            cfg->eh_edges = ne;
            cfg->capeh_edges = nc;
        }
        cfg->eh_edges[cfg->neh_edges++] = (REhEdge){
            .range_start = le->range_start,
            .range_end = le->range_end,
            .call_site = call_va,
            .landing_pad = le->landing_pad,
            .action = le->action,
            .type_index = le->type_index,
            .cleanup = le->cleanup,
        };
    }
    if (li.truncated)
        cfg->eh_truncated = 1;
    lsda_info_free(&li);
}

static int cfg_parse_mode(uint64_t start, uint64_t end, CFG *cfg, int light)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->light = light;
    cfg->func_start = start;
    cfg->func_end = end;
    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "complete");
    if (!is_exec_va(start))
        return 0;
    if (G.arch == REX_ARCH_ARM)
        G.cfg_want_thumb = arm_thumb_at(start);
    if (!cfg_ensure_handle())
        return 0;
    uint64_t hard_end = end;
    if (!hard_end) {
        ensure_call_starts();
        uint64_t nxt = 0;
        if (eh_next_start(start, &nxt) && nxt > start && nxt - start < (1ull << 24))
            hard_end = nxt;
        uint64_t cnext = next_call_start_after(start);
        if (cnext > start && cnext - start < (1ull << 24)
            && (!hard_end || cnext < hard_end))
            hard_end = cnext;
    }
    WorkList wl = {0};
    if (!wl_push(&wl, start)) {
        wl_free(&wl);
        return 0;
    }
    size_t wi = 0;
    int jt_rounds = 0;
    for (;;) {
    while (wi < wl.count && !cfg->stop) {
        uint64_t bstart = wl.items[wi++];
        if (cfg_block_index(cfg, bstart) >= 0)
            continue;
        cfg_split_at(cfg, bstart);
        if (cfg_block_index(cfg, bstart) >= 0)
            continue;
        if (!cfg_target_in_function(start, hard_end, bstart))
            continue;
        RBlock *b = cfg_new_block(cfg, bstart);
        if (!b)
            break;
        JTReg jtregs[16];
        memset(jtregs, 0, sizeof jtregs);
        int reg_bound[16];
        memset(reg_bound, 0, sizeof reg_bound);
        const uint16_t *inc_bound = cfg_cmp_find(cfg, bstart);
        if (inc_bound) {
            for (int ri = 0; ri < 16; ++ri)
                reg_bound[ri] = inc_bound[ri];
        }
        int lastcmp_reg = -1;
        int64_t lastcmp_val = 0;
        uint64_t va = bstart;
        int stop_block = 0;
        while (!stop_block && !cfg->stop) {
            if (hard_end && va >= hard_end) {
                stop_block = 1;
                break;
            }
            if (va != bstart && (cfg_block_index(cfg, va) >= 0 || wl_contains(&wl, va))) {
                cfg_add_edge(cfg, b, va, 1);
                stop_block = 1;
                break;
            }
            if (cfg->bytes_decoded >= AN_MAX_CFG_BYTES) {
                cfg->stop = 1;
                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "byte_limit");
                break;
            }
            uint64_t foff = 0, avail = 0;
            if (!va_to_file(va, &foff, &avail) || avail == 0) {
                if (cfg->stop == 0 && cfg->nblocks == 1) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "unmapped");
                }
                break;
            }
            size_t left = (size_t)(avail < 15 ? avail : 15);
            const uint8_t *ptr = G.map + foff;
            uint64_t addr = va;
            if (!cs_disasm_iter(G.cfg_handle, &ptr, &left, &addr, G.cfg_insn)) {
                if (cs_errno(G.cfg_handle) != CS_ERR_OK) {
                    cfg_reset_handle();
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "decoder_error");
                } else if (cfg->stop == 0) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "undecodable");
                }
                break;
            }
            const cs_insn *ci = G.cfg_insn;
            if (!ci->size || ci->size > 15 || ci->size > avail) {
                cfg->stop = 1;
                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "undecodable");
                break;
            }
            unsigned gflags = 0;
            if (ci->detail) {
                const cs_detail *cd = ci->detail;
                for (uint8_t gi = 0; gi < cd->groups_count; ++gi) {
                    uint8_t g = cd->groups[gi];
                    if (g == CS_GRP_CALL) gflags |= 1;
                    else if (g == CS_GRP_JUMP) gflags |= 2;
                    else if (g == CS_GRP_RET) gflags |= 4;
                }
            }
            int ci_call = (gflags & 1) != 0 || insn_is_call(ci);
            int ci_jump = (gflags & 2) != 0 || insn_is_jump(ci);
            int ci_ret = (gflags & 4) != 0 || insn_is_ret(ci);
            int ci_term = ci_ret || insn_is_terminal(ci);
            RInsn *ri = cfg_add_insn(cfg);
            if (!ri)
                break;
            ri->va = va;
            ri->size = ci->size;
            ri->code_target_count = 0;
            if (!light) {
                ri->file_off = foff;
                memcpy(ri->bytes, G.map + foff, ci->size);
            }
            uint64_t insn_va = va;
            if (light && ci->detail && !ci_call && !ci_jump && arch_is_x86()) {
                const cs_x86 *ix = &ci->detail->x86;
                for (uint8_t oi = 0; oi < ix->op_count && ri->code_target_count < 2; ++oi) {
                    const cs_x86_op *op = &ix->operands[oi];
                    uint64_t tgt = 0;
                    if (op->type == X86_OP_IMM) {
                        tgt = (uint64_t)op->imm;
                    } else if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP) {
                        uint64_t next = ci->address + ci->size;
                        tgt = next + (uint64_t)op->mem.disp;
                        uint64_t disp_off = ix->encoding.disp_offset;
                        uint64_t field = disp_off && disp_off + 4 <= ci->size
                            ? ci->address + disp_off : ci->size >= 4 ? next - 4 : next;
                        uint64_t resolved = 0;
                        if (etrel_rip_target(ci->address, field, next, &resolved))
                            tgt = resolved;
                    }
                    if (!tgt || tgt == insn_va || !analyze_is_code_va(tgt))
                        continue;
                    int dup = 0;
                    for (uint8_t k = 0; k < ri->code_target_count; ++k)
                        if (ri->code_target[k] == tgt) { dup = 1; break; }
                    if (!dup)
                        ri->code_target[ri->code_target_count++] = tgt;
                }
            }
            if (!light) {
                const char *mn_end = memchr(ci->mnemonic, 0, sizeof ci->mnemonic);
                const char *op_end = memchr(ci->op_str, 0, sizeof ci->op_str);
                size_t mn_len = mn_end ? (size_t)(mn_end - ci->mnemonic) : 0;
                size_t op_len = op_end ? (size_t)(op_end - ci->op_str) : 0;
                if (mn_len >= sizeof ri->mnemonic) mn_len = sizeof ri->mnemonic - 1;
                if (op_len >= sizeof ri->operands) op_len = sizeof ri->operands - 1;
                memcpy(ri->mnemonic, ci->mnemonic, mn_len);
                ri->mnemonic[mn_len] = 0;
                memcpy(ri->operands, ci->op_str, op_len);
                ri->operands[op_len] = 0;
            }
            cfg->bytes_decoded += ci->size;
            va += ci->size;
            b->end = va;
            if (va > cfg->computed_end)
                cfg->computed_end = va;

            if (arch_is_x86()) {
                RJtOp jo_local;
                memset(&jo_local, 0, sizeof jo_local);
                jt_classify(ci, &jo_local);
                jt_step(&jo_local, jtregs, reg_bound, &lastcmp_reg, &lastcmp_val);
            }
            /* ARM conditional non-branch instructions continue in this block;
               a conditionally executed call/return still falls through. */
            if (ci_call) {
                uint64_t target = 0;
                int has_target = insn_imm_target(ci, &target);
                int noreturn = 0;
                if (has_target) {
                    cfg_add_call(cfg, insn_va, target, 1);
                    noreturn = cfg_target_is_noreturn(target);
                } else {
                    uint64_t got = 0;
                    const GotRel *gr = NULL;
                    if (insn_rip_mem_target(ci, &got))
                        gr = got_lookup(got);
                    if (gr) {
                        cfg_add_import_call(cfg, insn_va, got, gr->name, gr->name_len, 0);
                        noreturn = cfg_noreturn_name(gr->name, gr->name_len);
                    } else {
                        cfg_add_call(cfg, insn_va, 0, 0);
                        cfg->has_indirect_call = 1;
                    }
                }
                if (noreturn) {
                    stop_block = 1;
                    break;
                }
                continue;
            }
            if (ci_term) {
                stop_block = 1;
                break;
            }
            if (ci_jump) {
                uint64_t target = 0;
                int has_target = insn_imm_target(ci, &target);
                if (arch_insn_is_uncond_jmp(ci) || ci->id == X86_INS_JMP) {
                    if (has_target) {
                        uint8_t kind = cfg_target_in_function(start, hard_end, target) ? 3 : 4;
                        cfg_add_edge(cfg, b, target, kind);
                        if (kind == 3) {
                            if (!wl_push(&wl, target)) {
                                cfg->stop = 1;
                                snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                            }
                        } else {
                            /* Tail jump to another function: record as a call-like edge. */
                            cfg_add_call(cfg, insn_va, target, 1);
                            if (cfg->ncalls) cfg->calls[cfg->ncalls - 1].tail = 1;
                        }
                    } else if (!arch_is_x86()
                               || !cfg_try_jumptable(cfg, ci, b, jtregs, reg_bound,
                                                     lastcmp_reg, lastcmp_val,
                                                     &wl, start, hard_end)) {
                        uint64_t got = 0;
                        const GotRel *gr = NULL;
                        if (insn_rip_mem_target(ci, &got))
                            gr = got_lookup(got);
                        if (gr) {
                            cfg_add_import_call(cfg, insn_va, got, gr->name, gr->name_len, 1);
                        } else {
                            cfg->has_unresolved_jump = 1;
                            b->unresolved_indirect = 1;
                            cfg_note_unresolved_jump(cfg, b->start, insn_va,
                                                     ci->mnemonic, ci->op_str,
                                                     "no_table_match");
                        }
                    }
                    stop_block = 1;
                    break;
                }
                /* Conditional branch / loop. */
                if (has_target) {
                    uint8_t kind = cfg_target_in_function(start, hard_end, target) ? 2 : 4;
                    cfg_add_edge(cfg, b, target, kind);
                    if (kind == 2) {
                        if (!wl_push(&wl, target)) {
                            cfg->stop = 1;
                            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                        }
                    }
                } else {
                    b->unresolved_indirect = 1;
                    cfg->has_unresolved_jump = 1;
                    cfg_note_unresolved_jump(cfg, b->start, insn_va,
                                             ci->mnemonic, ci->op_str,
                                             "indirect_conditional_branch");
                }
                if (hard_end && va >= hard_end) {
                    stop_block = 1;
                    break;
                }
                cfg_add_edge(cfg, b, va, 1);
                if (!wl_push(&wl, va)) {
                    cfg->stop = 1;
                    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "allocation_failed");
                }
                stop_block = 1;
                break;
            }
        }
        b->insn_count = (uint32_t)(cfg->ninsns - b->first_insn);
        if (lastcmp_reg >= 0 && lastcmp_reg < 16 && reg_bound[lastcmp_reg] > 0) {
            b->cmp_valid = 1;
            b->cmp_reg = (uint8_t)lastcmp_reg;
            b->cmp_bound = (uint16_t)reg_bound[lastcmp_reg];
        }
        if (b->insn_count == 0) {
            uint32_t last = (uint32_t)(cfg->nblocks - 1);
            cfg->nblocks--;
            cfg_bsorted_remove(cfg, last);
        } else if (b->cmp_valid) {
            for (uint8_t e = 0; e < b->succ_count; ++e) {
                if (b->succ_kind[e] == 4 || !b->succ_va[e]
                    || b->succ_va[e] == b->start)
                    continue;
                uint16_t *dst = cfg_cmp_ensure(cfg, b->succ_va[e]);
                if (!dst)
                    continue;
                int reg = b->cmp_reg;
                if (reg >= 0 && reg < 16
                    && (dst[reg] == 0 || b->cmp_bound < dst[reg]))
                    dst[reg] = b->cmp_bound;
            }
        }
    }
    if (!arch_is_x86() || cfg->stop || !cfg->has_unresolved_jump || jt_rounds >= 8)
        break;
    size_t before_tables = cfg->njtables;
    size_t before_wl = wl.count;
    cfg_resolve_jumptables(cfg, &wl, start, hard_end);
    jt_rounds++;
    if (cfg->njtables == before_tables && wl.count == before_wl)
        break;
    }
    wl_free(&wl);
    if (cfg->stop == 0) {
        if (cfg->computed_end == 0)
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "empty");
        else if (!end)
            cfg->func_end = cfg->computed_end;
    }
    if (!light && cfg->nblocks > 0)
        cfg_attach_eh(cfg, start);
    return cfg->nblocks > 0;
}
