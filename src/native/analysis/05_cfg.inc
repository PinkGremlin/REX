/* CFG builder                                                               */

typedef struct {
    uint64_t *items;
    size_t count, cap;
} WorkList;

static int wl_push(WorkList *w, uint64_t va)
{
    for (size_t i = 0; i < w->count; ++i)
        if (w->items[i] == va)
            return 1;
    if (w->count == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 64;
        if (nc > AN_MAX_CFG_BLOCKS + 1)
            nc = AN_MAX_CFG_BLOCKS + 1;
        uint64_t *next = realloc(w->items, nc * sizeof *next);
        if (!next)
            return 0;
        w->items = next;
        w->cap = nc;
    }
    w->items[w->count++] = va;
    return 1;
}

static int cfg_block_index(const CFG *cfg, uint64_t start)
{
    for (size_t i = 0; i < cfg->nblocks; ++i)
        if (cfg->blocks[i].start == start)
            return (int)i;
    return -1;
}

static void cfg_add_edge(CFG *cfg, RBlock *b, uint64_t target, uint8_t kind);

static int wl_contains(const WorkList *w, uint64_t va)
{
    for (size_t i = 0; i < w->count; ++i)
        if (w->items[i] == va)
            return 1;
    return 0;
}

/* Split a block when a discovered branch target lands on an instruction in
   its interior. The prefix falls through to the new suffix block. */
static int cfg_split_at(CFG *cfg, uint64_t target)
{
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        RBlock *b = &cfg->blocks[bi];
        if (target <= b->start || target >= b->end)
            continue;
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
        cfg->blocks[cfg->nblocks++] = suffix;
        return 1;
    }
    return 0;
}

static RBlock *cfg_new_block(CFG *cfg, uint64_t start)
{
    if (cfg->nblocks == AN_MAX_CFG_BLOCKS) {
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

static int reg_canon_idx(unsigned reg)
{
    const char *n = cs_reg_name(G.cfg_handle, reg);
    if (!n || !*n)
        return -1;
    static const char *const names[16][5] = {
        {"rax","eax","ax","al","ah"}, {"rbx","ebx","bx","bl","bh"},
        {"rcx","ecx","cx","cl","ch"}, {"rdx","edx","dx","dl","dh"},
        {"rsi","esi","si","sil",NULL}, {"rdi","edi","di","dil",NULL},
        {"rbp","ebp","bp","bpl",NULL}, {"rsp","esp","sp","spl",NULL},
        {"r8","r8d","r8w","r8b",NULL}, {"r9","r9d","r9w","r9b",NULL},
        {"r10","r10d","r10w","r10b",NULL}, {"r11","r11d","r11w","r11b",NULL},
        {"r12","r12d","r12w","r12b",NULL}, {"r13","r13d","r13w","r13b",NULL},
        {"r14","r14d","r14w","r14b",NULL}, {"r15","r15d","r15w","r15b",NULL},
    };
    for (int i = 0; i < 16; ++i) {
        for (int k = 0; k < 5 && names[i][k]; ++k) {
            if (!strcmp(n, names[i][k]))
                return i;
        }
    }
    return -1;
}

static int jt_mem_base(const cs_insn *ci, const cs_x86_op *op, const JTReg regs[16],
                       uint64_t *base_out)
{
    if (op->mem.base == X86_REG_RIP) {
        *base_out = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
        return 1;
    }
    if (op->mem.base == X86_REG_INVALID) {
        *base_out = (uint64_t)op->mem.disp;
        return 1;
    }
    int bi = reg_canon_idx(op->mem.base);
    if (bi < 0 || regs[bi].kind != 1)
        return 0;
    *base_out = regs[bi].addr + (uint64_t)op->mem.disp;
    return 1;
}

static void jt_step(const cs_insn *ci, JTReg regs[16], int reg_bound[16],
                    int *lastcmp_reg, int64_t *lastcmp_val)
{
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    const char *mn = ci->mnemonic;
    if ((!strcmp(mn, "cmp") || !strcmp(mn, "sub")) && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_IMM) {
        int ri = reg_canon_idx(x->operands[0].reg);
        if (ri >= 0) {
            *lastcmp_reg = ri;
            *lastcmp_val = x->operands[1].imm;
            if (x->operands[1].imm >= 0 && x->operands[1].imm <= 255)
                reg_bound[ri] = (int)x->operands[1].imm + 1;
            else
                reg_bound[ri] = 0;
        }
    }
    if (!strcmp(mn, "lea") && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_MEM) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        const cs_x86_op *op = &x->operands[1];
        uint64_t addr = 0;
        int ok = 0;
        if (op->mem.base == X86_REG_RIP) {
            addr = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
            ok = 1;
        } else if (op->mem.base == X86_REG_INVALID) {
            addr = (uint64_t)op->mem.disp;
            ok = 1;
        } else {
            int bi = reg_canon_idx(op->mem.base);
            if (bi >= 0 && regs[bi].kind == 1) {
                addr = regs[bi].addr + (uint64_t)op->mem.disp;
                ok = 1;
            }
        }
        memset(&regs[di], 0, sizeof regs[di]);
        reg_bound[di] = 0;
        if (ok) {
            regs[di].kind = 1;
            regs[di].addr = addr;
        }
        return;
    }
    if ((!strcmp(mn, "mov") || !strcmp(mn, "movabs")
         || !strcmp(mn, "movsxd") || !strcmp(mn, "movsx") || !strcmp(mn, "movzx"))
        && x->op_count >= 2 && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        const cs_x86_op *src = &x->operands[1];
        JTReg nr;
        memset(&nr, 0, sizeof nr);
        if (src->type == X86_OP_MEM && src->mem.index == X86_REG_INVALID) {
            /* Switch on an unsigned byte/word often arrives via movzx without
               an explicit cmp bound; the source load width itself bounds the
               jump-table index. */
            if (!strcmp(mn, "movzx") || !strcmp(mn, "movsx")) {
                if (src->size == 1) reg_bound[di] = 256;
                else if (src->size == 2) reg_bound[di] = 65536;
                else reg_bound[di] = 0;
            } else {
                reg_bound[di] = 0;
            }
            regs[di] = nr;
            return;
        }
        if (src->type == X86_OP_IMM) {
            nr.kind = 1;
            nr.addr = (uint64_t)src->imm;
            reg_bound[di] = 0;
        } else if (src->type == X86_OP_REG) {
            int si = reg_canon_idx(src->reg);
            if (si >= 0) {
                nr = regs[si];
                reg_bound[di] = reg_bound[si];
            } else {
                reg_bound[di] = 0;
            }
        } else if (src->type == X86_OP_MEM && src->mem.index != X86_REG_INVALID) {
            int ix = reg_canon_idx(src->mem.index);
            uint64_t base = 0;
            if (ix >= 0 && jt_mem_base(ci, src, regs, &base)) {
                nr.kind = 2;
                nr.entry_size = (uint8_t)src->size;
                nr.scale = (uint8_t)(src->mem.scale ? src->mem.scale : src->size);
                nr.sign_extend = (uint8_t)(!strcmp(mn, "movsxd") || !strcmp(mn, "movsx"));
                nr.index_reg = (uint8_t)ix;
                nr.bound = (uint16_t)(reg_bound[ix] > 0 ? reg_bound[ix]
                                      : (*lastcmp_reg == ix ? (int)*lastcmp_val + 1 : 0));
                nr.addr = base;
            }
            reg_bound[di] = 0;
        } else {
            reg_bound[di] = 0;
        }
        regs[di] = nr;
        return;
    }
    if (!strcmp(mn, "and") && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG
        && x->operands[1].type == X86_OP_IMM) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di >= 0) {
            memset(&regs[di], 0, sizeof regs[di]);
            if (x->operands[1].imm >= 0 && x->operands[1].imm <= 255)
                reg_bound[di] = (int)x->operands[1].imm + 1;
            else
                reg_bound[di] = 0;
        }
        return;
    }
    if (!strcmp(mn, "add") && x->op_count >= 2
        && x->operands[0].type == X86_OP_REG) {
        int di = reg_canon_idx(x->operands[0].reg);
        if (di < 0) return;
        if (x->operands[1].type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0 && regs[di].kind == 2 && regs[si].kind == 1) {
                regs[di].kind = 3;
                regs[di].add_base = regs[si].addr;
                return;
            }
        } else if (x->operands[1].type == X86_OP_IMM && regs[di].kind == 1) {
            regs[di].addr += (uint64_t)x->operands[1].imm;
            return;
        }
        regs[di].kind = 0;
        reg_bound[di] = 0;
        return;
    }
    if (!strcmp(mn, "call") || !strcmp(mn, "syscall")) {
        /* Calls clobber caller-saved registers but preserve rbx, rbp, rsp and
           r12-r15, which commonly hold jump-table bases across cold blocks. */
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
    if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG) {
        if (!strcmp(mn, "cmp") || !strcmp(mn, "test") || !strcmp(mn, "push")
            || !strcmp(mn, "jmp") || !strncmp(mn, "j", 1) || !strcmp(mn, "call")
            || !strcmp(mn, "ret") || !strcmp(mn, "nop") || !strcmp(mn, "endbr64")) {
            /* not a general register write */
        } else {
            int di = reg_canon_idx(x->operands[0].reg);
            if (di >= 0) {
                regs[di].kind = 0;
                reg_bound[di] = 0;
            }
        }
    }
}

static int cfg_add_jumptable(CFG *cfg, uint64_t from, uint64_t site, uint64_t base,
                             uint8_t index_reg, uint64_t *targets, uint32_t count,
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
    t->count = count;
    t->case_count = case_count;
    t->targets = copy;
    t->case_targets = case_copy;
    return 1;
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
            table_base = (uint64_t)(ci->address + ci->size + (uint64_t)op->mem.disp);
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
    if (entry_size != 4 && entry_size != 8)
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
        uint64_t entry = entry_size == 4 ? (uint64_t)rex_rd32(G.map + foff)
                                        : rex_rd64(G.map + foff);
        if (entry_size == 4 && sign_extend)
            entry = (uint64_t)(int64_t)(int32_t)(uint32_t)entry;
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
    if (!insn->detail || insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_IMM)
        return 0;
    *target = (uint64_t)op->imm;
    return 1;
}

static int insn_rip_mem_target(const cs_insn *insn, uint64_t *target)
{
    if (!insn->detail || insn->detail->x86.op_count == 0)
        return 0;
    const cs_x86_op *op = &insn->detail->x86.operands[0];
    if (op->type != X86_OP_MEM || op->mem.base != X86_REG_RIP)
        return 0;
    *target = (uint64_t)(insn->address + insn->size + (uint64_t)op->mem.disp);
    return 1;
}

static int insn_is_call(const cs_insn *insn)
{
    return insn->id == X86_INS_CALL || cs_insn_group(G.cfg_handle, insn, CS_GRP_CALL);
}

static int insn_is_ret(const cs_insn *insn)
{
    return insn->id == X86_INS_RET || insn->id == X86_INS_RETF
        || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETD
        || insn->id == X86_INS_IRETQ || cs_insn_group(G.cfg_handle, insn, CS_GRP_RET);
}

static int insn_is_unconditional_jmp(const cs_insn *insn)
{
    return insn->id == X86_INS_JMP;
}

static int insn_is_jump(const cs_insn *insn)
{
    return cs_insn_group(G.cfg_handle, insn, CS_GRP_JUMP);
}

static int insn_is_terminal(const cs_insn *insn)
{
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
        const RInsn *ri = &cfg->insns[block->first_insn + ii];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        jt_step(ci, out->regs, out->bound, &out->lastcmp_reg, &out->lastcmp_val);
        if (!resolve || wl == NULL || !ci->detail)
            continue;
        if (!insn_is_unconditional_jmp(ci) || ci->detail->x86.op_count < 1)
            continue;
        const cs_x86_op *op = &ci->detail->x86.operands[0];
        if (op->type == X86_OP_IMM)
            continue;
        int exists = 0;
        for (size_t j = 0; j < cfg->njtables; ++j) {
            if (cfg->jtables[j].site == ri->va) { exists = 1; break; }
        }
        if (exists)
            continue;
        if (cfg_try_jumptable((CFG *)cfg, ci, (RBlock *)block, out->regs,
                              out->bound, out->lastcmp_reg, out->lastcmp_val,
                              wl, start, hard_end)) {
            if (resolved_out) (*resolved_out)++;
            for (size_t j = 0; j < cfg->njtables; ++j) {
                if (cfg->jtables[j].site == ri->va) {
                    ((RBlock *)block)->unresolved_indirect = 0;
                    break;
                }
            }
        }
    }
}

static int cfg_resolve_jumptables(CFG *cfg, WorkList *wl, uint64_t start, uint64_t hard_end)
{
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

static int cfg_parse(uint64_t start, uint64_t end, CFG *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->func_start = start;
    cfg->func_end = end;
    snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "complete");
    if (!is_exec_va(start))
        return 0;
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
    if (!wl_push(&wl, start))
        return 0;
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
        for (size_t pi = 0; pi < cfg->nblocks; ++pi) {
            const RBlock *pb = &cfg->blocks[pi];
            if (!pb->cmp_valid || pb->start == bstart)
                continue;
            for (uint8_t e = 0; e < pb->succ_count; ++e) {
                if (pb->succ_va[e] == bstart && pb->succ_kind[e] != 4) {
                    int pi_reg = pb->cmp_reg;
                    if (reg_bound[pi_reg] == 0 || pb->cmp_bound < reg_bound[pi_reg])
                        reg_bound[pi_reg] = pb->cmp_bound;
                }
            }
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
            RInsn *ri = cfg_add_insn(cfg);
            if (!ri)
                break;
            memset(ri, 0, sizeof *ri);
            ri->va = va;
            ri->file_off = foff;
            ri->size = ci->size;
            memcpy(ri->bytes, G.map + foff, ci->size);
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
            cfg->bytes_decoded += ci->size;
            va += ci->size;
            b->end = va;
            if (va > cfg->computed_end)
                cfg->computed_end = va;

            uint64_t target = 0;
            int has_target = insn_imm_target(ci, &target);
            jt_step(ci, jtregs, reg_bound, &lastcmp_reg, &lastcmp_val);
            if (insn_is_call(ci)) {
                if (has_target) {
                    cfg_add_call(cfg, ri->va, target, 1);
                } else {
                    uint64_t got = 0;
                    const GotRel *gr = NULL;
                    if (insn_rip_mem_target(ci, &got))
                        gr = got_lookup(got);
                    if (gr) {
                        cfg_add_import_call(cfg, ri->va, got, gr->name, gr->name_len, 0);
                    } else {
                        cfg_add_call(cfg, ri->va, 0, 0);
                        cfg->has_indirect_call = 1;
                    }
                }
                continue;
            }
            if (insn_is_ret(ci) || insn_is_terminal(ci)) {
                stop_block = 1;
                break;
            }
            if (insn_is_jump(ci)) {
                if (insn_is_unconditional_jmp(ci)) {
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
                            cfg_add_call(cfg, ri->va, target, 1);
                            if (cfg->ncalls) cfg->calls[cfg->ncalls - 1].tail = 1;
                        }
                    } else if (!cfg_try_jumptable(cfg, ci, b, jtregs, reg_bound,
                                                   lastcmp_reg, lastcmp_val,
                                                   &wl, start, hard_end)) {
                        uint64_t got = 0;
                        const GotRel *gr = NULL;
                        if (insn_rip_mem_target(ci, &got))
                            gr = got_lookup(got);
                        if (gr) {
                            cfg_add_import_call(cfg, ri->va, got, gr->name, gr->name_len, 1);
                        } else {
                            cfg->has_unresolved_jump = 1;
                            b->unresolved_indirect = 1;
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
            cfg->nblocks--;
        }
    }
    if (cfg->stop || !cfg->has_unresolved_jump || jt_rounds >= 8)
        break;
    size_t before_tables = cfg->njtables;
    size_t before_wl = wl.count;
    cfg_resolve_jumptables(cfg, &wl, start, hard_end);
    jt_rounds++;
    if (cfg->njtables == before_tables && wl.count == before_wl)
        break;
    }
    free(wl.items);
    if (cfg->stop == 0) {
        if (cfg->computed_end == 0)
            snprintf(cfg->stop_reason, sizeof cfg->stop_reason, "%s", "empty");
        else if (!end)
            cfg->func_end = cfg->computed_end;
    }
    return cfg->nblocks > 0;
}

