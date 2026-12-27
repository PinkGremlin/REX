/* Compact x86-64 IR, register/stack dataflow and pointer-argument recovery   */

#define IR_MAX_SLOTS 32
#define IR_ARG_MASK ((1u << 5) | (1u << 4) | (1u << 3) | (1u << 2) | (1u << 8) | (1u << 9))

typedef struct {
    uint8_t is_const[16];
    uint64_t cval[16];
    uint32_t origins[16];
    uint8_t nslots;
    int32_t sdisp[IR_MAX_SLOTS];
    uint8_t sis_const[IR_MAX_SLOTS];
    uint64_t scval[IR_MAX_SLOTS];
    uint32_t sorigins[IR_MAX_SLOTS];
} IRState;

typedef struct {
    uint32_t insn_idx;
    uint16_t uses;
    uint16_t defs;
    uint8_t has_const;
    uint64_t cval;
    uint32_t origins;
    uint8_t has_call_target;
    uint8_t indirect_call_target;
    uint64_t call_target;
} IRRow;

typedef struct {
    IRRow *rows;
    size_t nrows;
    uint32_t pointer_args_mask;
    uint32_t iterations;
} IRResult;

static const char *const ir_reg_names[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
};

static inline uint32_t ir_origin_bit(unsigned reg)
{
    int c = reg_canon_idx(reg);
    return c >= 0 ? (1u << c) : 0u;
}

static void ir_state_merge(IRState *dst, const IRState *src, int *changed)
{
    for (int i = 0; i < 16; ++i) {
        uint8_t dc = dst->is_const[i] && src->is_const[i]
            && dst->cval[i] == src->cval[i];
        uint64_t dv = dc ? dst->cval[i] : 0;
        uint32_t dorig = dst->origins[i] | src->origins[i];
        if (dst->is_const[i] != dc || dst->cval[i] != dv
            || dst->origins[i] != dorig) {
            dst->is_const[i] = dc;
            dst->cval[i] = dv;
            dst->origins[i] = dorig;
            *changed = 1;
        }
    }
    /* Stack slots are merged by rbp displacement (may-origin, must-const). */
    for (int i = 0; i < dst->nslots; ++i) {
        int found = -1;
        for (int j = 0; j < src->nslots; ++j)
            if (src->sdisp[j] == dst->sdisp[i]) { found = j; break; }
        if (found < 0) {
            if (dst->sis_const[i]) {
                dst->sis_const[i] = 0;
                dst->scval[i] = 0;
                *changed = 1;
            }
            continue;
        }
        uint8_t dc = dst->sis_const[i] && src->sis_const[found]
            && dst->scval[i] == src->scval[found];
        uint64_t dv = dc ? dst->scval[i] : 0;
        uint32_t dorig = dst->sorigins[i] | src->sorigins[found];
        if (dst->sis_const[i] != dc || dst->scval[i] != dv
            || dst->sorigins[i] != dorig) {
            dst->sis_const[i] = dc;
            dst->scval[i] = dv;
            dst->sorigins[i] = dorig;
            *changed = 1;
        }
    }
    for (int j = 0; j < src->nslots; ++j) {
        int found = -1;
        for (int i = 0; i < dst->nslots; ++i)
            if (dst->sdisp[i] == src->sdisp[j]) { found = i; break; }
        if (found >= 0)
            continue;
        if (dst->nslots < IR_MAX_SLOTS) {
            int i = dst->nslots++;
            dst->sdisp[i] = src->sdisp[j];
            dst->sis_const[i] = 0;
            dst->scval[i] = 0;
            dst->sorigins[i] = src->sorigins[j];
            *changed = 1;
        }
    }
}

static int ir_slot_find(const IRState *s, int32_t disp)
{
    for (int i = 0; i < s->nslots; ++i)
        if (s->sdisp[i] == disp)
            return i;
    return -1;
}

static int ir_slot_get(IRState *s, int32_t disp)
{
    if (s->nslots >= IR_MAX_SLOTS)
        return -1;
    return s->nslots++;
}

static uint32_t ir_mem_origins(const IRState *s, const cs_x86_op *op, int canon)
{
    uint32_t o = 0;
    if (op->mem.base != X86_REG_INVALID && op->mem.base != X86_REG_RIP) {
        int bi = reg_canon_idx(op->mem.base);
        if (bi >= 0 && bi < 16) o |= s->origins[bi];
    }
    if (op->mem.index != X86_REG_INVALID) {
        int ii = reg_canon_idx(op->mem.index);
        if (ii >= 0 && ii < 16) o |= s->origins[ii];
    }
    (void)canon;
    return o;
}

static uint16_t ir_operand_reg_mask(const cs_insn *ci, uint16_t *uses_out,
                                    uint16_t *defs_out)
{
    uint16_t uses = 0, defs = 0;
    if (!ci->detail)
        return 0;
    const cs_x86 *x = &ci->detail->x86;
    for (uint8_t i = 0; i < ci->detail->regs_read_count; ++i) {
        int c = reg_canon_idx(ci->detail->regs_read[i]);
        if (c >= 0) uses = (uint16_t)(uses | (1u << c));
    }
    for (uint8_t i = 0; i < ci->detail->regs_write_count; ++i) {
        int c = reg_canon_idx(ci->detail->regs_write[i]);
        if (c >= 0) defs = (uint16_t)(defs | (1u << c));
    }
    int writes_first = 0;
    switch (ci->id) {
    case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_MOVZX:
    case X86_INS_MOVSX: case X86_INS_MOVSXD: case X86_INS_LEA:
    case X86_INS_POP: case X86_INS_SETNE: case X86_INS_SETE:
    case X86_INS_CVTSI2SD: case X86_INS_CVTSS2SD:
        writes_first = 1;
        break;
    default:
        break;
    }
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type == X86_OP_REG) {
            int c = reg_canon_idx(op->reg);
            if (c < 0) continue;
            if (i == 0 && writes_first) defs = (uint16_t)(defs | (1u << c));
            else uses = (uint16_t)(uses | (1u << c));
        } else if (op->type == X86_OP_MEM) {
            if (op->mem.base != X86_REG_INVALID) {
                int c = reg_canon_idx(op->mem.base);
                if (c >= 0) uses = (uint16_t)(uses | (1u << c));
            }
            if (op->mem.index != X86_REG_INVALID) {
                int c = reg_canon_idx(op->mem.index);
                if (c >= 0) uses = (uint16_t)(uses | (1u << c));
            }
        }
    }
    if (uses_out) *uses_out = uses;
    if (defs_out) *defs_out = defs;
    return (uint16_t)(uses | defs);
}

static void ir_clear_reg(IRState *s, int c)
{
    if (c < 0 || c >= 16) return;
    s->is_const[c] = 0;
    s->cval[c] = 0;
    s->origins[c] = 0;
}

static void ir_clear_defs(IRState *s, uint16_t defs)
{
    for (int c = 0; c < 16; ++c)
        if (defs & (1u << c))
            ir_clear_reg(s, c);
}

static int ir_read_const_mem(uint64_t va, uint8_t size, uint64_t *out)
{
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 1)
        return 0;
    if (size == 8 && avail >= 8) { *out = rex_rd64(G.map + off); return 1; }
    if (size == 4 && avail >= 4) { *out = rex_rd32(G.map + off); return 1; }
    if (size == 2 && avail >= 2) { *out = rex_rd16(G.map + off); return 1; }
    if (size == 1) { *out = G.map[off]; return 1; }
    return 0;
}

static void ir_transfer(const CFG *cfg, const RInsn *ri, const cs_insn *ci,
                        IRState *s, IRRow *row, uint32_t *ptr_args)
{
    row->insn_idx = (uint32_t)(ri - cfg->insns);
    uint16_t uses = 0, defs = 0;
    ir_operand_reg_mask(ci, &uses, &defs);
    row->uses = uses;
    row->defs = defs;
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    int is_lea = ci->id == X86_INS_LEA;
    int is_call = ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_CALL);
    int is_jmp = insn_has_group(ci, CS_GRP_JUMP);
    /* Dereferencing memory based on an argument-origin value identifies a
       pointer parameter (may-analysis through copies/stack spills). */
    if (!is_lea) {
        for (uint8_t i = 0; i < x->op_count; ++i) {
            if (x->operands[i].type == X86_OP_MEM) {
                uint32_t o = ir_mem_origins(s, &x->operands[i], 0);
                *ptr_args |= (o & IR_ARG_MASK);
            }
        }
    }
    int op0_reg = x->op_count >= 1 && x->operands[0].type == X86_OP_REG
        ? reg_canon_idx(x->operands[0].reg) : -1;
    int op1_type = x->op_count >= 2 ? x->operands[1].type : X86_OP_INVALID;
    if (is_lea && op0_reg >= 0 && op1_type == X86_OP_MEM) {
        const cs_x86_op *m = &x->operands[1];
        uint32_t o = ir_mem_origins(s, m, 1);
        uint8_t cconst = 0;
        uint64_t cval = 0;
        if (m->mem.base == X86_REG_RIP) {
            cconst = 1;
            cval = (uint64_t)(ci->address + ci->size + (uint64_t)m->mem.disp);
        } else if (m->mem.base == X86_REG_INVALID && m->mem.index == X86_REG_INVALID) {
            cconst = 1;
            cval = (uint64_t)m->mem.disp;
        } else if (m->mem.base != X86_REG_RIP && m->mem.base != X86_REG_INVALID
                   && m->mem.index == X86_REG_INVALID) {
            int bi = reg_canon_idx(m->mem.base);
            if (bi >= 0 && s->is_const[bi]) {
                cconst = 1;
                cval = s->cval[bi] + (uint64_t)m->mem.disp;
            }
        }
        s->is_const[op0_reg] = cconst;
        s->cval[op0_reg] = cval;
        s->origins[op0_reg] = o;
        return;
    }
    if (is_call) {
        if (op0_reg >= 0 && s->is_const[op0_reg]) {
            row->has_call_target = 1;
            row->indirect_call_target = 1;
            row->call_target = s->cval[op0_reg];
        } else if (x->op_count >= 1 && x->operands[0].type == X86_OP_IMM) {
            row->has_call_target = 1;
            row->call_target = (uint64_t)x->operands[0].imm;
        }
        for (int c = 0; c < 16; ++c)
            if (!(c == 1 || c == 6 || c == 7 || c >= 12))
                ir_clear_reg(s, c);
        return;
    }
    if (is_jmp) {
        if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG && op0_reg >= 0
            && s->is_const[op0_reg]) {
            row->has_call_target = 1;
            row->call_target = s->cval[op0_reg];
        }
        return;
    }
    int is_mov = ci->id == X86_INS_MOV || ci->id == X86_INS_MOVABS
        || ci->id == X86_INS_MOVZX || ci->id == X86_INS_MOVSX
        || ci->id == X86_INS_MOVSXD;
    if (is_mov && op0_reg >= 0) {
        if (op1_type == X86_OP_IMM) {
            s->is_const[op0_reg] = 1;
            s->cval[op0_reg] = (uint64_t)x->operands[1].imm;
            s->origins[op0_reg] = 0;
        } else if (op1_type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0) {
                s->is_const[op0_reg] = s->is_const[si];
                s->cval[op0_reg] = s->cval[si];
                s->origins[op0_reg] = s->origins[si];
            } else {
                ir_clear_reg(s, op0_reg);
            }
        } else if (op1_type == X86_OP_MEM) {
            const cs_x86_op *m = &x->operands[1];
            uint32_t o = ir_mem_origins(s, m, 0);
            uint8_t cconst = 0;
            uint64_t cval = 0;
            if (m->mem.base != X86_REG_INVALID || m->mem.index != X86_REG_INVALID) {
                int bi = m->mem.base != X86_REG_RIP ? reg_canon_idx(m->mem.base) : -1;
                int ii = reg_canon_idx(m->mem.index);
                if (ii < 0 && m->mem.base == X86_REG_INVALID) {
                    cconst = 1;
                    cval = (uint64_t)m->mem.disp;
                } else if (bi >= 0 && m->mem.index == X86_REG_INVALID
                           && s->is_const[bi]) {
                    cconst = 1;
                    cval = s->cval[bi] + (uint64_t)m->mem.disp;
                } else if (m->mem.base == X86_REG_RBP && m->mem.index == X86_REG_INVALID) {
                    int sl = ir_slot_find(s, (int32_t)m->mem.disp);
                    if (sl >= 0) {
                        cconst = s->sis_const[sl];
                        cval = s->scval[sl];
                        o |= s->sorigins[sl];
                    }
                }
                if (!cconst && m->mem.index == X86_REG_INVALID) {
                    uint64_t addr = 0;
                    int have_addr = 0;
                    if (m->mem.base == X86_REG_RIP) {
                        addr = (uint64_t)(ci->address + ci->size + (uint64_t)m->mem.disp);
                        have_addr = 1;
                    } else if (bi >= 0 && s->is_const[bi]) {
                        addr = s->cval[bi] + (uint64_t)m->mem.disp;
                        have_addr = 1;
                    }
                    uint64_t loaded = 0;
                    if (have_addr && ir_read_const_mem(addr, (uint8_t)m->size, &loaded)) {
                        cconst = 1;
                        cval = loaded;
                    }
                }
            }
            s->is_const[op0_reg] = cconst;
            s->cval[op0_reg] = cval;
            s->origins[op0_reg] = o;
        }
        return;
    }
    if (is_mov && x->op_count >= 1 && x->operands[0].type == X86_OP_MEM) {
        const cs_x86_op *m = &x->operands[0];
        uint32_t o = ir_mem_origins(s, m, 0);
        *ptr_args |= (o & IR_ARG_MASK);
        if (m->mem.base == X86_REG_RBP && m->mem.index == X86_REG_INVALID
            && op1_type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0) {
                int sl = ir_slot_find(s, (int32_t)m->mem.disp);
                if (sl < 0) sl = ir_slot_get(s, (int32_t)m->mem.disp);
                if (sl >= 0) {
                    s->sdisp[sl] = (int32_t)m->mem.disp;
                    s->sis_const[sl] = s->is_const[si];
                    s->scval[sl] = s->cval[si];
                    s->sorigins[sl] = s->origins[si];
                }
            }
        } else if (m->mem.base == X86_REG_RBP && m->mem.index == X86_REG_INVALID
                   && op1_type == X86_OP_IMM) {
            int sl = ir_slot_find(s, (int32_t)m->mem.disp);
            if (sl < 0) sl = ir_slot_get(s, (int32_t)m->mem.disp);
            if (sl >= 0) {
                s->sdisp[sl] = (int32_t)m->mem.disp;
                s->sis_const[sl] = 1;
                s->scval[sl] = (uint64_t)x->operands[1].imm;
                s->sorigins[sl] = 0;
            }
        }
        return;
    }
    if (ci->id == X86_INS_XOR && op0_reg >= 0 && op1_type == X86_OP_REG
        && reg_canon_idx(x->operands[1].reg) == op0_reg) {
        s->is_const[op0_reg] = 1;
        s->cval[op0_reg] = 0;
        s->origins[op0_reg] = 0;
        return;
    }
    if ((ci->id == X86_INS_ADD || ci->id == X86_INS_SUB
         || ci->id == X86_INS_AND || ci->id == X86_INS_OR)
        && op0_reg >= 0) {
        uint8_t cconst = 0;
        uint64_t cval = 0;
        uint32_t o = s->origins[op0_reg];
        if (op1_type == X86_OP_IMM) {
            if (s->is_const[op0_reg]) {
                cconst = 1;
                uint64_t imm = (uint64_t)x->operands[1].imm;
                if (ci->id == X86_INS_ADD) cval = s->cval[op0_reg] + imm;
                else if (ci->id == X86_INS_SUB) cval = s->cval[op0_reg] - imm;
                else if (ci->id == X86_INS_AND) cval = s->cval[op0_reg] & imm;
                else cval = s->cval[op0_reg] | imm;
            }
        } else if (op1_type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0) {
                o |= s->origins[si];
                if (s->is_const[op0_reg] && s->is_const[si]) {
                    cconst = 1;
                    uint64_t rhs = s->cval[si];
                    if (ci->id == X86_INS_ADD) cval = s->cval[op0_reg] + rhs;
                    else if (ci->id == X86_INS_SUB) cval = s->cval[op0_reg] - rhs;
                    else if (ci->id == X86_INS_AND) cval = s->cval[op0_reg] & rhs;
                    else cval = s->cval[op0_reg] | rhs;
                }
            }
        }
        s->is_const[op0_reg] = cconst;
        s->cval[op0_reg] = cval;
        s->origins[op0_reg] = o;
        return;
    }
    ir_clear_defs(s, defs);
}

static const CFG *g_ir_sort_cfg;

static int ir_row_cmp(const void *a, const void *b)
{
    const IRRow *ra = a, *rb = b;
    uint64_t va = g_ir_sort_cfg->insns[ra->insn_idx].va;
    uint64_t vb = g_ir_sort_cfg->insns[rb->insn_idx].va;
    return va < vb ? -1 : va > vb ? 1 : 0;
}

int ir_analyze_cfg(const CFG *cfg, uint64_t func_addr, IRResult *res)
{
    memset(res, 0, sizeof *res);
    if (!cfg || cfg->nblocks == 0 || !cfg->ninsns)
        return AN_OK;
    size_t nb = cfg->nblocks;
    IRState *ins = calloc(nb, sizeof *ins);
    uint8_t *have = calloc(nb, 1);
    uint8_t *in_queue = calloc(nb, 1);
    int *queue = malloc((nb * 8 + 16) * sizeof *queue);
    IRRow *rows = calloc(cfg->ninsns, sizeof *rows);
    if (!ins || !have || !in_queue || !queue || !rows) {
        free(ins); free(have); free(in_queue); free(queue); free(rows);
        return AN_ERR_OOM;
    }
    static const int entry_args[6] = { 5, 4, 3, 2, 8, 9 };
    int bi0 = 0;
    for (size_t i = 0; i < nb; ++i)
        if (cfg->blocks[i].start == func_addr) { bi0 = (int)i; break; }
    for (int a = 0; a < 6; ++a)
        ins[bi0].origins[entry_args[a]] = 1u << entry_args[a];
    have[bi0] = 1;
    size_t qh = 0, qt = 0, qcap = nb * 8 + 16;
    queue[qt++] = bi0;
    in_queue[bi0] = 1;
    uint32_t ptr_args = 0;
    while (qh < qt) {
        int bi = queue[qh++];
        in_queue[bi] = 0;
        IRState st = ins[bi];
        const RBlock *blk = &cfg->blocks[bi];
        for (uint32_t k = 0; k < blk->insn_count; ++k) {
            size_t ii = blk->first_insn + k;
            const RInsn *ri = &cfg->insns[ii];
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
                continue;
            const cs_insn *ci = G.cfg_insn;
            ir_transfer(cfg, ri, ci, &st, &rows[ii], &ptr_args);
            if (ci->detail && ci->detail->x86.op_count >= 1
                && ci->detail->x86.operands[0].type == X86_OP_REG) {
                int rr = reg_canon_idx(ci->detail->x86.operands[0].reg);
                if (rr >= 0) {
                    if (st.is_const[rr]) {
                        rows[ii].has_const = 1;
                        rows[ii].cval = st.cval[rr];
                    }
                    rows[ii].origins = st.origins[rr];
                }
            }
        }
        for (uint8_t e = 0; e < blk->succ_count; ++e) {
            uint64_t sv = blk->succ_va[e];
            if (!sv) continue;
            int si = cfg_block_index(cfg, sv);
            if (si < 0) continue;
            int changed = 0;
            if (!have[si]) {
                ins[si] = st;
                have[si] = 1;
                changed = 1;
            } else {
                ir_state_merge(&ins[si], &st, &changed);
            }
            if (changed && !in_queue[si] && qt < qcap) {
                queue[qt++] = si;
                in_queue[si] = 1;
            }
        }
        if (qh > 0 && qh == qt && qt + nb > qcap) {
            /* Rotate queue if it grew to its cap. */
            qh = 0; qt = 0;
            for (size_t i = 0; i < nb; ++i)
                if (in_queue[i]) queue[qt++] = (int)i;
            qh = 0;
        }
    }
    res->rows = rows;
    res->nrows = cfg->ninsns;
    res->pointer_args_mask = ptr_args;
    g_ir_sort_cfg = cfg;
    if (res->nrows > 1)
        qsort(res->rows, res->nrows, sizeof *res->rows, ir_row_cmp);
    free(ins);
    free(have);
    free(in_queue);
    free(queue);
    return AN_OK;
}

void ir_result_free(IRResult *res)
{
    free(res->rows);
    memset(res, 0, sizeof *res);
}

static void ir_emit_mask(Buf *out, uint16_t mask)
{
    static const int order[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    buf_ch(out, '[');
    int f = 1;
    for (int k = 0; k < 16; ++k) {
        int r = order[k];
        if (!(mask & (1u << r))) continue;
        if (!f) buf_ch(out, ',');
        f = 0;
        buf_json_cstr(out, ir_reg_names[r], strlen(ir_reg_names[r]));
    }
    buf_ch(out, ']');
}

static int emit_ir_query(Buf *out, uint64_t va, uint64_t limit)
{
    if (limit == 0 || limit > 4096)
        limit = 512;
    RexFunc f;
    if (!fast_resolve_func(va, &f, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(f.addr, f.end, &cfg))
        return AN_ERR_NOT_FOUND;
    IRResult ir;
    int rc = ir_analyze_cfg(&cfg, f.addr, &ir);
    if (rc != AN_OK) {
        cfg_free(&cfg);
        return rc;
    }
    buf_lit(out, "{\"schema_version\":1,\"addr\":");
    buf_hex_str(out, f.addr);
    buf_lit(out, ",\"end\":");
    buf_hex_str(out, f.end > f.addr ? f.end : cfg.computed_end);
    buf_lit(out, ",\"name\":");
    emit_func_name(out, &f);
    buf_lit(out, ",\"blocks\":");
    buf_dec(out, cfg.nblocks);
    buf_lit(out, ",\"instructions\":");
    buf_dec(out, cfg.ninsns);
    buf_lit(out, ",\"pointer_args\":[");
    static const int argv[6] = { 5, 4, 3, 2, 8, 9 };
    int af = 1;
    for (int a = 0; a < 6; ++a) {
        int r = argv[a];
        if (!(ir.pointer_args_mask & (1u << r))) continue;
        if (!af) buf_ch(out, ',');
        af = 0;
        buf_json_cstr(out, ir_reg_names[r], strlen(ir_reg_names[r]));
    }
    buf_lit(out, "],\"items\":[");
    size_t emitted = 0;
    for (size_t i = 0; i < ir.nrows && emitted < limit; ++i) {
        const IRRow *row = &ir.rows[i];
        const RInsn *ri = &cfg.insns[row->insn_idx];
        if (emitted) buf_ch(out, ',');
        buf_ch(out, '{');
        int rf = 1;
        buf_hex_field(out, "va", ri->va, &rf);
        buf_key(out, "mnemonic", &rf);
        buf_json_str(out, (const uint8_t *)ri->mnemonic, strnlen(ri->mnemonic, sizeof ri->mnemonic));
        buf_key(out, "operands", &rf);
        buf_json_str(out, (const uint8_t *)ri->operands, strnlen(ri->operands, sizeof ri->operands));
        buf_key(out, "uses", &rf);
        ir_emit_mask(out, row->uses);
        buf_lit(out, ",\"defs\":");
        ir_emit_mask(out, row->defs);
        if (row->has_const)
            buf_hex_field(out, "const", row->cval, &rf);
        if (row->origins) {
            buf_key(out, "origins", &rf);
            ir_emit_mask(out, (uint16_t)row->origins);
        }
        if (row->has_call_target)
            buf_hex_field(out, "call_target", row->call_target, &rf);
        buf_ch(out, '}');
        emitted++;
    }
    buf_lit(out, "],\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, ir.nrows > limit ? "line_limit" : "complete");
    buf_ch(out, '"');
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, ir.nrows > limit ? "true" : "false");
    buf_ch(out, '}');
    ir_result_free(&ir);
    cfg_free(&cfg);
    return AN_OK;
}
