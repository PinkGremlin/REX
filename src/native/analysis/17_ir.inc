/* Compact x86-64 IR, SSA-ish dataflow, types and pointer-argument recovery */

#define IR_MAX_SLOTS 32
static inline uint32_t ir_arg_mask(void)
{
    if (G.image_format == IMAGE_FMT_PE)
        return (1u << 2) | (1u << 3) | (1u << 8) | (1u << 9);
    return (1u << 5) | (1u << 4) | (1u << 3) | (1u << 2) | (1u << 8) | (1u << 9);
}
#define IR_MAX_DEF_USE 16384u

typedef struct {
    uint8_t is_const[16];
    uint64_t cval[16];
    uint32_t origins[16];
    uint8_t width[16];   /* bits: 8/16/32/64, 0 unknown */
    uint8_t ext[16];     /* 0 none, 1 sign-extended, 2 zero-extended */
    uint32_t ssa[16];    /* reaching definition id, 0 unknown/joined */
    int8_t vdepth[16];   /* -1 unknown, 0 object/arg ptr, 1 vptr, 2 method */
    int16_t vslot[16];
    uint8_t nslots;
    int32_t sdisp[IR_MAX_SLOTS];
    uint8_t sis_const[IR_MAX_SLOTS];
    uint64_t scval[IR_MAX_SLOTS];
    uint32_t sorigins[IR_MAX_SLOTS];
    uint8_t sswidth[IR_MAX_SLOTS];
    int8_t sdepth[IR_MAX_SLOTS];
    int16_t sslot[IR_MAX_SLOTS];
} IRState;

enum {
    IR_T_UNKNOWN = 0, IR_T_VOID, IR_T_I8, IR_T_I16, IR_T_I32, IR_T_I64,
    IR_T_U8, IR_T_U16, IR_T_U32, IR_T_U64, IR_T_PTR, IR_T_F32, IR_T_F64,
    IR_T_BOOL,
};

enum {
    IR_SEM_OTHER = 0, IR_SEM_MOVE, IR_SEM_ALU, IR_SEM_COMPARE, IR_SEM_LOAD,
    IR_SEM_STORE, IR_SEM_CALL, IR_SEM_BRANCH, IR_SEM_RETURN, IR_SEM_STACK,
    IR_SEM_VECTOR, IR_SEM_STRING, IR_SEM_SYSTEM, IR_SEM_UNSUPPORTED,
};

enum {
    IR_LIFT_UNSUPPORTED = 0, IR_LIFT_PARTIAL = 1, IR_LIFT_FULL = 2,
};

typedef struct {
    const char *kind;
    uint64_t va;
    char detail[96];
} IRVerificationFailure;

typedef struct IRResult IRResult;
static void ir_passes_run(const CFG *cfg, uint64_t func_addr, IRResult *res);
static void irp_emit_metrics(Buf *out, const CFG *cfg, const IRResult *res, int *first);

typedef struct {
    uint32_t insn_idx;
    uint16_t uses;
    uint16_t defs;
    uint8_t flags_use;
    uint8_t flags_def;
    uint8_t has_const;
    uint64_t cval;
    uint32_t origins;
    uint8_t has_call_target;
    uint8_t indirect_call_target;
    uint64_t call_target;
    uint8_t ssa_def_reg;
    uint32_t ssa_def;
    uint8_t width;
    uint8_t ext;
    uint8_t alias_kind;  /* 0 none, 1 stack, 2 global, 3 escaped unknown */
    int64_t alias_val;
    uint32_t live_out;
    uint8_t is_ret;
    uint8_t ret_width;
    uint8_t ret_ext;
    uint8_t call_confidence;
    uint8_t call_vtable_candidate;
    uint32_t call_origin;
    int32_t call_slot;
    uint64_t call_vtable;
    /* Semantic lift / analysis pass state. */
    uint8_t lift_status;
    uint16_t lift_confidence;
    const char *lift_reason;
    const char *assumption;
    uint8_t semantic;
    uint8_t mem_access;     /* 0 none, 1 read, 2 write, 3 read/write */
    uint8_t mem_class;      /* 0 none, 1 local, 2 global, 3 heap, 4 aliased */
    uint8_t segment_access; /* FS/GS relative */
    uint8_t type;
    uint8_t address_taken;
    uint8_t side_effect;    /* 0 pure, 1 memory write, 2 call/system/trap */
    uint8_t dead_def;
    uint8_t unreachable;
    uint8_t uninit_read;
    uint8_t const_folded;
    uint8_t value_number_dup;
    uint8_t call_target_kind; /* 0 unresolved, 1 direct, 2 import, 3 ptr, 4 vtable */
    uint8_t call_arity;
    uint16_t call_arity_confidence;
    const uint8_t *call_import_name;
    size_t call_import_name_len;
    const uint8_t *call_import_library;
    size_t call_import_library_len;
    uint16_t node_confidence;  /* permille 0..1000 */
    uint8_t is_branch;
    uint32_t value_number;
    uint32_t expr_key;
    uint32_t mem_in;
    uint32_t mem_out;
    uint64_t branch_target;
} IRRow;

typedef struct {
    uint64_t use_va;
    uint64_t def_va;
    uint8_t reg;
} IRDefUse;

typedef struct {
    int32_t disp;
    uint8_t width;
    uint8_t type;
    uint8_t address_taken;
    uint8_t initialized;
} IRSlotInfo;

struct IRResult {
    IRRow *rows;
    size_t nrows;
    uint32_t pointer_args_mask;
    uint32_t iterations;
    IRDefUse *def_use;
    size_t ndef_use, capdef_use;
    IRSlotInfo stack_slots[IR_MAX_SLOTS];
    uint8_t nstack_slots;
    int32_t field_offsets[16];
    uint8_t nfield_offsets;
    uint8_t return_width;
    uint8_t return_ext;
    int def_use_truncated;
    /* Pass/verification metrics. */
    uint64_t lifted_rows, partial_lift_rows, unsupported_rows;
    uint64_t blocks_total, blocks_reachable, blocks_unreachable;
    uint64_t calls_total, calls_resolved, calls_devirtualized, calls_arity_known;
    uint64_t calls_unresolved, calls_unknown_arity;
    uint64_t dead_defs, const_folds;
    uint64_t vn_total, vn_unique, vn_redundant;
    uint64_t typed_rows, uninit_reads, unreachable_rows;
    IRVerificationFailure *verify;
    size_t nverify, capverify;
    int verify_truncated;
};

static const char *const ir_reg_names[16] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
};

static inline uint32_t ir_origin_bit(unsigned reg)
{
    int c = reg_canon_idx(reg);
    return c >= 0 ? (1u << c) : 0u;
}

static inline uint32_t ir_ssa_id(uint32_t insn_idx, int reg)
{
    return (insn_idx + 1u) * 16u + (uint32_t)reg + 1u;
}

static int ir_ssa_decode(uint32_t id, uint32_t *insn_idx, int *reg)
{
    if (id == 0)
        return 0;
    uint32_t v = id - 1u;
    uint32_t base = v / 16u;
    if (base == 0)
        return 0;
    if (insn_idx) *insn_idx = base - 1u;
    if (reg) *reg = (int)(v % 16u);
    return 1;
}

static uint8_t ir_width_bits(uint8_t size)
{
    if (size == 1) return 8;
    if (size == 2) return 16;
    if (size == 4) return 32;
    if (size == 8) return 64;
    return 0;
}

static void ir_state_merge(IRState *dst, const IRState *src, int *changed)
{
    for (int i = 0; i < 16; ++i) {
        uint8_t dc = dst->is_const[i] && src->is_const[i]
            && dst->cval[i] == src->cval[i];
        uint64_t dv = dc ? dst->cval[i] : 0;
        uint32_t dorig = dst->origins[i] | src->origins[i];
        uint8_t dw = dst->width[i] == src->width[i] ? dst->width[i] : 0;
        uint8_t de = dst->ext[i] == src->ext[i] ? dst->ext[i] : 0;
        uint32_t dssa = dst->ssa[i] == src->ssa[i] ? dst->ssa[i] : 0;
        int8_t ddep = dst->vdepth[i] == src->vdepth[i] ? dst->vdepth[i] : -1;
        int16_t dslot = (dst->vdepth[i] == src->vdepth[i]
                         && dst->vslot[i] == src->vslot[i]) ? dst->vslot[i] : 0;
        if (dst->is_const[i] != dc || dst->cval[i] != dv
            || dst->origins[i] != dorig || dst->width[i] != dw
            || dst->ext[i] != de || dst->ssa[i] != dssa
            || dst->vdepth[i] != ddep || dst->vslot[i] != dslot) {
            dst->is_const[i] = dc;
            dst->cval[i] = dv;
            dst->origins[i] = dorig;
            dst->width[i] = dw;
            dst->ext[i] = de;
            dst->ssa[i] = dssa;
            dst->vdepth[i] = ddep;
            dst->vslot[i] = dslot;
            *changed = 1;
        }
    }
    /* Stack slots are merged by rbp displacement (may-origin, must-const). */
    for (int i = 0; i < dst->nslots; ++i) {
        int found = -1;
        for (int j = 0; j < src->nslots; ++j)
            if (src->sdisp[j] == dst->sdisp[i]) { found = j; break; }
        if (found < 0) {
            if (dst->sis_const[i] || dst->sswidth[i]) {
                dst->sis_const[i] = 0;
                dst->scval[i] = 0;
                dst->sswidth[i] = 0;
                *changed = 1;
            }
            continue;
        }
        uint8_t dc = dst->sis_const[i] && src->sis_const[found]
            && dst->scval[i] == src->scval[found];
        uint64_t dv = dc ? dst->scval[i] : 0;
        uint32_t dorig = dst->sorigins[i] | src->sorigins[found];
        uint8_t dw = dst->sswidth[i] == src->sswidth[found]
            ? dst->sswidth[i] : 0;
        int8_t ddep = dst->sdepth[i] == src->sdepth[found]
            ? dst->sdepth[i] : -1;
        int16_t dslot = (dst->sdepth[i] == src->sdepth[found]
                         && dst->sslot[i] == src->sslot[found])
            ? dst->sslot[i] : 0;
        if (dst->sis_const[i] != dc || dst->scval[i] != dv
            || dst->sorigins[i] != dorig || dst->sswidth[i] != dw
            || dst->sdepth[i] != ddep || dst->sslot[i] != dslot) {
            dst->sis_const[i] = dc;
            dst->scval[i] = dv;
            dst->sorigins[i] = dorig;
            dst->sswidth[i] = dw;
            dst->sdepth[i] = ddep;
            dst->sslot[i] = dslot;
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
            dst->sswidth[i] = 0;
            dst->sdepth[i] = -1;
            dst->sslot[i] = 0;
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
    int i = s->nslots++;
    s->sdisp[i] = disp;
    s->sis_const[i] = 0;
    s->scval[i] = 0;
    s->sorigins[i] = 0;
    s->sswidth[i] = 0;
    s->sdepth[i] = -1;
    s->sslot[i] = 0;
    return i;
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

static void ir_flags_info(const cs_insn *ci, uint8_t *uses, uint8_t *defs)
{
    uint8_t fu = 0, fd = 0;
    if (ci && ci->detail) {
        for (uint8_t i = 0; i < ci->detail->regs_read_count; ++i)
            if (ci->detail->regs_read[i] == X86_REG_EFLAGS)
                fu = 1;
        for (uint8_t i = 0; i < ci->detail->regs_write_count; ++i)
            if (ci->detail->regs_write[i] == X86_REG_EFLAGS)
                fd = 1;
        if (!fu) {
            const char *mn = ci->mnemonic;
            if ((mn[0] == 'j' && strcmp(mn, "jmp") != 0)
                || !strncmp(mn, "cmov", 4) || !strncmp(mn, "set", 3)
                || !strcmp(mn, "adc") || !strcmp(mn, "sbb")
                || !strcmp(mn, "rcl") || !strcmp(mn, "rcr"))
                fu = 1;
        }
        if (!fd && ci->detail->x86.op_count > 0) {
            const char *mn = ci->mnemonic;
            if (!strcmp(mn, "cmp") || !strcmp(mn, "test")
                || !strcmp(mn, "add") || !strcmp(mn, "sub")
                || !strcmp(mn, "and") || !strcmp(mn, "or")
                || !strcmp(mn, "xor") || !strcmp(mn, "adc")
                || !strcmp(mn, "sbb") || !strcmp(mn, "inc")
                || !strcmp(mn, "dec") || !strcmp(mn, "neg")
                || !strcmp(mn, "shl") || !strcmp(mn, "shr")
                || !strcmp(mn, "sar") || !strcmp(mn, "rol")
                || !strcmp(mn, "ror") || !strcmp(mn, "imul")
                || !strcmp(mn, "mul") || !strcmp(mn, "div")
                || !strcmp(mn, "idiv") || !strcmp(mn, "bt")
                || !strcmp(mn, "bts") || !strcmp(mn, "btr")
                || !strcmp(mn, "btc") || !strcmp(mn, "comiss")
                || !strcmp(mn, "ucomiss"))
                fd = 1;
        }
    }
    if (uses) *uses = fu;
    if (defs) *defs = fd;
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
    s->width[c] = 0;
    s->ext[c] = 0;
    s->ssa[c] = 0;
    s->vdepth[c] = -1;
    s->vslot[c] = 0;
}

static void ir_clear_defs(IRState *s, uint16_t defs)
{
    for (int c = 0; c < 16; ++c)
        if (defs & (1u << c))
            ir_clear_reg(s, c);
}

static void ir_row_set_def(IRState *s, IRRow *row, int c, uint8_t width,
                           uint8_t ext, uint8_t flags)
{
    if (c < 0 || c >= 16)
        return;
    uint32_t id = ir_ssa_id(row->insn_idx, c);
    s->ssa[c] = id;
    s->width[c] = width;
    s->ext[c] = ext;
    row->defs = (uint16_t)(row->defs | (1u << c));
    row->ssa_def = id;
    row->ssa_def_reg = (uint8_t)c;
    row->width = width;
    row->ext = ext;
    (void)flags;
}

static int ir_read_const_mem(uint64_t va, uint8_t size, uint64_t *out)
{
    uint64_t off = 0, avail = 0;
    if (!va_to_file(va, &off, &avail) || avail < 1)
        return 0;
    if (size == 8 && avail >= 8) {
        uint64_t raw = rex_rd64(G.map + off);
        if (raw != 0) {
            *out = raw;
            return 1;
        }
        if (analysis_resolve_data_pointer(va, out))
            return 1;
        *out = raw;
        return 1;
    }
    if (size == 4 && avail >= 4) { *out = rex_rd32(G.map + off); return 1; }
    if (size == 2 && avail >= 2) { *out = rex_rd16(G.map + off); return 1; }
    if (size == 1) { *out = G.map[off]; return 1; }
    return 0;
}

static void ir_classify_mem(const CFG *cfg, const RInsn *ri,
                            const cs_insn *ci, const IRState *s,
                            IRRow *row)
{
    if (!ci->detail || row->alias_kind)
        return;
    const cs_x86 *x = &ci->detail->x86;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        if (op->type != X86_OP_MEM)
            continue;
        if (op->mem.base == X86_REG_RBP || op->mem.base == X86_REG_RSP) {
            if (op->mem.index == X86_REG_INVALID) {
                row->alias_kind = 1;
                row->alias_val = op->mem.disp;
                return;
            }
        } else if (op->mem.base == X86_REG_RIP) {
            row->alias_kind = 2;
            row->alias_val = (uint64_t)(ci->address + ci->size
                                        + (uint64_t)op->mem.disp);
            return;
        } else if (op->mem.base == X86_REG_INVALID
                   && op->mem.index == X86_REG_INVALID) {
            row->alias_kind = 2;
            row->alias_val = op->mem.disp;
            return;
        } else {
            int bi = reg_canon_idx(op->mem.base);
            if (bi >= 0 && s->is_const[bi]) {
                row->alias_kind = 2;
                row->alias_val = (int64_t)(s->cval[bi]
                                           + (uint64_t)op->mem.disp);
                return;
            }
        }
        row->alias_kind = 3;
        row->alias_val = 0;
        return;
    }
    (void)cfg; (void)ri;
}

static void ir_transfer(const CFG *cfg, const RInsn *ri, const cs_insn *ci,
                        IRState *s, IRRow *row, uint32_t *ptr_args)
{
    uint32_t idx = (uint32_t)(ri - cfg->insns);
    uint16_t uses = 0, defs = 0;
    uint8_t fu = 0, fd = 0;
    memset(row, 0, sizeof *row);
    row->insn_idx = idx;
    row->call_confidence = ICONF_NONE;
    ir_operand_reg_mask(ci, &uses, &defs);
    ir_flags_info(ci, &fu, &fd);
    row->uses = uses;
    row->defs = defs;
    row->flags_use = fu;
    row->flags_def = fd;
    if (!ci->detail)
        return;
    const cs_x86 *x = &ci->detail->x86;
    int is_lea = ci->id == X86_INS_LEA;
    int is_call = ci->id == X86_INS_CALL || insn_has_group(ci, CS_GRP_CALL);
    int is_jmp = insn_has_group(ci, CS_GRP_JUMP);
    int is_ret = ci->id == X86_INS_RET || ci->id == X86_INS_RETF
        || insn_has_group(ci, CS_GRP_RET);
    ir_classify_mem(cfg, ri, ci, s, row);
    /* Dereferencing memory based on an argument-origin value identifies a
       pointer parameter (may-analysis through copies/stack spills). */
    if (!is_lea) {
        for (uint8_t i = 0; i < x->op_count; ++i) {
            if (x->operands[i].type == X86_OP_MEM) {
                uint32_t o = ir_mem_origins(s, &x->operands[i], 0);
                *ptr_args |= (o & ir_arg_mask());
            }
        }
    }
    int op0_reg = x->op_count >= 1 && x->operands[0].type == X86_OP_REG
        ? reg_canon_idx(x->operands[0].reg) : -1;
    int op1_type = x->op_count >= 2 ? x->operands[1].type : X86_OP_INVALID;
    uint8_t op0_width = x->op_count >= 1
        ? ir_width_bits((uint8_t)x->operands[0].size) : 0;
    if (is_ret) {
        row->is_ret = 1;
        row->ret_width = s->width[0];
        row->ret_ext = s->ext[0];
        return;
    }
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
        uint8_t ext = op0_width == 32 ? 2 : 0;
        s->is_const[op0_reg] = cconst;
        s->cval[op0_reg] = cval;
        s->origins[op0_reg] = o;
        s->vdepth[op0_reg] = -1;
        s->vslot[op0_reg] = 0;
        ir_row_set_def(s, row, op0_reg, op0_width, ext, 1);
        return;
    }
    if (is_call) {
        row->call_confidence = ICONF_UNKNOWN;
        if (x->op_count >= 1 && x->operands[0].type == X86_OP_IMM) {
            row->has_call_target = 1;
            row->call_target = (uint64_t)x->operands[0].imm;
            row->call_confidence = ICONF_EXACT;
        } else if (op0_reg >= 0 && s->is_const[op0_reg]) {
            row->has_call_target = 1;
            row->indirect_call_target = 1;
            row->call_target = s->cval[op0_reg];
            row->call_confidence = ICONF_EXACT;
        } else if (x->op_count >= 1 && x->operands[0].type == X86_OP_REG
                   && op0_reg >= 0
                   && (s->origins[op0_reg] & ir_arg_mask())
                   && s->vdepth[op0_reg] == 2) {
            row->call_vtable_candidate = 1;
            row->call_origin = s->origins[op0_reg] & ir_arg_mask();
            row->call_slot = s->vslot[op0_reg];
        } else if (x->op_count >= 1 && x->operands[0].type == X86_OP_MEM) {
            const cs_x86_op *m = &x->operands[0];
            uint64_t addr = 0;
            int have_addr = 0;
            int bi = -1;
            if (m->mem.base == X86_REG_RIP) {
                addr = (uint64_t)(ci->address + ci->size + (uint64_t)m->mem.disp);
                have_addr = 1;
            } else if (m->mem.base != X86_REG_INVALID
                       && m->mem.index == X86_REG_INVALID) {
                bi = reg_canon_idx(m->mem.base);
                if (bi >= 0 && s->is_const[bi]) {
                    addr = s->cval[bi] + (uint64_t)m->mem.disp;
                    have_addr = 1;
                }
            } else if (m->mem.base == X86_REG_INVALID
                       && m->mem.index == X86_REG_INVALID) {
                addr = (uint64_t)m->mem.disp;
                have_addr = 1;
            }
            uint64_t tgt = 0;
            int is_import_slot = have_addr && got_lookup(addr) != NULL;
            if (!is_import_slot && have_addr
                && analysis_resolve_data_pointer(addr, &tgt)
                && is_exec_va(tgt)) {
                row->has_call_target = 1;
                row->indirect_call_target = 1;
                row->call_target = tgt;
                uint64_t vt = 0;
                uint32_t slot = 0;
                if (analysis_vtable_slot_of(addr, &vt, &slot)) {
                    row->call_confidence = ICONF_VTABLE;
                    row->call_vtable = vt;
                    row->call_slot = (int32_t)slot;
                } else {
                    row->call_confidence = ICONF_EXACT;
                }
            } else if (bi >= 0 && (s->origins[bi] & ir_arg_mask())
                       && s->vdepth[bi] == 1
                       && m->mem.index == X86_REG_INVALID) {
                row->call_vtable_candidate = 1;
                row->call_origin = s->origins[bi] & ir_arg_mask();
                row->call_slot = s->vslot[bi] + (int32_t)m->mem.disp;
            }
        }
        /* Caller-saved registers are clobbered; callee-saved survive.
           Windows x64 additionally preserves rsi/rdi across calls. */
        for (int c = 0; c < 16; ++c) {
            if (c == 1 || c == 6 || c == 7 || c >= 12)
                continue;
            if (G.image_format == IMAGE_FMT_PE && (c == 4 || c == 5))
                continue;
            ir_clear_reg(s, c);
            row->defs = (uint16_t)(row->defs | (1u << c));
        }
        row->flags_def = 1;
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
        uint8_t ext = ci->id == X86_INS_MOVSX || ci->id == X86_INS_MOVSXD ? 1
                    : ci->id == X86_INS_MOVZX ? 2
                    : op0_width == 32 ? 2 : 0;
        if (op1_type == X86_OP_IMM) {
            s->is_const[op0_reg] = 1;
            s->cval[op0_reg] = (uint64_t)x->operands[1].imm;
            s->origins[op0_reg] = 0;
            s->vdepth[op0_reg] = -1;
            s->vslot[op0_reg] = 0;
        } else if (op1_type == X86_OP_REG) {
            int si = reg_canon_idx(x->operands[1].reg);
            if (si >= 0) {
                s->is_const[op0_reg] = s->is_const[si];
                s->cval[op0_reg] = s->cval[si];
                s->origins[op0_reg] = s->origins[si];
                s->vdepth[op0_reg] = s->vdepth[si];
                s->vslot[op0_reg] = s->vslot[si];
                if (!ext && s->width[si] == op0_width)
                    ext = s->ext[si];
            } else {
                ir_clear_reg(s, op0_reg);
            }
        } else if (op1_type == X86_OP_MEM) {
            const cs_x86_op *m = &x->operands[1];
            uint32_t o = ir_mem_origins(s, m, 0);
            uint8_t cconst = 0;
            uint64_t cval = 0;
            int8_t mdepth = -1;
            int16_t mslot = 0;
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
            if (m->mem.index == X86_REG_INVALID) {
                int bcanon = -1;
                if (m->mem.base == X86_REG_RBP || m->mem.base == X86_REG_RSP) {
                    int sl = ir_slot_find(s, (int32_t)m->mem.disp);
                    if (sl >= 0) {
                        o |= s->sorigins[sl];
                        mdepth = s->sdepth[sl];
                        mslot = s->sslot[sl];
                    }
                } else if (m->mem.base != X86_REG_INVALID
                           && m->mem.base != X86_REG_RIP) {
                    bcanon = reg_canon_idx(m->mem.base);
                }
                if (bcanon >= 0 && (s->origins[bcanon] & ir_arg_mask())) {
                    if (s->vdepth[bcanon] == 0 && m->mem.disp == 0
                        && op0_width == 64) {
                        mdepth = 1;
                        mslot = 0;
                    } else if (s->vdepth[bcanon] == 1 && op0_width == 64) {
                        mdepth = 2;
                        mslot = (int16_t)(s->vslot[bcanon] + m->mem.disp);
                    }
                }
            }
            s->is_const[op0_reg] = cconst;
            s->cval[op0_reg] = cval;
            s->origins[op0_reg] = o;
            s->vdepth[op0_reg] = mdepth;
            s->vslot[op0_reg] = mslot;
        }
        ir_row_set_def(s, row, op0_reg, op0_width, ext, 1);
        return;
    }
    if (is_mov && x->op_count >= 1 && x->operands[0].type == X86_OP_MEM) {
        const cs_x86_op *m = &x->operands[0];
        uint32_t o = ir_mem_origins(s, m, 0);
        *ptr_args |= (o & ir_arg_mask());
        uint8_t mw = ir_width_bits((uint8_t)m->size);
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
                    s->sswidth[sl] = mw;
                    s->sdepth[sl] = s->vdepth[si];
                    s->sslot[sl] = s->vslot[si];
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
                s->sswidth[sl] = mw;
                s->sdepth[sl] = -1;
                s->sslot[sl] = 0;
            }
        }
        return;
    }
    if (ci->id == X86_INS_XOR && op0_reg >= 0 && op1_type == X86_OP_REG
        && reg_canon_idx(x->operands[1].reg) == op0_reg) {
        s->is_const[op0_reg] = 1;
        s->cval[op0_reg] = 0;
        s->origins[op0_reg] = 0;
        s->vdepth[op0_reg] = -1;
        s->vslot[op0_reg] = 0;
        ir_row_set_def(s, row, op0_reg, op0_width,
                       op0_width == 32 ? 2 : 0, 1);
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
        s->vdepth[op0_reg] = -1;
        s->vslot[op0_reg] = 0;
        ir_row_set_def(s, row, op0_reg, op0_width,
                       op0_width == 32 ? 2 : 0, 1);
        return;
    }
    ir_clear_defs(s, defs);
    for (int c = 0; c < 16; ++c) {
        if (!(defs & (1u << c)))
            continue;
        uint8_t w = c == op0_reg ? op0_width : 0;
        uint8_t ext = w == 32 ? 2 : 0;
        ir_row_set_def(s, row, c, w, ext, 1);
    }
}

static const CFG *g_ir_sort_cfg;

static int ir_row_cmp(const void *a, const void *b)
{
    const IRRow *ra = a, *rb = b;
    uint64_t va = g_ir_sort_cfg->insns[ra->insn_idx].va;
    uint64_t vb = g_ir_sort_cfg->insns[rb->insn_idx].va;
    return va < vb ? -1 : va > vb ? 1 : 0;
}

static int ir_defuse_cmp(const void *a, const void *b)
{
    const IRDefUse *da = a, *db = b;
    if (da->use_va < db->use_va) return -1;
    if (da->use_va > db->use_va) return 1;
    if (da->reg < db->reg) return -1;
    if (da->reg > db->reg) return 1;
    if (da->def_va < db->def_va) return -1;
    if (da->def_va > db->def_va) return 1;
    return 0;
}

static void ir_defuse_add(IRResult *res, uint64_t use_va, uint64_t def_va,
                          uint8_t reg)
{
    if (res->ndef_use >= IR_MAX_DEF_USE) {
        res->def_use_truncated = 1;
        return;
    }
    if (res->ndef_use == res->capdef_use) {
        size_t nc = res->capdef_use ? res->capdef_use * 2 : 64;
        if (nc > IR_MAX_DEF_USE) nc = IR_MAX_DEF_USE;
        IRDefUse *next = realloc(res->def_use, nc * sizeof *next);
        if (!next) { res->def_use_truncated = 1; return; }
        res->def_use = next;
        res->capdef_use = nc;
    }
    res->def_use[res->ndef_use++] = (IRDefUse){ use_va, def_va, reg };
}

static void ir_collect_slot(IRResult *res, int32_t disp, uint8_t width)
{
    for (int i = 0; i < res->nstack_slots; ++i) {
        if (res->stack_slots[i].disp == disp) {
            if (width > res->stack_slots[i].width)
                res->stack_slots[i].width = width;
            return;
        }
    }
    if (res->nstack_slots >= IR_MAX_SLOTS)
        return;
    res->stack_slots[res->nstack_slots++] = (IRSlotInfo){ disp, width };
}

static void ir_collect_field(IRResult *res, int32_t disp)
{
    if (!disp)
        return;
    for (int i = 0; i < res->nfield_offsets; ++i)
        if (res->field_offsets[i] == disp)
            return;
    if (res->nfield_offsets >= 16)
        return;
    res->field_offsets[res->nfield_offsets++] = disp;
}

static void ir_full_pass(const CFG *cfg, IRState *ins, IRRow *rows,
                         IRResult *res, uint32_t *ptr_args_unused)
{
    uint32_t ptr_dummy = 0;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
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
            IRRow *row = &rows[ii];
            for (int r = 0; r < 16; ++r) {
                if (!(row->uses & (1u << r)))
                    continue;
                uint32_t didx = 0;
                int dreg = 0;
                if (!ir_ssa_decode(st.ssa[r], &didx, &dreg))
                    continue;
                if (didx < cfg->ninsns)
                    ir_defuse_add(res, ri->va, cfg->insns[didx].va, (uint8_t)r);
            }
            if (ci->detail) {
                const cs_x86 *x = &ci->detail->x86;
                for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                    const cs_x86_op *op = &x->operands[oi];
                    if (op->type != X86_OP_MEM)
                        continue;
                    if (op->mem.index == X86_REG_INVALID
                        && (op->mem.base == X86_REG_RBP
                            || op->mem.base == X86_REG_RSP))
                        ir_collect_slot(res, (int32_t)op->mem.disp,
                                        ir_width_bits((uint8_t)op->size));
                    else if (op->mem.index == X86_REG_INVALID) {
                        int bi2 = reg_canon_idx(op->mem.base);
                        if (bi2 >= 0 && (st.origins[bi2] & ir_arg_mask())
                            && op->mem.disp != 0)
                            ir_collect_field(res, (int32_t)op->mem.disp);
                    }
                }
            }
            ir_transfer(cfg, ri, ci, &st, row, &ptr_dummy);
        }
    }
    (void)ptr_args_unused;
    /* Backward register/flags liveness over the recovered CFG. */
    size_t nb = cfg->nblocks;
    if (nb == 0)
        return;
    uint32_t *use = calloc(nb, sizeof *use);
    uint32_t *def = calloc(nb, sizeof *def);
    uint32_t *lin = calloc(nb, sizeof *lin);
    uint32_t *lout = calloc(nb, sizeof *lout);
    if (!use || !def || !lin || !lout) {
        free(use); free(def); free(lin); free(lout);
        return;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *blk = &cfg->blocks[bi];
        uint32_t u = 0, d = 0;
        for (uint32_t k = 0; k < blk->insn_count; ++k) {
            const IRRow *row = &rows[blk->first_insn + k];
            uint32_t im = row->uses | (row->flags_use ? (1u << 16) : 0);
            uint32_t dm = row->defs | (row->flags_def ? (1u << 16) : 0);
            u |= im & ~d;
            d |= dm;
        }
        use[bi] = u;
        def[bi] = d;
    }
    for (int round = 0; round < 256; ++round) {
        int changed = 0;
        for (size_t bi = nb; bi-- > 0;) {
            const RBlock *blk = &cfg->blocks[bi];
            uint32_t out = 0;
            for (uint8_t e = 0; e < blk->succ_count; ++e) {
                uint64_t sv = blk->succ_va[e];
                if (!sv) continue;
                int si = cfg_block_index(cfg, sv);
                if (si >= 0)
                    out |= lin[si];
            }
            uint32_t in = use[bi] | (out & ~def[bi]);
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
        const RBlock *blk = &cfg->blocks[bi];
        uint32_t live = lout[bi];
        for (uint32_t k = blk->insn_count; k-- > 0;) {
            IRRow *row = &rows[blk->first_insn + k];
            row->live_out = live;
            uint32_t im = row->uses | (row->flags_use ? (1u << 16) : 0);
            uint32_t dm = row->defs | (row->flags_def ? (1u << 16) : 0);
            live = (live & ~dm) | im;
        }
    }
    free(use);
    free(def);
    free(lin);
    free(lout);
}

int ir_analyze_cfg_ex(const CFG *cfg, uint64_t func_addr, IRResult *res,
                      int full)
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
    for (size_t bi = 0; bi < nb; ++bi)
        for (int r = 0; r < 16; ++r)
            ins[bi].vdepth[r] = -1;
    for (int a = 0; a < 6; ++a) {
        ins[bi0].origins[entry_args[a]] = 1u << entry_args[a];
        ins[bi0].vdepth[entry_args[a]] = 0;
    }
    have[bi0] = 1;
    size_t qh = 0, qt = 0, qcap = nb * 8 + 16;
    queue[qt++] = bi0;
    in_queue[bi0] = 1;
    uint32_t ptr_args = 0;
    uint32_t iterations = 0;
    while (qh < qt) {
        int bi = queue[qh++];
        in_queue[bi] = 0;
        iterations++;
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
            qh = 0; qt = 0;
            for (size_t i = 0; i < nb; ++i)
                if (in_queue[i]) queue[qt++] = (int)i;
            qh = 0;
        }
    }
    /* Aggregate return-width evidence from ret instructions. */
    int have_ret = 0;
    uint8_t rw = 0, re = 0;
    for (size_t i = 0; i < cfg->ninsns; ++i) {
        const IRRow *row = &rows[i];
        if (!row->is_ret || row->ret_width == 0)
            continue;
        if (!have_ret) {
            rw = row->ret_width;
            re = row->ret_ext;
            have_ret = 1;
        } else if (rw != row->ret_width) {
            rw = 0;
        }
        if (re != row->ret_ext)
            re = 0;
    }
    res->return_width = rw;
    res->return_ext = re;
    if (full)
        ir_full_pass(cfg, ins, rows, res, &ptr_args);
    res->rows = rows;
    res->nrows = cfg->ninsns;
    res->pointer_args_mask = ptr_args;
    res->iterations = iterations;
    if (res->ndef_use > 1)
        qsort(res->def_use, res->ndef_use, sizeof *res->def_use, ir_defuse_cmp);
    g_ir_sort_cfg = cfg;
    if (res->nrows > 1)
        qsort(res->rows, res->nrows, sizeof *res->rows, ir_row_cmp);
    if (full)
        ir_passes_run(cfg, func_addr, res);
    free(ins);
    free(have);
    free(in_queue);
    free(queue);
    return AN_OK;
}

int ir_analyze_cfg(const CFG *cfg, uint64_t func_addr, IRResult *res)
{
    return ir_analyze_cfg_ex(cfg, func_addr, res, 0);
}

void ir_result_free(IRResult *res)
{
    free(res->rows);
    free(res->def_use);
    free(res->verify);
    memset(res, 0, sizeof *res);
}

static const char *ir_type_name(uint8_t t)
{
    switch (t) {
    case IR_T_VOID: return "void";
    case IR_T_I8: return "i8";
    case IR_T_I16: return "i16";
    case IR_T_I32: return "i32";
    case IR_T_I64: return "i64";
    case IR_T_U8: return "u8";
    case IR_T_U16: return "u16";
    case IR_T_U32: return "u32";
    case IR_T_U64: return "u64";
    case IR_T_PTR: return "ptr";
    case IR_T_F32: return "f32";
    case IR_T_F64: return "f64";
    case IR_T_BOOL: return "bool";
    default: return "unknown";
    }
}

static const char *ir_semantic_name(uint8_t s)
{
    switch (s) {
    case IR_SEM_MOVE: return "move";
    case IR_SEM_ALU: return "alu";
    case IR_SEM_COMPARE: return "compare";
    case IR_SEM_LOAD: return "load";
    case IR_SEM_STORE: return "store";
    case IR_SEM_CALL: return "call";
    case IR_SEM_BRANCH: return "branch";
    case IR_SEM_RETURN: return "return";
    case IR_SEM_STACK: return "stack";
    case IR_SEM_VECTOR: return "vector";
    case IR_SEM_STRING: return "string";
    case IR_SEM_SYSTEM: return "system";
    case IR_SEM_UNSUPPORTED: return "unsupported";
    default: return "other";
    }
}

static const char *ir_mem_class_name(uint8_t c)
{
    switch (c) {
    case 1: return "local";
    case 2: return "global";
    case 3: return "heap";
    case 4: return "aliased";
    default: return "none";
    }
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

static void ir_emit_live(Buf *out, uint32_t mask)
{
    buf_ch(out, '[');
    int f = 1;
    for (int r = 0; r < 16; ++r) {
        if (!(mask & (1u << r))) continue;
        if (!f) buf_ch(out, ',');
        f = 0;
        buf_json_cstr(out, ir_reg_names[r], strlen(ir_reg_names[r]));
    }
    if (mask & (1u << 16)) {
        if (!f) buf_ch(out, ',');
        buf_json_cstr(out, "flags", 5);
    }
    buf_ch(out, ']');
}

static int emit_ir_query(Buf *out, uint64_t va, uint64_t limit)
{
    if (limit == 0 || limit > 4096)
        limit = 512;
    if (G.arch != REX_ARCH_X86_64)
        return emit_arch_ir_query(out, va, limit);
    RexFunc f;
    if (!fast_resolve_func(va, &f, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(f.addr, f.end, &cfg))
        return AN_ERR_NOT_FOUND;
    IRResult ir;
    int rc = ir_analyze_cfg_ex(&cfg, f.addr, &ir, 1);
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
    if (ir.return_width) {
        buf_lit(out, ",\"return_width\":");
        buf_dec(out, ir.return_width);
        if (ir.return_ext) {
            buf_lit(out, ",\"return_extend\":\"");
            buf_lit(out, ir.return_ext == 1 ? "sign" : "zero");
            buf_ch(out, '"');
        }
    }
    buf_lit(out, ",\"pointer_args\":[");
    static const int sysv_argv[6] = { 5, 4, 3, 2, 8, 9 };
    static const int win_argv[4] = { 2, 3, 8, 9 };
    const int *argv = G.image_format == IMAGE_FMT_PE ? win_argv : sysv_argv;
    int argc_abi = G.image_format == IMAGE_FMT_PE ? 4 : 6;
    int af = 1;
    for (int a = 0; a < argc_abi; ++a) {
        int r = argv[a];
        if (!(ir.pointer_args_mask & (1u << r))) continue;
        if (!af) buf_ch(out, ',');
        af = 0;
        buf_json_cstr(out, ir_reg_names[r], strlen(ir_reg_names[r]));
    }
    buf_ch(out, ']');
    if (ir.nstack_slots) {
        buf_lit(out, ",\"stack_slots\":[");
        for (int i = 0; i < ir.nstack_slots; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int sf = 1;
            buf_i64_field(out, "offset", ir.stack_slots[i].disp, &sf);
            buf_dec_field(out, "width", ir.stack_slots[i].width, &sf);
            buf_key(out, "type", &sf);
            const char *tn = ir_type_name(ir.stack_slots[i].type);
            buf_json_cstr(out, tn, strlen(tn));
            buf_bool_field(out, "address_taken", ir.stack_slots[i].address_taken, &sf);
            buf_bool_field(out, "initialized", ir.stack_slots[i].initialized, &sf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    {
        int mf = 0;
        irp_emit_metrics(out, &cfg, &ir, &mf);
    }
    if (ir.nfield_offsets) {
        buf_lit(out, ",\"field_offsets\":[");
        for (int i = 0; i < ir.nfield_offsets; ++i) {
            if (i) buf_ch(out, ',');
            buf_i64(out, ir.field_offsets[i]);
        }
        buf_ch(out, ']');
    }
    buf_lit(out, ",\"items\":[");
    size_t emitted = 0;
    size_t du_idx = 0;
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
        if (row->call_confidence != ICONF_NONE) {
            const char *cs = call_confidence_str(row->call_confidence);
            buf_key(out, "call_confidence", &rf);
            buf_json_cstr(out, cs, strlen(cs));
        }
        if (row->call_vtable_candidate) {
            buf_dec_field(out, "vtable_slot", (uint64_t)(row->call_slot < 0 ? 0 : row->call_slot), &rf);
            if (row->call_origin) {
                buf_key(out, "receiver_origins", &rf);
                ir_emit_mask(out, (uint16_t)row->call_origin);
            }
        }
        if (row->call_vtable)
            buf_hex_field(out, "vtable", row->call_vtable, &rf);
        if (row->ssa_def) {
            buf_key(out, "ssa_def", &rf);
            buf_ch(out, '{');
            int sf = 1;
            buf_str_field(out, "reg", (const uint8_t *)ir_reg_names[row->ssa_def_reg],
                          strlen(ir_reg_names[row->ssa_def_reg]), &sf);
            buf_dec_field(out, "id", row->ssa_def, &sf);
            buf_ch(out, '}');
        }
        if (row->width)
            buf_dec_field(out, "width", row->width, &rf);
        if (row->ext) {
            buf_key(out, "extend", &rf);
            const char *es = row->ext == 1 ? "sign" : "zero";
            buf_json_cstr(out, es, strlen(es));
        }
        if (row->alias_kind) {
            char ab[64];
            int n = 0;
            if (row->alias_kind == 1)
                n = snprintf(ab, sizeof ab, "stack:%lld", (long long)row->alias_val);
            else if (row->alias_kind == 2)
                n = snprintf(ab, sizeof ab, "global:0x%llx",
                             (unsigned long long)row->alias_val);
            else
                n = snprintf(ab, sizeof ab, "escaped");
            if (n < 0) n = 0;
            if (n >= (int)sizeof ab) n = (int)sizeof ab - 1;
            buf_str_field(out, "alias", (const uint8_t *)ab, (size_t)n, &rf);
        }
        if (row->flags_use)
            buf_bool_field(out, "flags_use", 1, &rf);
        if (row->flags_def)
            buf_bool_field(out, "flags_def", 1, &rf);
        buf_key(out, "semantic", &rf);
        buf_json_cstr(out, ir_semantic_name(row->semantic),
                      strlen(ir_semantic_name(row->semantic)));
        buf_key(out, "lift", &rf);
        buf_json_cstr(out, row->lift_status == IR_LIFT_FULL ? "full"
                      : row->lift_status == IR_LIFT_PARTIAL ? "partial" : "unsupported",
                      row->lift_status == IR_LIFT_FULL ? 4
                      : row->lift_status == IR_LIFT_PARTIAL ? 7 : 11);
        buf_key(out, "type", &rf);
        const char *rtn = ir_type_name(row->type);
        buf_json_cstr(out, rtn, strlen(rtn));
        buf_dec_field(out, "confidence", row->node_confidence, &rf);
        if (row->lift_reason) {
            buf_key(out, "lift_reason", &rf);
            buf_json_cstr(out, row->lift_reason, strlen(row->lift_reason));
        }
        if (row->assumption) {
            buf_key(out, "assumption", &rf);
            buf_json_cstr(out, row->assumption, strlen(row->assumption));
        }
        if (row->mem_access) {
            buf_dec_field(out, "mem_access", row->mem_access, &rf);
            buf_key(out, "mem_class", &rf);
            buf_json_cstr(out, ir_mem_class_name(row->mem_class),
                          strlen(ir_mem_class_name(row->mem_class)));
            buf_dec_field(out, "mem_in", row->mem_in, &rf);
            buf_dec_field(out, "mem_out", row->mem_out, &rf);
        }
        if (row->segment_access)
            buf_bool_field(out, "segment_relative", 1, &rf);
        if (row->address_taken)
            buf_bool_field(out, "address_taken", 1, &rf);
        if (row->value_number)
            buf_dec_field(out, "value_number", row->value_number, &rf);
        if (row->value_number_dup)
            buf_bool_field(out, "value_number_duplicate", 1, &rf);
        if (row->const_folded)
            buf_bool_field(out, "const_folded", 1, &rf);
        if (row->dead_def)
            buf_bool_field(out, "dead_def", 1, &rf);
        if (row->unreachable)
            buf_bool_field(out, "unreachable", 1, &rf);
        if (row->uninit_read)
            buf_bool_field(out, "uninit_read", 1, &rf);
        if (row->semantic == IR_SEM_CALL) {
            if (row->call_import_name && row->call_import_name_len) {
                buf_key(out, "import", &rf);
                buf_json_str(out, row->call_import_name, row->call_import_name_len);
            }
            if (row->call_import_library && row->call_import_library_len) {
                buf_key(out, "import_library", &rf);
                buf_json_str(out, row->call_import_library, row->call_import_library_len);
            }
            if (row->call_arity || row->call_arity_confidence) {
                buf_dec_field(out, "call_arity", row->call_arity, &rf);
                buf_dec_field(out, "call_arity_confidence", row->call_arity_confidence, &rf);
            }
            if (row->call_target_kind) {
                static const char *const tk[] = {
                    "unresolved", "direct", "import", "pointer", "vtable"
                };
                const char *tkn = tk[row->call_target_kind <= 4 ? row->call_target_kind : 0];
                buf_key(out, "target_kind", &rf);
                buf_json_cstr(out, tkn, strlen(tkn));
            }
        }
        if (row->is_branch && row->branch_target)
            buf_hex_field(out, "branch_target", row->branch_target, &rf);
        buf_key(out, "live_out", &rf);
        ir_emit_live(out, row->live_out);
        while (du_idx < ir.ndef_use && ir.def_use[du_idx].use_va < ri->va)
            du_idx++;
        size_t dj = du_idx;
        if (dj < ir.ndef_use && ir.def_use[dj].use_va == ri->va) {
            buf_key(out, "reaching_defs", &rf);
            buf_ch(out, '[');
            int first_def = 1;
            while (dj < ir.ndef_use && ir.def_use[dj].use_va == ri->va) {
                if (!first_def) buf_ch(out, ',');
                first_def = 0;
                buf_ch(out, '{');
                int df = 1;
                buf_str_field(out, "reg", (const uint8_t *)ir_reg_names[ir.def_use[dj].reg],
                              strlen(ir_reg_names[ir.def_use[dj].reg]), &df);
                buf_hex_field(out, "def", ir.def_use[dj].def_va, &df);
                buf_ch(out, '}');
                dj++;
            }
            buf_ch(out, ']');
        }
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
