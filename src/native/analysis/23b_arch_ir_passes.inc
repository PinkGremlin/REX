/* Architecture-aware IR lifting, semantic passes and quality metrics for
   ARM/Thumb, AArch64 and x86-32. x86-32 reuses the shared x86 IR transfer and
   pass engine; ARM/AArch64 use the generic helpers below with Capstone's
   architecture operand model. Emission and metrics share the x86-64 IR
   quality JSON contract. */

#define ARCH_IR_MAX_ROWS AN_MAX_CFG_INSNS
#define ARCH_IR_MAX_BLOCKS AN_MAX_CFG_BLOCKS
#define ARCH_IR_REGS 32u

typedef struct {
    size_t insn_idx;
    uint32_t uses, defs;
    uint32_t implicit_uses, implicit_defs;
    uint8_t flags_use, flags_def;
    uint8_t has_const;
    uint64_t cval;
    uint32_t origins;
    uint8_t has_call_target, indirect_call_target;
    uint64_t call_target;
    uint8_t call_confidence;
    uint8_t call_vtable_candidate;
    uint32_t call_origin;
    int32_t call_slot;
    uint64_t call_vtable;
    uint8_t ssa_def_reg;
    uint32_t ssa_def;
    uint8_t width, ext;
    uint8_t alias_kind;
    int64_t alias_val;
    uint64_t live_out;
    uint8_t is_ret, ret_width, ret_ext;
    uint8_t lift_status;
    uint16_t lift_confidence;
    const char *lift_reason;
    const char *assumption;
    uint8_t semantic;
    uint8_t mem_access;
    uint8_t mem_class;
    uint8_t segment_access;
    uint8_t type;
    uint8_t address_taken;
    uint8_t side_effect;
    uint8_t dead_def, unreachable, uninit_read, const_folded;
    uint8_t value_number_dup;
    uint8_t call_target_kind;
    uint8_t call_arity;
    uint16_t call_arity_confidence;
    const uint8_t *call_import_name;
    size_t call_import_name_len;
    const uint8_t *call_import_library;
    size_t call_import_library_len;
    uint16_t node_confidence;
    uint8_t is_branch;
    uint32_t value_number;
    uint32_t expr_key;
    uint32_t mem_in, mem_out;
    uint64_t branch_target;
    uint8_t is_call;
} ArchIRRow;

struct ArchIRResult {
    int use_ir;
    IRResult ir;
    ArchIRRow *arows;
    size_t narows;
    uint8_t arg_ptr[8];
    int arg_count;
};

typedef struct {
    uint8_t is_const[ARCH_IR_REGS];
    uint64_t cval[ARCH_IR_REGS];
    uint32_t origins[ARCH_IR_REGS];
    uint8_t width[ARCH_IR_REGS];
    uint8_t ext[ARCH_IR_REGS];
    uint32_t ssa[ARCH_IR_REGS];
} ArchIRState;

static inline uint32_t arch_ir_ssa_id(uint32_t insn_idx, int reg)
{
    return (insn_idx + 1u) * ARCH_IR_REGS + (uint32_t)reg + 1u;
}

static uint32_t arch_ir_arg_mask(void)
{
    if (G.arch == REX_ARCH_AARCH64) return 0xffu;
    if (G.arch == REX_ARCH_ARM) return 0xfu;
    return 0u;
}

static void arch_ir_state_clear_reg(ArchIRState *s, int c)
{
    if (c < 0 || c >= (int)ARCH_IR_REGS) return;
    s->is_const[c] = 0;
    s->cval[c] = 0;
    s->origins[c] = 0;
    s->width[c] = 0;
    s->ext[c] = 0;
    s->ssa[c] = 0;
}

static void arch_ir_state_merge(ArchIRState *dst, const ArchIRState *src,
                                int *changed)
{
    for (int i = 0; i < (int)ARCH_IR_REGS; ++i) {
        uint8_t dc = dst->is_const[i] && src->is_const[i]
            && dst->cval[i] == src->cval[i];
        uint64_t dv = dc ? dst->cval[i] : 0;
        uint32_t dorig = dst->origins[i] | src->origins[i];
        uint8_t dw = dst->width[i] == src->width[i] ? dst->width[i] : 0;
        uint8_t de = dst->ext[i] == src->ext[i] ? dst->ext[i] : 0;
        uint32_t dssa = dst->ssa[i] == src->ssa[i] ? dst->ssa[i] : 0;
        if (dst->is_const[i] != dc || dst->cval[i] != dv
            || dst->origins[i] != dorig || dst->width[i] != dw
            || dst->ext[i] != de || dst->ssa[i] != dssa) {
            dst->is_const[i] = dc;
            dst->cval[i] = dv;
            dst->origins[i] = dorig;
            dst->width[i] = dw;
            dst->ext[i] = de;
            dst->ssa[i] = dssa;
            *changed = 1;
        }
    }
}

static int arch_ir_is_lealike(const char *base)
{
    return !strcmp(base, "lea") || !strcmp(base, "adr")
        || !strcmp(base, "adrp");
}

static int arch_ir_is_load_base(const char *base)
{
    return !strncmp(base, "ldr", 3) || !strncmp(base, "ldp", 3)
        || !strncmp(base, "ldm", 3) || !strncmp(base, "ldur", 4)
        || !strncmp(base, "ldrex", 5) || !strncmp(base, "ldax", 4)
        || !strncmp(base, "ldar", 4)
        || (base[0] == 'l' && base[1] == 'd' && base[2] >= '1' && base[2] <= '4');
}

static int arch_ir_is_store_base(const char *base)
{
    return !strncmp(base, "str", 3) || !strncmp(base, "stp", 3)
        || !strncmp(base, "stm", 3) || !strncmp(base, "stur", 4)
        || !strncmp(base, "strex", 5) || !strncmp(base, "stlx", 4)
        || !strncmp(base, "stlr", 4)
        || (base[0] == 's' && base[1] == 't' && base[2] >= '1' && base[2] <= '4');
}

static int arch_ir_is_mem_base(const char *base)
{
    return arch_ir_is_load_base(base) || arch_ir_is_store_base(base);
}

static int arch_ir_writes_dest(const cs_insn *ci, const char *base,
                               int is_call, int is_jmp, int is_ret)
{
    if (is_call || is_jmp || is_ret) return 0;
    if (!strcmp(base, "cmp") || !strcmp(base, "cmn") || !strcmp(base, "tst")
        || !strcmp(base, "teq") || !strcmp(base, "ccmp") || !strcmp(base, "ccmn")
        || !strcmp(base, "push") || !strcmp(base, "pop")
        || !strcmp(base, "vpush") || !strcmp(base, "vpop")
        || !strcmp(base, "enter") || !strcmp(base, "leave"))
        return 0;
    if (arch_ir_is_store_base(base)) return 0;
    if (!strncmp(base, "set", 3)) return 0;
    return ci && ci->detail ? 1 : 0;
}

static void arch_ir_flags_info(const cs_insn *ci, const char *base,
                               uint8_t *fu, uint8_t *fd)
{
    uint8_t uses = 0, defs = 0;
    if (!ci) { if (fu) *fu = 0; if (fd) *fd = 0; return; }
    if (G.arch == REX_ARCH_X86_32 || G.arch == REX_ARCH_X86_64) {
        ir_flags_info(ci, &uses, &defs);
        if (fu) *fu = uses;
        if (fd) *fd = defs;
        return;
    }
    const char *mn = ci->mnemonic;
    if (arch_insn_is_jump(ci)) {
        if (!strcmp(base, "b")) {
            if (strcmp(mn, "b") != 0 && strcmp(mn, "b.w") != 0
                && strcmp(mn, "bal") != 0)
                uses = 1;
        } else if (!strcmp(base, "cbz") || !strcmp(base, "cbnz")
                   || !strcmp(base, "tbz") || !strcmp(base, "tbnz")) {
            /* register tests do not consume condition flags */
        } else if (!strncmp(mn, "b.", 2)) {
            uses = 1;
        } else if (mn[0] == 'b' && strlen(mn) > 1 && strcmp(mn, "bx") != 0
                   && strcmp(mn, "blx") != 0 && strcmp(mn, "br") != 0
                   && strcmp(mn, "blr") != 0) {
            uses = 1;
        }
    }
    static const char *const cond_ops[] = {
        "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv",
        "cneg", "ccmp", "ccmn"
    };
    for (size_t i = 0; i < sizeof cond_ops / sizeof cond_ops[0]; ++i)
        if (!strcmp(base, cond_ops[i])) uses = 1;
    if (!strncmp(base, "adc", 3) || !strncmp(base, "sbc", 3)
        || !strncmp(base, "rsc", 3))
        uses = 1;
    static const char *const flag_defs[] = {
        "cmp", "cmn", "tst", "teq", "ccmp", "ccmn", "adds", "subs", "ands",
        "bics", "orrs", "eors", "adcs", "sbcs", "rscs", "movs", "mvns",
        "negs", "rsbs", "muls"
    };
    for (size_t i = 0; i < sizeof flag_defs / sizeof flag_defs[0]; ++i)
        if (!strcmp(base, flag_defs[i])) defs = 1;
    if (uses && (!strcmp(base, "adc") || !strcmp(base, "adcs")
                 || !strcmp(base, "sbc") || !strcmp(base, "sbcs")
                 || !strcmp(base, "rsc") || !strcmp(base, "rscs")))
        defs = 1;
    /* ARM/Thumb condition-suffixed instructions implicitly read flags. */
    if (G.arch == REX_ARCH_ARM && strcmp(mn, base) != 0
        && !strncmp(mn, base, strlen(base)))
        uses = 1;
    if (fu) *fu = uses;
    if (fd) *fd = defs;
}

static int arch_ir_find_mem_op(const cs_insn *ci, ArchOp *memop)
{
    int nops = arch_op_count(ci);
    for (int i = 0; i < nops; ++i) {
        ArchOp op;
        memset(&op, 0, sizeof op);
        if (arch_op_at(ci, i, &op) && op.kind == 3) {
            if (memop) *memop = op;
            return i;
        }
    }
    return -1;
}

static void arch_ir_operand_masks(const cs_insn *ci, const char *base,
                                  int is_call, int is_jmp, int is_ret,
                                  uint32_t *uses, uint32_t *defs)
{
    uint32_t u = 0, d = 0;
    int nops = arch_op_count(ci);
    int writes0 = arch_ir_writes_dest(ci, base, is_call, is_jmp, is_ret);
    int load = arch_ir_is_load_base(base);
    int store = arch_ir_is_store_base(base);
    int is_cmp = !strcmp(base, "cmp") || !strcmp(base, "cmn")
        || !strcmp(base, "tst") || !strcmp(base, "teq")
        || !strcmp(base, "ccmp") || !strcmp(base, "ccmn");
    ArchOp memop;
    int memi = arch_ir_find_mem_op(ci, &memop);
    for (int i = 0; i < nops; ++i) {
        ArchOp op;
        memset(&op, 0, sizeof op);
        if (!arch_op_at(ci, i, &op)) continue;
        if (op.kind == 1) {
            if (op.canon < 0 || op.canon >= (int)ARCH_IR_REGS) continue;
            if (load && memi > 0 && i < memi) {
                d |= 1u << op.canon;
            } else if (i == 0 && writes0) {
                d |= 1u << op.canon;
                if (!load && !store && !arch_ir_is_lealike(base)
                    && !is_cmp && nops <= 2
                    && strncmp(base, "mov", 3) != 0
                    && strcmp(base, "mvn") != 0)
                    u |= 1u << op.canon;
            } else {
                u |= 1u << op.canon;
            }
        } else if (op.kind == 3) {
            if (op.base >= 0 && op.base < (int)ARCH_IR_REGS) u |= 1u << op.base;
            if (op.index >= 0 && op.index < (int)ARCH_IR_REGS) u |= 1u << op.index;
        }
    }
    if (uses) *uses = u;
    if (defs) *defs = d;
}

static int arch_ir_has_stack_base(int canon)
{
    if (G.arch == REX_ARCH_AARCH64)
        return canon == 29 || canon == 31;
    if (G.arch == REX_ARCH_ARM)
        return canon == 13 || canon == 11 || canon == 7;
    return canon == 6 || canon == 7;
}

static int arch_ir_read_const_mem_arch(uint64_t va, unsigned bits,
                                       uint64_t *out)
{
    if (!bits || !va) return 0;
    uint8_t size = (uint8_t)(bits / 8u);
    if (size != 1 && size != 2 && size != 4 && size != 8) return 0;
    return ir_read_const_mem(va, size, out);
}

static void arch_ir_classify_operands(const CFG *cfg, const RInsn *ri,
                                      const cs_insn *ci, const char *base,
                                      const ArchIRState *st, ArchIRRow *row,
                                      uint32_t *ptr_args)
{
    int nops = arch_op_count(ci);
    ArchOp memop;
    int mi = arch_ir_find_mem_op(ci, &memop);
    for (int i = 0; i < nops; ++i) {
        ArchOp op;
        memset(&op, 0, sizeof op);
        if (!arch_op_at(ci, i, &op) || op.kind != 3) continue;
        if (ptr_args && !arch_ir_is_lealike(base)) {
            uint32_t o = 0;
            if (op.base >= 0 && op.base < (int)ARCH_IR_REGS)
                o |= st->origins[op.base];
            if (op.index >= 0 && op.index < (int)ARCH_IR_REGS)
                o |= st->origins[op.index];
            *ptr_args |= o & arch_ir_arg_mask();
        }
    }
    if (mi >= 0) {
        int bc = memop.base;
        int ix = memop.index;
        if (bc >= 0 && arch_ir_has_stack_base(bc) && ix < 0) {
            row->alias_kind = 1;
            row->alias_val = memop.disp;
        } else if (G.arch == REX_ARCH_ARM && bc == 15 && ix < 0) {
            uint64_t pc = ci->address + 4;
            if (G.cfg_want_thumb) pc &= ~3ull;
            row->alias_kind = 2;
            row->alias_val = (int64_t)(pc + (uint64_t)memop.disp);
        } else if (bc < 0 && ix < 0) {
            row->alias_kind = 2;
            row->alias_val = memop.disp;
        } else if (bc >= 0 && bc < (int)ARCH_IR_REGS && ix < 0
                   && st->is_const[bc]) {
            row->alias_kind = 2;
            row->alias_val = (int64_t)(st->cval[bc] + (uint64_t)memop.disp);
        } else {
            row->alias_kind = 3;
            row->alias_val = 0;
        }
        if (!strcmp(base, "cmp") || !strcmp(base, "cmn")
            || !strcmp(base, "tst") || !strcmp(base, "teq")
            || !strcmp(base, "ccmp") || !strcmp(base, "ccmn")
            || arch_ir_is_load_base(base)
            || !strcmp(base, "adr") || !strcmp(base, "adrp")) {
            row->mem_access = arch_ir_is_load_base(base) ? 1 : 0;
        } else if (arch_ir_is_store_base(base)) {
            row->mem_access = 2;
        } else {
            ArchOp op0;
            memset(&op0, 0, sizeof op0);
            if (nops > 0) arch_op_at(ci, 0, &op0);
            if (op0.kind == 3) {
                row->mem_access = !strncmp(base, "mov", 3) ? 2 : 3;
            } else {
                row->mem_access = 1;
            }
        }
        if (row->alias_kind == 1) row->mem_class = 1;
        else if (row->alias_kind == 2) row->mem_class = 2;
        else if (row->alias_kind == 3) row->mem_class = 4;
        if (row->alias_kind == 1 && arch_ir_is_lealike(base))
            row->address_taken = 1;
    } else if (!strcmp(base, "push") || !strcmp(base, "vpush")
               || !strcmp(base, "stp") || !strcmp(base, "stm")) {
        row->mem_access = 2;
        row->mem_class = 1;
    } else if (!strcmp(base, "pop") || !strcmp(base, "vpop")
               || !strcmp(base, "ldp") || !strcmp(base, "ldm")) {
        row->mem_access = 1;
        row->mem_class = 1;
    }
    if (mi < 0 && arch_ir_is_lealike(base)) {
        ArchOp op1;
        memset(&op1, 0, sizeof op1);
        if (nops > 1 && arch_op_at(ci, 1, &op1) && op1.kind == 2) {
            row->alias_kind = 2;
            row->alias_val = op1.imm;
            row->mem_class = 2;
        }
    }
    (void)cfg; (void)ri;
}

static int arch_ir_load_base(const char *base)
{
    return arch_ir_is_load_base(base) && !arch_ir_is_lealike(base);
}

static void arch_ir_transfer(const CFG *cfg, const RInsn *ri,
                             const cs_insn *ci, ArchIRState *st,
                             ArchIRRow *row, uint32_t *ptr_args)
{
    memset(row, 0, sizeof *row);
    row->insn_idx = (size_t)(ri - cfg->insns);
    row->call_confidence = ICONF_NONE;
    if (!ci) return;
    char mnbuf[64];
    const char *base = arch_mnemonic_base(ci->mnemonic, mnbuf, sizeof mnbuf);
    int is_call = arch_insn_is_call(ci);
    int is_jmp = arch_insn_is_jump(ci);
    int is_ret = arch_insn_is_ret(ci);
    row->is_call = (uint8_t)is_call;
    row->is_ret = (uint8_t)is_ret;

    uint32_t ex_u = 0, ex_d = 0;
    arch_ir_operand_masks(ci, base, is_call, is_jmp, is_ret, &ex_u, &ex_d);
    uint32_t uses = ex_u, defs = ex_d;
    int sp_canon = G.arch == REX_ARCH_AARCH64 ? 31 : 13;
    if (is_call) {
        if (G.arch == REX_ARCH_ARM) {
            uses |= 0xfu;
            defs |= 0x1000f00fu;
        } else if (G.arch == REX_ARCH_AARCH64) {
            uses |= 0xffu;
            defs |= 0x4007ffffu;
        } else {
            uses |= 0x7u;
            defs |= 0x7u;
        }
    } else if (is_ret) {
        uses |= 1u | (1u << sp_canon);
        defs |= 1u << sp_canon;
    } else if (!strcmp(base, "push") || !strcmp(base, "vpush")
               || !strcmp(base, "stp") || !strcmp(base, "stm")
               || !strcmp(base, "enter")) {
        uses |= 1u << sp_canon;
        defs |= 1u << sp_canon;
    } else if (!strcmp(base, "pop") || !strcmp(base, "vpop")
               || !strcmp(base, "ldp") || !strcmp(base, "ldm")
               || !strcmp(base, "leave")) {
        uses |= 1u << sp_canon;
        defs |= 1u << sp_canon;
    }
    row->uses = uses;
    row->defs = defs;
    row->implicit_uses = uses & ~ex_u;
    row->implicit_defs = defs & ~ex_d;
    uint8_t fu = 0, fd = 0;
    arch_ir_flags_info(ci, base, &fu, &fd);
    row->flags_use = fu;
    row->flags_def = fd;
    row->segment_access = (uint8_t)(irp_contains(ri->operands, "fs:")
                                    || irp_contains(ri->operands, "gs:"));

    int nops = arch_op_count(ci);
    ArchOp op0, op1, op2;
    memset(&op0, 0, sizeof op0);
    memset(&op1, 0, sizeof op1);
    memset(&op2, 0, sizeof op2);
    if (nops > 0) arch_op_at(ci, 0, &op0);
    if (nops > 1) arch_op_at(ci, 1, &op1);
    if (nops > 2) arch_op_at(ci, 2, &op2);

    if (G.arch == REX_ARCH_ARM || G.arch == REX_ARCH_AARCH64)
        arch_ir_classify_operands(cfg, ri, ci, base, st, row, ptr_args);

    unsigned default_bits = G.arch == REX_ARCH_AARCH64 ? 64u : 32u;
    unsigned wbits = default_bits;
    if (op0.kind == 1 && op0.width) wbits = op0.width;
    else if (op0.kind == 3 && op0.width)
        wbits = arch_mem_width(ci, op0.width);
    row->width = (uint8_t)(wbits > 64 ? 64 : wbits);

    uint64_t target = 0;
    if (is_call) {
        row->call_confidence = ICONF_UNKNOWN;
        int have = 0, indirect = 0;
        if (arch_insn_imm_target(ci, &target)) {
            have = 1;
        } else {
            if (op0.kind == 1 && op0.canon >= 0 && op0.canon < (int)ARCH_IR_REGS
                && st->is_const[op0.canon]) {
                target = st->cval[op0.canon];
                have = 1;
                indirect = 1;
            } else if (op0.kind == 3 && op0.index < 0) {
                uint64_t addr = 0;
                int have_addr = 0;
                if (op0.base < 0) {
                    addr = (uint64_t)op0.disp;
                    have_addr = 1;
                } else if (op0.base < (int)ARCH_IR_REGS
                           && st->is_const[op0.base]) {
                    addr = st->cval[op0.base] + (uint64_t)op0.disp;
                    have_addr = 1;
                }
                if (have_addr && analysis_resolve_data_pointer(addr, &target)
                    && is_exec_va(target)) {
                    have = 1;
                    indirect = 1;
                } else if (have_addr && got_lookup(addr) != NULL) {
                    row->alias_kind = 2;
                    row->alias_val = (int64_t)addr;
                }
            }
        }
        if (have) {
            row->has_call_target = 1;
            row->indirect_call_target = (uint8_t)indirect;
            row->call_target = target;
            row->call_confidence = ICONF_EXACT;
        }
    } else if (is_jmp) {
        if (arch_insn_imm_target(ci, &target)) {
            row->branch_target = target;
        } else if (op0.kind == 1 && op0.canon >= 0
                   && op0.canon < (int)ARCH_IR_REGS
                   && st->is_const[op0.canon]) {
            row->branch_target = st->cval[op0.canon];
        }
    }

    if (is_call) {
        for (int c = 0; c < (int)ARCH_IR_REGS; ++c)
            if (defs & (1u << c)) arch_ir_state_clear_reg(st, c);
        return;
    }
    if (is_ret) {
        row->ret_width = st->width[0] ? st->width[0] : (uint8_t)default_bits;
        row->ret_ext = st->ext[0];
        return;
    }
    if (is_jmp) return;

    int writes_dest = arch_ir_writes_dest(ci, base, is_call, is_jmp, is_ret);
    int dest = -1;
    if (writes_dest && op0.kind == 1 && op0.canon >= 0
        && op0.canon < (int)ARCH_IR_REGS)
        dest = op0.canon;

    uint8_t cconst = 0, cext = 0;
    uint64_t cval = 0;
    uint32_t origins = 0;
    unsigned cwidth = wbits;
    int is_lea = arch_ir_is_lealike(base);
    int is_move = !strncmp(base, "mov", 3) || !strcmp(base, "mvn")
        || is_lea;
    int is_cmp = !strcmp(base, "cmp") || !strcmp(base, "cmn")
        || !strcmp(base, "tst") || !strcmp(base, "teq")
        || !strcmp(base, "ccmp") || !strcmp(base, "ccmn");
    if (is_cmp) {
        row->defs = 0;
        defs = 0;
        row->implicit_defs = 0;
        row->ssa_def = 0;
        row->ssa_def_reg = 0;
    }

    if (is_cmp) {
        const ArchOp *cand = nops > 1 ? &op1 : NULL;
        if (cand && cand->kind == 2) {
            row->has_const = 1;
            row->cval = (uint64_t)cand->imm;
        } else if (nops > 2 && op2.kind == 2) {
            row->has_const = 1;
            row->cval = (uint64_t)op2.imm;
        }
    } else if (is_lea && nops > 1 && op1.kind == 2) {
        uint64_t v = (uint64_t)op1.imm;
        if (!strcmp(base, "adrp")) v &= ~0xfffull;
        cconst = 1;
        cval = v;
    } else if (is_lea && nops > 1 && op1.kind == 3) {
        const ArchOp *m = &op1;
        if (m->base >= 0 && m->base < (int)ARCH_IR_REGS)
            origins |= st->origins[m->base];
        if (m->index >= 0 && m->index < (int)ARCH_IR_REGS)
            origins |= st->origins[m->index];
        if (m->index < 0 && m->base < 0) {
            cconst = 1;
            cval = (uint64_t)m->disp;
        } else if (m->index < 0 && m->base < (int)ARCH_IR_REGS
                   && st->is_const[m->base]) {
            cconst = 1;
            cval = st->cval[m->base] + (uint64_t)m->disp;
        }
    } else if (is_move && nops > 1) {
        const ArchOp *src = &op1;
        if (src->kind == 2) {
            uint64_t v = (uint64_t)src->imm;
            if (!strcmp(base, "mvn")) v = ~v;
            cconst = 1;
            cval = v;
        } else if (src->kind == 1 && src->canon >= 0
                   && src->canon < (int)ARCH_IR_REGS) {
            if (st->is_const[src->canon]) {
                cconst = 1;
                cval = st->cval[src->canon];
            }
            origins = st->origins[src->canon];
            cext = st->ext[src->canon];
            if (!strcmp(base, "mvn")) {
                if (cconst) cval = ~cval;
                cext = 0;
            }
        } else if (src->kind == 3) {
            if (src->base >= 0 && src->base < (int)ARCH_IR_REGS)
                origins |= st->origins[src->base];
            if (src->index >= 0 && src->index < (int)ARCH_IR_REGS)
                origins |= st->origins[src->index];
            if (arch_ir_is_load_base(base) && src->base < 0
                && src->index < 0) {
                uint64_t loaded = 0;
                if (arch_ir_read_const_mem_arch((uint64_t)src->disp, wbits,
                                                &loaded)) {
                    cconst = 1;
                    cval = loaded;
                }
            }
        }
        if (op0.width == 32 && G.arch == REX_ARCH_AARCH64) cext = 2;
        if (!strncmp(base, "uxt", 3)) cext = 2;
        else if (!strncmp(base, "sxt", 3)) cext = 1;
    } else if (arch_ir_load_base(base)) {
        ArchOp mem;
        if (arch_ir_find_mem_op(ci, &mem) >= 0) {
            if (mem.base >= 0 && mem.base < (int)ARCH_IR_REGS)
                origins |= st->origins[mem.base];
            if (mem.index >= 0 && mem.index < (int)ARCH_IR_REGS)
                origins |= st->origins[mem.index];
            if (mem.index < 0 && mem.base < 0) {
                uint64_t loaded = 0;
                if (arch_ir_read_const_mem_arch((uint64_t)mem.disp, wbits,
                                                &loaded)) {
                    if (!strncmp(base, "ldrb", 4)) cext = 2;
                    else if (!strncmp(base, "ldrsb", 5)
                             || !strncmp(base, "ldrsh", 5))
                        cext = 1;
                    cconst = 1;
                    cval = loaded;
                }
            } else if (mem.index < 0 && mem.base < (int)ARCH_IR_REGS
                       && st->is_const[mem.base]) {
                uint64_t loaded = 0;
                uint64_t addr = st->cval[mem.base] + (uint64_t)mem.disp;
                if (arch_ir_read_const_mem_arch(addr, wbits, &loaded)) {
                    if (!strncmp(base, "ldrb", 4)) cext = 2;
                    else if (!strncmp(base, "ldrsb", 5)
                             || !strncmp(base, "ldrsh", 5))
                        cext = 1;
                    cconst = 1;
                    cval = loaded;
                }
            }
        }
    } else if (!is_lea && !is_move && !is_cmp) {
        int have_a = dest >= 0 && st->is_const[dest];
        uint64_t a = have_a ? st->cval[dest] : 0;
        uint8_t have_b = 0;
        uint64_t b = 0;
        if (dest >= 0) origins |= st->origins[dest];
        if (nops > 1) {
            if (op1.kind == 2) {
                have_b = 1;
                b = (uint64_t)op1.imm;
            } else if (op1.kind == 1 && op1.canon >= 0
                       && op1.canon < (int)ARCH_IR_REGS) {
                if (st->is_const[op1.canon]) {
                    have_b = 1;
                    b = st->cval[op1.canon];
                }
                origins |= st->origins[op1.canon];
            } else if (op1.kind == 3) {
                if (op1.base >= 0 && op1.base < (int)ARCH_IR_REGS)
                    origins |= st->origins[op1.base];
                if (op1.index >= 0 && op1.index < (int)ARCH_IR_REGS)
                    origins |= st->origins[op1.index];
            }
        }
        if (nops > 2) {
            if (op2.kind == 2) {
                have_b = 1;
                b = (uint64_t)op2.imm;
            } else if (op2.kind == 1 && op2.canon >= 0
                       && op2.canon < (int)ARCH_IR_REGS) {
                if (st->is_const[op2.canon]) {
                    have_b = 1;
                    b = st->cval[op2.canon];
                }
                origins |= st->origins[op2.canon];
            }
        }
        if (!strcmp(base, "neg") || !strcmp(base, "negs")
            || !strcmp(base, "not")) {
            if (have_b) {
                cconst = 1;
                cval = !strcmp(base, "not") ? ~b : (uint64_t)(-(int64_t)b);
            }
        } else if (!strcmp(base, "inc") || !strcmp(base, "dec")) {
            if (have_a && have_b) {
                cconst = 1;
                cval = !strcmp(base, "inc") ? a + b : a - b;
            }
        } else if (have_a && have_b) {
            uint64_t av = a, bv = b;
            if (!strcmp(base, "rsb") || !strcmp(base, "rsbs")) {
                uint64_t t = av; av = bv; bv = t;
            }
            if (!strncmp(base, "add", 3)) { cconst = 1; cval = av + bv; }
            else if (!strncmp(base, "sub", 3)) { cconst = 1; cval = av - bv; }
            else if (!strncmp(base, "and", 3)) { cconst = 1; cval = av & bv; }
            else if (!strncmp(base, "orr", 3) || !strncmp(base, "or", 2)) { cconst = 1; cval = av | bv; }
            else if (!strncmp(base, "eor", 3) || !strncmp(base, "xor", 3)) { cconst = 1; cval = av ^ bv; }
            else if (!strncmp(base, "bic", 3)) { cconst = 1; cval = av & ~bv; }
            else if (!strncmp(base, "orn", 3)) { cconst = 1; cval = av | ~bv; }
            else if (!strncmp(base, "lsl", 3)) { cconst = 1; cval = av << (bv & 63u); }
            else if (!strncmp(base, "lsr", 3)) { cconst = 1; cval = av >> (bv & 63u); }
            else if (!strncmp(base, "asr", 3)) { cconst = 1; cval = (uint64_t)((int64_t)av >> (bv & 63u)); }
            else if (!strncmp(base, "ror", 3)) {
                unsigned bits = wbits ? (unsigned)wbits : 32u;
                unsigned sh = (unsigned)(bv & (bits - 1u));
                if (sh && bits && bits <= 64) {
                    uint64_t mask = bits == 64 ? ~0ull : ((1ull << bits) - 1ull);
                    cconst = 1;
                    cval = ((av >> sh) | (av << (bits - sh))) & mask;
                } else {
                    cconst = 1;
                    cval = av;
                }
            } else if (!strncmp(base, "mul", 3)) { cconst = 1; cval = av * bv; }
        }
    }

    if (!strncmp(base, "sxt", 3)) cext = 1;
    else if (!strncmp(base, "uxt", 3)) cext = 2;
    else if (!strncmp(base, "movz", 4)) cext = 2;

    for (int c = 0; c < (int)ARCH_IR_REGS; ++c)
        if (defs & (1u << c)) arch_ir_state_clear_reg(st, c);
    if (dest >= 0) {
        st->is_const[dest] = cconst;
        st->cval[dest] = cconst ? cval : 0;
        st->origins[dest] = origins;
        st->width[dest] = (uint8_t)(cwidth > 64 ? 64 : cwidth);
        st->ext[dest] = cext;
        uint32_t id = arch_ir_ssa_id((uint32_t)row->insn_idx, dest);
        st->ssa[dest] = id;
        row->ssa_def = id;
        row->ssa_def_reg = (uint8_t)dest;
        row->origins = origins;
        row->ext = cext;
        if (cconst) {
            row->has_const = 1;
            row->cval = cval;
        }
    } else if (defs) {
        for (int c = 0; c < (int)ARCH_IR_REGS; ++c) {
            if (!(defs & (1u << c))) continue;
            uint32_t id = arch_ir_ssa_id((uint32_t)row->insn_idx, c);
            st->ssa[c] = id;
            st->width[c] = (uint8_t)(wbits > 64 ? 64 : wbits);
            if (!row->ssa_def) {
                row->ssa_def = id;
                row->ssa_def_reg = (uint8_t)c;
            }
        }
    }
}

static void arch_ir_classify_lift(const RInsn *ri, const char *base,
                                  ArchIRRow *row)
{
    if (G.arch == REX_ARCH_X86_32) {
        IRRow tmp;
        memset(&tmp, 0, sizeof tmp);
        irp_classify_lift(ri->mnemonic, ri->operands, &tmp);
        row->lift_status = tmp.lift_status;
        row->lift_confidence = tmp.lift_confidence;
        row->lift_reason = tmp.lift_reason;
        row->assumption = tmp.assumption;
        row->segment_access = tmp.segment_access;
        return;
    }
    row->lift_status = IR_LIFT_FULL;
    row->lift_confidence = 1000;
    row->lift_reason = NULL;
    row->assumption = NULL;
    if (!ri->mnemonic[0] || !base[0]) {
        row->lift_status = IR_LIFT_UNSUPPORTED;
        row->lift_confidence = 0;
        row->lift_reason = "empty_mnemonic";
        return;
    }
    if (arch_ir_is_lealike(base) || arch_ir_is_mem_base(base)
        || !strncmp(base, "mov", 3) || !strncmp(base, "mvn", 3)
        || !strcmp(base, "nop") || !strcmp(base, "ret")
        || !strcmp(base, "retaa") || !strcmp(base, "retab")
        || !strcmp(base, "eret") || !strcmp(base, "yield")
        || !strcmp(base, "hint") || !strcmp(base, "isb")
        || !strcmp(base, "dsb") || !strcmp(base, "dmb")
        || !strcmp(base, "wfi") || !strcmp(base, "wfe")
        || !strcmp(base, "sev") || !strcmp(base, "sevl")
        || !strcmp(base, "svc") || !strcmp(base, "swi")
        || !strcmp(base, "hvc") || !strcmp(base, "smc")
        || !strcmp(base, "brk") || !strcmp(base, "hlt")
        || !strcmp(base, "udf") || !strcmp(base, "bkpt")
        || !strcmp(base, "b") || !strcmp(base, "bl")
        || !strcmp(base, "blx") || !strcmp(base, "blr")
        || !strcmp(base, "bx") || !strcmp(base, "br")
        || !strcmp(base, "cbz") || !strcmp(base, "cbnz")
        || !strcmp(base, "tbz") || !strcmp(base, "tbnz")
        || !strcmp(base, "push") || !strcmp(base, "pop")
        || !strcmp(base, "vpush") || !strcmp(base, "vpop")
        || !strcmp(base, "enter") || !strcmp(base, "leave")
        || !strcmp(base, "it"))
        return;
    static const char *const full_ops[] = {
        "add", "adds", "adc", "adcs", "sub", "subs", "sbc", "sbcs",
        "rsb", "rsbs", "rsc", "rscs", "neg", "negs", "inc", "dec",
        "and", "ands", "orr", "orrs", "orn", "orns", "eor", "eors",
        "bic", "bics", "lsl", "lsr", "asr", "ror", "rrx",
        "cmp", "cmn", "tst", "teq", "ccmp", "ccmn",
        "csel", "csinc", "csinv", "csneg", "cset", "csetm",
        "cinc", "cinv", "cneg",
        "mul", "muls", "mla", "mls", "madd", "msub", "mneg", "smnegl",
        "smull", "umull", "smlal", "umlal", "smulh", "umulh",
        "smaddl", "umaddl", "smsubl", "umsubl",
        "sdiv", "udiv", "rev", "rev16", "rev32", "rbit", "clz", "cls",
        "extr", "ubfx", "sbfx", "ubfiz", "sbfiz", "bfi", "bfc",
        "uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw"
    };
    for (size_t i = 0; i < sizeof full_ops / sizeof full_ops[0]; ++i)
        if (!strcmp(base, full_ops[i])) return;
    if (!strncmp(base, "ldrex", 5) || !strncmp(base, "strex", 5)
        || !strncmp(base, "ldax", 4) || !strncmp(base, "stlx", 4)
        || !strncmp(base, "ldar", 4) || !strncmp(base, "stlr", 4)) {
        row->lift_status = IR_LIFT_PARTIAL;
        row->lift_confidence = 780;
        row->lift_reason = "atomic_exclusive_ordered_model";
        row->assumption = "single-copy exclusive/acquire-release semantics";
        return;
    }
    if (base[0] == 'v' || base[0] == 'f'
        || !strncmp(base, "ld1", 3) || !strncmp(base, "st1", 3)
        || !strncmp(base, "ld2", 3) || !strncmp(base, "st2", 3)
        || !strncmp(base, "ld3", 3) || !strncmp(base, "st3", 3)
        || !strncmp(base, "ld4", 3) || !strncmp(base, "st4", 3)
        || !strcmp(base, "dup") || !strcmp(base, "ins")
        || !strcmp(base, "umov") || !strcmp(base, "smov")
        || !strcmp(base, "ext") || !strcmp(base, "tbl")
        || !strcmp(base, "tbx") || !strcmp(base, "zip")
        || !strcmp(base, "uzp") || !strcmp(base, "trn")
        || !strcmp(base, "movi") || !strcmp(base, "mvni")
        || !strcmp(base, "addv") || !strcmp(base, "cnt")
        || !strcmp(base, "fcsel") || !strcmp(base, "fcvt")
        || !strcmp(base, "fcvtzs") || !strcmp(base, "fcvtzu")
        || !strcmp(base, "scvtf") || !strcmp(base, "ucvtf")) {
        row->lift_status = IR_LIFT_PARTIAL;
        row->lift_confidence = 700;
        row->lift_reason = "vector_or_fp_opaque_model";
        row->assumption = "vector/FP side effects summarized";
        return;
    }
    if (!strncmp(base, "pld", 3) || !strncmp(base, "pli", 3)
        || !strncmp(base, "prfm", 4)) {
        row->lift_status = IR_LIFT_PARTIAL;
        row->lift_confidence = 820;
        row->lift_reason = "prefetch_hint";
        row->assumption = "prefetch has no architectural data effect";
        return;
    }
    row->lift_status = IR_LIFT_UNSUPPORTED;
    row->lift_confidence = 0;
    row->lift_reason = "unmodelled_instruction";
}

static uint8_t arch_ir_semantic(const cs_insn *ci, const RInsn *ri,
                                const char *base, uint8_t lift_status)
{
    if (lift_status == IR_LIFT_UNSUPPORTED) return IR_SEM_UNSUPPORTED;
    if (G.arch == REX_ARCH_X86_32)
        return irp_semantic(ri->mnemonic, ri->operands);
    if (arch_insn_is_call(ci) || !strcmp(base, "bl")
        || !strcmp(base, "blx") || !strcmp(base, "blr"))
        return IR_SEM_CALL;
    if (arch_insn_is_ret(ci)) return IR_SEM_RETURN;
    if (arch_insn_is_jump(ci) || !strcmp(base, "b")
        || !strcmp(base, "cbz") || !strcmp(base, "cbnz")
        || !strcmp(base, "tbz") || !strcmp(base, "tbnz"))
        return IR_SEM_BRANCH;
    if (!strcmp(base, "svc") || !strcmp(base, "swi")
        || !strcmp(base, "hvc") || !strcmp(base, "smc")
        || !strcmp(base, "brk") || !strcmp(base, "hlt")
        || !strcmp(base, "udf") || !strcmp(base, "bkpt")
        || !strcmp(base, "wfi") || !strcmp(base, "wfe")
        || !strcmp(base, "sev") || !strcmp(base, "sevl")
        || !strcmp(base, "dmb") || !strcmp(base, "dsb")
        || !strcmp(base, "isb"))
        return IR_SEM_SYSTEM;
    if (!strcmp(base, "push") || !strcmp(base, "pop")
        || !strcmp(base, "vpush") || !strcmp(base, "vpop")
        || !strcmp(base, "enter") || !strcmp(base, "leave")
        || ((!strcmp(base, "stp") || !strcmp(base, "ldp"))
            && irp_contains(ri->operands, "sp")))
        return IR_SEM_STACK;
    if (!strcmp(base, "cmp") || !strcmp(base, "cmn")
        || !strcmp(base, "tst") || !strcmp(base, "teq")
        || !strcmp(base, "ccmp") || !strcmp(base, "ccmn")
        || !strncmp(base, "csel", 4) || !strncmp(base, "csin", 4)
        || !strncmp(base, "cset", 4) || !strcmp(base, "cinc")
        || !strcmp(base, "cinv") || !strcmp(base, "cneg"))
        return IR_SEM_COMPARE;
    if (base[0] == 'v' || base[0] == 'f'
        || !strncmp(base, "ld1", 3) || !strncmp(base, "st1", 3)
        || !strncmp(base, "ld2", 3) || !strncmp(base, "st2", 3)
        || !strncmp(base, "ld3", 3) || !strncmp(base, "st3", 3)
        || !strncmp(base, "ld4", 3) || !strncmp(base, "st4", 3)
        || !strcmp(base, "dup") || !strcmp(base, "ins")
        || !strcmp(base, "umov") || !strcmp(base, "smov")
        || !strcmp(base, "ext") || !strcmp(base, "tbl")
        || !strcmp(base, "tbx") || !strcmp(base, "zip")
        || !strcmp(base, "uzp") || !strcmp(base, "trn")
        || !strcmp(base, "movi") || !strcmp(base, "mvni"))
        return IR_SEM_VECTOR;
    if (arch_ir_is_load_base(base)) return IR_SEM_LOAD;
    if (arch_ir_is_store_base(base)) return IR_SEM_STORE;
    if (!strncmp(base, "mov", 3) || !strncmp(base, "mvn", 3)
        || arch_ir_is_lealike(base) || !strncmp(base, "sxt", 3)
        || !strncmp(base, "uxt", 3) || !strncmp(base, "rev", 3)
        || !strcmp(base, "rbit") || !strcmp(base, "clz")
        || !strcmp(base, "cls") || !strcmp(base, "extr")
        || !strcmp(base, "bfi") || !strcmp(base, "bfc")
        || !strncmp(base, "ubfx", 4) || !strncmp(base, "sbfx", 4)
        || !strncmp(base, "ubfiz", 5) || !strncmp(base, "sbfiz", 5))
        return IR_SEM_MOVE;
    if (!strncmp(base, "add", 3) || !strncmp(base, "sub", 3)
        || !strncmp(base, "adc", 3) || !strncmp(base, "sbc", 3)
        || !strncmp(base, "rsb", 3) || !strncmp(base, "rsc", 3)
        || !strncmp(base, "and", 3) || !strncmp(base, "orr", 3)
        || !strncmp(base, "orn", 3) || !strncmp(base, "eor", 3)
        || !strncmp(base, "bic", 3) || !strncmp(base, "neg", 3)
        || !strncmp(base, "inc", 3) || !strcmp(base, "dec")
        || !strncmp(base, "lsl", 3) || !strncmp(base, "lsr", 3)
        || !strncmp(base, "asr", 3) || !strncmp(base, "ror", 3)
        || !strcmp(base, "rrx") || !strncmp(base, "mul", 3)
        || !strncmp(base, "mla", 3) || !strncmp(base, "mls", 3)
        || !strncmp(base, "madd", 4) || !strncmp(base, "msub", 4)
        || !strncmp(base, "smul", 4) || !strncmp(base, "umul", 4)
        || !strncmp(base, "sml", 3) || !strncmp(base, "uml", 3)
        || !strncmp(base, "sdiv", 4) || !strncmp(base, "udiv", 4)
        || !strncmp(base, "smadd", 5) || !strncmp(base, "umadd", 5)
        || !strncmp(base, "smsub", 5) || !strncmp(base, "umsub", 5))
        return IR_SEM_ALU;
    return IR_SEM_OTHER;
}

static uint32_t arch_ir_expr_key(const RInsn *ri, const ArchIRRow *row)
{
    uint64_t h = 1469598103934665603ull;
    const char *p = ri->mnemonic;
    while (*p) { h ^= (uint8_t)*p++; h *= 1099511628211ull; }
    p = ri->operands;
    while (*p) {
        uint8_t c = (uint8_t)*p++;
        if (c == ' ' || c == '\t') continue;
        h ^= c;
        h *= 1099511628211ull;
    }
    h ^= (uint64_t)row->uses | ((uint64_t)row->defs << 32);
    h *= 1099511628211ull;
    if (row->has_const) { h ^= row->cval; h *= 1099511628211ull; }
    if (row->alias_kind) {
        h ^= (uint64_t)row->alias_val ^ row->alias_kind;
        h *= 1099511628211ull;
    }
    return (uint32_t)(h ^ (h >> 32));
}

static void arch_ir_collect_slot_metadata(IRResult *ir, const ArchIRRow *row)
{
    if (row->alias_kind != 1) return;
    for (int s = 0; s < ir->nstack_slots; ++s) {
        if (ir->stack_slots[s].disp != (int32_t)row->alias_val) continue;
        if (row->address_taken) ir->stack_slots[s].address_taken = 1;
        if (row->mem_access & 2) ir->stack_slots[s].initialized = 1;
        if (row->type != IR_T_UNKNOWN && ir->stack_slots[s].type == IR_T_UNKNOWN)
            ir->stack_slots[s].type = row->type;
        return;
    }
}

static void arch_ir_run_passes(const CFG *cfg, uint64_t func_addr,
                               ArchIRResult *ar, ArchIRRow *rows, size_t nrows,
                               int *row_by_insn, const uint8_t *insn_reach,
                               uint64_t iterations)
{
    IRResult *ir = &ar->ir;
    ir->iterations = iterations ? iterations : 1;
    if (!cfg || !nrows) return;
    /* Reachability from the function entry over the recovered CFG. */
    uint8_t *block_reach = calloc(cfg->nblocks ? cfg->nblocks : 1, 1);
    int *bqueue = malloc((cfg->nblocks + 1) * sizeof *bqueue);
    if (block_reach && bqueue) {
        int start = arch_block_index(cfg, func_addr);
        if (start < 0 && cfg->nblocks) start = 0;
        if (start >= 0) {
            size_t qh = 0, qt = 0;
            bqueue[qt++] = start;
            block_reach[start] = 1;
            while (qh < qt) {
                int bi = bqueue[qh++];
                const RBlock *b = &cfg->blocks[bi];
                for (uint8_t e = 0; e < b->succ_count; ++e) {
                    int si = b->succ_va[e] ? arch_block_index(cfg, b->succ_va[e]) : -1;
                    if (si >= 0 && !block_reach[si]) {
                        block_reach[si] = 1;
                        bqueue[qt++] = si;
                    }
                }
            }
        }
        ir->blocks_total = cfg->nblocks;
        for (size_t bi = 0; bi < cfg->nblocks; ++bi)
            if (block_reach[bi]) ir->blocks_reachable++;
        ir->blocks_unreachable = ir->blocks_total - ir->blocks_reachable;
        if (ir->blocks_unreachable) {
            char d[96];
            snprintf(d, sizeof d, "%llu unreachable CFG block(s)",
                     (unsigned long long)ir->blocks_unreachable);
            irp_verify_add(ir, "unreachable_block", func_addr, d);
        }
    }
    free(block_reach);
    free(bqueue);

    /* First pass: lift classification, semantics, memory effects and types. */
    for (size_t i = 0; i < nrows; ++i) {
        ArchIRRow *row = &rows[i];
        if (row->insn_idx >= cfg->ninsns) continue;
        const RInsn *ri = &cfg->insns[row->insn_idx];
        char mnbuf[64];
        const char *base = arch_mnemonic_base(ri->mnemonic, mnbuf, sizeof mnbuf);
        const uint8_t *cp = ri->bytes;
        size_t cl = ri->size;
        uint64_t a = ri->va;
        const cs_insn *ci = NULL;
        if (cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn))
            ci = G.cfg_insn;
        arch_ir_classify_lift(ri, base, row);
        if (!ci) {
            row->lift_status = IR_LIFT_UNSUPPORTED;
            row->lift_confidence = 0;
            row->lift_reason = "decode_failed";
            row->semantic = IR_SEM_UNSUPPORTED;
        } else {
            row->semantic = arch_ir_semantic(ci, ri, base, row->lift_status);
        }
        if (row->semantic == IR_SEM_UNSUPPORTED)
            row->lift_status = IR_LIFT_UNSUPPORTED;
        if (row->mem_access) {
            if (row->alias_kind == 1) row->mem_class = 1;
            else if (row->alias_kind == 2) row->mem_class = 2;
            else if (row->alias_kind == 3) row->mem_class = 4;
            if (row->segment_access && row->mem_class == 0) row->mem_class = 2;
        }
        if (row->semantic == IR_SEM_LOAD)
            row->mem_access = row->mem_access ? row->mem_access : 1;
        if (row->semantic == IR_SEM_STORE)
            row->mem_access = row->mem_access & 1 ? 3 : 2;
        if (row->semantic == IR_SEM_CALL || row->semantic == IR_SEM_SYSTEM
            || row->semantic == IR_SEM_STRING || row->semantic == IR_SEM_BRANCH
            || row->semantic == IR_SEM_RETURN)
            row->side_effect = 2;
        else if (row->mem_access & 2)
            row->side_effect = 1;
        else if (row->mem_access & 1)
            row->side_effect = 0;
        row->is_branch = (uint8_t)(row->semantic == IR_SEM_BRANCH);
        if (ri->code_target_count && (row->is_branch || row->semantic == IR_SEM_CALL))
            row->branch_target = ri->code_target[0];
        if (row->is_branch && ri->code_target_count)
            row->branch_target = ri->code_target[0];

        if (insn_reach && !insn_reach[row->insn_idx]) {
            row->unreachable = 1;
            ir->unreachable_rows++;
        }
        if (row->lift_status == IR_LIFT_FULL) ir->lifted_rows++;
        else if (row->lift_status == IR_LIFT_PARTIAL) ir->partial_lift_rows++;
        else ir->unsupported_rows++;

        unsigned bits = row->width ? row->width
                         : (G.arch == REX_ARCH_AARCH64 ? 64u : 32u);
        unsigned hbits = bits;
        uint8_t t = irp_type_from_width(bits, row->ext, row->origins,
                                        ri->mnemonic, arch_ir_is_lealike(base));
        if (arch_ir_is_lealike(base)) t = IR_T_PTR;
        else if (row->semantic == IR_SEM_COMPARE
                 || !strcmp(base, "cbz") || !strcmp(base, "cbnz")
                 || !strcmp(base, "tbz") || !strcmp(base, "tbnz")) t = IR_T_BOOL;
        else if (row->semantic == IR_SEM_VECTOR)
            t = hbits == 64 ? IR_T_F64 : IR_T_F32;
        else if (row->semantic == IR_SEM_CALL)
            t = hbits == 64 ? IR_T_I64 : IR_T_I32;
        else if (row->semantic == IR_SEM_LOAD || row->semantic == IR_SEM_STORE) {
            if (t == IR_T_UNKNOWN)
                t = hbits == 64 ? IR_T_U64 : IR_T_U32;
        }
        if (t == IR_T_UNKNOWN) {
            if (row->semantic == IR_SEM_MOVE)
                t = hbits >= 64 ? IR_T_U64 : IR_T_U32;
            else if (row->semantic == IR_SEM_ALU)
                t = hbits >= 64 ? IR_T_U64 : IR_T_U32;
        }
        row->type = t;
        if (row->type != IR_T_UNKNOWN) ir->typed_rows++;
        if (row->alias_kind == 1 && row->width)
            ir_collect_slot(ir, (int32_t)row->alias_val, row->width);

        if (row->semantic == IR_SEM_CALL) {
            ir->calls_total++;
            const RexImportSlot *islot = NULL;
            if (row->has_call_target) {
                const RexImportSlot *stub = import_find_stub(row->call_target);
                if (stub) islot = stub;
                else {
                    const RexImportSlot *slot = import_find_slot(row->call_target);
                    if (slot) islot = slot;
                }
            } else if (row->alias_kind == 2) {
                islot = import_find_slot((uint64_t)row->alias_val);
            }
            if (islot) {
                row->has_call_target = 1;
                row->indirect_call_target = 1;
                row->call_target = islot->va;
                row->call_target_kind = 2;
                row->call_import_name = islot->name;
                row->call_import_name_len = islot->name_len;
                row->call_import_library = islot->library;
                row->call_import_library_len = islot->library_len;
                row->call_confidence = ICONF_EXACT;
            }
            if (row->has_call_target) {
                ir->calls_resolved++;
                if (row->call_target_kind == 2) {
                    /* resolved import slot */
                } else if (row->call_confidence == ICONF_VTABLE
                           || row->call_vtable || row->call_vtable_candidate) {
                    row->call_target_kind = 4;
                    ir->calls_devirtualized++;
                } else if (row->indirect_call_target) {
                    row->call_target_kind = 3;
                } else {
                    row->call_target_kind = 1;
                }
            } else {
                ir->calls_unresolved++;
                row->call_target_kind = 0;
            }
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (row->call_import_name && row->call_import_name_len) {
                nm = row->call_import_name;
                nl = row->call_import_name_len;
            } else if (row->has_call_target
                       && find_name_for_target(row->call_target, &nm, &nl)
                       && nm) {
                /* direct/PLT target name */
            }
            if (nm) {
                int max_only = 0;
                int arity = dec_known_arity(nm, nl, &max_only);
                if (arity >= 0) {
                    row->call_arity = (uint8_t)(arity > 255 ? 255 : arity);
                    row->call_arity_confidence = max_only ? 700 : 900;
                    ir->calls_arity_known++;
                } else {
                    ir->calls_unknown_arity++;
                }
            } else {
                ir->calls_unknown_arity++;
            }
        }
        if (row->has_const && (row->semantic == IR_SEM_ALU
                               || row->semantic == IR_SEM_COMPARE
                               || row->semantic == IR_SEM_MOVE)) {
            row->const_folded = 1;
            ir->const_folds++;
        }
    }

    /* Value numbering over expression keys. */
    size_t hcap = 16;
    while (hcap < nrows * 2 + 8 && hcap < (1u << 21)) hcap *= 2;
    uint32_t *hkeys = calloc(hcap, sizeof *hkeys);
    uint32_t *hvals = calloc(hcap, sizeof *hvals);
    if (hkeys && hvals) {
        uint32_t next_vn = 0;
        for (size_t i = 0; i < nrows; ++i) {
            ArchIRRow *row = &rows[i];
            if (row->insn_idx >= cfg->ninsns) continue;
            uint32_t key = arch_ir_expr_key(&cfg->insns[row->insn_idx], row);
            row->expr_key = key;
            size_t pos = key & (hcap - 1);
            uint32_t found = 0;
            while (hkeys[pos]) {
                if (hkeys[pos] == key) { found = hvals[pos]; break; }
                pos = (pos + 1) & (hcap - 1);
            }
            if (!found) {
                if (!key) key = 1;
                next_vn++;
                hkeys[pos] = key;
                hvals[pos] = found = next_vn;
                ir->vn_unique++;
            } else if (row->side_effect == 0) {
                row->value_number_dup = 1;
                ir->vn_redundant++;
            }
            row->value_number = found;
            ir->vn_total++;
        }
    }
    free(hkeys);
    free(hvals);

    /* Dead definitions, uninitialised stack reads and verification list. */
    int32_t written_stack[IR_MAX_SLOTS];
    size_t nwritten = 0;
    for (size_t i = 0; i < nrows; ++i) {
        const ArchIRRow *row = &rows[i];
        if (row->alias_kind != 1 || !(row->mem_access & 2)) continue;
        int found = 0;
        for (size_t k = 0; k < nwritten; ++k)
            if (written_stack[k] == (int32_t)row->alias_val) { found = 1; break; }
        if (!found && nwritten < IR_MAX_SLOTS)
            written_stack[nwritten++] = (int32_t)row->alias_val;
    }
    for (size_t i = 0; i < nrows; ++i) {
        ArchIRRow *row = &rows[i];
        if (row->insn_idx >= cfg->ninsns) continue;
        const RInsn *ri = &cfg->insns[row->insn_idx];
        if (row->defs && !row->side_effect && row->flags_def == 0
            && (row->defs & (uint32_t)row->live_out) == 0) {
            row->dead_def = 1;
            ir->dead_defs++;
        }
        if (row->alias_kind == 1 && (row->mem_access & 1)
            && row->alias_val < 0) {
            int found = 0;
            for (size_t k = 0; k < nwritten; ++k)
                if (written_stack[k] == (int32_t)row->alias_val) { found = 1; break; }
            if (!found) {
                row->uninit_read = 1;
                ir->uninit_reads++;
                if (ir->nverify < 12) {
                    char d[80];
                    snprintf(d, sizeof d, "stack slot %lld read before write",
                             (long long)row->alias_val);
                    irp_verify_add(ir, "uninitialized_stack_read", ri->va, d);
                }
            }
        }
        if (row->lift_status == IR_LIFT_UNSUPPORTED && ir->nverify < 24) {
            char d[80];
            snprintf(d, sizeof d, "instruction not lifted: %s",
                     ri->mnemonic);
            irp_verify_add(ir, "unsupported_instruction", ri->va, d);
        }
        unsigned conf = row->lift_confidence;
        if (row->unreachable) conf = conf > 200 ? conf - 200 : 0;
        if (row->uninit_read) conf = conf > 300 ? conf - 300 : 0;
        if (row->semantic == IR_SEM_CALL && !row->has_call_target
            && row->call_target_kind == 0)
            conf = conf > 150 ? conf - 150 : 0;
        row->node_confidence = (uint16_t)(conf > 1000 ? 1000 : conf);
        if (row->semantic == IR_SEM_CALL && row->has_call_target
            && row->call_target_kind != 0) {
            if (row->node_confidence < 950
                && row->lift_status != IR_LIFT_UNSUPPORTED)
                row->node_confidence = 950;
        }
        arch_ir_collect_slot_metadata(ir, row);
    }

    /* Mem SSA version numbers in block order. */
    uint32_t memv = 1;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            size_t ii = b->first_insn + k;
            int rj = ii < cfg->ninsns ? row_by_insn[ii] : -1;
            if (rj < 0 || (size_t)rj >= nrows) continue;
            ArchIRRow *row = &rows[rj];
            row->mem_in = memv;
            if ((row->mem_access & 2) || row->semantic == IR_SEM_CALL
                || row->semantic == IR_SEM_SYSTEM
                || row->semantic == IR_SEM_STRING)
                memv++;
            row->mem_out = memv;
        }
    }
    /* Aggregate return-width evidence from return rows. */
    int have_ret = 0;
    uint8_t rw = 0, re = 0;
    for (size_t i = 0; i < nrows; ++i) {
        const ArchIRRow *row = &rows[i];
        if (!row->is_ret || !row->ret_width) continue;
        if (!have_ret) {
            rw = row->ret_width;
            re = row->ret_ext;
            have_ret = 1;
        } else if (rw != row->ret_width) {
            rw = 0;
        }
        if (re != row->ret_ext) re = 0;
    }
    if (have_ret) {
        ir->return_width = rw;
        ir->return_ext = re;
    }
}

static const CFG *g_arch_ir_sort_cfg;
static int arch_ir_row_cmp(const void *a, const void *b)
{
    const ArchIRRow *ra = a, *rb = b;
    uint64_t va = g_arch_ir_sort_cfg->insns[ra->insn_idx].va;
    uint64_t vb = g_arch_ir_sort_cfg->insns[rb->insn_idx].va;
    return va < vb ? -1 : va > vb ? 1 : 0;
}

static ArchIRResult *arch_ir_analyze(const CFG *cfg, uint64_t func_addr)
{
    ArchIRResult *ar = calloc(1, sizeof *ar);
    if (!ar) return NULL;
    if (!cfg) return ar;
    if (cfg->ninsns > ARCH_IR_MAX_ROWS || cfg->nblocks > ARCH_IR_MAX_BLOCKS) {
        return ar;
    }
    if (G.arch == REX_ARCH_X86_32) {
        if (ir_analyze_cfg_ex(cfg, func_addr, &ar->ir, 1) != AN_OK) {
            free(ar);
            return NULL;
        }
        ar->use_ir = 1;
        if (!ar->ir.return_width)
            ar->ir.return_width = arch_detect_ret_width(
                &(ArchDec){ .cfg = cfg, .func_addr = func_addr });
    } else if (G.arch == REX_ARCH_ARM || G.arch == REX_ARCH_AARCH64) {
        size_t nb = cfg->nblocks;
        size_t ni = cfg->ninsns;
        if (!ni) return ar;
        ArchIRRow *rows = calloc(ni, sizeof *rows);
        ArchIRState *ins = calloc(nb ? nb : 1, sizeof *ins);
        uint8_t *have = calloc(nb ? nb : 1, 1);
        uint8_t *in_queue = calloc(nb ? nb : 1, 1);
        int *queue = malloc((nb * 8 + 16) * sizeof *queue);
        if (!rows || !ins || !have || !in_queue || !queue) {
            free(rows); free(ins); free(have); free(in_queue); free(queue);
            free(ar);
            return NULL;
        }
        for (size_t i = 0; i < ni; ++i) rows[i].insn_idx = i;
        int entry = arch_block_index(cfg, func_addr);
        if (entry < 0 && nb) entry = 0;
        if (entry >= 0) {
            uint32_t argc = G.arch == REX_ARCH_AARCH64 ? 8u : 4u;
            for (uint32_t a = 0; a < argc; ++a)
                ins[entry].origins[a] = 1u << a;
            have[entry] = 1;
        }
        size_t qh = 0, qt = 0, qcap = nb * 8 + 16;
        if (entry >= 0) { queue[qt++] = entry; in_queue[entry] = 1; }
        uint64_t iterations = 0;
        uint32_t ptr_args = 0;
        while (qh < qt) {
            int bi = queue[qh++];
            in_queue[bi] = 0;
            iterations++;
            ArchIRState st = ins[bi];
            const RBlock *blk = &cfg->blocks[bi];
            for (uint32_t k = 0; k < blk->insn_count; ++k) {
                size_t ii = blk->first_insn + k;
                if (ii >= ni) break;
                const RInsn *ri = &cfg->insns[ii];
                const uint8_t *cp = ri->bytes;
                size_t cl = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn))
                    continue;
                arch_ir_transfer(cfg, ri, G.cfg_insn, &st, &rows[ii],
                                 &ptr_args);
            }
            for (uint8_t e = 0; e < blk->succ_count; ++e) {
                uint64_t sv = blk->succ_va[e];
                if (!sv) continue;
                int si = arch_block_index(cfg, sv);
                if (si < 0 || si >= (int)nb) continue;
                int changed = 0;
                if (!have[si]) {
                    ins[si] = st;
                    have[si] = 1;
                    changed = 1;
                } else {
                    arch_ir_state_merge(&ins[si], &st, &changed);
                }
                if (changed && !in_queue[si] && qt < qcap) {
                    queue[qt++] = si;
                    in_queue[si] = 1;
                }
            }
            if (qh > 0 && qh == qt && qt + nb > qcap) {
                qh = 0;
                qt = 0;
                for (size_t i = 0; i < nb; ++i)
                    if (in_queue[i]) queue[qt++] = (int)i;
                qh = 0;
            }
        }
        /* Backward register/flags liveness (bit 32 represents flags). */
        uint64_t *buse = calloc(nb ? nb : 1, sizeof *buse);
        uint64_t *bdef = calloc(nb ? nb : 1, sizeof *bdef);
        uint64_t *bin = calloc(nb ? nb : 1, sizeof *bin);
        uint64_t *bout = calloc(nb ? nb : 1, sizeof *bout);
        if (buse && bdef && bin && bout) {
            for (size_t bi = 0; bi < nb; ++bi) {
                const RBlock *blk = &cfg->blocks[bi];
                uint64_t use = 0, def = 0;
                for (uint32_t k = 0; k < blk->insn_count; ++k) {
                    size_t ii = blk->first_insn + k;
                    if (ii >= ni) break;
                    uint64_t um = rows[ii].uses
                        | (rows[ii].flags_use ? (1ull << 32) : 0);
                    uint64_t dm = rows[ii].defs
                        | (rows[ii].flags_def ? (1ull << 32) : 0);
                    use |= um & ~def;
                    def |= dm;
                }
                buse[bi] = use;
                bdef[bi] = def;
            }
            for (int round = 0; round < 256; ++round) {
                int changed = 0;
                for (size_t bi = nb; bi-- > 0;) {
                    const RBlock *blk = &cfg->blocks[bi];
                    uint64_t out = 0;
                    for (uint8_t e = 0; e < blk->succ_count; ++e) {
                        int si = blk->succ_va[e]
                            ? arch_block_index(cfg, blk->succ_va[e]) : -1;
                        if (si >= 0 && si < (int)nb) out |= bin[si];
                    }
                    uint64_t in = buse[bi] | (out & ~bdef[bi]);
                    if (out != bout[bi] || in != bin[bi]) {
                        bout[bi] = out;
                        bin[bi] = in;
                        changed = 1;
                    }
                }
                if (!changed) break;
            }
            for (size_t bi = 0; bi < nb; ++bi) {
                const RBlock *blk = &cfg->blocks[bi];
                uint64_t live = bout[bi];
                for (uint32_t k = blk->insn_count; k-- > 0;) {
                    size_t ii = blk->first_insn + k;
                    if (ii >= ni) continue;
                    rows[ii].live_out = live;
                    uint64_t um = rows[ii].uses
                        | (rows[ii].flags_use ? (1ull << 32) : 0);
                    uint64_t dm = rows[ii].defs
                        | (rows[ii].flags_def ? (1ull << 32) : 0);
                    live = (live & ~dm) | um;
                }
            }
        }
        free(buse);
        free(bdef);
        free(bin);
        free(bout);

        g_arch_ir_sort_cfg = cfg;
        if (ni > 1) qsort(rows, ni, sizeof *rows, arch_ir_row_cmp);
        ar->arows = rows;
        ar->narows = ni;
        int *row_by_insn = malloc(ni * sizeof *row_by_insn);
        uint8_t *insn_reach = calloc(ni, 1);
        if (row_by_insn && insn_reach) {
            for (size_t i = 0; i < ni; ++i) row_by_insn[i] = -1;
            for (size_t i = 0; i < ni; ++i) {
                size_t idx = rows[i].insn_idx;
                if (idx < ni) row_by_insn[idx] = (int)i;
            }
            uint8_t *breach = calloc(nb ? nb : 1, 1);
            int *bq = malloc((nb + 1) * sizeof *bq);
            if (breach && bq && entry >= 0) {
                size_t qh2 = 0, qt2 = 0;
                bq[qt2++] = entry;
                breach[entry] = 1;
                while (qh2 < qt2) {
                    int bi = bq[qh2++];
                    const RBlock *blk = &cfg->blocks[bi];
                    for (uint32_t k = 0; k < blk->insn_count; ++k)
                        if (blk->first_insn + k < ni)
                            insn_reach[blk->first_insn + k] = 1;
                    for (uint8_t e = 0; e < blk->succ_count; ++e) {
                        int si = blk->succ_va[e]
                            ? arch_block_index(cfg, blk->succ_va[e]) : -1;
                        if (si >= 0 && si < (int)nb && !breach[si]) {
                            breach[si] = 1;
                            bq[qt2++] = si;
                        }
                    }
                }
            }
            free(breach);
            free(bq);
            arch_ir_run_passes(cfg, func_addr, ar, rows, ni,
                               row_by_insn, insn_reach, iterations);
        }
        free(row_by_insn);
        free(insn_reach);
        free(ins);
        free(have);
        free(in_queue);
        free(queue);
        ar->ir.pointer_args_mask = ptr_args;
    }
    /* Shared architecture argument/return inference for pointer_args and the
       decompiler-facing metadata. */
    ArchDec ad;
    memset(&ad, 0, sizeof ad);
    ad.cfg = cfg;
    ad.func_addr = func_addr;
    arch_infer_args(&ad);
    ar->arg_count = ad.arg_count;
    memcpy(ar->arg_ptr, ad.arg_ptr, sizeof ar->arg_ptr);
    if (!ar->ir.return_width)
        ar->ir.return_width = arch_detect_ret_width(&ad);
    return ar;
}

static void arch_ir_free(ArchIRResult *ar)
{
    if (!ar) return;
    if (ar->use_ir) ir_result_free(&ar->ir);
    else {
        free(ar->arows);
        free(ar->ir.verify);
    }
    free(ar);
}

static void arch_ir_copy_irrow(const IRRow *src, ArchIRRow *dst)
{
    memset(dst, 0, sizeof *dst);
    dst->insn_idx = src->insn_idx;
    dst->uses = src->uses;
    dst->defs = src->defs;
    dst->flags_use = src->flags_use;
    dst->flags_def = src->flags_def;
    dst->has_const = src->has_const;
    dst->cval = src->cval;
    dst->origins = src->origins;
    dst->has_call_target = src->has_call_target;
    dst->indirect_call_target = src->indirect_call_target;
    dst->call_target = src->call_target;
    dst->call_confidence = src->call_confidence;
    dst->call_vtable_candidate = src->call_vtable_candidate;
    dst->call_origin = src->call_origin;
    dst->call_slot = src->call_slot;
    dst->call_vtable = src->call_vtable;
    dst->ssa_def_reg = src->ssa_def_reg;
    dst->ssa_def = src->ssa_def;
    dst->width = src->width;
    dst->ext = src->ext;
    dst->alias_kind = src->alias_kind;
    dst->alias_val = src->alias_val;
    dst->live_out = (uint64_t)(src->live_out & 0xffffu);
    if (src->live_out & (1u << 16)) dst->live_out |= 1ull << 32;
    dst->is_ret = src->is_ret;
    dst->ret_width = src->ret_width;
    dst->ret_ext = src->ret_ext;
    dst->lift_status = src->lift_status;
    dst->lift_confidence = src->lift_confidence;
    dst->lift_reason = src->lift_reason;
    dst->assumption = src->assumption;
    dst->semantic = src->semantic;
    dst->mem_access = src->mem_access;
    dst->mem_class = src->mem_class;
    dst->segment_access = src->segment_access;
    dst->type = src->type;
    dst->address_taken = src->address_taken;
    dst->side_effect = src->side_effect;
    dst->dead_def = src->dead_def;
    dst->unreachable = src->unreachable;
    dst->uninit_read = src->uninit_read;
    dst->const_folded = src->const_folded;
    dst->value_number_dup = src->value_number_dup;
    dst->call_target_kind = src->call_target_kind;
    dst->call_arity = src->call_arity;
    dst->call_arity_confidence = src->call_arity_confidence;
    dst->call_import_name = src->call_import_name;
    dst->call_import_name_len = src->call_import_name_len;
    dst->call_import_library = src->call_import_library;
    dst->call_import_library_len = src->call_import_library_len;
    dst->node_confidence = src->node_confidence;
    dst->is_branch = src->is_branch;
    dst->value_number = src->value_number;
    dst->expr_key = src->expr_key;
    dst->mem_in = src->mem_in;
    dst->mem_out = src->mem_out;
    dst->branch_target = src->branch_target;
    dst->is_call = (uint8_t)(src->semantic == IR_SEM_CALL);
}

static void arch_ir_emit_mask(Buf *out, uint32_t mask)
{
    buf_ch(out, '[');
    int first = 1;
    unsigned width = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
    for (int r = 0; r < (int)ARCH_IR_REGS; ++r) {
        if (!(mask & (1u << r))) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        const char *nm = arch_reg_name(r, width);
        buf_json_cstr(out, nm, strlen(nm));
    }
    buf_ch(out, ']');
}

static void arch_ir_emit_live(Buf *out, uint64_t mask)
{
    buf_ch(out, '[');
    int first = 1;
    unsigned width = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
    for (int r = 0; r < (int)ARCH_IR_REGS; ++r) {
        if (!(mask & (1ull << r))) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        const char *nm = arch_reg_name(r, width);
        buf_json_cstr(out, nm, strlen(nm));
    }
    if (mask & (1ull << 32)) {
        if (!first) buf_ch(out, ',');
        buf_json_cstr(out, "flags", 5);
    }
    buf_ch(out, ']');
}

static void arch_ir_emit_metrics(Buf *out, const CFG *cfg, ArchIRResult *ar,
                                 int *first)
{
    if (!ar) return;
    if (ar->use_ir || !ar->arows) {
        irp_emit_metrics(out, cfg, &ar->ir, first);
        return;
    }
    IRRow *shim = calloc(ar->narows ? ar->narows : 1, sizeof *shim);
    if (shim) {
        for (size_t i = 0; i < ar->narows; ++i) {
            shim[i].insn_idx = (uint32_t)ar->arows[i].insn_idx;
            shim[i].lift_status = ar->arows[i].lift_status;
        }
        ar->ir.rows = shim;
        ar->ir.nrows = ar->narows;
    }
    irp_emit_metrics(out, cfg, &ar->ir, first);
    ar->ir.rows = NULL;
    ar->ir.nrows = 0;
    free(shim);
}

static void arch_ir_collect_verify(const CFG *cfg, ArchIRResult *ar,
                                   DecVerify *v)
{
    if (!v) return;
    dec_verify_collect(cfg, ar ? &ar->ir : NULL, v);
}

static void arch_ir_merge_verify(ArchIRResult *ar, const DecVerify *v)
{
    if (ar) dec_verify_merge_ir(v, &ar->ir);
}

static uint64_t arch_ir_unsupported_rows(const ArchIRResult *ar)
{
    return ar ? ar->ir.unsupported_rows : 0;
}

static uint32_t arch_ir_unresolved_calls(const ArchIRResult *ar)
{
    return ar ? (uint32_t)ar->ir.calls_unresolved : 0;
}

static int arch_ir_emit_row(Buf *out, const CFG *cfg, const ArchIRRow *row,
                            uint64_t live_out)
{
    if (!row || row->insn_idx >= cfg->ninsns) return 0;
    const RInsn *ri = &cfg->insns[row->insn_idx];
    buf_ch(out, '{');
    int rf = 1;
    buf_hex_field(out, "va", ri->va, &rf);
    buf_key(out, "mnemonic", &rf);
    buf_json_str(out, (const uint8_t *)ri->mnemonic,
                 strnlen(ri->mnemonic, sizeof ri->mnemonic));
    buf_key(out, "operands", &rf);
    buf_json_str(out, (const uint8_t *)ri->operands,
                 strnlen(ri->operands, sizeof ri->operands));
    buf_key(out, "uses", &rf);
    arch_ir_emit_mask(out, row->uses);
    buf_key(out, "defs", &rf);
    arch_ir_emit_mask(out, row->defs);
    if (row->implicit_uses) {
        buf_key(out, "implicit_uses", &rf);
        arch_ir_emit_mask(out, row->implicit_uses);
    }
    if (row->implicit_defs) {
        buf_key(out, "implicit_defs", &rf);
        arch_ir_emit_mask(out, row->implicit_defs);
    }
    if (row->has_const)
        buf_hex_field(out, "const", row->cval, &rf);
    if (row->origins) {
        buf_key(out, "origins", &rf);
        arch_ir_emit_mask(out, row->origins);
    }
    if (row->has_call_target)
        buf_hex_field(out, "call_target", row->call_target, &rf);
    if (row->call_confidence != ICONF_NONE) {
        const char *cs = call_confidence_str(row->call_confidence);
        buf_key(out, "call_confidence", &rf);
        buf_json_cstr(out, cs, strlen(cs));
    }
    if (row->call_vtable_candidate) {
        buf_dec_field(out, "vtable_slot",
                      (uint64_t)(row->call_slot < 0 ? 0 : row->call_slot), &rf);
        if (row->call_origin) {
            buf_key(out, "receiver_origins", &rf);
            arch_ir_emit_mask(out, row->call_origin);
        }
    }
    if (row->call_vtable)
        buf_hex_field(out, "vtable", row->call_vtable, &rf);
    if (row->ssa_def) {
        buf_key(out, "ssa_def", &rf);
        buf_ch(out, '{');
        int sf = 1;
        unsigned width = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
        const char *rn = arch_reg_name(row->ssa_def_reg, width);
        buf_str_field(out, "reg", (const uint8_t *)rn, strlen(rn), &sf);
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
    const char *ls = row->lift_status == IR_LIFT_FULL ? "full"
                   : row->lift_status == IR_LIFT_PARTIAL ? "partial"
                   : "unsupported";
    buf_json_cstr(out, ls, strlen(ls));
    buf_key(out, "type", &rf);
    const char *tn = ir_type_name(row->type);
    buf_json_cstr(out, tn, strlen(tn));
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
            buf_json_str(out, row->call_import_library,
                         row->call_import_library_len);
        }
        if (row->call_arity || row->call_arity_confidence) {
            buf_dec_field(out, "call_arity", row->call_arity, &rf);
            buf_dec_field(out, "call_arity_confidence",
                          row->call_arity_confidence, &rf);
        }
        if (row->call_target_kind) {
            static const char *const tk[] = {
                "unresolved", "direct", "import", "pointer", "vtable"
            };
            const char *tkn = tk[row->call_target_kind <= 4
                                 ? row->call_target_kind : 0];
            buf_key(out, "target_kind", &rf);
            buf_json_cstr(out, tkn, strlen(tkn));
        }
    }
    if (row->is_branch && row->branch_target)
        buf_hex_field(out, "branch_target", row->branch_target, &rf);
    buf_key(out, "live_out", &rf);
    arch_ir_emit_live(out, live_out);
    buf_ch(out, '}');
    return 1;
}

static int emit_arch_ir_query(Buf *out, uint64_t va, uint64_t limit)
{
    if (limit == 0 || limit > 4096) limit = 512;
    RexFunc f;
    if (!fast_resolve_func(va, &f, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(f.addr, f.end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (f.end == 0) f.end = cfg.computed_end;
    if (cfg.nblocks > 1)
        qsort(cfg.blocks, cfg.nblocks, sizeof *cfg.blocks, rblock_compare);
    if (!cfg_ensure_handle()) { cfg_free(&cfg); return AN_ERR_OOM; }
    if (cfg.ninsns > ARCH_IR_MAX_ROWS || cfg.nblocks > ARCH_IR_MAX_BLOCKS) {
        cfg_free(&cfg);
        return AN_ERR_ARGS;
    }
    ArchIRResult *ar = arch_ir_analyze(&cfg, f.addr);
    if (!ar) { cfg_free(&cfg); return AN_ERR_OOM; }
    size_t ni = cfg.ninsns;
    buf_ch(out, '{');
    int fld = 1;
    buf_dec_field(out, "schema_version", 1, &fld);
    buf_hex_field(out, "addr", f.addr, &fld);
    buf_hex_field(out, "end", f.end > f.addr ? f.end : cfg.computed_end, &fld);
    buf_key(out, "name", &fld);
    emit_func_name(out, &f);
    buf_dec_field(out, "blocks", cfg.nblocks, &fld);
    buf_dec_field(out, "instructions", ni, &fld);
    unsigned retw = ar->ir.return_width ? ar->ir.return_width
                    : (G.arch == REX_ARCH_AARCH64 ? 64u : 32u);
    buf_dec_field(out, "return_width", retw, &fld);
    if (ar->ir.return_ext) {
        buf_key(out, "return_extend", &fld);
        const char *es = ar->ir.return_ext == 1 ? "sign" : "zero";
        buf_json_cstr(out, es, strlen(es));
    }
    buf_key(out, "pointer_args", &fld);
    buf_ch(out, '[');
    {
        int first = 1;
        for (int i = 0; i < ar->arg_count && i < 8; ++i) {
            int ptr = ar->arg_ptr[i] != 0;
            if (!ptr && G.arch != REX_ARCH_X86_32
                && (ar->ir.pointer_args_mask & (1u << i)))
                ptr = 1;
            if (!ptr) continue;
            if (!first) buf_ch(out, ',');
            first = 0;
            const char *nm = G.arch == REX_ARCH_X86_32
                ? arch_arg_names[i] : arch_reg_name(
                    i, G.arch == REX_ARCH_AARCH64 ? 64 : 32);
            buf_json_cstr(out, nm, strlen(nm));
        }
    }
    buf_ch(out, ']');
    if (ar->ir.nstack_slots) {
        buf_key(out, "stack_slots", &fld);
        buf_ch(out, '[');
        for (int i = 0; i < ar->ir.nstack_slots; ++i) {
            if (i) buf_ch(out, ',');
            buf_ch(out, '{');
            int sf = 1;
            buf_i64_field(out, "offset", ar->ir.stack_slots[i].disp, &sf);
            buf_dec_field(out, "width", ar->ir.stack_slots[i].width, &sf);
            buf_key(out, "type", &sf);
            const char *stn = ir_type_name(ar->ir.stack_slots[i].type);
            buf_json_cstr(out, stn, strlen(stn));
            buf_bool_field(out, "address_taken",
                           ar->ir.stack_slots[i].address_taken, &sf);
            buf_bool_field(out, "initialized",
                           ar->ir.stack_slots[i].initialized, &sf);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    arch_ir_emit_metrics(out, &cfg, ar, &fld);
    if (ar->ir.nfield_offsets) {
        buf_key(out, "field_offsets", &fld);
        buf_ch(out, '[');
        for (int i = 0; i < ar->ir.nfield_offsets; ++i) {
            if (i) buf_ch(out, ',');
            buf_i64(out, ar->ir.field_offsets[i]);
        }
        buf_ch(out, ']');
    }
    buf_dec_field(out, "iterations", ar->ir.iterations ? ar->ir.iterations : 1,
                  &fld);
    buf_key(out, "items", &fld);
    buf_ch(out, '[');
    size_t emitted = 0;
    if (ar->use_ir) {
        for (size_t i = 0; i < ar->ir.nrows && emitted < limit; ++i) {
            if (emitted) buf_ch(out, ',');
            ArchIRRow tmp;
            arch_ir_copy_irrow(&ar->ir.rows[i], &tmp);
            if (!arch_ir_emit_row(out, &cfg, &tmp, tmp.live_out)) {
                /* keep output well-formed for isolated decode failure */
            }
            emitted++;
        }
    } else {
        for (size_t i = 0; i < ar->narows && emitted < limit; ++i) {
            if (emitted) buf_ch(out, ',');
            arch_ir_emit_row(out, &cfg, &ar->arows[i], ar->arows[i].live_out);
            emitted++;
        }
    }
    buf_ch(out, ']');
    buf_key(out, "stop_reason", &fld);
    buf_json_cstr(out, ni > limit ? "line_limit" : "complete",
                  ni > limit ? 10 : 8);
    buf_bool_field(out, "truncated", ni > limit, &fld);
    buf_ch(out, '}');
    arch_ir_free(ar);
    cfg_free(&cfg);
    return AN_OK;
}
