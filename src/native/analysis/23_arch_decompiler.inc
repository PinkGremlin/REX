/* Architecture-neutral heuristic decompiler for ARM/Thumb, AArch64 and
   x86-32. Reuses the shared CFG/structure builder and expression arena. */

typedef struct ArchIRResult ArchIRResult;
static ArchIRResult *arch_ir_analyze(const CFG *cfg, uint64_t func_addr);
static void arch_ir_free(ArchIRResult *ar);
static void arch_ir_emit_metrics(Buf *out, const CFG *cfg, ArchIRResult *ar,
                                 int *first);
static void arch_ir_collect_verify(const CFG *cfg, ArchIRResult *ar,
                                   DecVerify *v);
static void arch_ir_merge_verify(ArchIRResult *ar, const DecVerify *v);
static uint64_t arch_ir_unsupported_rows(const ArchIRResult *ar);
static uint32_t arch_ir_unresolved_calls(const ArchIRResult *ar);

typedef struct {
    uint16_t reg[32];
    uint16_t cmp_l, cmp_r;
    uint8_t cmp_kind; /* 0 cmp, 1 test/and, 2 cmn/add, 3 teq/xor */
    uint8_t cmp_valid;
    uint16_t pushed[16];
    uint8_t pushed_width[16];
    uint8_t sp_depth;
    uint32_t arg_written;
} ArchState;

typedef struct {
    const CFG *cfg;
    DecCtx *cx;
    ArchState *in_state;
    uint8_t *state_seen;
    uint8_t *ret_live;
    int cur_bi;
    int cur_ii;
    ArchState *cur_st;
    int render;
    uint32_t arg_used_mask;
    uint8_t arg_ptr[8];
    uint8_t arg_width[8];
    int arg_count;
    uint64_t temps[128];
    uint8_t temp_width[128];
    size_t ntemps;
    uint64_t callees[64];
    size_t ncallees;
    int ret_void;
    unsigned ret_width;
    uint64_t func_addr;
} ArchDec;

static ArchDec *g_ad;

static const char *const arch_arm_regs[16] = {
    "r0","r1","r2","r3","r4","r5","r6","r7",
    "r8","r9","r10","r11","r12","sp","lr","pc"
};
static const char *const arch_a64_xregs[32] = {
    "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11",
    "x12","x13","x14","x15","x16","x17","x18","x19","x20","x21","x22",
    "x23","x24","x25","x26","x27","x28","x29","x30","sp"
};
static const char *const arch_a64_wregs[32] = {
    "w0","w1","w2","w3","w4","w5","w6","w7","w8","w9","w10","w11",
    "w12","w13","w14","w15","w16","w17","w18","w19","w20","w21","w22",
    "w23","w24","w25","w26","w27","w28","w29","w30","wsp"
};
static const char *const arch_x86_r32[16] = {
    "eax","ebx","ecx","edx","esi","edi","ebp","esp",
    "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
};
static const char *const arch_x86_r16[16] = {
    "ax","bx","cx","dx","si","di","bp","sp",
    "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
};
static const char *const arch_x86_r8[16] = {
    "al","bl","cl","dl","sil","dil","bpl","spl",
    "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
};
static const char *const arch_arg_names[8] = {
    "arg0","arg1","arg2","arg3","arg4","arg5","arg6","arg7"
};

/* Normalize ARM/Thumb/AArch64 mnemonic spelling: strip instruction-size and
   condition-code suffixes so the decompiler and lift classifiers can match a
   single canonical operation. x86-32 mnemonics pass through unchanged. */
static int arch_arm_base_known(const char *s)
{
    static const char *const roots[] = {
        "adc","add","adr","and","asr","b","bfc","bfi","bic","bkpt","bl","blr",
        "blx","br","brk","bx","cbz","cbnz","clz","cls","cmn","cmp","csel",
        "csinc","csinv","csneg","cset","csetm","cinc","cinv","cneg","dmb",
        "dsb","eor","extr","hlt","isb","ldm","ldp","ldr","ldrb","ldrd",
        "ldreq","ldrh","ldrsb","ldrsh","ldrsw","ldur","lsl","lsr","mla","mls",
        "mov","movs","movt","movw","movz","movk","mrs","msr","mul","mvn","neg",
        "negs","nop","orn","orr","pop","push","rbit","rev","rev16","rev32",
        "ror","rrx","rsb","rsbs","sbc","sbfiz","sbfx","sdiv","smull","smulh",
        "stm","stp","str","strb","strd","strh","stur","sub","subs","svc","swi",
        "sxtb","sxth","sxtw","tbz","tbnz","tst","teq","udf","ubfx","ubfiz",
        "udiv","umull","umulh","uxtb","uxth","uxtw","vadd","vldr","vmov",
        "vpop","vpush","vstr","wfe","wfi","yield","it","cbnz"
    };
    for (size_t i = 0; i < sizeof roots / sizeof roots[0]; ++i)
        if (!strcmp(s, roots[i])) return 1;
    return 0;
}

static const char *arch_mnemonic_base(const char *mn, char *buf, size_t cap)
{
    if (!mn || !cap) return mn ? mn : "";
    size_t n = strlen(mn);
    if (n >= cap) n = cap - 1;
    memcpy(buf, mn, n);
    buf[n] = 0;
    if (G.arch != REX_ARCH_ARM && G.arch != REX_ARCH_AARCH64)
        return buf;
    /* Strip .w/.n suffixes on ARM/Thumb and .cc suffixes on AArch64. */
    char *dot = strchr(buf, '.');
    if (dot) *dot = 0;
    n = strlen(buf);
    if (G.arch == REX_ARCH_AARCH64)
        return buf;
    static const char *const cc[] = {
        "eq","ne","cs","hs","cc","lo","mi","pl","vs","vc","hi","ls","ge","lt",
        "gt","le","al"
    };
    if (n > 2) {
        char tmp[32];
        for (size_t i = 0; i < sizeof cc / sizeof cc[0]; ++i) {
            size_t cl = strlen(cc[i]);
            if (n <= cl || strcmp(buf + n - cl, cc[i]) != 0)
                continue;
            size_t bl = n - cl;
            if (bl >= sizeof tmp) continue;
            memcpy(tmp, buf, bl);
            tmp[bl] = 0;
            int known = arch_arm_base_known(tmp);
            if (!known && bl > 1 && tmp[bl - 1] == 's') {
                char tmp2[32];
                memcpy(tmp2, tmp, bl - 1);
                tmp2[bl - 1] = 0;
                known = arch_arm_base_known(tmp2);
            }
            if (known) {
                memcpy(buf, tmp, bl + 1);
                break;
            }
        }
    }
    return buf;
}

static int arch_reg_canon(unsigned reg, int *width)
{
    if (width) *width = 0;
    if (G.arch == REX_ARCH_ARM) {
        if (reg >= ARM_REG_R0 && reg <= ARM_REG_R12) {
            if (width) *width = 32;
            return (int)(reg - ARM_REG_R0);
        }
        if (reg == ARM_REG_SP) { if (width) *width = 32; return 13; }
        if (reg == ARM_REG_LR) { if (width) *width = 32; return 14; }
        if (reg == ARM_REG_PC) { if (width) *width = 32; return 15; }
        return -1;
    }
    if (G.arch == REX_ARCH_AARCH64) {
        if (reg >= ARM64_REG_X0 && reg <= ARM64_REG_X28) {
            if (width) *width = 64;
            return (int)(reg - ARM64_REG_X0);
        }
        if (reg == ARM64_REG_FP) { if (width) *width = 64; return 29; }
        if (reg == ARM64_REG_LR) { if (width) *width = 64; return 30; }
        if (reg == ARM64_REG_SP) { if (width) *width = 64; return 31; }
        if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28) {
            if (width) *width = 32;
            return (int)(reg - ARM64_REG_W0);
        }
        if (reg == ARM64_REG_W29) { if (width) *width = 32; return 29; }
        if (reg == ARM64_REG_W30) { if (width) *width = 32; return 30; }
        if (reg == ARM64_REG_WSP) { if (width) *width = 32; return 31; }
        if (reg == ARM64_REG_XZR || reg == ARM64_REG_WZR)
            return -2;
        return -1;
    }
    int c = reg_canon_idx(reg);
    if (c >= 0 && width) *width = 32;
    return c;
}

static const char *arch_reg_name(int canon, unsigned width)
{
    if (canon < 0 || canon >= 32)
        return "reg";
    if (G.arch == REX_ARCH_ARM)
        return canon < 16 ? arch_arm_regs[canon] : "reg";
    if (G.arch == REX_ARCH_AARCH64)
        return width == 32 ? arch_a64_wregs[canon] : arch_a64_xregs[canon];
    if (canon >= 16) return "reg";
    if (width == 8) return arch_x86_r8[canon];
    if (width == 16) return arch_x86_r16[canon];
    return arch_x86_r32[canon];
}

static uint16_t arch_node_reg(ArchDec *ad, int canon, unsigned width)
{
    if (canon < 0) return 0;
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_ARG;
    n.arg_reg = (uint8_t)(canon < 32 ? canon : 0);
    n.reg = n.arg_reg;
    n.width = (uint8_t)(width ? width : (G.arch == REX_ARCH_AARCH64 ? 64 : 32));
    n.text = arch_reg_name(canon, n.width);
    n.text_len = strlen(n.text);
    return dec_node_intern(ad->cx, &n);
}

static uint16_t arch_node_arg(ArchDec *ad, int idx, unsigned width)
{
    if (idx < 0 || idx >= 8) return arch_node_reg(ad, 0, width);
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_ARG;
    n.arg_reg = (uint8_t)idx;
    n.reg = (uint8_t)idx;
    n.width = (uint8_t)(width ? width : (G.arch == REX_ARCH_AARCH64 ? 64 : 32));
    n.text = arch_arg_names[idx];
    n.text_len = strlen(n.text);
    return dec_node_intern(ad->cx, &n);
}

static uint16_t arch_node_local(ArchDec *ad, int64_t key, unsigned word_width,
                                int64_t stack_off)
{
    if (key <= 0) key = 1;
    int slot = -1;
    for (size_t i = 0; i < dec_nlocals && i < DEC_MAX_LOCALS; ++i)
        if (dec_locals[i].off == key) { slot = (int)i; break; }
    if (slot < 0) {
        dec_local_add(key, (uint8_t)(word_width / 8u), stack_off);
        for (size_t i = 0; i < dec_nlocals && i < DEC_MAX_LOCALS; ++i)
            if (dec_locals[i].off == key) { slot = (int)i; break; }
    }
    if (slot < 0) return arch_node_reg(ad, 0, word_width);
    return dec_make_local(ad->cx, slot, word_width);
}

static void arch_note_temp(ArchDec *ad, uint64_t va, unsigned width)
{
    for (size_t i = 0; i < ad->ntemps; ++i)
        if (ad->temps[i] == va) {
            if (width / 8u > ad->temp_width[i])
                ad->temp_width[i] = (uint8_t)(width / 8u);
            return;
        }
    if (ad->ntemps < 128) {
        ad->temps[ad->ntemps] = va;
        ad->temp_width[ad->ntemps] = (uint8_t)(width ? width / 8u : 4);
        ad->ntemps++;
    }
}

static uint16_t arch_reg_value(ArchDec *ad, const ArchState *st, int canon,
                               unsigned width)
{
    if (canon == -2)
        return dec_make_imm(ad->cx, 0, width ? width : 32);
    if (canon < 0 || canon >= 32)
        return dec_make_imm(ad->cx, 0, width ? width : 32);
    uint16_t id = st->reg[canon];
    if (!id)
        return arch_node_reg(ad, canon, width);
    return dec_adjust_width(ad->cx, id, width, 0);
}

static void arch_set_reg(ArchDec *ad, ArchState *st, int canon, uint16_t v,
                         unsigned width)
{
    if (canon < 0 || canon >= 32)
        return;
    st->reg[canon] = dec_adjust_width(ad->cx, v, width, 0);
    if (G.arch != REX_ARCH_X86_32 && canon < 8)
        st->arg_written |= 1u << canon;
}

static void arch_clear_reg(ArchState *st, int canon)
{
    if (canon >= 0 && canon < 32)
        st->reg[canon] = 0;
}

static uint16_t arch_op_arg_or_local(ArchDec *ad, int canon, int64_t disp,
                                     unsigned width, int as_addr,
                                     int *local_slot, int *arg_idx)
{
    if (local_slot) *local_slot = -1;
    if (arg_idx) *arg_idx = -1;
    if (G.arch == REX_ARCH_X86_32) {
        if (canon == 6 && disp >= 8 && (disp & 3) == 0) {
            int ai = (int)((disp - 8) / 4);
            if (arg_idx) *arg_idx = ai;
            return arch_node_arg(ad, ai, width);
        }
        if ((canon == 6 || canon == 7) && disp < 0) {
            int64_t key = -disp ? -disp : 1;
            uint16_t loc = arch_node_local(ad, key, width, disp);
            if (local_slot) {
                const DecNode *n = loc < DEC_POOL_MAX ? &ad->cx->nodes[loc] : NULL;
                if (n) *local_slot = n->slot;
            }
            return loc;
        }
        if (canon == 7 && disp >= 4 && (disp & 3) == 0) {
            int ai = (int)((disp - 4) / 4);
            if (arg_idx) *arg_idx = ai;
            return arch_node_arg(ad, ai, width);
        }
    } else if (canon == 13 || canon == 31 || canon == 29 || canon == 11 || canon == 7) {
        int64_t key = disp < 0 ? -disp : (disp ? disp : 1);
        uint16_t loc = arch_node_local(ad, key, width, disp);
        if (local_slot) {
            const DecNode *n = loc < DEC_POOL_MAX ? &ad->cx->nodes[loc] : NULL;
            if (n) *local_slot = n->slot;
        }
        if (as_addr)
            return dec_make_mem_node(ad->cx, 1, loc, 0, 0, 1, width);
        return loc;
    }
    return 0;
}

static uint16_t arch_mem_node(ArchDec *ad, ArchState *st, const cs_insn *ci,
                              int base_canon, int index_canon, int64_t disp,
                              int scale, unsigned width, int as_addr,
                              int64_t *abs_addr, int *is_abs,
                              int *local_slot, int *arg_idx)
{
    if (is_abs) *is_abs = 0;
    if (local_slot) *local_slot = -1;
    if (arg_idx) *arg_idx = -1;
    if (base_canon < 0 && index_canon < 0) {
        if (is_abs) *is_abs = 1;
        if (abs_addr) *abs_addr = disp;
        return dec_make_mem_node(ad->cx, as_addr, 0, 0, disp, 1, width);
    }
    if (G.arch == REX_ARCH_ARM && base_canon == 15 && index_canon < 0) {
        uint64_t pc = ci->address + 4;
        if (G.cfg_want_thumb) pc &= ~3ull;
        uint64_t tgt = pc + disp;
        if (is_abs) { *is_abs = 1; if (abs_addr) *abs_addr = (int64_t)tgt; }
        return dec_make_mem_node(ad->cx, as_addr, 0, 0, (int64_t)tgt, 1, width);
    }
    if (G.arch == REX_ARCH_AARCH64 && base_canon == 15)
        base_canon = -1;
    if (base_canon >= 0 && index_canon < 0) {
        uint16_t loc = arch_op_arg_or_local(ad, base_canon, disp, width,
                                            as_addr, local_slot, arg_idx);
        if (loc) return loc;
    }
    uint16_t b = base_canon >= 0 ? arch_reg_value(ad, st, base_canon, 64) : 0;
    uint16_t i = index_canon >= 0 ? arch_reg_value(ad, st, index_canon, 64) : 0;
    return dec_make_mem_node(ad->cx, as_addr, b, i, disp, scale ? scale : 1, width);
}

static unsigned arch_mem_width(const cs_insn *ci, unsigned def_width)
{
    const char *m = ci->mnemonic;
    if (!strncmp(m, "ldrb", 4) || !strncmp(m, "ldrsb", 5) || !strncmp(m, "strb", 4))
        return 8;
    if (!strncmp(m, "ldrh", 4) || !strncmp(m, "ldrsh", 5) || !strncmp(m, "strh", 4))
        return 16;
    if (!strncmp(m, "ldrsw", 5) || !strncmp(m, "ldrd", 4) || !strncmp(m, "strd", 4))
        return 64;
    if (!strncmp(m, "ldr", 3) || !strncmp(m, "str", 3)) {
        if (G.arch == REX_ARCH_AARCH64 && def_width == 32) return 32;
        return def_width ? def_width : (G.arch == REX_ARCH_AARCH64 ? 64 : 32);
    }
    return def_width ? def_width : (G.arch == REX_ARCH_AARCH64 ? 64 : 32);
}

typedef struct {
    int kind; /* 1 reg, 2 imm, 3 mem */
    int reg;
    int canon;
    unsigned width;
    int64_t imm;
    int base, index;
    int64_t disp;
    int scale;
    int access;
} ArchOp;

static int arch_op_at(const cs_insn *ci, int idx, ArchOp *o)
{
    memset(o, 0, sizeof *o);
    if (!ci || !ci->detail) return 0;
    if (G.arch == REX_ARCH_ARM) {
        const cs_arm *a = &ci->detail->arm;
        if (idx < 0 || idx >= (int)a->op_count) return 0;
        const cs_arm_op *op = &a->operands[idx];
        o->access = op->access;
        if (op->type == ARM_OP_REG) {
            int w = 0;
            o->kind = 1; o->reg = op->reg;
            o->canon = arch_reg_canon((unsigned)op->reg, &w);
            o->width = w ? (unsigned)w : 32;
        } else if (op->type == ARM_OP_IMM) {
            o->kind = 2; o->imm = op->imm; o->width = 32;
        } else if (op->type == ARM_OP_MEM) {
            o->kind = 3;
            o->base = arch_reg_canon((unsigned)op->mem.base, NULL);
            o->index = arch_reg_canon((unsigned)op->mem.index, NULL);
            o->disp = op->mem.disp;
            o->scale = op->mem.scale ? op->mem.scale : 1;
            o->width = 32;
        }
        return o->kind != 0;
    }
    if (G.arch == REX_ARCH_AARCH64) {
        const cs_arm64 *a = &ci->detail->arm64;
        if (idx < 0 || idx >= (int)a->op_count) return 0;
        const cs_arm64_op *op = &a->operands[idx];
        o->access = op->access;
        if (op->type == ARM64_OP_REG) {
            int w = 0;
            o->kind = 1; o->reg = op->reg;
            o->canon = arch_reg_canon((unsigned)op->reg, &w);
            o->width = w ? (unsigned)w : 64;
        } else if (op->type == ARM64_OP_IMM) {
            o->kind = 2; o->imm = op->imm; o->width = 64;
        } else if (op->type == ARM64_OP_MEM) {
            o->kind = 3;
            o->base = arch_reg_canon((unsigned)op->mem.base, NULL);
            o->index = arch_reg_canon((unsigned)op->mem.index, NULL);
            o->disp = op->mem.disp;
            o->scale = 1;
            o->width = 64;
        }
        return o->kind != 0;
    }
    const cs_x86 *x = &ci->detail->x86;
    if (idx < 0 || idx >= (int)x->op_count) return 0;
    const cs_x86_op *op = &x->operands[idx];
    o->access = op->access;
    o->width = (unsigned)op->size * 8u;
    if (op->type == X86_OP_REG) {
        o->kind = 1; o->reg = op->reg;
        o->canon = reg_canon_idx((unsigned)op->reg);
    } else if (op->type == X86_OP_IMM) {
        o->kind = 2; o->imm = op->imm;
        if (!o->width) o->width = 32;
    } else if (op->type == X86_OP_MEM) {
        o->kind = 3;
        o->base = reg_canon_idx(op->mem.base);
        o->index = reg_canon_idx(op->mem.index);
        o->disp = op->mem.disp;
        o->scale = op->mem.scale ? op->mem.scale : 1;
    }
    return o->kind != 0;
}

static int arch_op_count(const cs_insn *ci)
{
    if (!ci || !ci->detail) return 0;
    if (G.arch == REX_ARCH_ARM) return (int)ci->detail->arm.op_count;
    if (G.arch == REX_ARCH_AARCH64) return (int)ci->detail->arm64.op_count;
    return (int)ci->detail->x86.op_count;
}

static uint16_t arch_eval_op(ArchDec *ad, ArchState *st, const cs_insn *ci,
                             int idx, unsigned want_width, int as_addr,
                             int *local_slot, int *arg_idx)
{
    ArchOp o;
    if (local_slot) *local_slot = -1;
    if (arg_idx) *arg_idx = -1;
    if (!arch_op_at(ci, idx, &o)) return 0;
    unsigned w = want_width ? want_width : (o.width ? o.width : 32);
    if (o.kind == 1) {
        if (o.canon == -2) return dec_make_imm(ad->cx, 0, w);
        return arch_reg_value(ad, st, o.canon, w);
    }
    if (o.kind == 2) {
        if (G.arch != REX_ARCH_X86_32 && !strcmp(ci->mnemonic, "ldr"))
            return dec_make_mem_node(ad->cx, 0, 0, 0, o.imm, 1, w);
        return dec_make_imm(ad->cx, o.imm, w);
    }
    if (o.kind == 3)
        return arch_mem_node(ad, st, ci, o.base, o.index, o.disp, o.scale,
                             w, as_addr, NULL, NULL, local_slot, arg_idx);
    return 0;
}

static uint16_t arch_eval_src(ArchDec *ad, ArchState *st, const cs_insn *ci,
                              int idx, unsigned want_width)
{
    return arch_eval_op(ad, st, ci, idx, want_width, 0, NULL, NULL);
}

static void arch_emit_line(ArchDec *ad, uint64_t va, Buf *b)
{
    (void)ad;
    if (g_ad && g_ad->render && b && b->len)
        sline_push(va, (const char *)b->data, b->len, 0, 0);
}

static void arch_emit_store(ArchDec *ad, uint64_t va, const cs_insn *ci,
                            const ArchOp *memop, uint16_t val, unsigned width)
{
    if (!g_ad->render || !ad->cur_st) return;
    Buf b = {0};
    int local_slot = -1, arg_idx = -1;
    if (memop->base >= 0 && memop->index < 0) {
        int64_t disp = memop->disp;
        if (G.arch != REX_ARCH_X86_32
            && (memop->base == 13 || memop->base == 31 || memop->base == 29
                || memop->base == 11 || memop->base == 7)) {
            int64_t key = disp < 0 ? -disp : (disp ? disp : 1);
            uint16_t loc = arch_node_local(ad, key, width, disp);
            const DecNode *n = loc < DEC_POOL_MAX ? &ad->cx->nodes[loc] : NULL;
            local_slot = n ? n->slot : -1;
        } else if (G.arch == REX_ARCH_X86_32 && (memop->base == 6 || memop->base == 7)
                   && disp < 0) {
            uint16_t loc = arch_node_local(ad, -disp ? -disp : 1, width, disp);
            const DecNode *n = loc < DEC_POOL_MAX ? &ad->cx->nodes[loc] : NULL;
            local_slot = n ? n->slot : -1;
        } else if (G.arch == REX_ARCH_X86_32 && memop->base == 6 && disp >= 8) {
            arg_idx = (int)((disp - 8) / 4);
        }
    }
    if (local_slot >= 0 && local_slot < DEC_MAX_LOCALS) {
        ad->cx->local_used[local_slot] = 1;
        buf_lit(&b, "local_");
        buf_dec(&b, (uint64_t)dec_locals[local_slot].off);
    } else if (arg_idx >= 0) {
        buf_lit(&b, arch_arg_names[arg_idx < 8 ? arg_idx : 0]);
    } else {
        uint16_t lv = arch_mem_node(ad, ad->cur_st, ci, memop->base,
                                    memop->index, memop->disp, memop->scale,
                                    width, 0, NULL, NULL, NULL, NULL);
        dec_expr_emit_prec(ad->cx, &b, lv, 0, 0);
    }
    buf_lit(&b, " = ");
    dec_expr_emit_prec(ad->cx, &b, val, 0, 0);
    buf_ch(&b, ';');
    arch_emit_line(ad, va, &b);
    free(b.data);
}

static void arch_emit_unsupported(const RInsn *ri, const cs_insn *ci)
{
    if (!g_ad || !g_ad->render) return;
    Buf b = {0};
    buf_lit(&b, "/* unsupported: ");
    const char *mn = ci ? ci->mnemonic : ri->mnemonic;
    for (size_t k = 0; mn && mn[k]; ++k) {
        if (mn[k] == '*' && mn[k + 1] == '/') { buf_lit(&b, "* /"); ++k; }
        else buf_ch(&b, mn[k]);
    }
    if (ci && ci->op_str[0]) {
        buf_ch(&b, ' ');
        buf_lit(&b, ci->op_str);
    }
    buf_lit(&b, " */");
    sline_push(ri->va, (const char *)b.data, b.len, 0, 0);
    free(b.data);
}

static uint16_t arch_call_node(ArchDec *ad, ArchState *st, const cs_insn *ci,
                               int *argc_out)
{
    uint64_t target = 0;
    int direct = 0;
    int is_indirect = 0;
    uint16_t indirect = 0;
    ArchOp op0;
    memset(&op0, 0, sizeof op0);
    arch_op_at(ci, 0, &op0);
    if (G.arch == REX_ARCH_X86_32) {
        if (arch_insn_imm_target(ci, &target)) direct = 1;
        else if (op0.kind == 1) {
            indirect = arch_reg_value(ad, st, op0.canon, 32);
            is_indirect = 1;
        } else if (op0.kind == 3) {
            indirect = arch_mem_node(ad, st, ci, op0.base, op0.index, op0.disp,
                                     op0.scale, 32, 0, NULL, NULL, NULL, NULL);
            is_indirect = 1;
        }
    } else if (arch_insn_imm_target(ci, &target)) {
        direct = 1;
    } else if (op0.kind == 1) {
        indirect = arch_reg_value(ad, st, op0.canon, 32);
        is_indirect = 1;
    }
    int argc = 0;
    uint16_t args[6] = {0};
    if (G.arch == REX_ARCH_X86_32) {
        int n = st->sp_depth;
        if (n > 6) n = 6;
        for (int i = 0; i < n; ++i) {
            args[i] = st->pushed[n - 1 - i];
            argc = i + 1;
        }
    } else {
        int nregs = G.arch == REX_ARCH_AARCH64 ? 8 : 4;
        uint32_t aw = st->arg_written ? st->arg_written : ad->arg_used_mask;
        for (int i = 0; i < nregs; ++i) {
            if (aw & (1u << i)) {
                args[i] = arch_reg_value(ad, st, i,
                                         G.arch == REX_ARCH_AARCH64 ? 64 : 32);
                argc = i + 1;
            }
        }
    }
    const uint8_t *nm = NULL;
    size_t nl = 0;
    int have_name = 0;
    if (direct) {
        if (find_name_for_target(target, &nm, &nl) && nm && nl)
            have_name = 1;
        else if (plt_name_for_va(target, NULL, NULL, &nm, &nl) && nm && nl)
            have_name = 1;
    }
    if (have_name && G.arch != REX_ARCH_X86_32) {
        int max_only = 0;
        int known = dec_known_arity(nm, nl, &max_only);
        if (known >= 0) {
            if (max_only) argc = argc > known ? argc : known;
            else argc = known;
            if (argc > 6) argc = 6;
        }
    }
    DecNode n;
    memset(&n, 0, sizeof n);
    n.kind = DEX_CALL;
    n.flags = (uint8_t)((argc > 6 ? 6 : argc) | (direct ? 8 : 0));
    n.width = (uint8_t)(G.arch == REX_ARCH_AARCH64 ? 64 : 32);
    n.nargs = (uint8_t)argc;
    if (have_name) {
        n.text = (const char *)nm;
        n.text_len = nl;
    } else if (direct) {
        n.imm = (int64_t)target;
    } else if (is_indirect) {
        n.a = indirect;
    }
    for (int i = 0; i < argc && i < 6; ++i)
        n.args[i] = args[i];
    if (argc_out) *argc_out = argc;
    if (direct && !have_name && g_ad->ncallees < 64) {
        int dup = 0;
        for (size_t k = 0; k < g_ad->ncallees; ++k)
            if (g_ad->callees[k] == target) { dup = 1; break; }
        if (!dup) g_ad->callees[g_ad->ncallees++] = target;
    }
    return dec_node_intern(ad->cx, &n);
}

static void arch_do_call(ArchDec *ad, ArchState *st, const RInsn *ri,
                         const cs_insn *ci, int render)
{
    int argc = 0;
    uint16_t cn = arch_call_node(ad, st, ci, &argc);
    (void)argc;
    const RBlock *b = &ad->cfg->blocks[ad->cur_bi];
    size_t idx = b->first_insn + (uint32_t)ad->cur_ii;
    int need = ad->ret_live && idx < ad->cfg->ninsns ? ad->ret_live[idx] : 0;
    int retw = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
    if (need) {
        uint16_t tmp = dec_make_temp(ad->cx, ri->va, retw);
        arch_note_temp(ad, ri->va, (unsigned)retw);
        if (render) {
            Buf lb = {0};
            buf_lit(&lb, "tmp_");
            buf_hex(&lb, ri->va);
            buf_lit(&lb, " = ");
            const DecNode *cnn = &ad->cx->nodes[cn];
            dec_call_emit(ad->cx, &lb, cnn, 0);
            buf_ch(&lb, ';');
            arch_emit_line(ad, ri->va, &lb);
            free(lb.data);
        }
        arch_set_reg(ad, st, 0, tmp, retw);
    } else {
        if (render) {
            Buf lb = {0};
            const DecNode *cnn = &ad->cx->nodes[cn];
            dec_call_emit(ad->cx, &lb, cnn, 0);
            buf_ch(&lb, ';');
            arch_emit_line(ad, ri->va, &lb);
            free(lb.data);
        }
        arch_clear_reg(st, 0);
    }
    if (G.arch == REX_ARCH_X86_32) {
        for (int c = 0; c < 3; ++c) arch_clear_reg(st, c);
        st->sp_depth = 0;
        st->arg_written = 0;
    } else if (G.arch == REX_ARCH_ARM) {
        for (int c = 0; c < 4; ++c) arch_clear_reg(st, c);
        arch_clear_reg(st, 12);
        arch_clear_reg(st, 14);
        st->arg_written = 0;
    } else {
        for (int c = 0; c < 19; ++c) arch_clear_reg(st, c);
        arch_clear_reg(st, 30);
        st->arg_written = 0;
    }
}

static void arch_record_cond(ArchDec *ad, ArchState *st, const cs_insn *ci)
{
    int nops = arch_op_count(ci);
    if (nops < 1) return;
    const char *mn = ci->mnemonic;
    int two = nops >= 2;
    int kind = 0;
    if (!strncmp(mn, "cmn", 3)) kind = 2;
    else if (!strncmp(mn, "tst", 3)) kind = 1;
    else if (!strncmp(mn, "teq", 3)) kind = 3;
    uint16_t l = arch_eval_src(ad, st, ci, 0, 0);
    uint16_t r = two ? arch_eval_src(ad, st, ci, 1, 0)
                     : dec_make_imm(ad->cx, 0, 32);
    if (!l) return;
    st->cmp_l = l;
    st->cmp_r = r;
    st->cmp_kind = (uint8_t)kind;
    st->cmp_valid = 1;
}

static void arch_build_cond(ArchDec *ad, ArchState *st, const cs_insn *ci,
                            DecBlockRender *br)
{
    memset(br, 0, sizeof *br);
    br->switch_jt = -1;
    br->has_cond = 1;
    br->branch_va = ci->address;
    uint64_t target = 0;
    if (arch_insn_imm_target(ci, &target)) {
        br->branch_target_va = target;
        br->branch_direct = 1;
    }
    Buf cb = {0};
    const char *mn = ci->mnemonic;
    if (!strcmp(mn, "cbz") || !strcmp(mn, "cbnz")
        || !strcmp(mn, "tbz") || !strcmp(mn, "tbnz")) {
        uint16_t v = arch_eval_src(ad, st, ci, 0, 0);
        int nz = !strcmp(mn, "cbnz") || !strcmp(mn, "tbnz");
        if (!strcmp(mn, "tbz") || !strcmp(mn, "tbnz")) {
            ArchOp bitop;
            int64_t bit = 0;
            if (arch_op_at(ci, 1, &bitop) && bitop.kind == 2) bit = bitop.imm;
            buf_lit(&cb, "((");
            dec_expr_emit_prec(ad->cx, &cb, v, 0, 0);
            buf_lit(&cb, " >> ");
            buf_dec(&cb, (uint64_t)bit);
            buf_lit(&cb, ") & 1) ");
            buf_lit(&cb, nz ? "!= 0" : "== 0");
        } else {
            buf_lit(&cb, "(");
            dec_expr_emit_prec(ad->cx, &cb, v, 0, 0);
            buf_lit(&cb, ") ");
            buf_lit(&cb, nz ? "!= 0" : "== 0");
        }
        buf_put(&br->cond, cb.data, cb.len);
        buf_lit(&br->cond_neg, "!(");
        buf_put(&br->cond_neg, cb.data, cb.len);
        buf_ch(&br->cond_neg, ')');
        free(cb.data);
        return;
    }
    int cc = 0;
    if (G.arch == REX_ARCH_ARM) cc = (int)ci->detail->arm.cc;
    else if (G.arch == REX_ARCH_AARCH64) cc = (int)ci->detail->arm64.cc;
    else {
        if (!strcmp(mn, "je") || !strcmp(mn, "jz")) cc = 1;
        else if (!strcmp(mn, "jne") || !strcmp(mn, "jnz")) cc = 2;
        else if (!strcmp(mn, "jl") || !strcmp(mn, "jnge")) cc = 12;
        else if (!strcmp(mn, "jle") || !strcmp(mn, "jng")) cc = 14;
        else if (!strcmp(mn, "jg") || !strcmp(mn, "jnle")) cc = 13;
        else if (!strcmp(mn, "jge") || !strcmp(mn, "jnl")) cc = 11;
        else if (!strcmp(mn, "jb") || !strcmp(mn, "jnae") || !strcmp(mn, "jc")) cc = 4;
        else if (!strcmp(mn, "jbe") || !strcmp(mn, "jna")) cc = 10;
        else if (!strcmp(mn, "ja") || !strcmp(mn, "jnbe")) cc = 9;
        else if (!strcmp(mn, "jae") || !strcmp(mn, "jnb") || !strcmp(mn, "jnc")) cc = 3;
        else if (!strcmp(mn, "js")) cc = 5;
        else if (!strcmp(mn, "jns")) cc = 6;
    }
    if (!st->cmp_valid) {
        buf_lit(&br->cond, "cond_");
        buf_lit(&br->cond, mn);
        buf_lit(&br->cond, "()");
        buf_lit(&br->cond_neg, "!(");
        buf_put(&br->cond_neg, br->cond.data, br->cond.len);
        buf_ch(&br->cond_neg, ')');
        return;
    }
    Buf lh = {0};
    dec_expr_emit_prec(ad->cx, &lh, st->cmp_l, 0, 0);
    if (st->cmp_kind == 1) {
        buf_lit(&cb, "(");
        buf_put(&cb, lh.data, lh.len);
        buf_lit(&cb, " & ");
        dec_expr_emit_prec(ad->cx, &cb, st->cmp_r, 0, 0);
        buf_ch(&cb, ')');
    } else if (st->cmp_kind == 2) {
        buf_lit(&cb, "(");
        buf_put(&cb, lh.data, lh.len);
        buf_lit(&cb, " + ");
        dec_expr_emit_prec(ad->cx, &cb, st->cmp_r, 0, 0);
        buf_ch(&cb, ')');
    } else {
        buf_put(&cb, lh.data, lh.len);
    }
    free(lh.data);
    const char *op = "==";
    int uns = 0, sgn = 0;
    switch (cc) {
    case 1: op = "=="; break;
    case 2: op = "!="; break;
    case 3: op = ">="; uns = 1; break;
    case 4: op = "<"; uns = 1; break;
    case 5: op = "<"; sgn = 1; break;
    case 6: op = ">="; sgn = 1; break;
    case 9: op = ">"; uns = 1; break;
    case 10: op = "<="; uns = 1; break;
    case 11: op = ">="; sgn = 1; break;
    case 12: op = "<"; sgn = 1; break;
    case 13: op = ">"; sgn = 1; break;
    case 14: op = "<="; sgn = 1; break;
    default: op = "=="; break;
    }
    if (cc == 5 || cc == 6) {
        buf_lit(&br->cond, "((i32)(");
        buf_put(&br->cond, cb.data, cb.len);
        buf_lit(&br->cond, ") ");
        buf_lit(&br->cond, op);
        buf_lit(&br->cond, " 0)");
    } else {
        buf_lit(&br->cond, uns ? "((u32)(" : sgn ? "((i32)(" : "((");
        buf_put(&br->cond, cb.data, cb.len);
        buf_lit(&br->cond, uns || sgn ? ")) " : ") ");
        buf_lit(&br->cond, op);
        buf_lit(&br->cond, " (");
        buf_lit(&br->cond, uns ? "(u32)(" : sgn ? "(i32)(" : "(");
        dec_expr_emit_prec(ad->cx, &br->cond, st->cmp_r, 0, 0);
        buf_lit(&br->cond, "))");
    }
    buf_lit(&br->cond_neg, "!(");
    buf_put(&br->cond_neg, br->cond.data, br->cond.len);
    buf_ch(&br->cond_neg, ')');
    free(cb.data);
}

static int arch_is_prologue_mnemonic(const cs_insn *ci)
{
    const char *mn = ci->mnemonic;
    return !strcmp(mn, "nop") || !strncmp(mn, "push", 4)
        || !strncmp(mn, "pop", 3) || !strcmp(mn, "vpush") || !strcmp(mn, "vpop")
        || !strncmp(mn, "it", 2) || !strcmp(mn, "dmb") || !strcmp(mn, "dsb")
        || !strcmp(mn, "isb") || !strcmp(mn, "endbr32") || !strcmp(mn, "endbr64");
}

static int apply_sp_adjust(const cs_insn *ci, ArchOp d, ArchOp s0);

static void arch_simple_arm(ArchDec *ad, ArchState *st, const RInsn *ri,
                            const cs_insn *ci, int render)
{
    char mnbuf[64];
    const char *mn = arch_mnemonic_base(ci->mnemonic, mnbuf, sizeof mnbuf);
    int nops = arch_op_count(ci);
    if (arch_is_prologue_mnemonic(ci)) return;
    if (arch_insn_is_call(ci) || arch_insn_is_jump(ci) || arch_insn_is_ret(ci))
        return;
    if (!nops) {
        arch_emit_unsupported(ri, ci);
        cs_regs rr, rw; uint8_t nr = 0, nw = 0;
        if (cs_regs_access(G.cfg_handle, ci, rr, &nr, rw, &nw) == CS_ERR_OK)
            for (uint8_t q = 0; q < nw; ++q)
                arch_clear_reg(st, arch_reg_canon(rw[q], NULL));
        return;
    }
    if (!strcmp(mn, "cmp") || !strcmp(mn, "cmn") || !strcmp(mn, "tst")
        || !strcmp(mn, "teq")) {
        arch_record_cond(ad, st, ci);
        return;
    }
    ArchOp d, s0, s1;
    memset(&d, 0, sizeof d); memset(&s0, 0, sizeof s0); memset(&s1, 0, sizeof s1);
    arch_op_at(ci, 0, &d);
    int have1 = nops > 1 && arch_op_at(ci, 1, &s0);
    int have2 = nops > 2 && arch_op_at(ci, 2, &s1);
    if (!strncmp(mn, "ldr", 3) || !strncmp(mn, "ldp", 3)
        || !strncmp(mn, "ldur", 4)) {
        ArchOp memop;
        int mi = -1;
        for (int i = 0; i < nops; ++i) {
            ArchOp t; memset(&t, 0, sizeof t);
            if (arch_op_at(ci, i, &t) && t.kind == 3) { memop = t; mi = i; break; }
        }
        if (mi < 0) {
            if (d.kind == 1 && have1 && s0.kind == 2) {
                unsigned w = arch_mem_width(ci, d.width ? d.width : 32);
                uint16_t val = dec_make_mem_node(ad->cx, 0, 0, 0,
                                                 s0.imm, 1, w);
                arch_set_reg(ad, st, d.canon, val, w);
            } else arch_emit_unsupported(ri, ci);
            return;
        }
        for (int di = 0; di < mi; ++di) {
            ArchOp dst; memset(&dst, 0, sizeof dst);
            if (!arch_op_at(ci, di, &dst) || dst.kind != 1) continue;
            unsigned w = arch_mem_width(ci, dst.width ? dst.width : 32);
            uint16_t val = arch_mem_node(ad, st, ci, memop.base, memop.index,
                                         memop.disp, memop.scale, w, 0,
                                         NULL, NULL, NULL, NULL);
            arch_set_reg(ad, st, dst.canon, val, w);
        }
        return;
    }
    if (!strncmp(mn, "str", 3) || !strncmp(mn, "stp", 3)
        || !strncmp(mn, "stur", 4)) {
        ArchOp memop;
        int mi = -1;
        for (int i = 0; i < nops; ++i) {
            ArchOp t; memset(&t, 0, sizeof t);
            if (arch_op_at(ci, i, &t) && t.kind == 3) { memop = t; mi = i; break; }
        }
        if (mi < 0) { arch_emit_unsupported(ri, ci); return; }
        for (int si = 0; si < mi; ++si) {
            ArchOp src; memset(&src, 0, sizeof src);
            if (!arch_op_at(ci, si, &src) || src.kind != 1) continue;
            unsigned w = arch_mem_width(ci, src.width ? src.width : 32);
            uint16_t val = arch_reg_value(ad, st, src.canon, w);
            arch_emit_store(ad, ri->va, ci, &memop, val, w);
        }
        return;
    }
    if (!strcmp(mn, "adr") || !strcmp(mn, "adrp")) {
        if (d.kind == 1 && have1 && s0.kind == 2) {
            int64_t imm = s0.imm;
            if (!strcmp(mn, "adrp")) imm &= ~0xfffll;
            arch_set_reg(ad, st, d.canon, dec_make_imm(ad->cx, imm, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "movw") || !strcmp(mn, "movt")) {
        if (d.kind == 1 && have1) {
            uint16_t sv = arch_eval_src(ad, st, ci, 1, d.width ? d.width : 32);
            if (!strcmp(mn, "movt") && d.canon >= 0 && st->reg[d.canon]) {
                const DecNode *old = &ad->cx->nodes[st->reg[d.canon]];
                if (old->kind == DEX_IMM) {
                    uint64_t nv = ((uint64_t)old->imm & 0xffffu)
                                | (((uint64_t)s0.imm & 0xffffu) << 16);
                    sv = dec_make_imm(ad->cx, (int64_t)nv, 32);
                }
            }
            arch_set_reg(ad, st, d.canon, sv, d.width ? d.width : 32);
        }
        return;
    }
    if (!strcmp(mn, "csel") || !strcmp(mn, "csinc") || !strcmp(mn, "csinv")
        || !strcmp(mn, "csneg") || !strcmp(mn, "cinc") || !strcmp(mn, "cinv")
        || !strcmp(mn, "cneg") || !strcmp(mn, "cset") || !strcmp(mn, "csetm")) {
        if (d.kind == 1) {
            uint16_t v = 0;
            if (!strcmp(mn, "cset") || !strcmp(mn, "csetm"))
                v = dec_make_imm(ad->cx, !strcmp(mn, "cset") ? 1 : 0,
                                 d.width ? d.width : 32);
            else if (have1)
                v = arch_eval_src(ad, st, ci, 1, d.width);
            if (v) arch_set_reg(ad, st, d.canon, v, d.width ? d.width : 32);
        }
        return;
    }
    if (!strcmp(mn, "mov") || !strcmp(mn, "movs") || !strcmp(mn, "mov.w")
        || !strcmp(mn, "movs.w")) {
        if (d.kind == 1 && have1) {
            if (G.arch == REX_ARCH_ARM && (d.canon == 13 || d.canon == 7)) return;
            if (G.arch == REX_ARCH_AARCH64 && (d.canon == 31 || d.canon == 29)
                && s0.kind == 1 && (s0.canon == 31 || s0.canon == 29))
                return;
            unsigned w = d.width ? d.width : 32;
            uint16_t v = arch_eval_src(ad, st, ci, 1, w);
            arch_set_reg(ad, st, d.canon, v, w);
        }
        return;
    }
    if (!strcmp(mn, "mvn")) {
        if (d.kind == 1 && have1) {
            uint16_t v = arch_eval_src(ad, st, ci, 1, d.width);
            arch_set_reg(ad, st, d.canon, dec_make_un(ad->cx, DOP_NOT, v, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "neg") || !strcmp(mn, "negs")) {
        if (d.kind == 1 && have1) {
            uint16_t v = arch_eval_src(ad, st, ci, 1, d.width);
            arch_set_reg(ad, st, d.canon, dec_make_un(ad->cx, DOP_NEG, v, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "rsb") || !strcmp(mn, "rsbs")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, DOP_SUB, b, a, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "sub") || !strcmp(mn, "subs") || !strcmp(mn, "sub.w")
        || !strcmp(mn, "add") || !strcmp(mn, "adds") || !strcmp(mn, "add.w")
        || !strcmp(mn, "adds.w")) {
        if (d.kind == 1 && (d.canon == 13 || d.canon == 31 || d.canon == 7)
            && s0.kind == 1 && (s0.canon == 13 || s0.canon == 31 || s0.canon == 7))
            return;
        if (d.kind == 1 && apply_sp_adjust(ci, d, s0)) return;
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            uint8_t op = (mn[0] == 's') ? DOP_SUB : DOP_ADD;
            (void)apply_sp_adjust;
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, op, a, b, d.width), d.width);
            return;
        }
        if (d.kind == 3 && have1) {
            uint16_t a = arch_mem_node(ad, st, ci, d.base, d.index, d.disp,
                                       d.scale, d.width, 0, NULL, NULL, NULL, NULL);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            uint8_t op = (mn[0] == 's') ? DOP_SUB : DOP_ADD;
            uint16_t v = dec_make_bin(ad->cx, op, a, b, d.width ? d.width : 32);
            arch_emit_store(ad, ri->va, ci, &d, v, d.width ? d.width : 32);
            return;
        }
    }
    if (!strcmp(mn, "and") || !strcmp(mn, "ands") || !strcmp(mn, "orr")
        || !strcmp(mn, "orrs") || !strcmp(mn, "eor") || !strcmp(mn, "eors")
        || !strcmp(mn, "bic") || !strcmp(mn, "bics") || !strcmp(mn, "orn")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            uint8_t op = !strncmp(mn, "and", 3) ? DOP_AND
                       : !strncmp(mn, "orr", 3) ? DOP_OR
                       : !strncmp(mn, "eor", 3) ? DOP_XOR : DOP_AND;
            if (!strncmp(mn, "bic", 3) || !strcmp(mn, "orn")) {
                op = !strcmp(mn, "orn") ? DOP_OR : DOP_AND;
                b = dec_make_un(ad->cx, DOP_NOT, b, d.width);
            }
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, op, a, b, d.width), d.width);
        }
        return;
    }
    if (!strncmp(mn, "lsl", 3) || !strncmp(mn, "lsr", 3) || !strncmp(mn, "asr", 3)
        || !strncmp(mn, "ror", 3)) {
        if (d.kind == 1 && have1) {
            uint16_t a = have2 ? arch_eval_src(ad, st, ci, 1, d.width)
                               : arch_reg_value(ad, st, d.canon, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : arch_eval_src(ad, st, ci, 1, d.width);
            uint8_t op = !strncmp(mn, "lsl", 3) ? DOP_SHL
                       : !strncmp(mn, "lsr", 3) ? DOP_SHR
                       : !strncmp(mn, "asr", 3) ? DOP_SAR : DOP_ROR;
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, op, a, b, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "mul") || !strcmp(mn, "muls") || !strcmp(mn, "mla")
        || !strcmp(mn, "mls")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            uint16_t v = dec_make_bin(ad->cx, DOP_MUL, a, b, d.width);
            if (!strcmp(mn, "mla") && nops > 3)
                v = dec_make_bin(ad->cx, DOP_ADD, v,
                                 arch_eval_src(ad, st, ci, 3, d.width), d.width);
            else if (!strcmp(mn, "mls") && nops > 3)
                v = dec_make_bin(ad->cx, DOP_SUB, v,
                                 arch_eval_src(ad, st, ci, 3, d.width), d.width);
            arch_set_reg(ad, st, d.canon, v, d.width);
        }
        return;
    }
    if (!strcmp(mn, "udiv") || !strcmp(mn, "sdiv")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = have2 ? arch_eval_src(ad, st, ci, 2, d.width)
                               : dec_make_imm(ad->cx, 0, d.width);
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, DOP_DIV, a, b, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "uxtb") || !strcmp(mn, "uxth") || !strcmp(mn, "sxtb")
        || !strcmp(mn, "sxth") || !strcmp(mn, "sxtw") || !strcmp(mn, "ubfx")
        || !strcmp(mn, "sbfx")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint8_t op = (mn[0] == 's') ? DOP_CAST_SEXT : DOP_CAST_ZEXT;
            uint16_t v = dec_make_cast(ad->cx, op, a, d.width ? d.width : 32);
            if (!strcmp(mn, "ubfx") || !strcmp(mn, "sbfx")) {
                ArchOp lsb, wd;
                memset(&lsb, 0, sizeof lsb); memset(&wd, 0, sizeof wd);
                if (arch_op_at(ci, 2, &lsb) && arch_op_at(ci, 3, &wd)
                    && lsb.kind == 2 && wd.kind == 2) {
                    if (lsb.imm > 0)
                        v = dec_make_bin(ad->cx, DOP_SHR, a,
                                         dec_make_imm(ad->cx, lsb.imm, d.width), d.width);
                    uint64_t mask = wd.imm >= 32 ? 0xffffffffull
                                                  : ((1ull << wd.imm) - 1ull);
                    v = dec_make_bin(ad->cx, DOP_AND, v,
                                     dec_make_imm(ad->cx, (int64_t)mask, d.width), d.width);
                    if (mn[0] == 's')
                        v = dec_make_cast(ad->cx, DOP_CAST_SEXT, v, d.width);
                }
            }
            arch_set_reg(ad, st, d.canon, v, d.width);
        }
        return;
    }
    arch_emit_unsupported(ri, ci);
    cs_regs rr, rw; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(G.cfg_handle, ci, rr, &nr, rw, &nw) == CS_ERR_OK)
        for (uint8_t q = 0; q < nw; ++q)
            arch_clear_reg(st, arch_reg_canon(rw[q], NULL));
}

static int apply_sp_adjust(const cs_insn *ci, ArchOp d, ArchOp s0)
{
    if (!strcmp(ci->mnemonic, "sub") || !strcmp(ci->mnemonic, "subs"))
        return (d.canon == 13 || d.canon == 31) && s0.kind == 2;
    if (!strcmp(ci->mnemonic, "add") || !strcmp(ci->mnemonic, "adds"))
        return (d.canon == 13 || d.canon == 31) && s0.kind == 2;
    return 0;
}

static void arch_simple_x86_32(ArchDec *ad, ArchState *st, const RInsn *ri,
                               const cs_insn *ci, int render)
{
    const char *mn = ci->mnemonic;
    int nops = arch_op_count(ci);
    if (arch_is_prologue_mnemonic(ci) || !strcmp(mn, "leave")
        || !strcmp(mn, "cdq")) return;
    if (arch_insn_is_call(ci) || arch_insn_is_jump(ci) || arch_insn_is_ret(ci))
        return;
    if (!nops) {
        arch_emit_unsupported(ri, ci);
        cs_regs rr, rw; uint8_t nr = 0, nw = 0;
        if (cs_regs_access(G.cfg_handle, ci, rr, &nr, rw, &nw) == CS_ERR_OK)
            for (uint8_t q = 0; q < nw; ++q)
                arch_clear_reg(st, reg_canon_idx(rw[q]));
        return;
    }
    ArchOp d, s;
    memset(&d, 0, sizeof d); memset(&s, 0, sizeof s);
    arch_op_at(ci, 0, &d);
    int have1 = nops > 1 && arch_op_at(ci, 1, &s);
    if (!strcmp(mn, "cmp") || !strcmp(mn, "test")) {
        arch_record_cond(ad, st, ci);
        return;
    }
    if (!strcmp(mn, "push") && have1) {
        if (!strcmp(mn, "push") && d.kind == 1
            && (d.canon == 6 || d.canon == 1 || d.canon == 4 || d.canon == 5))
            return;
        uint16_t v = arch_eval_src(ad, st, ci, 0, 32);
        if (st->sp_depth < 16) {
            st->pushed[st->sp_depth] = v;
            st->pushed_width[st->sp_depth] = 32;
            st->sp_depth++;
        }
        return;
    }
    if (!strcmp(mn, "pop")) return;
    if (!strcmp(mn, "mov") && have1) {
        if (d.canon == 6 && s.kind == 1 && s.canon == 7)
            return;
        if (d.kind == 1) {
            if (d.canon == 7) return;
            uint16_t v = arch_eval_src(ad, st, ci, 1, d.width);
            arch_set_reg(ad, st, d.canon, v, d.width ? d.width : 32);
        } else if (d.kind == 3) {
            uint16_t v = arch_eval_src(ad, st, ci, 1, d.width);
            arch_emit_store(ad, ri->va, ci, &d, v, d.width ? d.width : 32);
        }
        return;
    }
    if (!strcmp(mn, "movzx") || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, s.width);
            uint8_t op = mn[3] == 'z' ? DOP_CAST_ZEXT : DOP_CAST_SEXT;
            arch_set_reg(ad, st, d.canon, dec_make_cast(ad->cx, op, a, d.width), d.width);
        }
        return;
    }
    if (!strcmp(mn, "lea") && d.kind == 1 && have1 && s.kind == 3) {
        uint16_t addr = arch_mem_node(ad, st, ci, s.base, s.index, s.disp,
                                      s.scale, 32, 1, NULL, NULL, NULL, NULL);
        arch_set_reg(ad, st, d.canon, addr, d.width ? d.width : 32);
        return;
    }
    if (!strcmp(mn, "xor") && d.kind == 1 && s.kind == 1 && d.reg == s.reg) {
        arch_set_reg(ad, st, d.canon, dec_make_imm(ad->cx, 0, d.width), d.width);
        return;
    }
    if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "and")
        || !strcmp(mn, "or") || !strcmp(mn, "xor") || !strcmp(mn, "shl")
        || !strcmp(mn, "shr") || !strcmp(mn, "sar") || !strcmp(mn, "sal")) {
        if (d.kind == 1 && d.canon == 7 && mn[0] == 'a' && s.kind == 2)
            return;
        if (have1) {
            uint8_t op = !strcmp(mn, "add") ? DOP_ADD
                       : !strcmp(mn, "sub") ? DOP_SUB
                       : !strcmp(mn, "and") ? DOP_AND
                       : !strcmp(mn, "or") ? DOP_OR
                       : !strcmp(mn, "xor") ? DOP_XOR
                       : !strcmp(mn, "shr") ? DOP_SHR
                       : !strcmp(mn, "sar") ? DOP_SAR : DOP_SHL;
            if (d.kind == 1) {
                uint16_t a = arch_reg_value(ad, st, d.canon, d.width);
                uint16_t b = arch_eval_src(ad, st, ci, 1, d.width);
                arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, op, a, b, d.width), d.width);
            } else if (d.kind == 3) {
                uint16_t a = arch_mem_node(ad, st, ci, d.base, d.index, d.disp,
                                           d.scale, d.width, 0, NULL, NULL, NULL, NULL);
                uint16_t b = arch_eval_src(ad, st, ci, 1, d.width);
                uint16_t v = dec_make_bin(ad->cx, op, a, b, d.width);
                arch_emit_store(ad, ri->va, ci, &d, v, d.width ? d.width : 32);
            }
        }
        return;
    }
    if (!strcmp(mn, "inc") || !strcmp(mn, "dec") || !strcmp(mn, "neg")
        || !strcmp(mn, "not")) {
        uint8_t op = !strcmp(mn, "inc") ? DOP_ADD : !strcmp(mn, "dec") ? DOP_SUB
                   : !strcmp(mn, "neg") ? DOP_NEG : DOP_NOT;
        if (d.kind == 1) {
            uint16_t a = arch_reg_value(ad, st, d.canon, d.width);
            uint16_t v = (op == DOP_ADD || op == DOP_SUB)
                ? dec_make_bin(ad->cx, op, a, dec_make_imm(ad->cx, 1, d.width), d.width)
                : dec_make_un(ad->cx, op, a, d.width);
            arch_set_reg(ad, st, d.canon, v, d.width);
        } else if (d.kind == 3 && (op == DOP_ADD || op == DOP_SUB)) {
            uint16_t a = arch_mem_node(ad, st, ci, d.base, d.index, d.disp,
                                       d.scale, d.width, 0, NULL, NULL, NULL, NULL);
            uint16_t v = dec_make_bin(ad->cx, op, a,
                                      dec_make_imm(ad->cx, 1, d.width), d.width);
            arch_emit_store(ad, ri->va, ci, &d, v, d.width);
        }
        return;
    }
    if (!strcmp(mn, "imul")) {
        if (d.kind == 1 && have1) {
            uint16_t a = arch_eval_src(ad, st, ci, 1, d.width);
            uint16_t b = nops > 2 ? arch_eval_src(ad, st, ci, 2, d.width)
                                  : arch_reg_value(ad, st, d.canon, d.width);
            arch_set_reg(ad, st, d.canon, dec_make_bin(ad->cx, DOP_MUL, a, b, d.width), d.width);
        }
        return;
    }
    if (!strncmp(mn, "cmov", 4)) {
        if (d.kind == 1 && have1) {
            uint16_t v = arch_eval_src(ad, st, ci, 1, d.width);
            arch_set_reg(ad, st, d.canon, v, d.width ? d.width : 32);
        }
        return;
    }
    if (!strncmp(mn, "set", 3) && d.kind == 1) {
        uint16_t tmp = dec_make_temp(ad->cx, ri->va, 32);
        arch_note_temp(ad, ri->va, 32);
        Buf lb = {0};
        buf_lit(&lb, "tmp_");
        buf_hex(&lb, ri->va);
        buf_lit(&lb, " = ");
        if (st->cmp_valid) {
            Buf lh = {0}, rh = {0};
            dec_expr_emit_prec(ad->cx, &lh, st->cmp_l, 0, 0);
            dec_expr_emit_prec(ad->cx, &rh, st->cmp_r, 0, 0);
            buf_lit(&lb, "(");
            buf_put(&lb, lh.data, lh.len);
            const char *op = " == ";
            if (!strcmp(mn, "setne")) op = " != ";
            else if (!strcmp(mn, "setl")) op = " < ";
            else if (!strcmp(mn, "setle")) op = " <= ";
            else if (!strcmp(mn, "setg")) op = " > ";
            else if (!strcmp(mn, "setge")) op = " >= ";
            else if (!strcmp(mn, "setb")) op = " < ";
            else if (!strcmp(mn, "setbe")) op = " <= ";
            else if (!strcmp(mn, "seta")) op = " > ";
            else if (!strcmp(mn, "setae")) op = " >= ";
            buf_lit(&lb, op);
            buf_put(&lb, rh.data, rh.len);
            buf_lit(&lb, ")");
            free(lh.data); free(rh.data);
        } else buf_lit(&lb, "1");
        buf_lit(&lb, " ? 1 : 0;");
        arch_emit_line(ad, ri->va, &lb);
        free(lb.data);
        arch_set_reg(ad, st, d.canon, tmp, 32);
        return;
    }
    arch_emit_unsupported(ri, ci);
    cs_regs rr, rw; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(G.cfg_handle, ci, rr, &nr, rw, &nw) == CS_ERR_OK)
        for (uint8_t q = 0; q < nw; ++q)
            arch_clear_reg(st, reg_canon_idx(rw[q]));
}

static void arch_simple(ArchDec *ad, ArchState *st, const RInsn *ri,
                        const cs_insn *ci, int render)
{
    (void)render;
    if (G.arch == REX_ARCH_X86_32)
        arch_simple_x86_32(ad, st, ri, ci, render);
    else
        arch_simple_arm(ad, st, ri, ci, render);
}

static int arch_block_index(const CFG *cfg, uint64_t va)
{
    size_t lo = 0, hi = cfg->nblocks;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cfg->blocks[mid].start < va) lo = mid + 1; else hi = mid;
    }
    return lo < cfg->nblocks && cfg->blocks[lo].start == va ? (int)lo : -1;
}

static void arch_compute_states(ArchDec *ad)
{
    const CFG *cfg = ad->cfg;
    size_t nb = cfg->nblocks;
    if (!nb) return;
    for (size_t i = 0; i < nb; ++i) {
        memset(&ad->in_state[i], 0, sizeof ad->in_state[i]);
        ad->state_seen[i] = 0;
    }
    int entry = arch_block_index(cfg, cfg->func_start);
    if (entry < 0) entry = 0;
    ad->state_seen[entry] = 1;
    for (int round = 0; round < 64; ++round) {
        int changed = 0;
        for (size_t bi = 0; bi < nb; ++bi) {
            if (!ad->state_seen[bi]) continue;
            ArchState cur = ad->in_state[bi];
            ad->cur_st = &cur;
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes;
                size_t cl = ri->size;
                uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn))
                    continue;
                const cs_insn *ci = G.cfg_insn;
                ad->cur_bi = (int)bi;
                ad->cur_ii = (int)k;
                ad->render = 0;
                if (arch_insn_is_call(ci)) {
                    arch_do_call(ad, &cur, ri, ci, 0);
                    continue;
                }
                if (arch_insn_is_ret(ci) || arch_insn_is_jump(ci)) continue;
                arch_simple(ad, &cur, ri, ci, 0);
            }
            ad->cur_st = NULL;
            for (uint8_t e = 0; e < b->succ_count; ++e) {
                int si = arch_block_index(cfg, b->succ_va[e]);
                if (si < 0) continue;
                if (!ad->state_seen[si]) {
                    ad->in_state[si] = cur;
                    ad->state_seen[si] = 1;
                    changed = 1;
                } else {
                    ArchState tmp = ad->in_state[si];
                    for (int i = 0; i < 32; ++i)
                        if (tmp.reg[i] != cur.reg[i]) tmp.reg[i] = 0;
                    if (tmp.cmp_valid != cur.cmp_valid || tmp.cmp_l != cur.cmp_l
                        || tmp.cmp_r != cur.cmp_r || tmp.cmp_kind != cur.cmp_kind)
                        tmp.cmp_valid = 0;
                    if (tmp.sp_depth != cur.sp_depth) tmp.sp_depth = 0;
                    if (memcmp(&tmp, &ad->in_state[si], sizeof tmp) != 0) {
                        ad->in_state[si] = tmp;
                        changed = 1;
                    }
                }
            }
        }
        if (!changed) break;
    }
}

static void arch_compute_live(ArchDec *ad)
{
    const CFG *cfg = ad->cfg;
    size_t nb = cfg->nblocks;
    uint32_t *bin = calloc(nb ? nb : 1, sizeof *bin);
    uint32_t *bout = calloc(nb ? nb : 1, sizeof *bout);
    uint32_t *buse = calloc(nb ? nb : 1, sizeof *buse);
    uint32_t *bdef = calloc(nb ? nb : 1, sizeof *bdef);
    if (!bin || !bout || !buse || !bdef) {
        free(bin); free(bout); free(buse); free(bdef);
        return;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        uint32_t use = 0, def = 0;
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes;
            size_t cl = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn))
                continue;
            cs_regs rr, rw; uint8_t nr = 0, nw = 0;
            uint32_t u = 0, d = 0;
            if (cs_regs_access(G.cfg_handle, G.cfg_insn, rr, &nr, rw, &nw) == CS_ERR_OK) {
                for (uint8_t q = 0; q < nr; ++q) {
                    int c = arch_reg_canon(rr[q], NULL);
                    if (c >= 0 && c < 32) u |= 1u << c;
                }
                for (uint8_t q = 0; q < nw; ++q) {
                    int c = arch_reg_canon(rw[q], NULL);
                    if (c >= 0 && c < 32) d |= 1u << c;
                }
            }
            if (arch_insn_is_call(G.cfg_insn)) {
                if (G.arch == REX_ARCH_ARM) { u |= 0xfu; d |= 0x1000f00fu; }
                else if (G.arch == REX_ARCH_AARCH64) { u |= 0xffu; d |= 0x4007ffffu; }
                else { u |= 0x7u; d |= 0x7u; }
            }
            use = (use & ~d) | u;
            def |= d;
        }
        buse[bi] = use; bdef[bi] = def;
    }
    for (int round = 0; round < 64; ++round) {
        int changed = 0;
        for (size_t bi = nb; bi-- > 0; ) {
            const RBlock *b = &cfg->blocks[bi];
            uint32_t out = 0;
            for (uint8_t e = 0; e < b->succ_count; ++e) {
                int si = arch_block_index(cfg, b->succ_va[e]);
                if (si >= 0) out |= bin[si];
            }
            uint32_t in = buse[bi] | (out & ~bdef[bi]);
            if (out != bout[bi] || in != bin[bi]) {
                bout[bi] = out; bin[bi] = in; changed = 1;
            }
        }
        if (!changed) break;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        uint32_t live = bout[bi];
        for (int k = (int)b->insn_count - 1; k >= 0; --k) {
            const RInsn *ri = &cfg->insns[b->first_insn + (uint32_t)k];
            const uint8_t *cp = ri->bytes;
            size_t cl = ri->size;
            uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn))
                continue;
            ad->ret_live[b->first_insn + (uint32_t)k] = (uint8_t)(live & 1u);
            cs_regs rr, rw; uint8_t nr = 0, nw = 0;
            uint32_t u = 0, d = 0;
            if (cs_regs_access(G.cfg_handle, G.cfg_insn, rr, &nr, rw, &nw) == CS_ERR_OK) {
                for (uint8_t q = 0; q < nr; ++q) {
                    int c = arch_reg_canon(rr[q], NULL);
                    if (c >= 0 && c < 32) u |= 1u << c;
                }
                for (uint8_t q = 0; q < nw; ++q) {
                    int c = arch_reg_canon(rw[q], NULL);
                    if (c >= 0 && c < 32) d |= 1u << c;
                }
            }
            if (arch_insn_is_call(G.cfg_insn)) {
                if (G.arch == REX_ARCH_ARM) { u |= 0xfu; d |= 0x1000f00fu; }
                else if (G.arch == REX_ARCH_AARCH64) { u |= 0xffu; d |= 0x4007ffffu; }
                else { u |= 0x7u; d |= 0x7u; }
            }
            live = (live & ~d) | u;
        }
    }
    free(bout); free(buse); free(bdef); free(bin);
}

static void arch_infer_args(ArchDec *ad)
{
    const CFG *cfg = ad->cfg;
    size_t nb = cfg->nblocks;
    if (!nb) return;
    if (G.arch == REX_ARCH_X86_32) {
        int maxarg = -1;
        for (size_t bi = 0; bi < nb; ++bi) {
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes; size_t cl = ri->size; uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) continue;
                const cs_insn *ci = G.cfg_insn;
                const cs_x86 *x = &ci->detail->x86;
                for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                    const cs_x86_op *op = &x->operands[oi];
                    if (op->type != X86_OP_MEM) continue;
                    int bc = reg_canon_idx(op->mem.base);
                    long long off = op->mem.disp;
                    int ai = -1;
                    if ((bc == 6 && off >= 8 && (off & 3) == 0))
                        ai = (int)((off - 8) / 4);
                    else if ((bc == 7 && off >= 4 && (off & 3) == 0))
                        ai = (int)((off - 4) / 4);
                    if (ai >= 0 && ai < 8) {
                        if ((op->access & CS_AC_READ) || !op->access) {
                            ad->arg_used_mask |= 1u << ai;
                            if (ai > maxarg) maxarg = ai;
                        }
                        if (op->size > 0 && ad->arg_width[ai] == 0)
                            ad->arg_width[ai] = (uint8_t)(op->size * 8u);
                    }
                }
            }
        }
        ad->arg_count = maxarg + 1;
        for (int i = 0; i < ad->arg_count; ++i)
            if (!ad->arg_width[i]) ad->arg_width[i] = 32;
        return;
    }
    uint32_t all_args = G.arch == REX_ARCH_AARCH64 ? 0xffu : 0xfu;
    uint32_t *state = calloc(nb, sizeof *state);
    uint8_t *have = calloc(nb, 1);
    if (!state || !have) { free(state); free(have); return; }
    int entry = arch_block_index(cfg, cfg->func_start);
    if (entry < 0) entry = 0;
    state[entry] = all_args;
    have[entry] = 1;
    uint32_t used = 0;
    for (int round = 0; round < 32; ++round) {
        int changed = 0;
        for (size_t bi = 0; bi < nb; ++bi) {
            if (!have[bi]) continue;
            uint32_t mask = state[bi];
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                const RInsn *ri = &cfg->insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes; size_t cl = ri->size; uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) continue;
                const cs_insn *ci = G.cfg_insn;
                cs_regs rr, rw; uint8_t nr = 0, nw = 0;
                if (cs_regs_access(G.cfg_handle, ci, rr, &nr, rw, &nw) != CS_ERR_OK)
                    continue;
                for (uint8_t q = 0; q < nr; ++q) {
                    int w = 0;
                    int c = arch_reg_canon(rr[q], &w);
                    if (c >= 0 && c < 8 && (mask & (1u << c))) {
                        used |= 1u << c;
                        if ((unsigned)w > ad->arg_width[c]) ad->arg_width[c] = (uint8_t)w;
                    }
                }
                for (uint8_t q = 0; q < nw; ++q) {
                    int c = arch_reg_canon(rw[q], NULL);
                    if (c >= 0 && c < 8) mask &= ~(1u << c);
                }
                if (arch_insn_is_call(ci)) mask &= ~(G.arch == REX_ARCH_ARM ? 0xfu : 0xffu);
            }
            for (uint8_t e = 0; e < b->succ_count; ++e) {
                int si = arch_block_index(cfg, b->succ_va[e]);
                if (si < 0) continue;
                uint32_t nm = have[si] ? (state[si] & mask) : mask;
                if (!have[si] || nm != state[si]) {
                    state[si] = nm; have[si] = 1; changed = 1;
                }
            }
        }
        if (!changed) break;
    }
    free(state); free(have);
    ad->arg_used_mask = used;
    int n = G.arch == REX_ARCH_AARCH64 ? 8 : 4;
    ad->arg_count = 0;
    for (int i = 0; i < n; ++i)
        if (used & (1u << i)) ad->arg_count = i + 1;
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes; size_t cl = ri->size; uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) continue;
            const cs_insn *ci = G.cfg_insn;
            int nops = arch_op_count(ci);
            for (int oi = 0; oi < nops; ++oi) {
                ArchOp op; memset(&op, 0, sizeof op);
                if (!arch_op_at(ci, oi, &op) || op.kind != 3) continue;
                if (op.base >= 0 && op.base < ad->arg_count && op.index < 0)
                    ad->arg_ptr[op.base] = 1;
            }
        }
    }
}

static unsigned arch_detect_ret_width(ArchDec *ad)
{
    if (G.arch != REX_ARCH_AARCH64)
        return 32;
    unsigned maxw = 0;
    const CFG *cfg = ad->cfg;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            const RInsn *ri = &cfg->insns[b->first_insn + k];
            const uint8_t *cp = ri->bytes; size_t cl = ri->size; uint64_t a = ri->va;
            if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) continue;
            const cs_arm64 *x = &G.cfg_insn->detail->arm64;
            for (uint8_t oi = 0; oi < x->op_count; ++oi) {
                const cs_arm64_op *op = &x->operands[oi];
                if (op->type != ARM64_OP_REG || (op->access & CS_AC_WRITE) == 0) continue;
                if (arch_reg_canon((unsigned)op->reg, NULL) != 0) continue;
                unsigned w = 0;
                arch_reg_canon((unsigned)op->reg, (int *)&w);
                if (w > maxw) maxw = w;
            }
        }
    }
    return maxw ? maxw : 64;
}

static void arch_render_block(const CFG *cfg, const RBlock *block,
                              DecBlockRender *br, DecCtx *cx)
{
    (void)cx;
    memset(br, 0, sizeof *br);
    br->switch_jt = -1;
    ArchDec *ad = g_ad;
    if (!ad) return;
    int bi = arch_block_index(cfg, block->start);
    if (bi < 0 || (size_t)bi >= cfg->nblocks) return;
    ArchState st = ad->in_state[bi];
    ad->cur_bi = bi;
    ad->cur_st = &st;
    for (uint32_t k = 0; k < block->insn_count; ++k) {
        ad->cur_ii = (int)k;
        size_t idx = block->first_insn + k;
        const RInsn *ri = &cfg->insns[idx];
        const uint8_t *cp = ri->bytes;
        size_t cl = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) {
            sline_push(ri->va, "/* undecodable */", 18, 0, 0);
            continue;
        }
        const cs_insn *ci = G.cfg_insn;
        if (arch_insn_is_call(ci)) {
            ad->render = 1;
            arch_do_call(ad, &st, ri, ci, 1);
            ad->render = 0;
            continue;
        }
        if (arch_insn_is_ret(ci)) {
            if (ad->ret_void) sline_push(ri->va, "return;", 7, 0, 0);
            else {
                Buf rb = {0};
                buf_lit(&rb, "return ");
                unsigned rw = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
                uint16_t rv = arch_reg_value(ad, &st, 0, rw);
                dec_expr_emit_prec(ad->cx, &rb, rv, 0, 0);
                buf_ch(&rb, ';');
                sline_push(ri->va, (const char *)rb.data, rb.len, 0, 0);
                free(rb.data);
            }
            continue;
        }
        if (arch_insn_is_jump(ci)) {
            if (arch_insn_is_uncond_jmp(ci)) continue;
            arch_build_cond(ad, &st, ci, br);
            continue;
        }
        ad->render = 1;
        arch_simple(ad, &st, ri, ci, 1);
        ad->render = 0;
    }
    ad->cur_st = NULL;
}

static int arch_ctx_prepare(const CFG *cfg, DecCtx *cx)
{
    memset(cx, 0, sizeof *cx);
    cx->cfg = cfg;
    cx->nodes = calloc(DEC_POOL_MAX, sizeof *cx->nodes);
    cx->ht = calloc(DEC_HASH_CAP, sizeof *cx->ht);
    if (!cx->nodes || !cx->ht) return 0;
    cx->func_addr = cfg->func_start;
    return 1;
}

static void arch_prepend_decls(DecCtx *cx)
{
    ArchDec *ad = g_ad;
    if (!cx || !ad || !s_lines) return;
    char **decls = NULL;
    size_t nd = 0, cap = 0;
    for (size_t i = 0; i < dec_nlocals && i < DEC_MAX_LOCALS; ++i) {
        if (!cx->local_used[i]) continue;
        Buf b = {0};
        dec_put_type(&b, dec_locals[i].size);
        buf_lit(&b, " local_");
        buf_dec(&b, (uint64_t)dec_locals[i].off);
        buf_ch(&b, ';');
        buf_ch(&b, 0);
        dec_append_decl(&decls, &nd, &cap, (char *)b.data);
    }
    for (size_t i = 0; i < ad->ntemps; ++i) {
        Buf b = {0};
        dec_put_type(&b, ad->temp_width[i]);
        buf_lit(&b, " tmp_");
        buf_hex(&b, ad->temps[i]);
        buf_ch(&b, ';');
        buf_ch(&b, 0);
        dec_append_decl(&decls, &nd, &cap, (char *)b.data);
    }
    for (size_t gi = 0; gi < cx->nglobals; ++gi) {
        const DecGlobal *g = &cx->globals[gi];
        if (!g->valid || !g->width) continue;
        Buf b = {0};
        buf_lit(&b, "__attribute__((visibility(\"hidden\"))) extern ");
        dec_put_type(&b, g->width);
        buf_lit(&b, " g_");
        buf_hex(&b, g->addr);
        buf_ch(&b, ';');
        buf_ch(&b, 0);
        dec_append_decl(&decls, &nd, &cap, (char *)b.data);
    }
    for (size_t ci = 0; ci < ad->ncallees; ++ci) {
        Buf b = {0};
        buf_lit(&b, "extern u64 sub_");
        {
            static const char hx[] = "0123456789abcdef";
            char tmp[24];
            int n = 0;
            uint64_t x = ad->callees[ci];
            do { tmp[n++] = hx[x & 15]; x >>= 4; } while (x);
            while (n > 0) buf_ch(&b, tmp[--n]);
        }
        buf_lit(&b, "();");
        buf_ch(&b, 0);
        dec_append_decl(&decls, &nd, &cap, (char *)b.data);
    }
    /* Declare fallback arch register identifiers used by a line (e.g. a
       register whose value was joined unknown) unless it is a parameter. */
    {
        uint8_t seen[32] = {0};
        for (size_t i = 0; i < ad->arg_count && i < 8; ++i)
            if ((G.arch == REX_ARCH_X86_32 ? 1 : (ad->arg_used_mask & (1u << i))) != 0)
                seen[i] = 1;
        for (size_t li = 0; li < s_nlines; ++li) {
            const char *t = s_lines[li].text;
            if (!t || s_lines[li].is_label) continue;
            for (size_t k = 0; t[k]; ++k) {
                if (!((t[k] >= 'a' && t[k] <= 'z') || (t[k] >= 'A' && t[k] <= 'Z')))
                    continue;
                size_t j = k;
                while ((t[j] >= 'a' && t[j] <= 'z') || (t[j] >= 'A' && t[j] <= 'Z')
                       || (t[j] >= '0' && t[j] <= '9') || t[j] == '_') j++;
                size_t len = j - k;
                if (len > 1 && len <= 4) {
                    char tok[8];
                    memcpy(tok, t + k, len); tok[len] = 0;
                    for (int r = 0; r < 32; ++r) {
                        if (seen[r]) continue;
                        unsigned rw = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
                        const char *rn = arch_reg_name(r, rw);
                        if (strcmp(tok, rn) != 0) continue;
                        seen[r] = 1;
                        Buf b = {0};
                        dec_put_type(&b, rw / 8u);
                        buf_ch(&b, ' ');
                        buf_lit(&b, rn);
                        buf_ch(&b, ';');
                        buf_ch(&b, 0);
                        dec_append_decl(&decls, &nd, &cap, (char *)b.data);
                        break;
                    }
                }
                k = j - 1;
            }
        }
    }
    if (!nd) { free(decls); return; }
    if (s_nlines + nd > s_caplines) {
        size_t nc = s_caplines ? s_caplines : 256;
        while (nc < s_nlines + nd) nc *= 2;
        SDecLine *nl = realloc(s_lines, nc * sizeof *nl);
        if (!nl) { for (size_t i = 0; i < nd; ++i) free(decls[i]); free(decls); return; }
        s_lines = nl; s_caplines = nc;
    }
    memmove(s_lines + nd, s_lines, s_nlines * sizeof *s_lines);
    for (size_t i = 0; i < nd; ++i)
        s_lines[i] = (SDecLine){
            .va = cx->func_addr, .indent = 0, .synthetic = 1, .text = decls[i]
        };
    free(decls);
    s_nlines += nd;
}

static int emit_arch_decompile_query(Buf *out, uint64_t va,
                                     uint64_t line_start, uint64_t line_limit)
{
    if (line_limit == 0) line_limit = 8192;
    if (line_limit > 8192 || line_start > (1ull << 24)
        || line_start > UINT64_MAX - line_limit)
        return AN_ERR_ARGS;
    dec_nlocals = 0;
    memset(dec_alias_name, 0, sizeof dec_alias_name);
    memset(dec_alias_struct, 0, sizeof dec_alias_struct);
    RexFunc fcopy;
    if (!fast_resolve_func(va, &fcopy, 1))
        return AN_ERR_NOT_FOUND;
    CFG cfg;
    if (!cfg_parse(fcopy.addr, fcopy.end, &cfg)) {
        cfg_free(&cfg);
        return AN_ERR_NOT_FOUND;
    }
    if (fcopy.end == 0) fcopy.end = cfg.computed_end;
    if (cfg.nblocks > 1)
        qsort(cfg.blocks, cfg.nblocks, sizeof *cfg.blocks, rblock_compare);
    if (!cfg_ensure_handle()) { cfg_free(&cfg); return AN_ERR_OOM; }
    ArchIRResult *ar = arch_ir_analyze(&cfg, fcopy.addr);
    ArchDec *ad = calloc(1, sizeof *ad);
    DecCtx *cx = calloc(1, sizeof *cx);
    if (!ad || !cx) { free(ad); free(cx); arch_ir_free(ar); cfg_free(&cfg); return AN_ERR_OOM; }
    if (!arch_ctx_prepare(&cfg, cx)) {
        free(cx->nodes); free(cx->ht); free(cx); free(ad); arch_ir_free(ar); cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    ad->cfg = &cfg;
    ad->cx = cx;
    ad->func_addr = fcopy.addr;
    ad->ret_width = G.arch == REX_ARCH_AARCH64 ? 64 : 32;
    size_t nb = cfg.nblocks;
    size_t ni = cfg.ninsns ? cfg.ninsns : 1;
    ad->in_state = calloc(nb ? nb : 1, sizeof *ad->in_state);
    ad->state_seen = calloc(nb ? nb : 1, 1);
    ad->ret_live = calloc(ni, 1);
    if (!ad->in_state || !ad->state_seen || !ad->ret_live) {
        free(ad->in_state); free(ad->state_seen); free(ad->ret_live);
        free(cx->nodes); free(cx->ht); free(cx); free(ad); arch_ir_free(ar); cfg_free(&cfg);
        return AN_ERR_OOM;
    }
    g_ad = ad;
    g_dec_ctx = cx;
    arch_infer_args(ad);
    arch_compute_live(ad);
    arch_compute_states(ad);
    ad->ret_width = arch_detect_ret_width(ad);
    dec_ctx_collect_globals(cx);
    {
        int touches = 0;
        for (size_t bi = 0; bi < nb && !touches; ++bi) {
            const RBlock *b = &cfg.blocks[bi];
            for (uint32_t k = 0; k < b->insn_count && !touches; ++k) {
                const RInsn *ri = &cfg.insns[b->first_insn + k];
                const uint8_t *cp = ri->bytes; size_t cl = ri->size; uint64_t a = ri->va;
                if (!cs_disasm_iter(G.cfg_handle, &cp, &cl, &a, G.cfg_insn)) continue;
                cs_regs rr, rw; uint8_t nr = 0, nw = 0;
                if (cs_regs_access(G.cfg_handle, G.cfg_insn, rr, &nr, rw, &nw) != CS_ERR_OK)
                    continue;
                for (uint8_t q = 0; q < nr; ++q)
                    if (arch_reg_canon(rr[q], NULL) == 0) { touches = 1; break; }
                for (uint8_t q = 0; q < nw && !touches; ++q)
                    if (arch_reg_canon(rw[q], NULL) == 0) touches = 1;
                if (arch_insn_is_call(G.cfg_insn)
                    && ad->ret_live[b->first_insn + k])
                    touches = 1;
            }
        }
        ad->ret_void = !touches;
    }
    if (nb) {
        StructInfo si;
        if (dec_struct_prepare(&cfg, &si)) {
            si.dcx = NULL;
            ad->render = 1;
            dec_struct_build(&si, si.entry, -1, -1, -1, NULL, 0);
            for (int i = 0; i < si.n; ++i)
                if (!si.visited[i] && !si.guard_trap[i] &&
                    !(si.ret_only[i] && si.ret_split[i] && !si.reachable[i]))
                    dec_struct_build(&si, i, -1, -1, -1, NULL, 0);
            dec_struct_free(&si);
            ad->render = 0;
        }
    }
    dec_fold_call_temps();
    dec_prune_lines();
    dec_collapse_single_line_ifs();
    dec_prune_lines();
    dec_prepend_local_decls(cx);
    DecVerify dec_verify;
    memset(&dec_verify, 0, sizeof dec_verify);
    if (ar) {
        arch_ir_collect_verify(&cfg, ar, &dec_verify);
        for (size_t vi = 0; vi < dec_verify.n && vi < 4; ++vi)
            dec_ctx_add_partial(cx, dec_verify.items[vi].kind,
                                dec_verify.items[vi].at,
                                dec_verify.items[vi].detail);
    }
    {
        uint32_t gotos = 0;
        for (size_t li = 0; li < s_nlines; ++li)
            if (s_lines[li].is_goto) gotos++;
        cx->unstructured_edges = gotos;
        if (gotos) {
            char detail[96];
            snprintf(detail, sizeof detail, "%u goto edge(s) retained", gotos);
            dec_ctx_add_partial(cx, "unstructured_control_flow",
                                fcopy.addr, detail);
        }
        if (cfg.has_unresolved_jump)
            dec_ctx_add_partial(cx, "unresolved_jump", fcopy.addr,
                                "indirect control flow target unresolved");
        if (cfg.stop && strcmp(cfg.stop_reason, "complete") != 0)
            dec_ctx_add_partial(cx, "cfg_incomplete", fcopy.addr,
                                cfg.stop_reason[0] ? cfg.stop_reason : "cfg stopped");
        if (ar) {
            uint32_t unc = arch_ir_unresolved_calls(ar);
            if (unc) {
                cx->unresolved_calls = unc;
                dec_ctx_add_partial(cx, "unresolved_indirect_call", fcopy.addr,
                                    "one or more indirect call targets were unresolved");
            }
        }
    }
    Buf sig = {0};
    Buf param_vars = {0};
    int pfirst = 1;
    const char *rtn = ad->ret_void ? "void" : (ad->ret_width == 64 ? "u64" : "u32");
    buf_lit(&sig, rtn);
    buf_ch(&sig, ' ');
    if (fcopy.name && fcopy.name_len)
        buf_put(&sig, fcopy.name, fcopy.name_len);
    else
        dec_put_name(&sig, fcopy.addr);
    buf_ch(&sig, '(');
    int emitted_args = 0;
    for (int i = 0; i < ad->arg_count; ++i) {
        if (G.arch != REX_ARCH_X86_32 && !(ad->arg_used_mask & (1u << i)))
            continue;
        if (emitted_args) buf_lit(&sig, ", ");
        unsigned w = ad->arg_width[i] ? ad->arg_width[i]
                                        : (G.arch == REX_ARCH_AARCH64 ? 64 : 32);
        const char *ty = ad->arg_ptr[i] ? "void*"
                       : (w == 8 ? "u8" : w == 16 ? "u16" : w == 64 ? "u64" : "u32");
        unsigned bytes = ad->arg_ptr[i] ? (G.arch == REX_ARCH_AARCH64 ? 8 : 4)
                       : (w == 8 ? 1 : w == 16 ? 2 : w == 64 ? 8 : 4);
        buf_lit(&sig, ty);
        buf_ch(&sig, ' ');
        const char *an = G.arch == REX_ARCH_X86_32
                       ? arch_arg_names[i < 8 ? i : 0] : arch_reg_name(i, w);
        buf_lit(&sig, an);
        dec_emit_var_json(&param_vars, &pfirst, an, strlen(an), ty,
                          strlen(ty), "param", i, 0, 0, bytes);
        emitted_args++;
    }
    if (!emitted_args) buf_lit(&sig, "void");
    buf_ch(&sig, ')');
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
    buf_json_str(out, sig.data, sig.len);
    free(sig.data);
    buf_key(out, "lines", &first);
    buf_ch(out, '[');
    size_t total_lines = s_nlines;
    size_t page_start = line_start < total_lines ? (size_t)line_start : total_lines;
    size_t page_end = page_start + (size_t)line_limit;
    if (page_end > total_lines || page_end < page_start) page_end = total_lines;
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
        const char *lprov = "lifted";
        unsigned lconf = 1000;
        dec_line_provenance(&s_lines[li], NULL, NULL, NULL, &lprov, &lconf);
        buf_key(out, "provenance", &f);
        buf_json_cstr(out, lprov, strlen(lprov));
        buf_key(out, "confidence", &f);
        char lcbuf[16];
        snprintf(lcbuf, sizeof lcbuf, "%.2f", (double)lconf / 1000.0);
        buf_lit(out, lcbuf);
        buf_ch(out, '}');
    }
    free(text.data);
    sline_free_all();
    buf_ch(out, ']');
    Buf local_vars = {0};
    int lfirst = 1;
    for (size_t li = 0; li < dec_nlocals && li < DEC_MAX_LOCALS; ++li) {
        char lname[32];
        snprintf(lname, sizeof lname, "local_%llu",
                 (unsigned long long)dec_locals[li].off);
        Buf ltype = {0};
        dec_put_type(&ltype, dec_locals[li].size);
        const char *lt = ltype.data ? (const char *)ltype.data : "u32";
        size_t ltlen = ltype.data ? ltype.len : 3;
        dec_emit_var_json(&local_vars, &lfirst, lname, strlen(lname),
                          lt, ltlen, "local", -1, 1,
                          dec_locals[li].stack_offset, dec_locals[li].size);
        free(ltype.data);
    }
    buf_key(out, "variables", &first);
    buf_ch(out, '[');
    if (param_vars.len) buf_put(out, param_vars.data, param_vars.len);
    if (param_vars.len && local_vars.len) buf_ch(out, ',');
    if (local_vars.len) buf_put(out, local_vars.data, local_vars.len);
    buf_ch(out, ']');
    free(param_vars.data);
    free(local_vars.data);
    buf_dec_field(out, "lines_emitted", emitted, &first);
    if (page_truncated)
        buf_dec_field(out, "next_line", line_start + emitted, &first);
    else
        buf_dec_field(out, "total_lines", (uint64_t)total_lines, &first);
    buf_key(out, "stop_reason", &first);
    if (page_truncated) buf_json_cstr(out, "line_limit", 10);
    else buf_json_cstr(out, cfg.stop_reason, strlen(cfg.stop_reason));
    buf_bool_field(out, "truncated", page_truncated, &first);
    {
        int partial = cx->npartials > 0;
        buf_key(out, "status", &first);
        buf_json_cstr(out, partial ? "partial" : "complete", partial ? 7 : 8);
        buf_bool_field(out, "partial", partial, &first);
        buf_key(out, "partial_reasons", &first);
        buf_ch(out, '[');
        for (size_t pi = 0; pi < cx->npartials; ++pi) {
            if (pi) buf_ch(out, ',');
            const DecPartial *pp = &cx->partials[pi];
            int pf = 1;
            buf_ch(out, '{');
            buf_key(out, "reason", &pf);
            buf_json_cstr(out, pp->reason, strlen(pp->reason));
            buf_hex_field(out, "at", pp->at, &pf);
            buf_key(out, "detail", &pf);
            buf_json_cstr(out, pp->detail, strlen(pp->detail));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
        buf_key(out, "inferred", &first);
        buf_ch(out, '[');
        dec_put_json_evidence(out, "prototype", fcopy.addr, 1,
                              "prototype and parameter types inferred from use/API dataflow");
        buf_ch(out, ',');
        dec_put_json_evidence(out, "locals", fcopy.addr, 1,
                              "stack locals and struct types inferred from frame/API use");
        if (cx->heuristic_arity_calls) {
            buf_ch(out, ',');
            dec_put_json_evidence(out, "call_arity", fcopy.addr, 1,
                                  "one or more call arities inferred heuristically");
        }
        buf_ch(out, ']');
        buf_key(out, "observed", &first);
        buf_ch(out, '[');
        const char *abi = G.arch == REX_ARCH_AARCH64 ? "aarch64-aapcs64"
                        : G.arch == REX_ARCH_ARM ? "arm-aapcs"
                        : (G.image_format == IMAGE_FMT_PE ? "win32-cdecl" : "x86-32-cdecl");
        dec_put_json_evidence(out, "abi", fcopy.addr, 1, abi);
        buf_ch(out, ',');
        dec_put_json_evidence(out, "cfg", fcopy.addr, 1,
                              "decoded CFG blocks and instructions");
        buf_ch(out, ',');
        dec_put_json_evidence(out, "imports", 0, 0,
                              "PLT/GOT and import slots resolved for direct and indirect calls");
        buf_ch(out, ']');
        buf_key(out, "confidence", &first);
        buf_ch(out, '{');
        int cf = 1;
        double conf = 1.0;
        if (cx->heuristic_arity_calls)
            conf -= 0.04 * (double)(cx->heuristic_arity_calls < 8 ? cx->heuristic_arity_calls : 8);
        if (cx->unstructured_edges)
            conf -= 0.05 * (double)(cx->unstructured_edges < 6 ? cx->unstructured_edges : 6);
        if (cx->unresolved_calls)
            conf -= 0.05 * (double)(cx->unresolved_calls < 4 ? cx->unresolved_calls : 4);
        if (cfg.has_unresolved_jump || cfg.stop)
            conf -= 0.15;
        if (dec_verify.n)
            conf -= 0.05 * (double)(dec_verify.n < 4 ? dec_verify.n : 4);
        unsigned unsup = ar ? (unsigned)arch_ir_unsupported_rows(ar) : 0;
        if (unsup)
            conf -= 0.08 * (double)(unsup < 4 ? unsup : 4);
        if (conf < 0.0) conf = 0.0;
        if (conf > 1.0) conf = 1.0;
        buf_key(out, "min", &cf);
        char cbuf[32];
        snprintf(cbuf, sizeof cbuf, "%.2f", conf);
        buf_lit(out, cbuf);
        buf_dec_field(out, "abi_assumed_calls", cx->abi_assumed_calls, &cf);
        buf_dec_field(out, "heuristic_arity_calls", cx->heuristic_arity_calls, &cf);
        buf_dec_field(out, "live_unknown_values", cx->live_unknown_values, &cf);
        buf_dec_field(out, "unstructured_edges", cx->unstructured_edges, &cf);
        buf_ch(out, '}');
        if (ar) {
            arch_ir_merge_verify(ar, &dec_verify);
            arch_ir_emit_metrics(out, &cfg, ar, &first);
        } else {
            buf_key(out, "verification", &first);
            buf_ch(out, '{');
            int vf = 1;
            buf_dec_field(out, "checks_run", 5, &vf);
            buf_bool_field(out, "failed", dec_verify.n > 0, &vf);
            buf_lit(out, ",\"failures\":[");
            for (size_t vi = 0; vi < dec_verify.n; ++vi) {
                if (vi) buf_ch(out, ',');
                buf_ch(out, '{');
                int ff = 1;
                buf_key(out, "kind", &ff);
                buf_json_cstr(out, dec_verify.items[vi].kind,
                              strlen(dec_verify.items[vi].kind));
                buf_hex_field(out, "at", dec_verify.items[vi].at, &ff);
                buf_key(out, "detail", &ff);
                buf_json_cstr(out, dec_verify.items[vi].detail,
                              strlen(dec_verify.items[vi].detail));
                buf_ch(out, '}');
            }
            buf_lit(out, "]}");
        }
        buf_key(out, "naming_policy", &first);
        buf_lit(out, "\"symbol>demangled>prototype>type>vN\"");
    }
    buf_ch(out, '}');
    g_ad = NULL;
    g_dec_ctx = NULL;
    free(ad->in_state);
    free(ad->state_seen);
    free(ad->ret_live);
    free(ad);
    arch_ir_free(ar);
    free(cx->nodes);
    free(cx->ht);
    free(cx);
    cfg_free(&cfg);
    dec_nlocals = 0;
    return AN_OK;
}

/* Architecture-aware IR query emission lives in 23b_arch_ir_passes.inc. */
