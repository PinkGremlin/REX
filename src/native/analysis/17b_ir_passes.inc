/* Semantic lifting classification, analysis passes and self-verification.
   This file is included after the decompiler tables so arity/prototype data
   can be reused without duplicating tables. */

static int irp_block_index(const CFG *cfg, uint64_t start)
{
    if (!cfg || !start) return -1;
    for (size_t i = 0; i < cfg->nblocks; ++i)
        if (cfg->blocks[i].start == start) return (int)i;
    return -1;
}

static int irp_starts(const char *s, const char *prefix)
{
    size_t n = strlen(prefix);
    return strncmp(s, prefix, n) == 0;
}

static int irp_contains(const char *s, const char *needle)
{
    return strstr(s, needle) != NULL;
}

static int irp_is_cc_jump(const char *mn)
{
    if (mn[0] != 'j' || !strcmp(mn, "jmp"))
        return 0;
    return 1;
}

/* Classify how faithfully the lifter models this instruction. The metric is
   intentionally conservative: generic register/flag models are "partial",
   completely unmodelled mnemonics are "unsupported". */
static void irp_classify_lift(const char *mn, const char *op, IRRow *row)
{
    row->lift_status = IR_LIFT_FULL;
    row->lift_confidence = 1000;
    row->lift_reason = NULL;
    row->assumption = NULL;
    row->segment_access = (uint8_t)(irp_contains(op, "fs:")
                                    || irp_contains(op, "gs:"));
    if (!mn[0]) {
        row->lift_status = IR_LIFT_UNSUPPORTED;
        row->lift_confidence = 0;
        row->lift_reason = "empty_mnemonic";
        return;
    }
    /* Full scalar integer, control-flow and stack model. */
    static const char *const full[] = {
        "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "push", "pop",
        "add", "sub", "adc", "sbb", "and", "or", "xor", "cmp", "test",
        "inc", "dec", "neg", "not", "imul", "mul", "div", "idiv",
        "shl", "shr", "sar", "rol", "ror", "shld", "shrd", "shlx", "shrx",
        "sarx", "bt", "bts", "btr", "btc", "bsf", "bsr", "bswap",
        "xchg", "xadd", "cmpxchg", "cdq", "cqo", "cbw", "cwde", "cdqe",
        "cwd", "cdqq", "leave", "nop", "endbr64", "endbr32",
        "jmp", "call", "ret", "retf", "iret", "iretq", "loop", "loope",
        "loopne", "jecxz", "jrcxz", "syscall", "sysenter", "int", "int3",
        "ud2", "hlt", "pause", "lfence", "sfence", "mfence", "clflush",
        "cpuid", "rdtsc", "rdtscp", "xgetbv", "prefetchnta", "prefetcht0",
        "prefetcht1", "prefetcht2",
    };
    for (size_t i = 0; i < sizeof full / sizeof full[0]; ++i) {
        if (!strcmp(mn, full[i]))
            return;
    }
    if (irp_is_cc_jump(mn) || irp_starts(mn, "cmov") || irp_starts(mn, "set"))
        return;
    /* String operations have implicit RSI/RDI/RCX and DF semantics. */
    if (irp_starts(mn, "movs") || irp_starts(mn, "stos")
        || irp_starts(mn, "lods") || irp_starts(mn, "scas")
        || irp_starts(mn, "cmps")) {
        /* Keep byte/word/dword/qword variants; reject SIMD mnemonics that
           merely share the movs prefix below. */
        size_t l = strlen(mn);
        if (l == 5 && strchr("bwdq", mn[4])) {
            row->lift_status = IR_LIFT_FULL;
            row->lift_confidence = 820;
            row->assumption = "DF=0 (forward string direction)";
            row->lift_reason = "string_op_implicit_registers";
            return;
        }
    }
    if (irp_starts(mn, "rep ")) {
        row->lift_status = IR_LIFT_PARTIAL;
        row->lift_confidence = 760;
        row->assumption = "DF=0 (forward string direction)";
        row->lift_reason = "repeated_string_loop_model";
        return;
    }
    /* SIMD/FP families are modelled as opaque vector/flag effects. */
    static const char *const vec_pref[] = {
        "movap", "movup", "movdq", "movss", "movsd", "movq", "movh", "movl",
        "addss", "addsd", "subss", "subsd", "mulss", "mulsd", "divss", "divsd",
        "sqrtss", "sqrtsd", "minss", "minsd", "maxss", "maxsd",
        "ucomis", "comis", "cvtsi", "cvtt", "cvtss", "cvtsd", "cvtdq", "cvtps",
        "pxor", "por", "pand", "padd", "psub", "pmul", "pshuf", "punpck",
        "pcmpeq", "pcmpgt", "psll", "psrl", "psra", "pabs", "pmin", "pmax",
        "andps", "andpd", "orps", "orpd", "xorps", "xorpd", "vadd", "vsub",
        "vmul", "vdiv", "vmov", "vxor", "vpxor", "vand", "vor", "vp",
        "vzeroupper", "vzeroall", "vfmadd", "vfmsub", "vfnmadd",
        "stmxcsr", "ldmxcsr", "xsave", "xrstor", "fxsave", "fxrstor",
        "fld", "fst", "fild", "fist", "fadd", "fsub", "fmul", "fdiv",
        "fcom", "fcomp", "fucom", "fxch", "fchs", "fabs", "fsqrt", "fnstcw",
        "fldcw", "fnstsw", "finit", "fninit", "ffree", "fwait",
    };
    for (size_t i = 0; i < sizeof vec_pref / sizeof vec_pref[0]; ++i) {
        if (irp_starts(mn, vec_pref[i])) {
            row->lift_status = IR_LIFT_PARTIAL;
            row->lift_confidence = 700;
            row->lift_reason = "vector_or_fp_opaque_model";
            row->assumption = "vector/FP side effects summarized";
            return;
        }
    }
    row->lift_status = IR_LIFT_UNSUPPORTED;
    row->lift_confidence = 0;
    row->lift_reason = "unmodelled_instruction";
}

static uint8_t irp_semantic(const char *mn)
{
    if (irp_starts(mn, "cmov") || irp_starts(mn, "set") || !strcmp(mn, "cmp")
        || !strcmp(mn, "test") || !strcmp(mn, "ucomiss") || !strcmp(mn, "comiss"))
        return IR_SEM_COMPARE;
    if (!strcmp(mn, "call"))
        return IR_SEM_CALL;
    if (mn[0] == 'j' || irp_starts(mn, "loop"))
        return IR_SEM_BRANCH;
    if (!strcmp(mn, "ret") || !strcmp(mn, "retf") || !strcmp(mn, "iret")
        || !strcmp(mn, "iretq"))
        return IR_SEM_RETURN;
    if (!strcmp(mn, "push") || !strcmp(mn, "pop") || !strcmp(mn, "leave"))
        return IR_SEM_STACK;
    if (!strcmp(mn, "syscall") || !strcmp(mn, "sysenter") || !strcmp(mn, "int")
        || !strcmp(mn, "int3") || !strcmp(mn, "ud2") || !strcmp(mn, "hlt"))
        return IR_SEM_SYSTEM;
    if ((irp_starts(mn, "movs") || irp_starts(mn, "stos") || irp_starts(mn, "lods")
         || irp_starts(mn, "scas") || irp_starts(mn, "cmps")) && strlen(mn) == 5
        && strchr("bwdq", mn[4]))
        return IR_SEM_STRING;
    if (irp_starts(mn, "movap") || irp_starts(mn, "movup") || irp_starts(mn, "movdq")
        || irp_starts(mn, "movss") || irp_starts(mn, "movsd") || irp_starts(mn, "v")
        || irp_starts(mn, "pxor") || irp_starts(mn, "addss") || irp_starts(mn, "addsd")
        || irp_starts(mn, "ucomis") || irp_starts(mn, "cvts") || irp_starts(mn, "cvt")
        || irp_starts(mn, "fld") || irp_starts(mn, "fst") || irp_starts(mn, "fadd"))
        return IR_SEM_VECTOR;
    if (irp_starts(mn, "mov") || !strcmp(mn, "lea"))
        return IR_SEM_MOVE;
    if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "adc")
        || !strcmp(mn, "sbb") || !strcmp(mn, "and") || !strcmp(mn, "or")
        || !strcmp(mn, "xor") || !strcmp(mn, "inc") || !strcmp(mn, "dec")
        || !strcmp(mn, "neg") || !strcmp(mn, "not") || !strcmp(mn, "imul")
        || !strcmp(mn, "mul") || !strcmp(mn, "div") || !strcmp(mn, "idiv")
        || !strcmp(mn, "shl") || !strcmp(mn, "shr") || !strcmp(mn, "sar")
        || !strcmp(mn, "rol") || !strcmp(mn, "ror") || !strcmp(mn, "bt")
        || !strcmp(mn, "bts") || !strcmp(mn, "btr") || !strcmp(mn, "btc"))
        return IR_SEM_ALU;
    return IR_SEM_OTHER;
}

static void irp_memory_semantics(const RInsn *ri, IRRow *row)
{
    const char *op = ri->operands;
    if (!strcmp(ri->mnemonic, "lea")) {
        row->mem_access = 0;
        if (row->alias_kind == 1) row->mem_class = 1;
        return;
    }
    const char *br = strchr(op, '[');
    if (!br) {
        if (row->semantic == IR_SEM_STACK && row->alias_kind == 1) {
            row->mem_access = !strcmp(ri->mnemonic, "pop") ? 1 : 2;
            row->mem_class = 1;
        }
        return;
    }
    const char *comma = strchr(op, ',');
    int dst_mem = (br && (!comma || br < comma));
    const char *mn = ri->mnemonic;
    int is_read = 0, is_write = 0;
    if (irp_starts(mn, "cmp") || irp_starts(mn, "test") || !strcmp(mn, "push")
        || irp_starts(mn, "movzx") || irp_starts(mn, "movsx") || !strcmp(mn, "lea")) {
        is_read = 1;
    } else if (dst_mem) {
        is_write = 1;
        if (!irp_starts(mn, "mov"))
            is_read = 1;
    } else {
        is_read = 1;
    }
    row->mem_access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));
    if (row->alias_kind == 1)
        row->mem_class = 1;
    else if (row->alias_kind == 2)
        row->mem_class = 2;
    else if (row->alias_kind == 3)
        row->mem_class = 4;
    if (row->segment_access && row->mem_class == 0)
        row->mem_class = 2;
    if (row->semantic == IR_SEM_LOAD)
        row->mem_access = 1;
    if (row->semantic == IR_SEM_STORE)
        row->mem_access = 2;
}

static uint8_t irp_type_from_width(unsigned bits, uint8_t ext, uint32_t origins,
                                   const char *mn, int is_lea)
{
    if (is_lea || (origins && bits == 64))
        return IR_T_PTR;
    if (!strcmp(mn, "cmp") || !strcmp(mn, "test") || irp_starts(mn, "set")
        || irp_starts(mn, "ucomis") || irp_starts(mn, "comis"))
        return IR_T_BOOL;
    if (irp_starts(mn, "addss") || irp_starts(mn, "subss") || irp_starts(mn, "mulss")
        || irp_starts(mn, "divss") || irp_starts(mn, "movss") || irp_starts(mn, "cvtss"))
        return IR_T_F32;
    if (irp_starts(mn, "addsd") || irp_starts(mn, "subsd") || irp_starts(mn, "mulsd")
        || irp_starts(mn, "divsd") || irp_starts(mn, "movsd") || irp_starts(mn, "cvtsd")
        || irp_starts(mn, "cvtsi2sd") || irp_starts(mn, "cvttsd"))
        return IR_T_F64;
    switch (bits) {
    case 8: return ext == 1 ? IR_T_I8 : IR_T_U8;
    case 16: return ext == 1 ? IR_T_I16 : IR_T_U16;
    case 32: return ext == 1 ? IR_T_I32 : IR_T_U32;
    case 64: return ext == 1 ? IR_T_I64 : IR_T_U64;
    default: return IR_T_UNKNOWN;
    }
}

static void irp_verify_add(IRResult *res, const char *kind, uint64_t va,
                           const char *detail)
{
    if (res->nverify >= 32) {
        res->verify_truncated = 1;
        return;
    }
    if (res->nverify == res->capverify) {
        size_t nc = res->capverify ? res->capverify * 2 : 8;
        if (nc > 32) nc = 32;
        IRVerificationFailure *nf = realloc(res->verify, nc * sizeof *nf);
        if (!nf) { res->verify_truncated = 1; return; }
        res->verify = nf;
        res->capverify = nc;
    }
    IRVerificationFailure *f = &res->verify[res->nverify++];
    memset(f, 0, sizeof *f);
    f->kind = kind;
    f->va = va;
    snprintf(f->detail, sizeof f->detail, "%s", detail ? detail : "");
}

static uint32_t irp_expr_key(const RInsn *ri, const IRRow *row)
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
    h ^= row->uses | ((uint64_t)row->defs << 16);
    h *= 1099511628211ull;
    if (row->has_const) { h ^= row->cval; h *= 1099511628211ull; }
    if (row->alias_kind) { h ^= (uint64_t)row->alias_val ^ row->alias_kind; h *= 1099511628211ull; }
    return (uint32_t)(h ^ (h >> 32));
}

static void irp_collect_unsupported(const CFG *cfg, const IRResult *res,
                                    Buf *out)
{
    /* Unique unsupported mnemonics (bounded). */
    const char *seen[16];
    uint64_t counts[16];
    size_t n = 0;
    for (size_t i = 0; i < res->nrows; ++i) {
        const IRRow *row = &res->rows[i];
        if (row->lift_status != IR_LIFT_UNSUPPORTED)
            continue;
        const char *mn = cfg->insns[row->insn_idx].mnemonic;
        size_t k = 0;
        for (; k < n; ++k)
            if (!strcmp(seen[k], mn)) { counts[k]++; break; }
        if (k == n && n < 16) {
            seen[n] = mn;
            counts[n] = 1;
            n++;
        }
    }
    for (size_t i = 0; i < n; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int f = 1;
        buf_key(out, "mnemonic", &f);
        buf_json_cstr(out, seen[i], strlen(seen[i]));
        buf_dec_field(out, "count", counts[i], &f);
        buf_ch(out, '}');
    }
}

static void irp_emit_metrics(Buf *out, const CFG *cfg, const IRResult *res,
                             int *first)
{
    buf_key(out, "lift_coverage", first);
    buf_ch(out, '{');
    int f = 1;
    buf_dec_field(out, "instructions_total", res->nrows, &f);
    buf_dec_field(out, "instructions_lifted", res->lifted_rows, &f);
    buf_dec_field(out, "instructions_partial", res->partial_lift_rows, &f);
    buf_dec_field(out, "instructions_unsupported", res->unsupported_rows, &f);
    uint64_t permille = res->nrows
        ? ((res->lifted_rows * 1000ull + res->partial_lift_rows * 500ull)
           / res->nrows) : 1000ull;
    buf_key(out, "coverage_permille", &f);
    buf_dec(out, permille);
    buf_bool_field(out, "complete", res->unsupported_rows == 0, &f);
    buf_key(out, "unsupported_instructions", &f);
    buf_ch(out, '[');
    irp_collect_unsupported(cfg, res, out);
    buf_ch(out, ']');
    buf_ch(out, '}');
    buf_key(out, "analysis_passes", first);
    buf_ch(out, '{');
    int af = 1;
    buf_dec_field(out, "blocks_total", res->blocks_total, &af);
    buf_dec_field(out, "blocks_reachable", res->blocks_reachable, &af);
    buf_dec_field(out, "blocks_unreachable", res->blocks_unreachable, &af);
    buf_dec_field(out, "calls_total", res->calls_total, &af);
    buf_dec_field(out, "calls_resolved", res->calls_resolved, &af);
    buf_dec_field(out, "calls_unresolved", res->calls_unresolved, &af);
    buf_dec_field(out, "calls_devirtualized", res->calls_devirtualized, &af);
    buf_dec_field(out, "calls_arity_known", res->calls_arity_known, &af);
    buf_dec_field(out, "calls_arity_unknown", res->calls_unknown_arity, &af);
    buf_dec_field(out, "dead_defs", res->dead_defs, &af);
    buf_dec_field(out, "const_folds", res->const_folds, &af);
    buf_dec_field(out, "value_numbers_total", res->vn_total, &af);
    buf_dec_field(out, "value_numbers_unique", res->vn_unique, &af);
    buf_dec_field(out, "value_numbers_redundant", res->vn_redundant, &af);
    buf_dec_field(out, "typed_rows", res->typed_rows, &af);
    buf_dec_field(out, "unreachable_rows", res->unreachable_rows, &af);
    buf_dec_field(out, "uninitialized_reads", res->uninit_reads, &af);
    buf_ch(out, '}');
    buf_key(out, "verification", first);
    buf_ch(out, '{');
    int vf = 1;
    buf_dec_field(out, "checks_run", 7, &vf);
    buf_bool_field(out, "failed", res->nverify > 0 || res->verify_truncated, &vf);
    buf_bool_field(out, "truncated", res->verify_truncated, &vf);
    buf_key(out, "failures", &vf);
    buf_ch(out, '[');
    for (size_t i = 0; i < res->nverify; ++i) {
        if (i) buf_ch(out, ',');
        buf_ch(out, '{');
        int ff = 1;
        buf_key(out, "kind", &ff);
        buf_json_cstr(out, res->verify[i].kind, strlen(res->verify[i].kind));
        buf_hex_field(out, "at", res->verify[i].va, &ff);
        buf_key(out, "detail", &ff);
        buf_json_cstr(out, res->verify[i].detail, strlen(res->verify[i].detail));
        buf_ch(out, '}');
    }
    buf_ch(out, ']');
    buf_ch(out, '}');
}

static void ir_passes_run(const CFG *cfg, uint64_t func_addr, IRResult *res)
{
    if (!cfg || !res || !res->nrows)
        return;
    size_t nrows = res->nrows;
    int *row_by_insn = malloc(cfg->ninsns * sizeof *row_by_insn);
    uint8_t *insn_reach = calloc(cfg->ninsns, 1);
    uint8_t *block_reach = calloc(cfg->nblocks, 1);
    int *bqueue = malloc((cfg->nblocks + 1) * sizeof *bqueue);
    if (!row_by_insn || !insn_reach || !block_reach || !bqueue) {
        free(row_by_insn); free(insn_reach); free(block_reach); free(bqueue);
        return;
    }
    for (size_t i = 0; i < cfg->ninsns; ++i) row_by_insn[i] = -1;
    for (size_t i = 0; i < nrows; ++i)
        if (res->rows[i].insn_idx < cfg->ninsns)
            row_by_insn[res->rows[i].insn_idx] = (int)i;
    /* Reachability over the recovered CFG. */
    res->blocks_total = cfg->nblocks;
    int start = irp_block_index(cfg, func_addr);
    if (start < 0 && cfg->nblocks) start = 0;
    if (start >= 0) {
        size_t qh = 0, qt = 0;
        bqueue[qt++] = start;
        block_reach[start] = 1;
        while (qh < qt) {
            int bi = bqueue[qh++];
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k)
                if (b->first_insn + k < cfg->ninsns)
                    insn_reach[b->first_insn + k] = 1;
            for (uint8_t e = 0; e < b->succ_count; ++e) {
                int si = b->succ_va[e] ? irp_block_index(cfg, b->succ_va[e]) : -1;
                if (si >= 0 && !block_reach[si]) {
                    block_reach[si] = 1;
                    bqueue[qt++] = si;
                }
            }
        }
    }
    for (size_t bi = 0; bi < cfg->nblocks; ++bi)
        if (block_reach[bi]) res->blocks_reachable++;
    res->blocks_unreachable = res->blocks_total - res->blocks_reachable;
    if (res->blocks_unreachable) {
        char d[96];
        snprintf(d, sizeof d, "%llu unreachable CFG block(s)",
                 (unsigned long long)res->blocks_unreachable);
        irp_verify_add(res, "unreachable_block", func_addr, d);
    }
    /* First pass: lift coverage, semantic classification and memory effects. */
    for (size_t i = 0; i < nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        irp_classify_lift(ri->mnemonic, ri->operands, row);
        row->semantic = irp_semantic(ri->mnemonic);
        if (row->lift_status == IR_LIFT_UNSUPPORTED)
            row->semantic = IR_SEM_UNSUPPORTED;
        irp_memory_semantics(ri, row);
        if (!strcmp(ri->mnemonic, "lea") && row->alias_kind == 1)
            row->address_taken = 1;
        if (row->semantic == IR_SEM_CALL || row->semantic == IR_SEM_SYSTEM)
            row->side_effect = 2;
        else if (row->semantic == IR_SEM_STRING)
            row->side_effect = 2;
        else if (row->mem_access & 2)
            row->side_effect = 1;
        else if (row->mem_access & 1)
            row->side_effect = 0;
        row->is_branch = (uint8_t)(row->semantic == IR_SEM_BRANCH);
        if (ri->code_target_count && row->is_branch)
            row->branch_target = ri->code_target[0];
        if (row->semantic == IR_SEM_BRANCH)
            row->side_effect = 2;
        if (row->semantic == IR_SEM_RETURN)
            row->side_effect = 2;
        if (!insn_reach[row->insn_idx]) {
            row->unreachable = 1;
            res->unreachable_rows++;
        }
        if (row->lift_status == IR_LIFT_FULL) res->lifted_rows++;
        else if (row->lift_status == IR_LIFT_PARTIAL) res->partial_lift_rows++;
        else res->unsupported_rows++;
        unsigned bits = row->width ? row->width : 0;
        if (!bits && row->ssa_def_reg < 16) bits = 64;
        uint32_t origins = row->origins;
        row->type = irp_type_from_width(bits, row->ext, origins,
                                        ri->mnemonic,
                                        !strcmp(ri->mnemonic, "lea"));
        if (row->type == IR_T_UNKNOWN) {
            if (row->semantic == IR_SEM_COMPARE) row->type = IR_T_BOOL;
            else if (row->semantic == IR_SEM_MOVE && row->ssa_def_reg < 16)
                row->type = IR_T_U64;
            else if (row->semantic == IR_SEM_CALL) row->type = IR_T_I64;
        }
        if (row->type != IR_T_UNKNOWN) res->typed_rows++;
        if (row->semantic == IR_SEM_CALL) {
            res->calls_total++;
            const RexImportSlot *islot = NULL;
            if (!row->has_call_target && row->alias_kind == 2)
                islot = import_find_slot((uint64_t)row->alias_val);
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
                res->calls_resolved++;
                if (row->call_target_kind == 2) {
                    /* resolved import slot */
                } else if (row->call_confidence == ICONF_VTABLE
                           || row->call_vtable || row->call_vtable_candidate) {
                    row->call_target_kind = 4;
                    res->calls_devirtualized++;
                } else if (row->indirect_call_target)
                    row->call_target_kind = 3;
                else
                    row->call_target_kind = 1;
                if (row->call_target_kind == 1 && !islot) {
                    const RexImportSlot *stub = import_find_stub(row->call_target);
                    if (stub) {
                        row->call_target_kind = 2;
                        row->call_import_name = stub->name;
                        row->call_import_name_len = stub->name_len;
                        row->call_import_library = stub->library;
                        row->call_import_library_len = stub->library_len;
                    }
                }
            } else {
                res->calls_unresolved++;
                row->call_target_kind = 0;
            }
            const uint8_t *nm = NULL;
            size_t nl = 0;
            if (row->call_import_name && row->call_import_name_len) {
                nm = row->call_import_name;
                nl = row->call_import_name_len;
            } else if (row->has_call_target
                       && find_name_for_target(row->call_target, &nm, &nl) && nm) {
                /* resolved direct target name */
            }
            if (nm) {
                int max_only = 0;
                int ar = dec_known_arity(nm, nl, &max_only);
                if (ar >= 0) {
                    row->call_arity = (uint8_t)(ar > 255 ? 255 : ar);
                    row->call_arity_confidence = max_only ? 700 : 900;
                    res->calls_arity_known++;
                } else {
                    res->calls_unknown_arity++;
                }
            } else {
                res->calls_unknown_arity++;
            }
        }
        if (row->has_const && (row->semantic == IR_SEM_ALU
                               || row->semantic == IR_SEM_COMPARE
                               || row->semantic == IR_SEM_MOVE)) {
            row->const_folded = 1;
            res->const_folds++;
        }
    }
    /* Propagate pointer/result types through reaching definitions (bounded). */
    for (int round = 0; round < 2; ++round) {
        for (size_t i = 0; i < nrows; ++i) {
            IRRow *row = &res->rows[i];
            if (row->type != IR_T_UNKNOWN && row->type != IR_T_U64)
                continue;
            uint64_t use_va = cfg->insns[row->insn_idx].va;
            for (size_t di = 0; di < res->ndef_use; ++di) {
                const IRDefUse *du = &res->def_use[di];
                if (du->use_va != use_va) continue;
                if (row->ssa_def_reg < 16 && du->reg == row->ssa_def_reg)
                    continue;
                /* Locate definition row by VA. */
                for (size_t j = 0; j < nrows; ++j) {
                    if (cfg->insns[res->rows[j].insn_idx].va == du->def_va) {
                        uint8_t t = res->rows[j].type;
                        if (t == IR_T_PTR || t == IR_T_F32 || t == IR_T_F64) {
                            row->type = t;
                            break;
                        }
                        break;
                    }
                }
                if (row->type != IR_T_UNKNOWN && row->type != IR_T_U64)
                    break;
            }
        }
    }
    /* Value numbering (CSE keys) with a bounded open-addressed table. */
    size_t hcap = 16;
    while (hcap < nrows * 2 + 8) hcap *= 2;
    uint32_t *hkeys = calloc(hcap, sizeof *hkeys);
    uint32_t *hvals = calloc(hcap, sizeof *hvals);
    if (hkeys && hvals) {
        uint32_t next_vn = 0;
        for (size_t i = 0; i < nrows; ++i) {
            IRRow *row = &res->rows[i];
            uint32_t key = irp_expr_key(&cfg->insns[row->insn_idx], row);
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
                hvals[pos] = next_vn;
                found = next_vn;
                res->vn_unique++;
            } else if (row->side_effect == 0) {
                row->value_number_dup = 1;
                res->vn_redundant++;
            }
            row->value_number = found;
            res->vn_total++;
        }
    }
    free(hkeys);
    free(hvals);
    /* Dead-definition and uninitialized stack-read checks. */
    int32_t written_stack[IR_MAX_SLOTS];
    size_t nwritten = 0;
    for (size_t i = 0; i < nrows; ++i) {
        const IRRow *row = &res->rows[i];
        if (row->alias_kind == 1 && (row->mem_access & 2)) {
            int found = 0;
            for (size_t k = 0; k < nwritten; ++k)
                if (written_stack[k] == (int32_t)row->alias_val) { found = 1; break; }
            if (!found && nwritten < IR_MAX_SLOTS)
                written_stack[nwritten++] = (int32_t)row->alias_val;
        }
    }
    for (size_t i = 0; i < nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        if (row->defs && !row->side_effect && row->flags_def == 0
            && (row->defs & row->live_out) == 0) {
            row->dead_def = 1;
            res->dead_defs++;
        }
        if (row->alias_kind == 1 && (row->mem_access & 1)
            && row->alias_val < 0) {
            int found = 0;
            for (size_t k = 0; k < nwritten; ++k)
                if (written_stack[k] == (int32_t)row->alias_val) { found = 1; break; }
            if (!found) {
                row->uninit_read = 1;
                res->uninit_reads++;
                if (res->nverify < 12) {
                    char d[80];
                    snprintf(d, sizeof d, "stack slot %lld read before write",
                             (long long)row->alias_val);
                    irp_verify_add(res, "uninitialized_stack_read", ri->va, d);
                }
            }
        }
        if (row->lift_status == IR_LIFT_UNSUPPORTED && res->nverify < 24) {
            char d[80];
            snprintf(d, sizeof d, "instruction not lifted: %s", ri->mnemonic);
            irp_verify_add(res, "unsupported_instruction", ri->va, d);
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
            /* Conservative confidence bump for resolved call targets. */
            if (row->node_confidence < 950 && row->lift_status != IR_LIFT_UNSUPPORTED)
                row->node_confidence = 950;
        }
        /* Update stack slot metadata collected by the full IR pass. */
        if (row->alias_kind == 1) {
            for (int s = 0; s < res->nstack_slots; ++s) {
                if (res->stack_slots[s].disp != (int32_t)row->alias_val)
                    continue;
                if (row->address_taken)
                    res->stack_slots[s].address_taken = 1;
                if (row->mem_access & 2)
                    res->stack_slots[s].initialized = 1;
                if (row->type != IR_T_UNKNOWN
                    && res->stack_slots[s].type == IR_T_UNKNOWN)
                    res->stack_slots[s].type = row->type;
                break;
            }
        }
    }
    /* Memory SSA version numbers in block order. */
    uint32_t memv = 1;
    for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            size_t ii = b->first_insn + k;
            int rj = ii < cfg->ninsns ? row_by_insn[ii] : -1;
            if (rj < 0) continue;
            IRRow *row = &res->rows[rj];
            row->mem_in = memv;
            if ((row->mem_access & 2) || row->semantic == IR_SEM_CALL
                || row->semantic == IR_SEM_SYSTEM || row->semantic == IR_SEM_STRING)
                memv++;
            row->mem_out = memv;
        }
    }
    free(row_by_insn);
    free(insn_reach);
    free(block_reach);
    free(bqueue);
}
