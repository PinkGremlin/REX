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

static int irp_is_vector_mnemonic(const char *mn)
{
    if (!strcmp(mn, "movsxd") || !strcmp(mn, "movsx") || !strcmp(mn, "movzx")
        || !strcmp(mn, "movabs") || !strcmp(mn, "movbe") || !strcmp(mn, "mov"))
        return 0;
    static const char *const vec_pref[] = {
        "movap", "movup", "movdq", "movss", "movsd", "movq", "movh", "movl",
        "movd", "movnt", "movmsk", "movsh", "addp", "adds", "subp", "subs",
        "mulp", "muls", "divp", "divs", "sqrts", "minp", "minss", "maxp",
        "maxss", "ucomis", "comis", "cvtsi", "cvtt", "cvts", "cvtu", "cvtdq",
        "cvtps", "pxor", "por", "pand", "padd", "psub", "pmul", "pshuf",
        "punpck", "pack", "unpck", "shuf", "pcmpeq", "pcmpgt", "pcmp", "psll",
        "psrl", "psra", "pabs", "pmin", "pmax", "pblend", "pinsr", "pextr",
        "blend", "insert", "extract", "broadcast", "perm", "gather", "scatter",
        "round", "rcp", "rsqrt", "sqrt", "hadd", "hsub", "addsub", "maskmov",
        "lddqu", "pmov", "palignr", "psign", "pavg", "pclmul", "aes", "sha",
        "gf2p8", "fma", "fnm", "fmadd", "fmsub", "andps", "andpd", "andnps",
        "andnpd", "orps", "orpd", "xorps", "xorpd", "ptest", "phadd", "phsub",
        "vadd", "vsub", "vmul", "vdiv", "vmov", "vxor", "vpxor", "vand", "vor",
        "vp", "vzero", "vfnm", "vperm", "vblend", "vbroadcast", "vgather",
        "vscatter", "vround", "vrcp", "vrsqrt", "vsqrt", "vcvt", "vcmp",
        "vcomis", "vucomis", "vextract", "vinsert", "vshuf", "vunpck",
        "vpack", "vpmov", "vpalignr", "vpsign", "vpavg", "vpclmul", "vaes",
        "vsha", "vfm", "vtest", "stmxcsr", "ldmxcsr", "xsave", "xrstor",
        "xgetbv", "xsetbv", "fxsave", "fxrstor", "fld", "fst", "fild", "fist",
        "fadd", "fsub", "fmul", "fdiv", "fcom", "fucom", "fxch", "fchs",
        "fabs", "fsqrt", "fnstcw", "fldcw", "fnstsw", "finit", "fninit",
        "ffree", "fwait", "fnop", "fcmov", "fiadd", "fisub", "fimul", "fidiv",
        "frndint", "fscale", "fsin", "fcos", "ftan", "fyl2x", "fprem",
        "fptan", "fpatan", "fxam", "ftst",
    };
    for (size_t i = 0; i < sizeof vec_pref / sizeof vec_pref[0]; ++i) {
        if (irp_starts(mn, vec_pref[i]))
            return 1;
    }
    if (mn[0] == 'v' && mn[1] && mn[1] != 'e' && mn[1] != 'm')
        return 1;
    return 0;
}

/* Classify how faithfully the lifter models this instruction. The metric is
   intentionally conservative: generic register/flag models are "partial",
   completely unmodelled mnemonics are "unsupported". */
static void irp_classify_lift(const char *raw_mn, const char *op, IRRow *row)
{
    const char *mn = ir_norm_mnemonic(raw_mn);
    row->lift_status = IR_LIFT_FULL;
    row->lift_confidence = 1000;
    row->lift_reason = NULL;
    row->assumption = NULL;
    row->segment_access = (uint8_t)(row->segment_kind != IR_SEG_NONE
                                    || irp_contains(op, "fs:")
                                    || irp_contains(op, "gs:"));
    if (!mn[0]) {
        row->lift_status = IR_LIFT_UNSUPPORTED;
        row->lift_confidence = 0;
        row->lift_reason = "empty_mnemonic";
        return;
    }
    static const char *const full[] = {
        "mov", "movabs", "movzx", "movsx", "movsxd", "movbe", "lea", "push",
        "pop", "pushf", "pushfq", "popf", "popfq", "lahf", "sahf", "add",
        "sub", "adc", "sbb", "and", "or", "xor", "cmp", "test", "inc", "dec",
        "neg", "not", "imul", "mul", "div", "idiv", "shl", "shr", "sar",
        "rol", "ror", "rcl", "rcr", "shld", "shrd", "shlx", "shrx", "sarx",
        "rorx", "bt", "bts", "btr", "btc", "bsf", "bsr", "tzcnt", "lzcnt",
        "popcnt", "pdep", "pext", "andn", "bextr", "blsi", "blsmsk", "blsr",
        "bzhi", "mulx", "adcx", "adox", "bswap", "xchg", "xadd", "cmpxchg",
        "cmpxchg8b", "cmpxchg16b", "crc32", "rdrand", "rdseed", "cdq", "cqo",
        "cbw", "cwde", "cdqe", "cwd", "cdqq", "leave", "enter", "nop",
        "endbr64", "endbr32", "jmp", "call", "ret", "retf", "iret", "iretq",
        "iretd", "loop", "loope", "loopne", "jecxz", "jrcxz", "syscall",
        "sysenter", "sysexit", "sysret", "sysretq", "int", "int3", "int1",
        "icebp", "into", "bound", "ud2", "ud1", "ud0", "hlt", "pause",
        "lfence", "sfence", "mfence", "clflush", "clflushopt", "clwb",
        "cpuid", "rdtsc", "rdtscp", "rdpmc", "rdpid", "xgetbv", "xsetbv",
        "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw",
        "clc", "stc", "cmc", "cld", "std", "cli", "sti", "xlat", "xlatb",
        "in", "out", "ins", "outs", "invlpg", "invd", "wbinvd", "swapgs",
        "rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase", "monitor", "mwait",
    };
    for (size_t i = 0; i < sizeof full / sizeof full[0]; ++i) {
        if (!strcmp(mn, full[i]))
            return;
    }
    if (irp_is_cc_jump(mn) || irp_starts(mn, "cmov") || irp_starts(mn, "set"))
        return;
    if (irp_starts(mn, "movs") || irp_starts(mn, "stos")
        || irp_starts(mn, "lods") || irp_starts(mn, "scas")
        || irp_starts(mn, "cmps")) {
        size_t l = strlen(mn);
        if (l == 5 && strchr("bwdq", mn[4])) {
            row->lift_status = IR_LIFT_FULL;
            row->lift_confidence = row->rep_kind ? 880 : 820;
            row->assumption = "DF=0 (forward string direction)";
            row->lift_reason = row->rep_kind ? "repeated_string_loop_model"
                                             : "string_op_implicit_registers";
            return;
        }
    }
    if (irp_is_vector_mnemonic(mn)) {
        row->lift_status = IR_LIFT_PARTIAL;
        row->lift_confidence = 700;
        row->lift_reason = "vector_or_fp_opaque_model";
        row->assumption = "vector/FP side effects summarized";
        return;
    }
    row->lift_status = IR_LIFT_UNSUPPORTED;
    row->lift_confidence = 0;
    row->lift_reason = "unmodelled_instruction";
}

static uint8_t irp_semantic(const char *raw_mn, const char *op)
{
    const char *mn = ir_norm_mnemonic(raw_mn);
    if (irp_starts(mn, "cmov") || irp_starts(mn, "set") || !strcmp(mn, "cmp")
        || !strcmp(mn, "test") || !strcmp(mn, "ucomiss") || !strcmp(mn, "comiss")
        || !strcmp(mn, "ucomisd") || !strcmp(mn, "comisd") || !strcmp(mn, "ptest"))
        return IR_SEM_COMPARE;
    if (!strcmp(mn, "call"))
        return IR_SEM_CALL;
    if (mn[0] == 'j' || irp_starts(mn, "loop") || !strcmp(mn, "jecxz")
        || !strcmp(mn, "jrcxz"))
        return IR_SEM_BRANCH;
    if (!strcmp(mn, "ret") || !strcmp(mn, "retf") || !strcmp(mn, "iret")
        || !strcmp(mn, "iretq") || !strcmp(mn, "iretd"))
        return IR_SEM_RETURN;
    if (!strcmp(mn, "push") || !strcmp(mn, "pop") || !strcmp(mn, "leave")
        || !strcmp(mn, "enter") || !strcmp(mn, "pushf") || !strcmp(mn, "pushfq")
        || !strcmp(mn, "popf") || !strcmp(mn, "popfq"))
        return IR_SEM_STACK;
    if (!strcmp(mn, "syscall") || !strcmp(mn, "sysenter") || !strcmp(mn, "int")
        || !strcmp(mn, "int3") || !strcmp(mn, "int1") || !strcmp(mn, "icebp")
        || !strcmp(mn, "ud2") || !strcmp(mn, "ud1") || !strcmp(mn, "ud0")
        || !strcmp(mn, "hlt") || !strcmp(mn, "into") || !strcmp(mn, "bound")
        || !strcmp(mn, "sysret") || !strcmp(mn, "sysretq"))
        return IR_SEM_SYSTEM;
    if ((irp_starts(mn, "movs") || irp_starts(mn, "stos") || irp_starts(mn, "lods")
         || irp_starts(mn, "scas") || irp_starts(mn, "cmps")) && strlen(mn) == 5
        && strchr("bwdq", mn[4]))
        return IR_SEM_STRING;
    if (irp_is_vector_mnemonic(mn))
        return IR_SEM_VECTOR;
    if (irp_starts(mn, "mov")) {
        const char *br = strchr(op, '[');
        const char *comma = strchr(op, ',');
        if (br) {
            if (comma && br < comma)
                return IR_SEM_STORE;
            return IR_SEM_LOAD;
        }
        return IR_SEM_MOVE;
    }
    if (!strcmp(mn, "lea"))
        return IR_SEM_MOVE;
    if (!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "adc")
        || !strcmp(mn, "sbb") || !strcmp(mn, "and") || !strcmp(mn, "or")
        || !strcmp(mn, "xor") || !strcmp(mn, "inc") || !strcmp(mn, "dec")
        || !strcmp(mn, "neg") || !strcmp(mn, "not") || !strcmp(mn, "imul")
        || !strcmp(mn, "mul") || !strcmp(mn, "div") || !strcmp(mn, "idiv")
        || !strcmp(mn, "shl") || !strcmp(mn, "shr") || !strcmp(mn, "sar")
        || !strcmp(mn, "rol") || !strcmp(mn, "ror") || !strcmp(mn, "rcl")
        || !strcmp(mn, "rcr") || !strcmp(mn, "shld") || !strcmp(mn, "shrd")
        || !strcmp(mn, "bt") || !strcmp(mn, "bts") || !strcmp(mn, "btr")
        || !strcmp(mn, "btc") || !strcmp(mn, "bsf") || !strcmp(mn, "bsr")
        || !strcmp(mn, "tzcnt") || !strcmp(mn, "lzcnt") || !strcmp(mn, "popcnt")
        || !strcmp(mn, "pdep") || !strcmp(mn, "pext") || !strcmp(mn, "andn")
        || !strcmp(mn, "bextr") || !strcmp(mn, "bzhi") || !strcmp(mn, "mulx")
        || !strcmp(mn, "adcx") || !strcmp(mn, "adox") || !strcmp(mn, "bswap")
        || !strcmp(mn, "xchg") || !strcmp(mn, "xadd") || !strcmp(mn, "cmpxchg"))
        return IR_SEM_ALU;
    return IR_SEM_OTHER;
}

static void irp_memory_semantics(const RInsn *ri, IRRow *row)
{
    const char *op = ri->operands;
    const char *mn = ir_norm_mnemonic(ri->mnemonic);
    if (!strcmp(mn, "lea")) {
        row->mem_access = 0;
        if (row->alias_kind == 1) row->mem_class = 1;
        return;
    }
    const char *br = strchr(op, '[');
    if (!br) {
        if (row->semantic == IR_SEM_STACK) {
            row->mem_access = !strcmp(mn, "pop") ? 1 : 2;
            if (!strcmp(mn, "leave")) row->mem_access = 3;
            row->mem_class = 1;
            if (!row->alias_kind) row->alias_kind = 1;
        } else if (row->semantic == IR_SEM_STRING) {
            row->mem_access = 3;
            row->mem_class = row->alias_kind == 3 ? 4
                : row->alias_kind == 2 ? 2 : 4;
        }
        return;
    }
    const char *comma = strchr(op, ',');
    int dst_mem = (br && (!comma || br < comma));
    int is_read = 0, is_write = 0;
    if (row->semantic == IR_SEM_STORE || dst_mem) {
        is_write = 1;
        if (row->semantic != IR_SEM_STORE && !irp_starts(mn, "mov")
            && strcmp(mn, "stosb") && strcmp(mn, "stosw")
            && strcmp(mn, "stosd") && strcmp(mn, "stosq"))
            is_read = 1;
    } else {
        is_read = 1;
    }
    if (irp_starts(mn, "cmp") || irp_starts(mn, "test") || !strcmp(mn, "push")
        || irp_starts(mn, "movzx") || irp_starts(mn, "movsx")
        || !strcmp(mn, "lea") || row->semantic == IR_SEM_LOAD) {
        is_read = 1;
        if (row->semantic == IR_SEM_LOAD) is_write = 0;
    }
    if (row->semantic == IR_SEM_STORE) is_write = 1;
    if (row->semantic == IR_SEM_STRING) {
        is_read = 1;
        is_write = 1;
    }
    row->mem_access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));
    if (row->alias_kind == 1)
        row->mem_class = 1;
    else if (row->alias_kind == 2)
        row->mem_class = 2;
    else if (row->mem_class_hint == 3)
        row->mem_class = 3;
    else if (row->alias_kind == 3 || row->mem_class_hint == 4)
        row->mem_class = 4;
    if (row->segment_access)
        row->mem_class = 5;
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
        || irp_starts(mn, "divss") || irp_starts(mn, "movss") || irp_starts(mn, "cvtss")
        || irp_starts(mn, "sqrtss") || irp_starts(mn, "minss") || irp_starts(mn, "maxss"))
        return IR_T_F32;
    if (irp_starts(mn, "addsd") || irp_starts(mn, "subsd") || irp_starts(mn, "mulsd")
        || irp_starts(mn, "divsd") || irp_starts(mn, "movsd") || irp_starts(mn, "cvtsd")
        || irp_starts(mn, "cvtsi2sd") || irp_starts(mn, "cvttsd")
        || irp_starts(mn, "sqrtsd") || irp_starts(mn, "minsd") || irp_starts(mn, "maxsd"))
        return IR_T_F64;
    switch (bits) {
    case 8: return ext == 1 ? IR_T_I8 : IR_T_U8;
    case 16: return ext == 1 ? IR_T_I16 : IR_T_U16;
    case 32: return ext == 1 ? IR_T_I32 : IR_T_U32;
    case 64: return ext == 1 ? IR_T_I64 : IR_T_U64;
    default: return IR_T_UNKNOWN;
    }
}

static uint8_t irp_type_from_dty(uint8_t dty)
{
    switch (dty) {
    case DTY_U8: return IR_T_U8;
    case DTY_U16: return IR_T_U16;
    case DTY_U32: return IR_T_U32;
    case DTY_U64: return IR_T_U64;
    case DTY_I32: return IR_T_I32;
    case DTY_I64: return IR_T_I64;
    case DTY_BOOL: return IR_T_BOOL;
    case DTY_FLOAT: return IR_T_F32;
    case DTY_DOUBLE: return IR_T_F64;
    case DTY_U8P: case DTY_U16P: case DTY_U32P: case DTY_U64P:
    case DTY_U8PP: case DTY_U16PP: case DTY_U32PP: case DTY_U64PP:
    case DTY_VOIDP: case DTY_VOIDPP: case DTY_FILEP: case DTY_FILEPP:
    case DTY_W_LPVOID: case DTY_W_LPCWSTR: case DTY_W_LPWSTR:
    case DTY_W_LPCSTR: case DTY_W_LPSTR: case DTY_W_LPRECT:
    case DTY_W_LPPAINTSTRUCT: case DTY_W_LPMSG: case DTY_W_LPWNDCLASSEXW:
    case DTY_W_LPPOINT: case DTY_W_LPDWORD: case DTY_W_LPINT:
    case DTY_W_HWND: case DTY_W_HDC: case DTY_W_HMENU:
    case DTY_W_HINSTANCE: case DTY_W_HMODULE: case DTY_W_HANDLE:
    case DTY_W_HICON: case DTY_W_HCURSOR: case DTY_W_HBRUSH:
    case DTY_W_HFONT: case DTY_W_HGDIOBJ: case DTY_W_HKEY:
    case DTY_W_HMONITOR: case DTY_W_HBITMAP: case DTY_W_HPEN:
        return IR_T_PTR;
    case DTY_W_BOOL: return IR_T_BOOL;
    case DTY_W_INT: return IR_T_I32;
    case DTY_W_UINT: case DTY_W_DWORD: case DTY_W_ULONG:
    case DTY_W_ATOM: case DTY_W_COLORREF: case DTY_W_HRESULT:
        return IR_T_U32;
    case DTY_W_LONG: return IR_T_I32;
    case DTY_W_LONG_PTR: case DTY_W_LPARAM: case DTY_W_LRESULT:
        return IR_T_I64;
    case DTY_W_ULONG_PTR: case DTY_W_SIZE_T: case DTY_W_WPARAM:
        return IR_T_U64;
    case DTY_W_WORD: return IR_T_U16;
    case DTY_W_BYTE: return IR_T_U8;
    case DTY_W_RECT: case DTY_W_PAINTSTRUCT: case DTY_W_POINT:
    case DTY_W_MSG: case DTY_W_WNDCLASSEXW:
        return IR_T_AGG;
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

static int irp_row_by_va(const CFG *cfg, const IRResult *res, uint64_t va)
{
    if (!cfg || !res || !res->nrows) return -1;
    size_t lo = 0, hi = res->nrows;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t mv = cfg->insns[res->rows[mid].insn_idx].va;
        if (mv < va) lo = mid + 1; else hi = mid;
    }
    if (lo < res->nrows && cfg->insns[res->rows[lo].insn_idx].va == va)
        return (int)lo;
    return -1;
}

static int *irp_row_by_insn(const CFG *cfg, const IRResult *res)
{
    if (!cfg || !res || !cfg->ninsns) return NULL;
    int *map = malloc(cfg->ninsns * sizeof *map);
    if (!map) return NULL;
    for (size_t i = 0; i < cfg->ninsns; ++i) map[i] = -1;
    for (size_t i = 0; i < res->nrows; ++i)
        if (res->rows[i].insn_idx < cfg->ninsns)
            map[res->rows[i].insn_idx] = (int)i;
    return map;
}

static size_t irp_defuse_first(const IRResult *res, uint64_t use_va)
{
    if (!res || !res->ndef_use) return res ? res->ndef_use : 0;
    size_t lo = 0, hi = res->ndef_use;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (res->def_use[mid].use_va < use_va) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int irp_lookup_def_row(const CFG *cfg, const IRResult *res,
                              uint64_t use_va, uint8_t reg)
{
    size_t i = irp_defuse_first(res, use_va);
    while (i < res->ndef_use && res->def_use[i].use_va == use_va) {
        if (res->def_use[i].reg == reg) {
            int r = irp_row_by_va(cfg, res, res->def_use[i].def_va);
            if (r >= 0) return r;
        }
        i++;
    }
    return -1;
}

static void irp_proto_add(IRResult *res, uint64_t target, uint8_t arity,
                          uint8_t variadic, uint8_t confidence, uint8_t source)
{
    if (!res || !target) return;
    for (uint8_t i = 0; i < res->nprototypes; ++i) {
        IRPrototype *p = &res->prototypes[i];
        if (p->target != target) continue;
        if (confidence > p->confidence) {
            p->arity = arity;
            p->variadic = variadic;
            p->confidence = confidence;
            p->source = source;
        }
        return;
    }
    if (res->nprototypes >= IR_MAX_PROTOTYPES) return;
    res->prototypes[res->nprototypes++] = (IRPrototype){
        target, arity, variadic, confidence, source };
}

static const IRPrototype *irp_proto_find(const IRResult *res, uint64_t target)
{
    if (!res || !target) return NULL;
    for (uint8_t i = 0; i < res->nprototypes; ++i)
        if (res->prototypes[i].target == target)
            return &res->prototypes[i];
    return NULL;
}

/* --------------------------- Pass: reachability ------------------------- */

static void irp_pass_reachability(const CFG *cfg, uint64_t func_addr,
                                  IRResult *res)
{
    if (!cfg || !res || !res->nrows) return;
    uint8_t *insn_reach = calloc(cfg->ninsns, 1);
    uint8_t *block_reach = calloc(cfg->nblocks, 1);
    int *bqueue = malloc((cfg->nblocks + 1) * sizeof *bqueue);
    if (!insn_reach || !block_reach || !bqueue) {
        free(insn_reach); free(block_reach); free(bqueue);
        return;
    }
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
                    if (qt < cfg->nblocks + 1)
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
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (!insn_reach[row->insn_idx]) {
            row->unreachable = 1;
            res->unreachable_rows++;
        }
    }
    res->eh_edges = cfg->neh_edges;
    for (size_t e = 0; e < cfg->neh_edges; ++e) {
        uint64_t lp = cfg->eh_edges[e].landing_pad;
        if (!lp) continue;
        int r = irp_row_by_va(cfg, res, lp);
        if (r >= 0) {
            if (!res->rows[r].eh_landing) res->eh_landing_pads++;
            res->rows[r].eh_landing = 1;
            if (cfg->eh_edges[e].cleanup)
                res->rows[r].eh_cleanup = 1;
        }
    }
    free(insn_reach);
    free(block_reach);
    free(bqueue);
}

/* ------------------------- Pass: lift/memory model ---------------------- */

static void irp_pass_lift(const CFG *cfg, IRResult *res)
{
    if (!cfg || !res) return;
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        irp_classify_lift(ri->mnemonic, ri->operands, row);
        row->semantic = irp_semantic(ri->mnemonic, ri->operands);
        if (row->lift_status == IR_LIFT_UNSUPPORTED)
            row->semantic = IR_SEM_UNSUPPORTED;
        irp_memory_semantics(ri, row);
        if (!strcmp(ir_norm_mnemonic(ri->mnemonic), "lea")
            && row->alias_kind == 1)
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
        if (row->lift_status == IR_LIFT_FULL) res->lifted_rows++;
        else if (row->lift_status == IR_LIFT_PARTIAL) res->partial_lift_rows++;
        else res->unsupported_rows++;
    }
}

/* --------------------------- Pass: alias model -------------------------- */

static void irp_pass_alias(const CFG *cfg, IRResult *res)
{
    (void)cfg;
    if (!res) return;
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (row->segment_access) row->mem_class = 5;
        else if (row->alias_kind == 1) row->mem_class = 1;
        else if (row->alias_kind == 2) row->mem_class = 2;
        else if (row->mem_class_hint == 3) row->mem_class = 3;
        else if (row->alias_kind == 3 || row->mem_class_hint == 4)
            row->mem_class = 4;
        else if (row->semantic == IR_SEM_STACK) row->mem_class = 1;
        switch (row->mem_class) {
        case 1: res->alias_local++; break;
        case 2: res->alias_global++; break;
        case 3: res->alias_heap++; break;
        case 4: res->alias_aliased++; break;
        case 5: res->alias_tls++; break;
        default: break;
        }
        if (row->address_taken && row->addr_taken_disp_valid)
            ir_note_taken(res, row->addr_taken_disp, 0, 0);
    }
    for (uint8_t t = 0; t < res->ntaken_slots; ++t) {
        int32_t disp = res->taken_slots[t].disp;
        for (int s = 0; s < res->nstack_slots; ++s) {
            IRSlotInfo *sl = &res->stack_slots[s];
            if (sl->disp != disp) continue;
            sl->address_taken = 1;
            if (res->taken_slots[t].escaped) sl->escaped = 1;
            break;
        }
    }
    for (int s = 0; s < res->nstack_slots; ++s) {
        if (res->stack_slots[s].address_taken) res->address_taken_slots++;
        if (res->stack_slots[s].escaped) res->escaped_slots++;
    }
}

/* ---------------------- Pass: semantic operands/exprs ------------------- */

static uint32_t irp_expr_add(IRResult *res, uint8_t kind, uint8_t width,
                             int8_t reg, uint64_t value, int64_t alias_val,
                             int32_t aux, uint32_t left, uint32_t right,
                             uint8_t segment)
{
    if (!res) return 0;
    if (res->nexprs >= IR_MAX_EXPR_NODES) {
        res->expr_truncated = 1;
        res->passes_bounded = 1;
        return 0;
    }
    if (res->nexprs == res->capexprs) {
        size_t nc = res->capexprs ? res->capexprs * 2 : 128;
        if (nc > IR_MAX_EXPR_NODES) nc = IR_MAX_EXPR_NODES;
        IRExprNode *nn = realloc(res->exprs, nc * sizeof *nn);
        if (!nn) { res->expr_truncated = 1; res->passes_bounded = 1; return 0; }
        res->exprs = nn;
        res->capexprs = nc;
    }
    size_t idx = res->nexprs++;
    IRExprNode *n = &res->exprs[idx];
    memset(n, 0, sizeof *n);
    n->kind = kind;
    n->width = width;
    n->reg = reg;
    n->value = (int64_t)value;
    n->alias_val = alias_val;
    n->aux = aux;
    n->left = left;
    n->right = right;
    n->segment = segment;
    res->expr_nodes++;
    return (uint32_t)idx + 1u;
}

static uint32_t irp_expr_operand(IRResult *res, const IROpDesc *op, int load)
{
    if (!op) return 0;
    if (op->kind == 3)
        return irp_expr_add(res, IR_EXPR_CONST, op->width, -1,
                            (uint64_t)op->imm, 0, 0, 0, 0, 0);
    if (op->kind == 1)
        return irp_expr_add(res, IR_EXPR_REG, op->width, op->reg, 0, 0, 0,
                            0, 0, 0);
    uint32_t base_e = op->base >= 0
        ? irp_expr_add(res, IR_EXPR_REG, 64, op->base, 0, 0, 0, 0, 0, 0) : 0;
    uint32_t idx_e = op->index >= 0
        ? irp_expr_add(res, IR_EXPR_REG, 64, op->index, 0, 0, 0, 0, 0, 0) : 0;
    uint32_t mem = irp_expr_add(res, IR_EXPR_MEM, op->width, -1,
                                (uint64_t)op->disp, op->alias_val,
                                (int32_t)op->scale, base_e, idx_e, op->segment);
    if (load)
        return irp_expr_add(res, IR_EXPR_LOAD, op->width, -1, 0, op->alias_val,
                            0, mem, 0, op->segment);
    return mem;
}

static uint8_t irp_alu_expr_kind(const char *mn)
{
    if (!strcmp(mn, "add") || !strcmp(mn, "adc")) return IR_EXPR_ADD;
    if (!strcmp(mn, "sub") || !strcmp(mn, "sbb")) return IR_EXPR_SUB;
    if (!strcmp(mn, "imul") || !strcmp(mn, "mul")) return IR_EXPR_MUL;
    if (!strcmp(mn, "and") || !strcmp(mn, "test")) return IR_EXPR_AND;
    if (!strcmp(mn, "or")) return IR_EXPR_OR;
    if (!strcmp(mn, "xor")) return IR_EXPR_XOR;
    if (!strcmp(mn, "shl") || !strcmp(mn, "shlx")) return IR_EXPR_SHL;
    if (!strcmp(mn, "shr") || !strcmp(mn, "shrx")) return IR_EXPR_SHR;
    if (!strcmp(mn, "sar") || !strcmp(mn, "sarx")) return IR_EXPR_SAR;
    if (!strcmp(mn, "neg")) return IR_EXPR_NEG;
    if (!strcmp(mn, "not")) return IR_EXPR_NOT;
    if (!strcmp(mn, "cmp") || !strcmp(mn, "ucomiss") || !strcmp(mn, "comiss"))
        return IR_EXPR_CMP;
    return IR_EXPR_UNKNOWN;
}

static int irp_opdescs_push(IRResult *res, const IROpDesc *src, uint8_t n,
                            uint32_t *base_out)
{
    if (!res || !base_out) return 0;
    *base_out = 0;
    if (!n) return 1;
    if (res->nopdescs + n > IR_MAX_OPDESCS) {
        res->passes_bounded = 1;
        return 0;
    }
    if (res->nopdescs + n > res->capopdescs) {
        size_t nc = res->capopdescs ? res->capopdescs * 2 : 256;
        while (nc < res->nopdescs + n) nc *= 2;
        if (nc > IR_MAX_OPDESCS) nc = IR_MAX_OPDESCS;
        IROpDesc *nn = realloc(res->opdescs, nc * sizeof *nn);
        if (!nn) { res->passes_bounded = 1; return 0; }
        res->opdescs = nn;
        res->capopdescs = nc;
    }
    uint32_t base = (uint32_t)res->nopdescs;
    memcpy(&res->opdescs[base], src, n * sizeof *src);
    res->nopdescs += n;
    *base_out = base;
    return 1;
}

static void irp_pass_semantic_ir(const CFG *cfg, IRResult *res)
{
    if (!cfg || !res || !res->full) return;
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        const cs_insn *ci = G.cfg_insn;
        if (!ci->detail)
            continue;
        uint16_t fr = 0, fw = 0;
        ir_flags_detail(ci, &fr, &fw);
        row->flags_read = fr;
        row->flags_written = fw;
        row->flags_use = fr ? 1 : 0;
        row->flags_def = fw ? 1 : 0;
        row->segment_kind = ir_segment_kind(ci, ri->operands);
        row->segment_access = row->segment_kind ? 1 : 0;
        row->rep_kind = ir_rep_kind(ri->mnemonic, ci);
        row->trap_kind = ir_trap_kind(ri->mnemonic, ci);
        const cs_x86 *x = &ci->detail->x86;
        IROpDesc ops[IR_MAX_OPERANDS];
        memset(ops, 0, sizeof ops);
        uint8_t nops = x->op_count > IR_MAX_OPERANDS
            ? (uint8_t)IR_MAX_OPERANDS : x->op_count;
        for (uint8_t oi = 0; oi < nops; ++oi) {
            const cs_x86_op *op = &x->operands[oi];
            IROpDesc *d = &ops[oi];
            d->reg = -1;
            d->base = -1;
            d->index = -1;
            d->width = ir_width_bits((uint8_t)op->size);
            d->access = op->access ? op->access : 1;
            d->segment = IR_SEG_NONE;
            if (op->type == X86_OP_REG) {
                d->kind = 1;
                int c = reg_canon_idx(op->reg);
                d->reg = (int8_t)c;
                if (c >= 0 && (row->origins & (1u << c))
                    && (ir_arg_mask() & (1u << c)))
                    d->provenance = IR_PROV_ARG;
                else
                    d->provenance = IR_PROV_UNKNOWN;
            } else if (op->type == X86_OP_MEM) {
                d->kind = 2;
                int b = op->mem.base != X86_REG_INVALID && op->mem.base != X86_REG_RIP
                    ? reg_canon_idx(op->mem.base) : -1;
                int ix = op->mem.index != X86_REG_INVALID
                    ? reg_canon_idx(op->mem.index) : -1;
                d->base = (int8_t)b;
                d->index = (int8_t)ix;
                d->scale = (uint8_t)(op->mem.scale > 0 ? op->mem.scale : 1);
                d->disp = op->mem.disp;
                unsigned seg = op->mem.segment;
                d->segment = seg == X86_REG_FS ? IR_SEG_FS
                           : seg == X86_REG_GS ? IR_SEG_GS : IR_SEG_NONE;
                if (op->mem.base == X86_REG_RBP || op->mem.base == X86_REG_RSP) {
                    if (ix < 0) {
                        d->alias_kind = 1;
                        d->alias_val = op->mem.disp;
                    }
                } else if (op->mem.base == X86_REG_RIP) {
                    d->alias_kind = 2;
                    d->alias_val = (int64_t)(ri->va + ri->size
                                             + (uint64_t)op->mem.disp);
                } else if (op->mem.base == X86_REG_INVALID
                           && op->mem.index == X86_REG_INVALID) {
                    d->alias_kind = 2;
                    d->alias_val = op->mem.disp;
                } else if (row->alias_kind == 1 && strchr(ri->operands, '[')) {
                    d->alias_kind = row->alias_kind;
                    d->alias_val = row->alias_val;
                } else if (row->alias_kind == 2) {
                    d->alias_kind = row->alias_kind;
                    d->alias_val = row->alias_val;
                } else {
                    d->alias_kind = 3;
                }
                if (d->segment != IR_SEG_NONE) d->provenance = IR_PROV_TLS;
                else if (d->alias_kind == 1) d->provenance = IR_PROV_STACK;
                else if (d->alias_kind == 2) d->provenance = IR_PROV_GLOBAL;
                else if (row->mem_class == 3) d->provenance = IR_PROV_HEAP;
                else if (row->mem_class == 4) d->provenance = IR_PROV_ALIASED;
                else d->provenance = IR_PROV_UNKNOWN;
            } else if (op->type == X86_OP_IMM) {
                d->kind = 3;
                d->imm = op->imm;
                d->provenance = IR_PROV_CONST;
            } else {
                d->kind = 0;
                d->provenance = IR_PROV_UNKNOWN;
            }
        }
        uint32_t base = 0;
        if (irp_opdescs_push(res, ops, nops, &base)) {
            row->op_base = base;
            row->op_count = nops;
        } else {
            row->op_base = 0;
            row->op_count = 0;
        }
        res->semantic_operands += row->op_count;
        const char *mn = ir_norm_mnemonic(ri->mnemonic);
        uint32_t root = 0;
        if (row->op_count >= 1 && nops >= 1) {
            const IROpDesc *o0 = &ops[0];
            const IROpDesc *o1 = nops >= 2 ? &ops[1] : NULL;
            int is_mov = irp_starts(mn, "mov");
            if (!strcmp(mn, "lea")) {
                uint32_t m = irp_expr_operand(res, o1 ? o1 : o0, 0);
                root = irp_expr_add(res, IR_EXPR_LEA, o0->width, -1,
                                    o1 ? (uint64_t)o1->disp : 0,
                                    o1 ? o1->alias_val : 0,
                                    o1 ? (int32_t)o1->scale : 0, m, 0, 0);
            } else if (is_mov) {
                if (o0->kind == 2 && o1) {
                    uint32_t src = irp_expr_operand(res, o1,
                                                   o1->kind == 2 ? 1 : 0);
                    uint32_t dst = irp_expr_operand(res, o0, 0);
                    root = irp_expr_add(res, IR_EXPR_STORE, o0->width, -1, 0,
                                        o0->alias_val, 0, dst, src, o0->segment);
                } else if (o1) {
                    root = irp_expr_operand(res, o1, o1->kind == 2 ? 1 : 0);
                } else {
                    root = irp_expr_operand(res, o0, 0);
                }
            } else if (row->semantic == IR_SEM_CALL) {
                root = irp_expr_add(res, IR_EXPR_CALL, 64, -1, row->call_target,
                                    0, 0, 0, 0, 0);
            } else if (row->semantic == IR_SEM_BRANCH) {
                root = irp_expr_add(res, IR_EXPR_BRANCH, 64, -1,
                                    row->branch_target, 0, 0, 0, 0, 0);
            } else if (row->semantic == IR_SEM_COMPARE) {
                uint32_t l = irp_expr_operand(res, o0, o0->kind == 2 ? 1 : 0);
                uint32_t r = o1 ? irp_expr_operand(res, o1,
                                                   o1->kind == 2 ? 1 : 0) : 0;
                root = irp_expr_add(res, IR_EXPR_CMP, o0->width, -1, 0, 0, 0,
                                    l, r, 0);
            } else if (row->semantic == IR_SEM_ALU && o1) {
                uint8_t k = irp_alu_expr_kind(mn);
                uint32_t l = irp_expr_operand(res, o0, o0->kind == 2 ? 1 : 0);
                uint32_t r = irp_expr_operand(res, o1,
                                              o1->kind == 2 ? 1 : 0);
                root = irp_expr_add(res, k, o0->width, -1, 0, 0, 0, l, r, 0);
            } else if (row->semantic == IR_SEM_LOAD) {
                root = irp_expr_operand(res, o1 ? o1 : o0,
                                        (o1 ? o1 : o0)->kind == 2 ? 1 : 0);
            } else if (row->semantic == IR_SEM_STORE) {
                uint32_t dst = irp_expr_operand(res, o0, 0);
                uint32_t src = o1 ? irp_expr_operand(res, o1,
                                                     o1->kind == 2 ? 1 : 0) : 0;
                root = irp_expr_add(res, IR_EXPR_STORE, o0->width, -1, 0,
                                    o0->alias_val, 0, dst, src, o0->segment);
            } else if (row->semantic == IR_SEM_ALU) {
                uint8_t k = irp_alu_expr_kind(mn);
                uint32_t l = irp_expr_operand(res, o0, o0->kind == 2 ? 1 : 0);
                root = irp_expr_add(res, k, o0->width, -1, 0, 0, 0, l, 0, 0);
            }
        }
        row->expr_root = root;
    }
}

/* ---------------------- Pass: call target/arity ------------------------- */

static int irp_count_call_args(const CFG *cfg, const IRResult *res,
                               const int *row_by_insn, const int *row_block,
                               size_t row_idx, const IRRow *row)
{
    uint64_t va = cfg->insns[row->insn_idx].va;
    uint16_t mask = 0;
    size_t i = irp_defuse_first(res, va);
    while (i < res->ndef_use && res->def_use[i].use_va == va) {
        mask = (uint16_t)(mask | (1u << res->def_use[i].reg));
        i++;
    }
    mask = (uint16_t)(mask & ir_arg_mask());
    if (!mask && row_by_insn && row_block && row_idx < res->nrows) {
        int bi = row_block[row_idx];
        if (bi >= 0) {
            const RBlock *blk = &cfg->blocks[bi];
            uint32_t pos = row->insn_idx >= blk->first_insn
                ? row->insn_idx - blk->first_insn : 0;
            if (pos > blk->insn_count) pos = blk->insn_count;
            uint32_t seen = 0;
            for (uint32_t k = pos; k > 0 && seen < 16; ++k, ++seen) {
                size_t ii = (size_t)blk->first_insn + k - 1;
                if (ii >= cfg->ninsns) continue;
                int rj = row_by_insn[ii];
                if (rj < 0 || (size_t)rj >= res->nrows) continue;
                mask = (uint16_t)(mask | (res->rows[rj].defs & ir_arg_mask()));
            }
        }
    }
    int n = 0;
    for (int c = 0; c < 16; ++c)
        if (mask & (1u << c)) n++;
    return n;
}

static void irp_pass_call_targets(const CFG *cfg, uint64_t func_addr,
                                  IRResult *res)
{
    (void)func_addr;
    if (!cfg || !res) return;
    int *row_by_insn = irp_row_by_insn(cfg, res);
    int *row_block = calloc(res->nrows, sizeof *row_block);
    if (row_block) {
        for (size_t bi = 0; bi < cfg->nblocks; ++bi) {
            const RBlock *b = &cfg->blocks[bi];
            for (uint32_t k = 0; k < b->insn_count; ++k) {
                size_t ii = b->first_insn + k;
                if (!row_by_insn || ii >= cfg->ninsns) continue;
                int rj = row_by_insn[ii];
                if (rj >= 0 && (size_t)rj < res->nrows)
                    row_block[rj] = (int)bi;
            }
        }
    } else {
        for (size_t i = 0; i < res->nrows; ++i) row_block[i] = -1;
    }
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (row->semantic != IR_SEM_CALL) continue;
        res->calls_total++;
        const RInsn *ri = &cfg->insns[row->insn_idx];
        const RexImportSlot *islot = NULL;
        if (!row->has_call_target && row->alias_kind == 2) {
            uint64_t addr = (uint64_t)row->alias_val;
            islot = import_find_slot(addr);
            if (!islot && got_lookup(addr)) {
                const GotRel *gr = got_lookup(addr);
                if (gr && gr->name && gr->name_len)
                    islot = import_find_name_exact(gr->name, gr->name_len, 0);
                if (islot) row->call_evidence = 4;
            }
            if (!islot) {
                uint64_t tgt = 0;
                if (analysis_resolve_data_pointer(addr, &tgt) && is_exec_va(tgt)) {
                    row->has_call_target = 1;
                    row->indirect_call_target = 1;
                    row->call_target = tgt;
                    row->call_confidence = ICONF_EXACT;
                    row->call_evidence = 5;
                    uint64_t vt = 0;
                    uint32_t slot = 0;
                    if (analysis_vtable_slot_of(addr, &vt, &slot)) {
                        row->call_confidence = ICONF_VTABLE;
                        row->call_vtable = vt;
                        row->call_slot = (int32_t)slot;
                        row->call_evidence = 7;
                    }
                }
            }
            if (!islot && !row->has_call_target) {
                const uint8_t *cp = ri->bytes;
                size_t clen = ri->size;
                uint64_t a = ri->va;
                if (cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn)
                    && G.cfg_insn->detail
                    && G.cfg_insn->detail->x86.op_count >= 1) {
                    const cs_x86_op *op = &G.cfg_insn->detail->x86.operands[0];
                    if (op->type == X86_OP_MEM
                        && (op->mem.base == X86_REG_RIP
                            || (op->mem.base == X86_REG_INVALID
                                && op->mem.index == X86_REG_INVALID))) {
                        uint64_t addr2 = op->mem.base == X86_REG_RIP
                            ? (uint64_t)(G.cfg_insn->address + G.cfg_insn->size
                                         + (uint64_t)op->mem.disp)
                            : (uint64_t)op->mem.disp;
                        islot = import_find_slot(addr2);
                        if (!islot) {
                            const GotRel *gr = got_lookup(addr2);
                            if (gr && gr->name && gr->name_len)
                                islot = import_find_name_exact(gr->name,
                                                               gr->name_len, 0);
                        }
                        if (islot) row->call_evidence = 4;
                        else {
                            uint64_t tgt = 0;
                            if (analysis_resolve_data_pointer(addr2, &tgt)
                                && is_exec_va(tgt)) {
                                row->has_call_target = 1;
                                row->indirect_call_target = 1;
                                row->call_target = tgt;
                                row->call_confidence = ICONF_EXACT;
                                row->call_evidence = 5;
                            }
                        }
                    }
                }
            }
        } else if (!row->has_call_target && row->alias_kind != 2) {
            const uint8_t *cp = ri->bytes;
            size_t clen = ri->size;
            uint64_t a = ri->va;
            if (cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn)
                && G.cfg_insn->detail
                && G.cfg_insn->detail->x86.op_count >= 1) {
                const cs_x86_op *op = &G.cfg_insn->detail->x86.operands[0];
                int rg = op->type == X86_OP_REG ? reg_canon_idx(op->reg) : -1;
                if (rg >= 0) {
                    int dr = irp_lookup_def_row(cfg, res, ri->va, (uint8_t)rg);
                    if (dr >= 0) {
                        const IRRow *d = &res->rows[dr];
                        if (d->has_const && d->cval) {
                            row->has_call_target = 1;
                            row->indirect_call_target = 1;
                            row->call_target = d->cval;
                            row->call_confidence = ICONF_EXACT;
                            row->call_evidence = 6;
                        } else if (d->alias_kind == 2) {
                            uint64_t tgt = 0;
                            if (analysis_resolve_data_pointer((uint64_t)d->alias_val,
                                                              &tgt)
                                && is_exec_va(tgt)) {
                                row->has_call_target = 1;
                                row->indirect_call_target = 1;
                                row->call_target = tgt;
                                row->call_confidence = ICONF_EXACT;
                                row->call_evidence = 5;
                            }
                        }
                    }
                } else if (op->type == X86_OP_MEM
                           && (op->mem.base == X86_REG_RIP
                               || (op->mem.base == X86_REG_INVALID
                                   && op->mem.index == X86_REG_INVALID))) {
                    uint64_t addr = op->mem.base == X86_REG_RIP
                        ? (uint64_t)(G.cfg_insn->address + G.cfg_insn->size
                                     + (uint64_t)op->mem.disp)
                        : (uint64_t)op->mem.disp;
                    islot = import_find_slot(addr);
                    if (islot) row->call_evidence = 2;
                    else {
                        uint64_t tgt = 0;
                        if (analysis_resolve_data_pointer(addr, &tgt)
                            && is_exec_va(tgt)) {
                            row->has_call_target = 1;
                            row->indirect_call_target = 1;
                            row->call_target = tgt;
                            row->call_confidence = ICONF_EXACT;
                            row->call_evidence = 5;
                        }
                    }
                }
            }
        }
        if (!islot && !row->has_call_target && row->alias_kind == 2)
            islot = import_find_slot((uint64_t)row->alias_val);
        if (islot) {
            row->has_call_target = 1;
            row->call_target = islot->va;
            row->call_target_kind = 2;
            row->call_import_name = islot->name;
            row->call_import_name_len = islot->name_len;
            row->call_import_library = islot->library;
            row->call_import_library_len = islot->library_len;
            row->call_confidence = ICONF_EXACT;
            if (!row->call_evidence) row->call_evidence = 2;
        }
        if (row->has_call_target) {
            res->calls_resolved++;
            if (islot) {
                /* resolved import slot */
            } else if (row->call_confidence == ICONF_VTABLE
                       || row->call_vtable || row->call_vtable_candidate) {
                row->call_target_kind = 4;
                row->call_evidence = 7;
                res->calls_devirtualized++;
            } else if (row->indirect_call_target) {
                row->call_target_kind = 3;
                res->indirect_resolved++;
            } else {
                row->call_target_kind = 1;
            }
            if (row->call_target_kind == 1 || row->call_target_kind == 3) {
                const RexImportSlot *stub = import_find_stub(row->call_target);
                if (stub) {
                    row->call_target_kind = 2;
                    row->call_import_name = stub->name;
                    row->call_import_name_len = stub->name_len;
                    row->call_import_library = stub->library;
                    row->call_import_library_len = stub->library_len;
                    row->call_evidence = 3;
                }
            }
            const uint8_t *lnm = NULL;
            size_t lnl = 0;
            if (row->call_import_name && row->call_import_name_len) {
                lnm = row->call_import_name;
                lnl = row->call_import_name_len;
            } else if (find_name_for_target(row->call_target, &lnm, &lnl)
                       && lnm && lnl) {
                /* resolved direct target name */
            } else if (plt_name_for_va(row->call_target, NULL, NULL,
                                       &lnm, &lnl) && lnm && lnl) {
                /* PLT target name */
            }
            if (lnm && lnl) {
                int vo = 0;
                int ar = dec_known_arity(lnm, lnl, &vo);
                const DecKnownSig *sig = NULL;
                if (ar < 0) sig = dec_known_sig(lnm, lnl);
                if (ar >= 0 || sig) {
                    uint8_t na = ar >= 0 ? (uint8_t)(ar > 255 ? 255 : ar)
                                         : sig->nargs;
                    uint8_t var = ar >= 0 ? (uint8_t)vo : sig->variadic;
                    row->call_arity = na;
                    row->call_arity_confidence = var ? 700 : 900;
                    row->call_arity_source = 1;
                    res->prototype_calls++;
                    irp_proto_add(res, row->call_target, na, var,
                                  var ? 70 : 90, 1);
                }
            }
        } else {
            res->calls_unresolved++;
            row->call_target_kind = 0;
        }
        if (row->has_call_target && row->call_arity == 0) {
            int n = irp_count_call_args(cfg, res, row_by_insn, row_block, i, row);
            if (n > 0) {
                row->call_arity = (uint8_t)n;
                row->call_arity_confidence = 600;
                row->call_arity_source = 2;
                irp_proto_add(res, row->call_target, (uint8_t)n, 0, 60, 2);
            }
        }
        if (row->call_vtable_candidate && !row->call_evidence)
            row->call_evidence = 7;
    }
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (row->semantic != IR_SEM_CALL || !row->has_call_target
            || row->call_arity != 0)
            continue;
        const IRPrototype *p = irp_proto_find(res, row->call_target);
        if (p && p->arity) {
            row->call_arity = p->arity;
            row->call_arity_confidence = 700;
            row->call_arity_source = 3;
            res->arity_propagated++;
        }
    }
    uint64_t known = 0;
    for (size_t i = 0; i < res->nrows; ++i) {
        const IRRow *row = &res->rows[i];
        if (row->semantic == IR_SEM_CALL && row->call_arity)
            known++;
    }
    res->calls_arity_known = known;
    res->calls_unknown_arity = res->calls_total > known
        ? res->calls_total - known : 0;
    free(row_by_insn);
    free(row_block);
}

/* ------------------------- Pass: memory SSA ----------------------------- */

static void irp_pass_memory_ssa(const CFG *cfg, uint64_t func_addr,
                                IRResult *res)
{
    if (!cfg || !res || !res->nrows || !cfg->nblocks) return;
    int *row_by_insn = irp_row_by_insn(cfg, res);
    if (!row_by_insn) return;
    size_t nb = cfg->nblocks;
    uint32_t *block_in = calloc(nb, sizeof *block_in);
    uint32_t *phi_id = calloc(nb, sizeof *phi_id);
    uint32_t *pred_count = calloc(nb, sizeof *pred_count);
    uint32_t *pred_off = calloc(nb + 1, sizeof *pred_off);
    uint32_t *pred_list = NULL;
    uint32_t *last_write = calloc(nb, sizeof *last_write);
    if (!block_in || !phi_id || !pred_count || !pred_off || !last_write) {
        free(row_by_insn); free(block_in); free(phi_id); free(pred_count);
        free(pred_off); free(last_write);
        return;
    }
    size_t nedges = 0;
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            if (!b->succ_va[e]) continue;
            int si = irp_block_index(cfg, b->succ_va[e]);
            if (si >= 0) { pred_count[si]++; nedges++; }
        }
    }
    pred_list = malloc((nedges + 1) * sizeof *pred_list);
    if (!pred_list) {
        free(row_by_insn); free(block_in); free(phi_id); free(pred_count);
        free(pred_off); free(last_write);
        return;
    }
    uint32_t acc = 0;
    for (size_t bi = 0; bi < nb; ++bi) { pred_off[bi] = acc; acc += pred_count[bi]; }
    pred_off[nb] = acc;
    uint32_t *fill = calloc(nb, sizeof *fill);
    if (!fill) {
        free(row_by_insn); free(block_in); free(phi_id); free(pred_count);
        free(pred_off); free(pred_list); free(last_write);
        return;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            if (!b->succ_va[e]) continue;
            int si = irp_block_index(cfg, b->succ_va[e]);
            if (si >= 0)
                pred_list[pred_off[si] + fill[si]++] = (uint32_t)bi;
        }
    }
    free(fill);
    uint32_t next_ver = 2;
    uint64_t writes = 0;
    for (size_t bi = 0; bi < nb; ++bi) {
        const RBlock *b = &cfg->blocks[bi];
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            size_t ii = b->first_insn + k;
            int rj = ii < cfg->ninsns ? row_by_insn[ii] : -1;
            if (rj < 0) continue;
            IRRow *row = &res->rows[rj];
            if ((row->mem_access & 2) || row->semantic == IR_SEM_CALL
                || row->semantic == IR_SEM_SYSTEM || row->semantic == IR_SEM_STRING) {
                if (next_ver >= IR_MAX_MEM_VERSIONS) {
                    res->mem_ssa_bounded = 1;
                    res->passes_bounded = 1;
                    row->mem_out = IR_MAX_MEM_VERSIONS - 1;
                    last_write[bi] = row->mem_out;
                } else {
                    row->mem_out = next_ver++;
                    last_write[bi] = row->mem_out;
                }
                writes++;
            }
        }
    }
    int entry = irp_block_index(cfg, func_addr);
    if (entry < 0 && nb) entry = 0;
    if (entry >= 0) block_in[entry] = 1;
    const int max_rounds = 64;
    int round = 0;
    for (; round < max_rounds; ++round) {
        int changed = 0;
        for (size_t bi = 0; bi < nb; ++bi) {
            uint32_t vin = 0;
            if ((int)bi == entry) {
                vin = 1;
            } else {
                uint32_t distinct = 0;
                uint32_t first = 0;
                int have = 0;
                for (uint32_t pi = pred_off[bi]; pi < pred_off[bi + 1]; ++pi) {
                    uint32_t pb = pred_list[pi];
                    uint32_t vout = last_write[pb] ? last_write[pb]
                                                   : block_in[pb];
                    if (!vout) continue;
                    if (!have) { first = vout; have = 1; distinct = 1; }
                    else if (vout != first) { distinct = 2; }
                }
                if (!have) vin = 1;
                else if (distinct == 1) vin = first;
                else {
                    if (!phi_id[bi]) {
                        if (next_ver >= IR_MAX_MEM_VERSIONS) {
                            res->mem_ssa_bounded = 1;
                            res->passes_bounded = 1;
                            phi_id[bi] = IR_MAX_MEM_VERSIONS - 1;
                        } else {
                            phi_id[bi] = next_ver++;
                        }
                    }
                    vin = phi_id[bi];
                }
            }
            if (vin != block_in[bi]) {
                block_in[bi] = vin;
                changed = 1;
            }
        }
        if (!changed) break;
    }
    if (round == max_rounds) {
        res->mem_ssa_bounded = 1;
        res->passes_bounded = 1;
    }
    for (size_t bi = 0; bi < nb; ++bi) {
        uint32_t cur = block_in[bi] ? block_in[bi] : 1;
        const RBlock *b = &cfg->blocks[bi];
        int first = 1;
        for (uint32_t k = 0; k < b->insn_count; ++k) {
            size_t ii = b->first_insn + k;
            int rj = ii < cfg->ninsns ? row_by_insn[ii] : -1;
            if (rj < 0) continue;
            IRRow *row = &res->rows[rj];
            row->mem_in = cur;
            row->mem_in_phi = (first && phi_id[bi] && cur == phi_id[bi]) ? 1 : 0;
            int writes_row = (row->mem_access & 2) || row->semantic == IR_SEM_CALL
                || row->semantic == IR_SEM_SYSTEM || row->semantic == IR_SEM_STRING;
            if (writes_row) {
                if (!row->mem_out) row->mem_out = cur;
                cur = row->mem_out;
            } else {
                row->mem_out = cur;
            }
            if (row->mem_access & 1) res->mem_reads++;
            first = 0;
        }
    }
    uint64_t nphi = 0;
    for (size_t bi = 0; bi < nb; ++bi)
        if (phi_id[bi]) nphi++;
    res->mem_phis = nphi;
    res->mem_writes = writes;
    res->mem_versions = next_ver > 1 ? next_ver - 1 : 1;
    free(row_by_insn); free(block_in); free(phi_id); free(pred_count);
    free(pred_off); free(pred_list); free(last_write);
}

/* --------------------------- Pass: types -------------------------------- */

static uint8_t irp_join_type(uint8_t cur, uint8_t add)
{
    if (add == IR_T_UNKNOWN) return cur;
    if (cur == IR_T_UNKNOWN) return add;
    if (cur == add) return cur;
    if (cur == IR_T_U64 && (add == IR_T_PTR || add == IR_T_F32
                            || add == IR_T_F64 || add == IR_T_BOOL
                            || add == IR_T_AGG))
        return add;
    if (cur == IR_T_PTR && (add == IR_T_U64 || add == IR_T_I64))
        return IR_T_PTR;
    if ((cur == IR_T_U32 && add == IR_T_I32) || (cur == IR_T_I32 && add == IR_T_U32))
        return IR_T_U32;
    return cur;
}

static int irp_type_arg_regs(int *regs)
{
    if (G.image_format == IMAGE_FMT_PE) {
        regs[0] = 2; regs[1] = 3; regs[2] = 8; regs[3] = 9;
        return 4;
    }
    regs[0] = 5; regs[1] = 4; regs[2] = 3; regs[3] = 2; regs[4] = 8; regs[5] = 9;
    return 6;
}

static void irp_pass_types(const CFG *cfg, uint64_t func_addr, IRResult *res)
{
    if (!cfg || !res || !res->nrows) return;
    const uint8_t *fnm = NULL;
    size_t fnl = 0;
    const DecKnownSig *fsig = NULL;
    if (find_name_for_target(func_addr, &fnm, &fnl) && fnm && fnl)
        fsig = dec_known_sig(fnm, fnl);
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        const char *mn = ir_norm_mnemonic(ri->mnemonic);
        unsigned bits = row->width ? row->width : 0;
        uint8_t opw = 0;
        if (row->op_count && res->opdescs && row->op_base < res->nopdescs) {
            const IROpDesc *d = &res->opdescs[row->op_base];
            opw = d->width;
            if (!bits) bits = d->width;
        }
        if (!bits && row->ssa_def_reg < 16) bits = 64;
        if (row->semantic == IR_SEM_CALL) {
            row->type = IR_T_I64;
            row->type_source = IR_TSRC_MNEMONIC;
            row->type_confidence = 400;
        } else if (row->semantic == IR_SEM_LOAD || row->semantic == IR_SEM_STORE) {
            row->type = opw ? irp_type_from_width(opw, 0, 0, mn, 0)
                            : irp_type_from_width(bits, row->ext, 0, mn, 0);
            row->type_source = row->semantic == IR_SEM_LOAD
                ? IR_TSRC_LOAD : IR_TSRC_STORE;
            row->type_confidence = 650;
        } else {
            row->type = irp_type_from_width(bits, row->ext, row->origins, mn,
                                            !strcmp(mn, "lea"));
            row->type_source = IR_TSRC_WIDTH;
            row->type_confidence = 500;
        }
        if (row->type == IR_T_UNKNOWN) {
            if (row->semantic == IR_SEM_COMPARE) {
                row->type = IR_T_BOOL;
                row->type_source = IR_TSRC_MNEMONIC;
                row->type_confidence = 800;
            } else if (row->semantic == IR_SEM_MOVE && row->ssa_def_reg < 16) {
                row->type = IR_T_U64;
                row->type_source = IR_TSRC_WIDTH;
                row->type_confidence = 400;
            }
        }
        if (row->type != IR_T_UNKNOWN && row->type_source == IR_TSRC_WIDTH
            && row->type == IR_T_PTR)
            row->type_source = IR_TSRC_DEREF;
    }
    int arg_regs[IR_MAX_ARGS];
    int nargs = irp_type_arg_regs(arg_regs);
    for (int ai = 0; ai < nargs; ++ai) {
        int c = arg_regs[ai];
        uint8_t ty = IR_T_UNKNOWN;
        uint8_t src = IR_TSRC_NONE;
        uint8_t w = 0;
        if (fsig && ai < fsig->nargs && fsig->arg[ai]) {
            ty = irp_type_from_dty(fsig->arg[ai]);
            if (ty != IR_T_UNKNOWN) { src = IR_TSRC_CALL_PROTO; w = 64; }
        }
        if (res->pointer_args_mask & (1u << c)) {
            ty = IR_T_PTR;
            src = IR_TSRC_DEREF;
            w = 64;
        }
        if (ty == IR_T_UNKNOWN) {
            for (size_t i = 0; i < res->nrows; ++i) {
                IRRow *row = &res->rows[i];
                if (!(row->uses & (1u << c)) || (row->defs & (1u << c)))
                    continue;
                if (row->op_count && res->opdescs && row->op_base < res->nopdescs) {
                    for (uint8_t k = 0; k < row->op_count; ++k) {
                        const IROpDesc *d = &res->opdescs[row->op_base + k];
                        if (d->kind == 1 && d->reg == c && d->width > w)
                            w = d->width;
                    }
                }
                if (!w && row->width) w = row->width;
            }
            if (w) {
                ty = irp_type_from_width(w, 0, 0, "", 0);
                src = IR_TSRC_ARGUMENT;
            }
        }
        res->arguments[res->narguments++] = (IRArgType){
            (uint8_t)c, ty, w ? w : (uint8_t)(ty == IR_T_PTR ? 64 : 0), src };
    }
    if (fsig && fsig->ret)
        res->return_type = irp_type_from_dty(fsig->ret);
    if (!res->return_type && res->return_width)
        res->return_type = irp_type_from_width(res->return_width, res->return_ext,
                                               0, "", 0);
    uint32_t *edge_use = NULL, *edge_def = NULL;
    uint8_t *edge_reg = NULL;
    size_t nedges = 0;
    if (res->ndef_use && res->full) {
        edge_use = malloc(res->ndef_use * sizeof *edge_use);
        edge_def = malloc(res->ndef_use * sizeof *edge_def);
        edge_reg = malloc(res->ndef_use * sizeof *edge_reg);
        if (edge_use && edge_def && edge_reg) {
            for (size_t i = 0; i < res->ndef_use; ++i) {
                const IRDefUse *du = &res->def_use[i];
                int ur = irp_row_by_va(cfg, res, du->use_va);
                int dr = irp_row_by_va(cfg, res, du->def_va);
                if (ur < 0 || dr < 0 || ur == dr) continue;
                edge_use[nedges] = (uint32_t)ur;
                edge_def[nedges] = (uint32_t)dr;
                edge_reg[nedges] = du->reg;
                nedges++;
            }
        }
    }
    uint16_t *undef_arg_uses = calloc(res->nrows, sizeof *undef_arg_uses);
    if (undef_arg_uses) {
        for (size_t i = 0; i < res->nrows; ++i) {
            uint16_t u = (uint16_t)(res->rows[i].uses & ir_arg_mask());
            if (!u) continue;
            uint16_t defm = 0;
            uint64_t va = cfg->insns[res->rows[i].insn_idx].va;
            size_t di = irp_defuse_first(res, va);
            while (di < res->ndef_use && res->def_use[di].use_va == va) {
                defm = (uint16_t)(defm | (1u << res->def_use[di].reg));
                di++;
            }
            undef_arg_uses[i] = (uint16_t)(u & ~defm);
        }
    }
    int rounds = 0;
    int changed = 1;
    while (changed && rounds < IR_MAX_TYPE_ROUNDS) {
        changed = 0;
        rounds++;
        for (size_t e = 0; e < nedges; ++e) {
            IRRow *ur = &res->rows[edge_use[e]];
            const IRRow *dr = &res->rows[edge_def[e]];
            const RInsn *uri = &cfg->insns[ur->insn_idx];
            const char *umn = ir_norm_mnemonic(uri->mnemonic);
            int propagate = 0;
            if (ur->semantic == IR_SEM_MOVE
                && (irp_starts(umn, "mov") || !strcmp(umn, "lea")))
                propagate = 1;
            else if (ur->semantic == IR_SEM_ALU
                     && (!strcmp(umn, "add") || !strcmp(umn, "sub")
                         || !strcmp(umn, "xchg")))
                propagate = 1;
            if (!propagate) continue;
            uint8_t add = dr->type;
            if (add == IR_T_PTR && ur->width && ur->width < 64)
                add = irp_type_from_width(ur->width, ur->ext, 0, umn, 0);
            uint8_t nt = irp_join_type(ur->type, add);
            if (nt != ur->type) {
                ur->type = nt;
                if (dr->type_source == IR_TSRC_CALL_PROTO)
                    ur->type_source = IR_TSRC_CALL_PROTO;
                else if (dr->type_source == IR_TSRC_DEREF)
                    ur->type_source = IR_TSRC_DEREF;
                else if (ur->type_source == IR_TSRC_WIDTH)
                    ur->type_source = IR_TSRC_PROPAGATED;
                if (ur->type_confidence < 600) ur->type_confidence = 600;
                changed = 1;
            }
        }
        if (undef_arg_uses) {
            for (size_t i = 0; i < res->nrows; ++i) {
                uint16_t u = undef_arg_uses[i];
                if (!u) continue;
                IRRow *row = &res->rows[i];
                const char *umn = ir_norm_mnemonic(cfg->insns[row->insn_idx].mnemonic);
                int derives = (row->semantic == IR_SEM_MOVE
                               && (irp_starts(umn, "mov") || !strcmp(umn, "lea")))
                    || (row->semantic == IR_SEM_ALU
                        && (!strcmp(umn, "add") || !strcmp(umn, "sub")
                            || !strcmp(umn, "lea")));
                if (!derives) continue;
                for (int ai = 0; ai < res->narguments; ++ai) {
                    uint8_t c = res->arguments[ai].reg;
                    if (!(u & (1u << c))) continue;
                    uint8_t add = res->arguments[ai].type;
                    if (add == IR_T_PTR && row->width && row->width < 64)
                        add = irp_type_from_width(row->width, row->ext, 0, umn, 0);
                    uint8_t nt = irp_join_type(row->type, add);
                    if (nt != row->type) {
                        row->type = nt;
                        if (row->type_source == IR_TSRC_WIDTH)
                            row->type_source = IR_TSRC_ARGUMENT;
                        if (row->type_confidence < 550) row->type_confidence = 550;
                        changed = 1;
                    }
                }
            }
        }
    }
    if (changed && rounds >= IR_MAX_TYPE_ROUNDS) {
        res->type_bounded = 1;
        res->passes_bounded = 1;
    }
    free(edge_use); free(edge_def); free(edge_reg); free(undef_arg_uses);
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (row->semantic != IR_SEM_CALL) continue;
        const uint8_t *nm = NULL;
        size_t nl = 0;
        if (row->call_import_name && row->call_import_name_len) {
            nm = row->call_import_name;
            nl = row->call_import_name_len;
        } else if (row->has_call_target
                   && find_name_for_target(row->call_target, &nm, &nl)
                   && nm && nl) {
            /* named target */
        } else if (row->has_call_target
                   && plt_name_for_va(row->call_target, NULL, NULL, &nm, &nl)
                   && nm && nl) {
            /* plt target */
        }
        if (!nm || !nl) continue;
        const DecKnownSig *sig = dec_known_sig(nm, nl);
        if (!sig) continue;
        uint8_t rt = irp_type_from_dty(sig->ret);
        if (rt != IR_T_UNKNOWN) {
            row->type = rt;
            row->type_source = IR_TSRC_CALL_PROTO;
            row->type_confidence = 900;
        }
    }
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        for (uint8_t k = 0; k < row->op_count && res->opdescs; ++k) {
            if (row->op_base >= res->nopdescs
                || row->op_base + k >= res->nopdescs)
                break;
            const IROpDesc *d = &res->opdescs[row->op_base + k];
            if (d->kind != 2) continue;
            const char *mn = ir_norm_mnemonic(cfg->insns[row->insn_idx].mnemonic);
            uint8_t mty = irp_type_from_width(d->width, 0, 0, mn, 0);
            if (row->type != IR_T_UNKNOWN && row->type != IR_T_U64
                && (row->semantic == IR_SEM_LOAD || row->semantic == IR_SEM_STORE))
                mty = row->type;
            if (d->alias_kind == 1) {
                for (int s = 0; s < res->nstack_slots; ++s) {
                    IRSlotInfo *sl = &res->stack_slots[s];
                    if (sl->disp != d->alias_val) continue;
                    sl->access_count++;
                    if (d->width > sl->width) sl->width = d->width;
                    if (sl->type == IR_T_UNKNOWN && mty != IR_T_UNKNOWN) {
                        sl->type = mty;
                        sl->type_source = row->semantic == IR_SEM_STORE
                            ? IR_TSRC_STORE : IR_TSRC_LOAD;
                    }
                    if (row->mem_access & 2) sl->initialized = 1;
                    break;
                }
            } else if (d->base >= 0
                       && ((ir_arg_mask() & (1u << d->base))
                           || row->mem_class == 3 || row->mem_class == 4)) {
                int found = -1;
                for (int f = 0; f < res->nfields; ++f)
                    if (res->fields[f].offset == (int32_t)d->disp) {
                        found = f;
                        break;
                    }
                if (found < 0 && res->nfields < IR_MAX_FIELDS) {
                    found = res->nfields++;
                    res->fields[found] = (IRFieldInfo){
                        (int32_t)d->disp, d->width, mty,
                        row->semantic == IR_SEM_STORE ? IR_TSRC_STORE : IR_TSRC_LOAD,
                        0 };
                    res->fields_inferred++;
                }
                if (found >= 0) {
                    res->fields[found].count++;
                    if (res->fields[found].type == IR_T_UNKNOWN
                        && mty != IR_T_UNKNOWN)
                        res->fields[found].type = mty;
                }
            }
            if (d->index >= 0 && d->scale && d->scale <= 8) {
                int32_t stride = (int32_t)d->scale;
                int found = -1;
                for (int a = 0; a < res->narrays; ++a)
                    if (res->arrays[a].stride == stride
                        && res->arrays[a].elem_width == d->width) {
                        found = a;
                        break;
                    }
                if (found < 0 && res->narrays < IR_MAX_ARRAYS) {
                    found = res->narrays++;
                    res->arrays[found] = (IRArrayInfo){ stride, d->width, 0 };
                    res->arrays_inferred++;
                }
                if (found >= 0) res->arrays[found].count++;
            }
        }
    }
    for (int a = 1; a < res->nfields; ++a) {
        IRFieldInfo key = res->fields[a];
        int b = a - 1;
        while (b >= 0 && res->fields[b].offset > key.offset) {
            res->fields[b + 1] = res->fields[b];
            b--;
        }
        res->fields[b + 1] = key;
    }
    for (int a = 1; a < res->narrays; ++a) {
        IRArrayInfo key = res->arrays[a];
        int b = a - 1;
        while (b >= 0 && (res->arrays[b].stride > key.stride
                          || (res->arrays[b].stride == key.stride
                              && res->arrays[b].elem_width > key.elem_width))) {
            res->arrays[b + 1] = res->arrays[b];
            b--;
        }
        res->arrays[b + 1] = key;
    }
    for (int f = 0; f + 2 < res->nfields; ++f) {
        int32_t d1 = res->fields[f + 1].offset - res->fields[f].offset;
        int32_t d2 = res->fields[f + 2].offset - res->fields[f + 1].offset;
        if (d1 > 0 && d1 == d2 && res->fields[f].width
            && res->fields[f].width == res->fields[f + 1].width) {
            int found = -1;
            for (int a = 0; a < res->narrays; ++a)
                if (res->arrays[a].stride == d1
                    && res->arrays[a].elem_width == res->fields[f].width) {
                    found = a;
                    break;
                }
            if (found < 0 && res->narrays < IR_MAX_ARRAYS) {
                found = res->narrays++;
                res->arrays[found] = (IRArrayInfo){
                    d1, res->fields[f].width, 3 };
                res->arrays_inferred++;
            } else if (found >= 0 && res->arrays[found].count < 3) {
                res->arrays[found].count = 3;
            }
        }
    }
    res->type_rounds += (uint64_t)rounds;
    res->typed_rows = 0;
    for (size_t i = 0; i < res->nrows; ++i)
        if (res->rows[i].type != IR_T_UNKNOWN) res->typed_rows++;
}

/* ------------------------ Pass: constant folding ------------------------ */

static int irp_lookup_def_const(const CFG *cfg, const IRResult *res,
                                uint64_t use_va, uint8_t reg, uint64_t *val)
{
    size_t i = irp_defuse_first(res, use_va);
    while (i < res->ndef_use && res->def_use[i].use_va == use_va) {
        if (reg == 0xff || res->def_use[i].reg == reg) {
            int r = irp_row_by_va(cfg, res, res->def_use[i].def_va);
            if (r >= 0 && res->rows[r].has_const) {
                if (val) *val = res->rows[r].cval;
                return 1;
            }
        }
        i++;
    }
    return 0;
}

static void irp_pass_const_fold(const CFG *cfg, IRResult *res)
{
    if (!cfg || !res) return;
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        const RInsn *ri = &cfg->insns[row->insn_idx];
        const char *mn = ir_norm_mnemonic(ri->mnemonic);
        int eligible = row->semantic == IR_SEM_ALU
            || row->semantic == IR_SEM_COMPARE || row->semantic == IR_SEM_MOVE
            || row->semantic == IR_SEM_LOAD || row->semantic == IR_SEM_STORE;
        if (row->has_const && eligible) {
            row->const_folded = 1;
            res->const_folds++;
        }
        if (!res->full || !res->opdescs || row->op_count == 0
            || row->op_base >= res->nopdescs)
            continue;
        if (row->has_const || !eligible) continue;
        IROpDesc *op0 = &res->opdescs[row->op_base];
        IROpDesc *op1 = row->op_count >= 2
            ? &res->opdescs[row->op_base + 1] : NULL;
        uint64_t va = ri->va;
        int folded = 0, propagated = 0;
        uint64_t cval = 0;
        uint8_t w = op0->width ? op0->width : row->width;
        uint64_t mask = ir_width_mask(w);
        if (!strcmp(mn, "mov") || !strcmp(mn, "movabs") || !strcmp(mn, "movzx")
            || !strcmp(mn, "movsx") || !strcmp(mn, "movsxd")) {
            if (op1 && op1->kind == 3) {
                folded = 1; cval = (uint64_t)op1->imm;
            } else if (op1 && op1->kind == 1 && op1->reg >= 0) {
                uint64_t dv = 0;
                if (irp_lookup_def_const(cfg, res, va, (uint8_t)op1->reg, &dv)) {
                    folded = 1; cval = dv; propagated = 1;
                }
            } else if (op1 && op1->kind == 2 && op1->alias_kind == 2) {
                uint64_t lv = 0;
                if (ir_read_const_mem((uint64_t)op1->alias_val,
                                      (uint8_t)((op1->width + 7) / 8), &lv)) {
                    folded = 1; cval = lv;
                }
            }
        } else if (op1 && (row->semantic == IR_SEM_ALU
                           || row->semantic == IR_SEM_COMPARE)) {
            uint64_t a = 0, b = 0;
            int have_a = 0, have_b = 0;
            if (op0->kind == 1 && op0->reg >= 0)
                have_a = irp_lookup_def_const(cfg, res, va,
                                              (uint8_t)op0->reg, &a);
            if (op1->kind == 3) { b = (uint64_t)op1->imm; have_b = 1; }
            else if (op1->kind == 1 && op1->reg >= 0) {
                have_b = irp_lookup_def_const(cfg, res, va,
                                              (uint8_t)op1->reg, &b);
                if (op1->reg == op0->reg && op0->kind == 1
                    && !strcmp(mn, "xor")) {
                    b = a; have_b = have_a;
                }
            }
            if (have_a && have_b) {
                if (!strcmp(mn, "add")) { cval = a + b; folded = 1; }
                else if (!strcmp(mn, "sub")) { cval = a - b; folded = 1; }
                else if (!strcmp(mn, "and")) { cval = a & b; folded = 1; }
                else if (!strcmp(mn, "or")) { cval = a | b; folded = 1; }
                else if (!strcmp(mn, "xor")) { cval = a ^ b; folded = 1; }
                else if (!strcmp(mn, "imul")) { cval = a * b; folded = 1; }
                else if (!strcmp(mn, "shl") || !strcmp(mn, "shr")
                         || !strcmp(mn, "sar") || !strcmp(mn, "rol")
                         || !strcmp(mn, "ror")) {
                    unsigned id = !strcmp(mn, "shl") ? X86_INS_SHL
                        : !strcmp(mn, "shr") ? X86_INS_SHR
                        : !strcmp(mn, "sar") ? X86_INS_SAR
                        : !strcmp(mn, "rol") ? X86_INS_ROL : X86_INS_ROR;
                    folded = ir_eval_shift(a, b, id, w, &cval);
                } else if (!strcmp(mn, "cmp") || !strcmp(mn, "test")) {
                    cval = !strcmp(mn, "cmp") ? (a == b ? 1 : 0)
                                              : ((a & b) == 0 ? 1 : 0);
                    folded = 1;
                }
                if (folded) propagated = 1;
                cval &= mask;
            }
        } else if (op1 && !strcmp(mn, "lea") && op1->kind == 2) {
            if (op1->base < 0 && op1->index < 0) {
                folded = 1; cval = (uint64_t)op1->disp;
            } else if (op1->base >= 0 && op1->index < 0) {
                uint64_t bv = 0;
                if (irp_lookup_def_const(cfg, res, va,
                                         (uint8_t)op1->base, &bv)) {
                    folded = 1; cval = bv + (uint64_t)op1->disp;
                    propagated = 1;
                }
            }
        }
        if (folded) {
            row->has_const = 1;
            row->cval = cval & mask;
            row->const_folded = 1;
            res->const_folds++;
            if (propagated) res->const_propagations++;
        }
    }
    for (size_t i = 0; i < res->nrows; ++i) {
        IRRow *row = &res->rows[i];
        if (!row->has_const || row->const_folded) continue;
        row->const_folded = 1;
        res->const_folds++;
    }
}

/* ------------------------ Pass: value numbering ------------------------- */

static uint32_t irp_expr_key(const CFG *cfg, const IRResult *res,
                             const RInsn *ri, const IRRow *row)
{
    uint64_t h = 1469598103934665603ull;
    const char *p = ir_norm_mnemonic(ri->mnemonic);
    while (*p) { h ^= (uint8_t)*p++; h *= 1099511628211ull; }
    p = ri->operands;
    while (*p) {
        uint8_t ch = (uint8_t)*p++;
        if (ch == ' ' || ch == '\t') continue;
        h ^= ch;
        h *= 1099511628211ull;
    }
    h ^= (uint32_t)row->semantic * 131ull + row->width * 17ull
       + row->ext * 3ull + row->mem_class + row->segment_kind * 7ull;
    h *= 1099511628211ull;
    h ^= row->uses | ((uint64_t)row->defs << 16);
    h *= 1099511628211ull;
    if (row->has_const) { h ^= row->cval; h *= 1099511628211ull; }
    if (row->alias_kind) {
        h ^= (uint64_t)row->alias_val ^ row->alias_kind;
        h *= 1099511628211ull;
    }
    if (res && res->full) {
        uint64_t va = ri->va;
        size_t i = irp_defuse_first(res, va);
        while (i < res->ndef_use && res->def_use[i].use_va == va) {
            uint64_t dv = res->def_use[i].def_va;
            int dr = irp_row_by_va(cfg, res, dv);
            if (dr >= 0 && res->rows[dr].value_number)
                dv = res->rows[dr].value_number;
            h ^= dv * 1099511628211ull;
            h ^= (uint64_t)res->def_use[i].reg << 56;
            h *= 1099511628211ull;
            i++;
        }
    }
    uint32_t k = (uint32_t)(h ^ (h >> 32));
    (void)cfg;
    return k ? k : 1u;
}

static void irp_pass_value_numbering(const CFG *cfg, IRResult *res)
{
    if (!cfg || !res || !res->nrows) return;
    size_t nrows = res->nrows;
    size_t hcap = 16;
    size_t want = nrows * 2 + 8;
    if (want > 262144) want = 262144;
    while (hcap < want) hcap *= 2;
    uint32_t *hkeys = calloc(hcap, sizeof *hkeys);
    uint32_t *hvals = calloc(hcap, sizeof *hvals);
    uint8_t *hused = calloc(hcap, 1);
    if (!hkeys || !hvals || !hused) {
        free(hkeys); free(hvals); free(hused);
        return;
    }
    uint32_t next_vn = 0;
    for (size_t i = 0; i < nrows; ++i) {
        IRRow *row = &res->rows[i];
        uint32_t key = irp_expr_key(cfg, res, &cfg->insns[row->insn_idx], row);
        row->expr_key = key;
        size_t pos = key & (hcap - 1);
        uint32_t found = 0;
        while (hused[pos]) {
            if (hkeys[pos] == key) { found = hvals[pos]; break; }
            pos = (pos + 1) & (hcap - 1);
        }
        if (!found) {
            next_vn++;
            hused[pos] = 1;
            hkeys[pos] = key;
            hvals[pos] = next_vn;
            found = next_vn;
            res->vn_unique++;
        } else if (row->side_effect == 0 && row->mem_access == 0
                   && row->semantic != IR_SEM_CALL
                   && row->semantic != IR_SEM_BRANCH
                   && row->semantic != IR_SEM_RETURN
                   && row->semantic != IR_SEM_SYSTEM
                   && row->semantic != IR_SEM_STRING
                   && row->semantic != IR_SEM_UNSUPPORTED) {
            row->value_number_dup = 1;
            res->vn_redundant++;
        }
        row->value_number = found;
        res->vn_total++;
    }
    free(hkeys);
    free(hvals);
    free(hused);
}

/* --------------------------- Pass: dead code ---------------------------- */

static void irp_pass_dead_code(const CFG *cfg, IRResult *res)
{
    if (!cfg || !res) return;
    int32_t written_stack[IR_MAX_SLOTS];
    size_t nwritten = 0;
    for (size_t i = 0; i < res->nrows; ++i) {
        const IRRow *row = &res->rows[i];
        if (row->alias_kind == 1 && (row->mem_access & 2)) {
            int found = 0;
            for (size_t k = 0; k < nwritten; ++k)
                if (written_stack[k] == (int32_t)row->alias_val) { found = 1; break; }
            if (!found && nwritten < IR_MAX_SLOTS)
                written_stack[nwritten++] = (int32_t)row->alias_val;
        }
    }
    for (size_t i = 0; i < res->nrows; ++i) {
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
            if (row->node_confidence < 950 && row->lift_status != IR_LIFT_UNSUPPORTED)
                row->node_confidence = 950;
        }
        if (row->alias_kind == 1) {
            for (int s = 0; s < res->nstack_slots; ++s) {
                IRSlotInfo *sl = &res->stack_slots[s];
                if (sl->disp != (int32_t)row->alias_val)
                    continue;
                if (row->address_taken) sl->address_taken = 1;
                if (row->mem_access & 2) sl->initialized = 1;
                if (row->type != IR_T_UNKNOWN && sl->type == IR_T_UNKNOWN) {
                    sl->type = row->type;
                    sl->type_source = row->type_source;
                }
                break;
            }
        }
    }
    if (res->passes_bounded || res->mem_ssa_bounded || res->type_bounded
        || res->expr_truncated)
        irp_verify_add(res, "pass_bound_exceeded", cfg->func_start,
                       "pass resource bound reached");
    if (res->def_use_truncated)
        irp_verify_add(res, "def_use_limit", cfg->func_start,
                       "def-use table truncated");
}

/* --------------------------- Pass orchestration ------------------------- */

static void ir_passes_run(const CFG *cfg, uint64_t func_addr, IRResult *res)
{
    if (!cfg || !res || !res->nrows)
        return;
    irp_pass_reachability(cfg, func_addr, res);
    irp_pass_lift(cfg, res);
    irp_pass_alias(cfg, res);
    irp_pass_call_targets(cfg, func_addr, res);
    irp_pass_semantic_ir(cfg, res);
    irp_pass_memory_ssa(cfg, func_addr, res);
    irp_pass_types(cfg, func_addr, res);
    irp_pass_const_fold(cfg, res);
    irp_pass_value_numbering(cfg, res);
    irp_pass_dead_code(cfg, res);
}

/* --------------------------- JSON emission ------------------------------ */

static void irp_collect_unsupported(const CFG *cfg, const IRResult *res,
                                    Buf *out)
{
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

static void irp_emit_flag_array(Buf *out, uint16_t mask)
{
    static const char *const names[11] = {
        "CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF", "AC", "ID"
    };
    buf_ch(out, '[');
    int first = 1;
    for (int i = 0; i < 11; ++i) {
        if (!(mask & (1u << i))) continue;
        if (!first) buf_ch(out, ',');
        first = 0;
        buf_json_cstr(out, names[i], strlen(names[i]));
    }
    buf_ch(out, ']');
}

static const char *irp_type_source_name(uint8_t s)
{
    switch (s) {
    case IR_TSRC_WIDTH: return "width";
    case IR_TSRC_DEREF: return "deref";
    case IR_TSRC_PROPAGATED: return "propagated";
    case IR_TSRC_LOAD: return "load";
    case IR_TSRC_STORE: return "store";
    case IR_TSRC_CALL_PROTO: return "call_prototype";
    case IR_TSRC_ARGUMENT: return "argument";
    case IR_TSRC_MNEMONIC: return "mnemonic";
    default: return "none";
    }
}

static const char *irp_provenance_name(uint8_t p)
{
    switch (p) {
    case IR_PROV_CONST: return "const";
    case IR_PROV_ARG: return "arg";
    case IR_PROV_STACK: return "stack";
    case IR_PROV_GLOBAL: return "global";
    case IR_PROV_HEAP: return "heap";
    case IR_PROV_TLS: return "tls";
    case IR_PROV_ALIASED: return "aliased";
    case IR_PROV_UNKNOWN: return "unknown";
    default: return "none";
    }
}

static const char *irp_expr_name(uint8_t k)
{
    switch (k) {
    case IR_EXPR_CONST: return "const";
    case IR_EXPR_REG: return "reg";
    case IR_EXPR_MEM: return "mem";
    case IR_EXPR_LOAD: return "load";
    case IR_EXPR_ADD: return "add";
    case IR_EXPR_SUB: return "sub";
    case IR_EXPR_MUL: return "mul";
    case IR_EXPR_AND: return "and";
    case IR_EXPR_OR: return "or";
    case IR_EXPR_XOR: return "xor";
    case IR_EXPR_SHL: return "shl";
    case IR_EXPR_SHR: return "shr";
    case IR_EXPR_SAR: return "sar";
    case IR_EXPR_NOT: return "not";
    case IR_EXPR_NEG: return "neg";
    case IR_EXPR_CMP: return "cmp";
    case IR_EXPR_CALL: return "call";
    case IR_EXPR_LEA: return "lea";
    case IR_EXPR_BRANCH: return "branch";
    case IR_EXPR_STORE: return "store";
    default: return "unknown";
    }
}

static void irp_emit_expr(Buf *out, const IRResult *res, uint32_t idx, int depth)
{
    if (!idx || idx > res->nexprs || depth > 5) {
        buf_lit(out, "{}");
        return;
    }
    const IRExprNode *n = &res->exprs[idx - 1];
    buf_ch(out, '{');
    int f = 1;
    buf_key(out, "op", &f);
    const char *en = irp_expr_name(n->kind);
    buf_json_cstr(out, en, strlen(en));
    if (n->width) buf_dec_field(out, "width", n->width, &f);
    if (n->kind == IR_EXPR_CONST)
        buf_hex_field(out, "value", (uint64_t)n->value, &f);
    else if (n->kind == IR_EXPR_REG && n->reg >= 0)
        buf_str_field(out, "reg", (const uint8_t *)ir_reg_names[n->reg],
                      strlen(ir_reg_names[n->reg]), &f);
    else if (n->kind == IR_EXPR_MEM) {
        if (n->left) {
            buf_key(out, "base", &f);
            irp_emit_expr(out, res, n->left, depth + 1);
        }
        if (n->right) {
            buf_key(out, "index", &f);
            irp_emit_expr(out, res, n->right, depth + 1);
        }
        if (n->aux) buf_dec_field(out, "scale", (uint64_t)n->aux, &f);
        if (n->value) buf_i64_field(out, "disp", n->value, &f);
        if (n->segment) {
            buf_key(out, "segment", &f);
            const char *sg = n->segment == IR_SEG_FS ? "FS" : "GS";
            buf_json_cstr(out, sg, 2);
        }
    } else if (n->kind == IR_EXPR_CALL) {
        buf_hex_field(out, "target", (uint64_t)n->value, &f);
    } else if (n->kind == IR_EXPR_BRANCH) {
        buf_hex_field(out, "target", (uint64_t)n->value, &f);
    } else if (n->kind == IR_EXPR_LEA) {
        if (n->left) {
            buf_key(out, "mem", &f);
            irp_emit_expr(out, res, n->left, depth + 1);
        }
    }
    if (n->left && n->kind != IR_EXPR_MEM && n->kind != IR_EXPR_LEA) {
        buf_key(out, "lhs", &f);
        irp_emit_expr(out, res, n->left, depth + 1);
    }
    if (n->right && n->kind != IR_EXPR_MEM) {
        buf_key(out, "rhs", &f);
        irp_emit_expr(out, res, n->right, depth + 1);
    }
    buf_ch(out, '}');
}

static void irp_emit_row_semantic_fields(Buf *out, const IRResult *res,
                                         const IRRow *row, int *rf)
{
    if (row->implicit_uses) {
        buf_key(out, "implicit_uses", rf);
        ir_emit_mask(out, row->implicit_uses);
    }
    if (row->implicit_defs) {
        buf_key(out, "implicit_defs", rf);
        ir_emit_mask(out, row->implicit_defs);
    }
    if (row->flags_read) {
        buf_key(out, "flags_read", rf);
        irp_emit_flag_array(out, row->flags_read);
    }
    if (row->flags_written) {
        buf_key(out, "flags_written", rf);
        irp_emit_flag_array(out, row->flags_written);
    }
    if (row->segment_kind) {
        buf_key(out, "segment", rf);
        const char *sg = row->segment_kind == IR_SEG_FS ? "FS" : "GS";
        buf_json_cstr(out, sg, 2);
    }
    if (row->rep_kind) {
        buf_key(out, "rep_prefix", rf);
        const char *rp = row->rep_kind == IR_REP_REP ? "rep"
            : row->rep_kind == IR_REP_REPE ? "repe"
            : row->rep_kind == IR_REP_REPNE ? "repne" : "lock";
        buf_json_cstr(out, rp, strlen(rp));
    }
    if (row->trap_kind) {
        buf_key(out, "exception_kind", rf);
        const char *tk = row->trap_kind == IR_TRAP_INT3 ? "breakpoint"
            : row->trap_kind == IR_TRAP_UD2 ? "undefined"
            : row->trap_kind == IR_TRAP_HLT ? "halt"
            : row->trap_kind == IR_TRAP_INT ? "int"
            : row->trap_kind == IR_TRAP_SYSCALL ? "syscall"
            : row->trap_kind == IR_TRAP_BOUND ? "bound"
            : row->trap_kind == IR_TRAP_INTO ? "into" : "return";
        buf_json_cstr(out, tk, strlen(tk));
    }
    if (row->type_source) {
        buf_key(out, "type_source", rf);
        const char *ts = irp_type_source_name(row->type_source);
        buf_json_cstr(out, ts, strlen(ts));
    }
    if (row->type_confidence)
        buf_dec_field(out, "type_confidence", row->type_confidence, rf);
    if (row->addr_taken_disp_valid)
        buf_i64_field(out, "address_taken_slot", row->addr_taken_disp, rf);
    if (row->eh_landing) buf_bool_field(out, "eh_landing_pad", 1, rf);
    if (row->eh_cleanup) buf_bool_field(out, "eh_cleanup", 1, rf);
    if (row->mem_in_phi) buf_bool_field(out, "mem_in_phi", 1, rf);
    if (row->call_arity_source) {
        buf_key(out, "call_arity_source", rf);
        const char *as = row->call_arity_source == 1 ? "prototype"
            : row->call_arity_source == 2 ? "callsite" : "propagated";
        buf_json_cstr(out, as, strlen(as));
    }
    if (row->call_evidence) {
        buf_key(out, "call_evidence", rf);
        const char *ce = row->call_evidence == 1 ? "direct"
            : row->call_evidence == 2 ? "import_slot"
            : row->call_evidence == 3 ? "import_stub"
            : row->call_evidence == 4 ? "iat_got"
            : row->call_evidence == 5 ? "global_function_pointer"
            : row->call_evidence == 6 ? "constant_pointer" : "vtable";
        buf_json_cstr(out, ce, strlen(ce));
    }
    if (row->mem_in && !row->mem_access
        && (row->mem_in != row->mem_out || row->mem_in_phi)) {
        buf_dec_field(out, "mem_in", row->mem_in, rf);
        buf_dec_field(out, "mem_out", row->mem_out, rf);
    }
    if (row->op_count && res && res->opdescs
        && row->op_base < res->nopdescs) {
        buf_key(out, "operand_info", rf);
        buf_ch(out, '[');
        for (uint8_t k = 0; k < row->op_count
             && row->op_base + k < res->nopdescs; ++k) {
            if (k) buf_ch(out, ',');
            const IROpDesc *d = &res->opdescs[row->op_base + k];
            buf_ch(out, '{');
            int of = 1;
            buf_key(out, "kind", &of);
            const char *kn = d->kind == 1 ? "reg" : d->kind == 2 ? "mem"
                : d->kind == 3 ? "imm" : "none";
            buf_json_cstr(out, kn, strlen(kn));
            if (d->width) buf_dec_field(out, "width", d->width, &of);
            buf_dec_field(out, "access", d->access, &of);
            if (d->kind == 1 && d->reg >= 0) {
                buf_key(out, "reg", &of);
                buf_json_cstr(out, ir_reg_names[d->reg],
                              strlen(ir_reg_names[d->reg]));
            } else if (d->kind == 2) {
                if (d->base >= 0) {
                    buf_key(out, "base", &of);
                    buf_json_cstr(out, ir_reg_names[d->base],
                                  strlen(ir_reg_names[d->base]));
                }
                if (d->index >= 0) {
                    buf_key(out, "index", &of);
                    buf_json_cstr(out, ir_reg_names[d->index],
                                  strlen(ir_reg_names[d->index]));
                    buf_dec_field(out, "scale", d->scale, &of);
                }
                if (d->disp) buf_i64_field(out, "disp", d->disp, &of);
            } else if (d->kind == 3) {
                buf_i64_field(out, "imm", d->imm, &of);
            }
            if (d->segment) {
                buf_key(out, "segment", &of);
                const char *sg = d->segment == IR_SEG_FS ? "FS" : "GS";
                buf_json_cstr(out, sg, 2);
            }
            if (d->alias_kind) {
                char ab[64];
                int n = 0;
                if (d->alias_kind == 1)
                    n = snprintf(ab, sizeof ab, "stack:%lld",
                                 (long long)d->alias_val);
                else if (d->alias_kind == 2)
                    n = snprintf(ab, sizeof ab, "global:0x%llx",
                                 (unsigned long long)d->alias_val);
                else
                    n = snprintf(ab, sizeof ab, "escaped");
                if (n < 0) n = 0;
                if (n >= (int)sizeof ab) n = (int)sizeof ab - 1;
                buf_str_field(out, "alias", (const uint8_t *)ab, (size_t)n, &of);
            }
            if (d->provenance) {
                buf_key(out, "provenance", &of);
                const char *pv = irp_provenance_name(d->provenance);
                buf_json_cstr(out, pv, strlen(pv));
            }
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    if (row->expr_root && res && res->exprs) {
        buf_key(out, "expr", rf);
        irp_emit_expr(out, res, row->expr_root, 0);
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
    buf_dec_field(out, "mem_versions", res->mem_versions, &af);
    buf_dec_field(out, "mem_phis", res->mem_phis, &af);
    buf_dec_field(out, "mem_writes", res->mem_writes, &af);
    buf_dec_field(out, "mem_reads", res->mem_reads, &af);
    buf_dec_field(out, "alias_local", res->alias_local, &af);
    buf_dec_field(out, "alias_global", res->alias_global, &af);
    buf_dec_field(out, "alias_heap", res->alias_heap, &af);
    buf_dec_field(out, "alias_aliased", res->alias_aliased, &af);
    buf_dec_field(out, "alias_tls", res->alias_tls, &af);
    buf_dec_field(out, "address_taken_slots", res->address_taken_slots, &af);
    buf_dec_field(out, "escaped_slots", res->escaped_slots, &af);
    buf_dec_field(out, "const_propagations", res->const_propagations, &af);
    buf_dec_field(out, "indirect_resolved", res->indirect_resolved, &af);
    buf_dec_field(out, "arity_propagated", res->arity_propagated, &af);
    buf_dec_field(out, "prototype_calls", res->prototype_calls, &af);
    buf_dec_field(out, "semantic_operands", res->semantic_operands, &af);
    buf_dec_field(out, "expr_nodes", res->expr_nodes, &af);
    buf_dec_field(out, "fields_inferred", res->fields_inferred, &af);
    buf_dec_field(out, "arrays_inferred", res->arrays_inferred, &af);
    buf_dec_field(out, "type_rounds", res->type_rounds, &af);
    buf_dec_field(out, "eh_edges", res->eh_edges, &af);
    buf_dec_field(out, "eh_landing_pads", res->eh_landing_pads, &af);
    buf_bool_field(out, "passes_bounded", res->passes_bounded, &af);
    buf_bool_field(out, "mem_ssa_bounded", res->mem_ssa_bounded, &af);
    buf_bool_field(out, "type_bounded", res->type_bounded, &af);
    buf_bool_field(out, "expr_truncated", res->expr_truncated, &af);
    buf_ch(out, '}');
    buf_key(out, "verification", first);
    buf_ch(out, '{');
    int vf = 1;
    buf_dec_field(out, "checks_run", 10, &vf);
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

static void irp_emit_semantic_summary(Buf *out, const CFG *cfg,
                                      const IRResult *res, int *first)
{
    (void)cfg;
    if (!res) return;
    buf_key(out, "memory_ssa", first);
    buf_ch(out, '{');
    int mf = 1;
    buf_dec_field(out, "versions", res->mem_versions, &mf);
    buf_dec_field(out, "phis", res->mem_phis, &mf);
    buf_dec_field(out, "writes", res->mem_writes, &mf);
    buf_dec_field(out, "reads", res->mem_reads, &mf);
    buf_bool_field(out, "bounded", res->mem_ssa_bounded, &mf);
    buf_ch(out, '}');
    if (res->return_type) {
        buf_key(out, "return_type", first);
        const char *rt = ir_type_name(res->return_type);
        buf_json_cstr(out, rt, strlen(rt));
    }
    if (res->nfields) {
        buf_key(out, "fields", first);
        buf_ch(out, '[');
        for (int i = 0; i < res->nfields; ++i) {
            if (i) buf_ch(out, ',');
            const IRFieldInfo *fi = &res->fields[i];
            buf_ch(out, '{');
            int ff = 1;
            buf_i64_field(out, "offset", fi->offset, &ff);
            buf_dec_field(out, "width", fi->width, &ff);
            buf_key(out, "type", &ff);
            const char *tn = ir_type_name(fi->type);
            buf_json_cstr(out, tn, strlen(tn));
            buf_dec_field(out, "count", fi->count, &ff);
            buf_key(out, "type_source", &ff);
            const char *ts = irp_type_source_name(fi->type_source);
            buf_json_cstr(out, ts, strlen(ts));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    if (res->narrays) {
        buf_key(out, "arrays", first);
        buf_ch(out, '[');
        for (int i = 0; i < res->narrays; ++i) {
            if (i) buf_ch(out, ',');
            const IRArrayInfo *ai = &res->arrays[i];
            buf_ch(out, '{');
            int af = 1;
            buf_i64_field(out, "stride", ai->stride, &af);
            buf_dec_field(out, "elem_width", ai->elem_width, &af);
            buf_dec_field(out, "count", ai->count, &af);
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    if (res->narguments) {
        buf_key(out, "arguments", first);
        buf_ch(out, '[');
        for (int i = 0; i < res->narguments; ++i) {
            if (i) buf_ch(out, ',');
            const IRArgType *ai = &res->arguments[i];
            buf_ch(out, '{');
            int af = 1;
            buf_key(out, "reg", &af);
            const char *rn = ir_reg_names[ai->reg & 15];
            buf_json_cstr(out, rn, strlen(rn));
            buf_key(out, "type", &af);
            const char *tn = ir_type_name(ai->type);
            buf_json_cstr(out, tn, strlen(tn));
            buf_dec_field(out, "width", ai->width, &af);
            buf_key(out, "source", &af);
            const char *ts = irp_type_source_name(ai->source);
            buf_json_cstr(out, ts, strlen(ts));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    if (res->nprototypes) {
        buf_key(out, "inferred_prototypes", first);
        buf_ch(out, '[');
        for (int i = 0; i < res->nprototypes; ++i) {
            if (i) buf_ch(out, ',');
            const IRPrototype *p = &res->prototypes[i];
            buf_ch(out, '{');
            int pf = 1;
            buf_hex_field(out, "target", p->target, &pf);
            buf_dec_field(out, "arity", p->arity, &pf);
            buf_bool_field(out, "variadic", p->variadic, &pf);
            buf_dec_field(out, "confidence", p->confidence, &pf);
            buf_key(out, "source", &pf);
            const char *src = p->source == 1 ? "prototype"
                : p->source == 2 ? "callsite" : "propagated";
            buf_json_cstr(out, src, strlen(src));
            buf_ch(out, '}');
        }
        buf_ch(out, ']');
    }
    buf_key(out, "pass_bounds", first);
    buf_ch(out, '{');
    int pf = 1;
    buf_dec_field(out, "max_expr_nodes", IR_MAX_EXPR_NODES, &pf);
    buf_dec_field(out, "max_opdescs", IR_MAX_OPDESCS, &pf);
    buf_dec_field(out, "max_def_use", IR_MAX_DEF_USE, &pf);
    buf_dec_field(out, "max_mem_versions", IR_MAX_MEM_VERSIONS, &pf);
    buf_dec_field(out, "max_type_rounds", IR_MAX_TYPE_ROUNDS, &pf);
    buf_dec_field(out, "max_fields", IR_MAX_FIELDS, &pf);
    buf_dec_field(out, "max_arrays", IR_MAX_ARRAYS, &pf);
    buf_bool_field(out, "bounded", res->passes_bounded, &pf);
    buf_bool_field(out, "expr_truncated", res->expr_truncated, &pf);
    buf_bool_field(out, "mem_ssa_bounded", res->mem_ssa_bounded, &pf);
    buf_bool_field(out, "type_bounded", res->type_bounded, &pf);
    buf_bool_field(out, "def_use_truncated", res->def_use_truncated, &pf);
    buf_ch(out, '}');
}
