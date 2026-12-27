/* Function similarity (BSim-style structural + mnemonic MinHash sketch)    */

#define SIM_LANES 24
#define SIM_MAX_RESULTS 64
#define SIM_MAX_SCAN_FUNCS 2048
#define SIM_CFG_BYTE_BUDGET (16ull * 1024 * 1024)

typedef struct {
    uint32_t minh[SIM_LANES];
    uint32_t blocks;
    uint32_t insns;
    uint32_t edges;
    uint32_t calls;
    uint32_t cond_edges;
    uint32_t loops;
} SimFp;

static inline uint32_t sim_mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static void sim_fp_init(SimFp *fp)
{
    for (int i = 0; i < SIM_LANES; ++i)
        fp->minh[i] = 0xffffffffu;
    fp->blocks = fp->insns = fp->edges = fp->calls = 0;
    fp->cond_edges = fp->loops = 0;
}

static inline void sim_fp_token(SimFp *fp, uint32_t token)
{
    for (int i = 0; i < SIM_LANES; ++i) {
        uint32_t v = sim_mix32(token ^ (0x9e3779b9u * (uint32_t)(i + 1)));
        if (v < fp->minh[i])
            fp->minh[i] = v;
    }
}

static uint32_t sim_insn_token(const cs_insn *ci)
{
    uint32_t h = 2166136261u;
    h = (h ^ ci->id) * 16777619u;
    if (!ci->detail)
        return h;
    const cs_x86 *x = &ci->detail->x86;
    h = (h ^ x->op_count) * 16777619u;
    for (uint8_t i = 0; i < x->op_count; ++i) {
        const cs_x86_op *op = &x->operands[i];
        uint32_t f = (uint32_t)op->type * 0x9e3779b9u;
        if (op->type == X86_OP_MEM) {
            if (op->mem.base == X86_REG_RIP) f |= 0x10;
            else if (op->mem.base == X86_REG_INVALID) f |= 0x20;
            else f |= 0x40;
            if (op->mem.index != X86_REG_INVALID) f |= 0x80;
            f |= ((uint32_t)op->size & 0x0f) << 8;
        } else if (op->type == X86_OP_REG || op->type == X86_OP_IMM) {
            f |= ((uint32_t)op->size & 0x0f) << 8;
        }
        h = (h ^ f) * 16777619u;
    }
    return sim_mix32(h);
}

static int sim_build_fp(const RexFunc *f, SimFp *fp, uint64_t *bytes_out)
{
    CFG cfg;
    if (!f || f->addr == 0 || !cfg_parse(f->addr, f->end, &cfg))
        return 0;
    sim_fp_init(fp);
    fp->blocks = (uint32_t)cfg.nblocks;
    fp->insns = (uint32_t)cfg.ninsns;
    fp->calls = (uint32_t)cfg.ncalls;
    for (size_t bi = 0; bi < cfg.nblocks; ++bi) {
        const RBlock *b = &cfg.blocks[bi];
        fp->edges += b->succ_count;
        for (uint8_t e = 0; e < b->succ_count; ++e) {
            if (b->succ_kind[e] == 2) fp->cond_edges++;
            if (b->succ_va[e] && b->succ_va[e] <= b->start) fp->loops++;
        }
    }
    uint32_t prev = 0;
    int have_prev = 0;
    for (size_t i = 0; i < cfg.ninsns; ++i) {
        const RInsn *ri = &cfg.insns[i];
        const uint8_t *cp = ri->bytes;
        size_t clen = ri->size;
        uint64_t a = ri->va;
        if (!cs_disasm_iter(G.cfg_handle, &cp, &clen, &a, G.cfg_insn))
            continue;
        uint32_t tok = sim_insn_token(G.cfg_insn);
        sim_fp_token(fp, tok);
        if (have_prev) {
            uint32_t pair = sim_mix32(prev ^ (tok * 0x9e3779b1u));
            sim_fp_token(fp, pair);
        }
        prev = tok;
        have_prev = 1;
    }
    if (bytes_out) *bytes_out = cfg.bytes_decoded;
    cfg_free(&cfg);
    return 1;
}

static int sim_score(const SimFp *a, const SimFp *b)
{
    int matches = 0;
    for (int i = 0; i < SIM_LANES; ++i)
        if (a->minh[i] == b->minh[i]) matches++;
    int mh = matches * 1000 / SIM_LANES;
    const uint32_t ma[5] = { a->blocks, a->insns, a->edges, a->calls, a->cond_edges };
    const uint32_t mb[5] = { b->blocks, b->insns, b->edges, b->calls, b->cond_edges };
    int st_sum = 0, st_den = 0;
    for (int i = 0; i < 5; ++i) {
        uint32_t hi = ma[i] > mb[i] ? ma[i] : mb[i];
        uint32_t lo = ma[i] > mb[i] ? mb[i] : ma[i];
        if (!hi) continue;
        st_sum += (int)((uint64_t)lo * 1000 / hi);
        st_den++;
    }
    int st = st_den ? st_sum / st_den : 1000;
    return (mh * 650 + st * 350) / 1000;
}

typedef struct {
    uint64_t addr;
    int score;
    SimFp fp;
} SimMatch;

static void sim_match_insert(SimMatch *best, size_t *n, size_t cap, const SimMatch *m)
{
    if (*n < cap) {
        size_t i = (*n)++;
        while (i > 0 && (best[i - 1].score < m->score
               || (best[i - 1].score == m->score && best[i - 1].addr > m->addr))) {
            best[i] = best[i - 1];
            i--;
        }
        best[i] = *m;
        return;
    }
    if (m->score < best[cap - 1].score
        || (m->score == best[cap - 1].score && m->addr > best[cap - 1].addr))
        return;
    size_t i = cap - 1;
    while (i > 0 && (best[i - 1].score < m->score
           || (best[i - 1].score == m->score && best[i - 1].addr > m->addr))) {
        best[i] = best[i - 1];
        i--;
    }
    best[i] = *m;
}

static int emit_similar_query(Buf *out, uint64_t va, uint64_t limit,
                              uint64_t min_percent)
{
    if (limit == 0 || limit > SIM_MAX_RESULTS)
        limit = 16;
    if (min_percent > 100)
        return AN_ERR_ARGS;
    ensure_functions_expanded();
    if (!G.funcs || !G.nfuncs)
        return AN_ERR_NOT_FOUND;
    RexFunc target;
    if (!fast_resolve_func(va, &target, 1))
        return AN_ERR_NOT_FOUND;
    SimFp tfp;
    uint64_t tbytes = 0;
    if (!sim_build_fp(&target, &tfp, &tbytes)) {
        const RexFunc *match = func_for_va(va);
        if (!match) return AN_ERR_NOT_FOUND;
        target = *match;
        if (!sim_build_fp(&target, &tfp, &tbytes))
            return AN_ERR_NOT_FOUND;
    }
    int threshold = (int)min_percent * 10;
    SimMatch best[SIM_MAX_RESULTS];
    size_t nbest = 0;
    uint64_t scanned = 0, bytes = 0;
    int limited = 0;
    for (size_t i = 0; i < G.nfuncs; ++i) {
        const RexFunc *f = &G.funcs[i];
        if (f->addr == target.addr || f->addr == 0)
            continue;
        if (scanned >= SIM_MAX_SCAN_FUNCS || bytes >= SIM_CFG_BYTE_BUDGET) {
            limited = 1;
            break;
        }
        uint64_t fsz = f->end > f->addr ? f->end - f->addr : 4096;
        if (bytes + fsz > SIM_CFG_BYTE_BUDGET) {
            limited = 1;
            break;
        }
        SimFp fp;
        uint64_t used = 0;
        if (!sim_build_fp(f, &fp, &used))
            continue;
        scanned++;
        bytes += used;
        int score = sim_score(&tfp, &fp);
        if (score < threshold)
            continue;
        SimMatch m;
        m.addr = f->addr;
        m.score = score;
        m.fp = fp;
        sim_match_insert(best, &nbest, (size_t)limit, &m);
    }
    buf_lit(out, "{\"schema_version\":1,\"target\":{\"addr\":");
    buf_hex_str(out, target.addr);
    buf_lit(out, ",\"name\":");
    emit_func_name(out, &target);
    buf_lit(out, ",\"blocks\":");
    buf_dec(out, tfp.blocks);
    buf_lit(out, ",\"instructions\":");
    buf_dec(out, tfp.insns);
    buf_lit(out, "},\"items\":[");
    for (size_t i = 0; i < nbest; ++i) {
        if (i) buf_ch(out, ',');
        RexFunc f;
        memset(&f, 0, sizeof f);
        (void)fast_resolve_func(best[i].addr, &f, 0);
        f.addr = best[i].addr;
        buf_ch(out, '{');
        int ff = 1;
        buf_hex_field(out, "addr", best[i].addr, &ff);
        buf_key(out, "name", &ff);
        emit_func_name(out, &f);
        buf_dec_field(out, "score", (uint64_t)best[i].score, &ff);
        buf_dec_field(out, "blocks", best[i].fp.blocks, &ff);
        buf_dec_field(out, "instructions", best[i].fp.insns, &ff);
        buf_dec_field(out, "calls", best[i].fp.calls, &ff);
        buf_dec_field(out, "edges", best[i].fp.edges, &ff);
        buf_ch(out, '}');
    }
    buf_lit(out, "],\"scanned_functions\":");
    buf_dec(out, scanned);
    buf_lit(out, ",\"scanned_bytes\":");
    buf_dec(out, bytes);
    buf_lit(out, ",\"stop_reason\":");
    buf_ch(out, '"');
    buf_lit(out, limited ? "scan_limit" : "complete");
    buf_ch(out, '"');
    buf_lit(out, ",\"truncated\":");
    buf_lit(out, limited ? "true" : "false");
    buf_ch(out, '}');
    return AN_OK;
}
